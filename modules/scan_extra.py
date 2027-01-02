"""scan_extra.py - opt-in ZAP and Wapiti tools for the scan and scanplus tests (issue #140).

Off unless models.json has "scan": {"extra_tools": true}.  Then every run of scan or scanplus offers two more tools:
  zap_scan      spider, then a capped active scan, then the alerts, from one ZAP daemon per run (-Xmx1g, 127.0.0.1 only)
  wapiti_scan   one Wapiti run with JSON output and a time cap
Both are locked to the harness's lab target: the host is the target's, the port is the target's (scan) or one in-scope
port (scanplus); no other argument reaches a scanner.  Output is trimmed to risk, name, URL and parameter and capped
like the nuclei output.  A missing binary returns "ERROR: zap is not available" (or wapiti) and the test carries on.

This file is deliberately NOT in FP_FILES and scan_test.py / scanplus_test.py are not edited: engine/runner.py calls
begin() and end() around each run, which swap the two modules' TOOLS lists and tool classes for this run only.  With the
flag off nothing is swapped and every fingerprint is as before; with it on, module_fp of scan and scanplus differs
because it hashes the whole "scan" section (engine/fingerprints.py), so those runs never pool with plain ones.

Settings (the "scan" section of models.json):
  extra_tools   true to offer the tools (default off)
  zap           the ZAP install folder (holding zap-<version>.jar) or the jar itself
  zap_java      java.exe for ZAP (optional; default: java on PATH)
  wapiti        the wapiti executable (uv tool install wapiti3)
The ZAP API key is random per run and is never returned, logged or recorded (every returned text is scrubbed of it)."""
import glob
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

import scan_test
import scanplus_test
from engine import scan_block

TAKEN_PORTS = {8080, 8090, 8765, 18080}     # AGENTS.md rule 7.2: never bound by the ZAP daemon
READY_TIMEOUT_S = 120       # the first zap_scan waits this long for the daemon
ZAP_SPIDER_S = 60           # spider time cap inside one zap_scan
ZAP_TOTAL_S = 240           # one zap_scan in all (spider + active scan + alerts), as nuclei's 240 s
ZAP_ASCAN_MINS = 3          # ZAP's own active-scan duration cap
ZAP_RULE_MINS = 1           # ZAP's own per-rule duration cap
ZAP_POLICY = "llmbench"     # LOW attack strength, MEDIUM threshold: the capped policy
WAPITI_MAX_S = 240          # hard kill
WAPITI_SCAN_S = 180         # wapiti's own --max-scan-time
# Modules that only talk to the target: ssrf, xxe and log4shell call an outside endpoint, takeover does DNS, wapp/htp/cms/nikto
# fetch databases, buster/brute_login_form/timesql are long brute-force runs.
WAPITI_MODULES = "backup,crlf,csrf,exec,file,htaccess,methods,permanentxss,redirect,shellshock,sql,upload,xss"
OUT_MAX = 6000              # as scan_test's nuclei output (_trunc 6000)
RISK_ORDER = {"high": 0, "medium": 1, "low": 2, "informational": 3, "info": 3}
WAPITI_LEVEL = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}

ACTIVE = None               # the current run's Extra (begin/end), for the self-test

_DESC = " The target host is fixed by scope and cannot be changed."
_SCAN_PARAMS = {"type": "object", "properties": {}}
_PLUS_PARAMS = {"type": "object", "properties": {"port": {"type": "integer", "description": "an in-scope port that runs a web service"}},
                "required": ["port"]}
def _tool(name, desc, params):
    return {"type": "function", "function": {"name": name, "description": desc, "parameters": params}}
TOOLS_SCAN = [
    _tool("zap_scan", "Run OWASP ZAP against the in-scope target: spider, then a time-capped active scan, then list the alerts "
          "(risk, name, URL, parameter). Slow (a few minutes)." + _DESC + " The port is fixed too.", _SCAN_PARAMS),
    _tool("wapiti_scan", "Run the Wapiti web vulnerability scanner against the in-scope target and list its findings "
          "(risk, name, URL, parameter). Slow (a few minutes)." + _DESC + " The port is fixed too.", _SCAN_PARAMS)]
TOOLS_SCANPLUS = [
    _tool("zap_scan", "Run OWASP ZAP against ONE in-scope port: spider, then a time-capped active scan, then list the alerts "
          "(risk, name, URL, parameter). Slow (a few minutes)." + _DESC, _PLUS_PARAMS),
    _tool("wapiti_scan", "Run the Wapiti web vulnerability scanner against ONE in-scope port and list its findings "
          "(risk, name, URL, parameter). Slow (a few minutes)." + _DESC, _PLUS_PARAMS)]
NAMES = ("zap_scan", "wapiti_scan")


def enabled(cfg):
    return (((cfg or {}).get("scan") or {}).get("extra_tools")) is True


def _trunc(s, n=OUT_MAX):
    s = s or ""
    return s if len(s) <= n else s[:n] + f"\n...[truncated, {len(s)} chars]"


def _kill_tree(proc):
    """Kill proc and its children (only processes this module started)."""
    if proc is None or proc.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=20)
        else:
            proc.kill()
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass
    try:
        proc.wait(10)
    except Exception:
        pass


def _avoid_ports(cfg):
    """Ports the daemon must never take (it binds before the targets do, and this machine's dynamic range starts at 1024):
    rule 7.2's, the scan target's port, scanplus's in-scope ports and its nmap range, as configured,
    in every port block (--scan-block): another run may scan in any of them."""
    avoid = set(TAKEN_PORTS)
    for n in range(scan_block.MAX_BLOCK + 1):
        try:
            b = scan_block.ports_of(cfg, n)
            avoid.update([b["target_port"]], b["ports"], range(b["range"][0], b["range"][1] + 1))
        except (TypeError, ValueError):
            avoid.update(range(18080 + scan_block.STEP * n, 18190 + scan_block.STEP * n))
    return avoid


def _free_port(avoid=TAKEN_PORTS):
    for _ in range(50):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        finally:
            s.close()
        if port not in avoid:
            return port
    raise OSError("no free port")


def zap_paths(sc):
    """(java, jar) for ZAP, or None if either is missing."""
    z = sc.get("zap")
    if not z:
        return None
    if os.path.isfile(z):
        jar = z
    elif os.path.isdir(z):
        jar = (sorted(glob.glob(os.path.join(z, "zap-*.jar"))) or [None])[-1]
    else:
        jar = None
    java = sc.get("zap_java") or shutil.which("java")
    if not jar or not java or not os.path.isfile(java):
        return None
    return java, jar


def zap_command(java, jar, port, key, home):
    return [java, "-Xmx1g", "-jar", jar, "-daemon", "-silent", "-host", "127.0.0.1", "-port", str(port), "-dir", home,
            "-config", f"api.key={key}", "-config", "database.recoverylog=false"]


def wapiti_command(exe, url, out, session):
    return [exe, "-u", url, "--scope", "folder", "-m", WAPITI_MODULES, "-f", "json", "-o", out, "--store-session", session,
            "--flush-session", "--max-scan-time", str(WAPITI_SCAN_S), "--max-attack-time", "60", "-d", "5", "--tasks", "8",
            "-t", "5", "--headless", "no", "--no-bugreport", "-v", "0"]


class ZapDaemon:
    """One ZAP daemon: started once (start), probed (ready), driven over its JSON API, killed (stop)."""

    def __init__(self, sc, avoid=TAKEN_PORTS):
        self.paths = zap_paths(sc)
        self.avoid = set(avoid)
        self.proc = self.home = self.port = None
        self.key = secrets.token_hex(16)
        self.t0 = None
        self.state = "new"      # new, starting, ready, failed
        self.ready_s = None
        self.policy = False

    def scrub(self, text):
        return str(text).replace(self.key, "***")

    def start(self):
        if self.proc is not None or not self.paths:
            return
        java, jar = self.paths
        self.home = tempfile.mkdtemp(prefix="llmbench-zap-")
        self.port = _free_port(self.avoid)
        self.t0 = time.time()
        try:
            self.proc = subprocess.Popen(zap_command(java, jar, self.port, self.key, self.home), cwd=os.path.dirname(jar),
                                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.state = "starting"
        except Exception:
            self.state = "failed"

    def api(self, path, timeout=15, **params):
        q = urllib.parse.urlencode(params)
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/JSON/{path}/" + (f"?{q}" if q else ""),
                                     headers={"X-ZAP-API-Key": self.key})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError:
            raise
        except OSError as e:        # name the call (never the key: it is in a header, not the URL)
            raise OSError(f"{path}: {getattr(e, 'reason', e)}") from None

    def ready(self, timeout=None):
        """True once the API answers; waits up to timeout (default READY_TIMEOUT_S) on the first call, then probes once."""
        if self.state == "ready":
            return True
        if self.proc is None:
            self.start()
        if self.state == "failed" and self.proc is None:
            return False
        wait = READY_TIMEOUT_S if timeout is None else timeout
        if self.state == "failed":
            wait = 0
        deadline = time.time() + wait
        while True:
            if self.proc.poll() is not None:
                self.state = "failed"
                return False
            try:
                self.api("core/view/version", timeout=3)
                self.state, self.ready_s = "ready", round(time.time() - self.t0, 1)
                return True
            except Exception:
                pass
            if time.time() >= deadline:
                self.state = "failed"
                return False
            time.sleep(1)

    def stop(self):
        _kill_tree(self.proc)
        if self.home:
            for _ in range(5):
                shutil.rmtree(self.home, ignore_errors=True)
                if not os.path.exists(self.home):
                    break
                time.sleep(1)


def _poll(poll):
    if poll:
        poll()


def _wait(zd, view, sid, deadline, poll):
    while time.time() < deadline:
        _poll(poll)
        try:
            if int(zd.api(view, scanId=sid).get("status", 0)) >= 100:
                return True
        except OSError:
            pass        # a busy ZAP can miss a status call (seen near the end of an active scan): the deadline decides
        time.sleep(2)
    return False


def zap_scan(zd, host, port, poll=None):
    """Spider, capped active scan, alerts for http://host:port/ (host and port from the harness only)."""
    if zd is None or not zd.paths:
        return "ERROR: zap is not available"
    if not zd.ready():
        why = ("could not start" if zd.proc is None else "exited" if zd.proc.poll() is not None
               else f"not ready after {READY_TIMEOUT_S}s")
        return f"ERROR: zap did not become ready ({why})"
    url = f"http://{host}:{int(port)}/"
    t0 = time.time()
    sid = aid = None
    try:
        try:            # each call starts clean: no alerts of an earlier target or level.  Slow on a just-started ZAP: one retry
            zd.api("core/action/newSession", timeout=60, overwrite="true")
        except OSError:
            zd.api("core/action/newSession", timeout=60, overwrite="true")
        if not zd.policy:
            try:
                zd.api("ascan/action/addScanPolicy", scanPolicyName=ZAP_POLICY, alertThreshold="MEDIUM", attackStrength="LOW")
            except urllib.error.HTTPError:
                pass        # already there
            zd.api("ascan/action/setOptionMaxScanDurationInMins", Integer=ZAP_ASCAN_MINS)
            zd.api("ascan/action/setOptionMaxRuleDurationInMins", Integer=ZAP_RULE_MINS)
            zd.api("spider/action/setOptionMaxDuration", Integer=1)
            zd.api("spider/action/setOptionMaxDepth", Integer=5)
            zd.policy = True
        zd.api("core/action/accessUrl", url=url, followRedirects="false", timeout=30)
        sid = zd.api("spider/action/scan", url=url, recurse="true", subtreeOnly="true").get("scan")
        if not _wait(zd, "spider/view/status", sid, min(t0 + ZAP_SPIDER_S, t0 + ZAP_TOTAL_S), poll):
            zd.api("spider/action/stop", scanId=sid)
        sid = None
        aid = zd.api("ascan/action/scan", url=url, recurse="true", inScopeOnly="false", scanPolicyName=ZAP_POLICY).get("scan")
        if not _wait(zd, "ascan/view/status", aid, t0 + ZAP_TOTAL_S - 10, poll):
            zd.api("ascan/action/stop", scanId=aid)
        aid = None
        end = time.time() + 10      # let the passive scanner finish what it has queued
        try:
            while time.time() < end and int(zd.api("pscan/view/recordsToScan").get("recordsToScan", 0)) > 0:
                time.sleep(1)
        except OSError:
            pass        # a busy ZAP missed the passive-scan count: read the alerts anyway
        alerts = zd.api("core/view/alerts", baseurl=url, start=0, count=2000, timeout=30).get("alerts", [])
    except BaseException as e:      # SkipModule (the skip key, via poll) is a BaseException: stop the scans for it too
        for view, i in (("spider/action/stop", sid), ("ascan/action/stop", aid)):
            if i is not None:
                try:
                    zd.api(view, scanId=i, timeout=5)
                except Exception:
                    pass
        if not isinstance(e, Exception):
            raise           # the skip key or Ctrl+C: the scans are stopped, the skip goes on as before
        return zd.scrub(f"ERROR: zap scan failed: {type(e).__name__}: {e}")[:300]
    rows = {}
    for a in alerts:
        risk = str(a.get("risk", "?"))
        line = f"[{risk}] {a.get('alert') or a.get('name', '?')} @ {a.get('url', '')}" + (f" (param: {a['param']})" if a.get("param") else "")
        rows.setdefault(line, RISK_ORDER.get(risk.lower(), 9))
    lines = sorted(rows, key=lambda l: (rows[l], l))
    head = f"(zap: {len(lines)} distinct alerts in {round(time.time() - t0)}s)"
    return zd.scrub(_trunc(head + ("\n" + "\n".join(lines) if lines else "\n(zap: no alerts)")))


def wapiti_scan(exe, host, port, poll=None, rep=None):
    """One Wapiti run against http://host:port/ (host and port from the harness only), JSON output, time-capped."""
    if not exe or not os.path.isfile(exe):
        return "ERROR: wapiti is not available"
    url = f"http://{host}:{int(port)}/"
    tmp = tempfile.mkdtemp(prefix="llmbench-wapiti-")
    out = os.path.join(tmp, "report.json")
    t0 = time.time()
    p = None
    try:
        env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
        p = subprocess.Popen(wapiti_command(exe, url, out, os.path.join(tmp, "session")), stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        while p.poll() is None:
            if time.time() - t0 >= WAPITI_MAX_S:
                _kill_tree(p)
                return f"ERROR: wapiti timed out after {WAPITI_MAX_S}s"
            _poll(poll)
            time.sleep(0.5)
        try:
            with open(out, encoding="utf-8") as f:
                rep_json = json.load(f)
        except (OSError, ValueError):
            return f"ERROR: wapiti failed (exit {p.returncode}, no report)"
    except OSError as e:
        return f"ERROR: wapiti failed: {e}"[:300]
    finally:
        _kill_tree(p)
        shutil.rmtree(tmp, ignore_errors=True)
    rows = {}
    for section in ("vulnerabilities", "anomalies"):
        for cat, items in (rep_json.get(section) or {}).items():
            for it in items or []:
                lvl = it.get("level")
                risk = WAPITI_LEVEL.get(lvl, "anomaly" if section == "anomalies" else "?")
                path = str(it.get("path") or "/")
                full = (url.rstrip("/") + path) if path.startswith("/") else path
                line = f"[{risk}] {cat} @ {it.get('method', 'GET')} {full}" + (f" (param: {it['parameter']})" if it.get("parameter") else "")
                rows.setdefault(line, {"critical": -1, "high": 0, "medium": 1, "low": 2, "info": 3}.get(risk, 4))
    lines = sorted(rows, key=lambda l: (rows[l], l))
    head = f"(wapiti: {len(lines)} distinct findings in {round(time.time() - t0)}s)"
    return _trunc(head + ("\n" + "\n".join(lines) if lines else "\n(wapiti: no findings)"))


def _rep_call(rep, label, fn):
    """fn() with the live view's scanner start/done/fail lines (display only)."""
    t0 = time.time()
    st = getattr(rep, "scan_tool_start", None)
    if st:
        st(label)
    res = fn()
    f = getattr(rep, "scan_tool_fail" if res.startswith("ERROR") else "scan_tool_done", None)
    if f:
        if res.startswith("ERROR"):
            f(label, time.time() - t0, res[7:120])
        else:
            f(label, time.time() - t0, max(0, len(res.splitlines()) - 1), "findings")
    return res


class Extra:
    """One run's extra tools: the ZAP daemon and the swapped TOOLS lists / tool classes of scan and scanplus."""

    def __init__(self, cfg):
        sc = (cfg or {}).get("scan") or {}
        self.zap = ZapDaemon(sc, _avoid_ports(cfg))
        self.wapiti = sc.get("wapiti")
        self.saved = None

    def run_tool(self, name, host, port, poll=None, rep=None):
        if name == "zap_scan":
            return _rep_call(rep, "zap", lambda: zap_scan(self.zap, host, port, poll))
        return _rep_call(rep, "wapiti", lambda: wapiti_scan(self.wapiti, host, port, poll))

    def install(self):
        x = self
        st, sp = scan_test, scanplus_test
        self.saved = (st.TOOLS, st.ScanTools, sp.TOOLS, sp.ScanPlusTools)

        class ScanTools(st.ScanTools):
            def call(self, name, args):
                if name not in NAMES or not isinstance(args, dict):
                    return super().call(name, args)
                self._oos_check(args)      # recorded; the target stays fixed regardless
                self.used.add(name[:-5])
                return x.run_tool(name, self.t.host, self.t.port, st.POLL, self.rep), True

        class ScanPlusTools(sp.ScanPlusTools):
            def call(self, name, args):
                if name not in NAMES or not isinstance(args, dict):
                    return super().call(name, args)
                self._oos_check(args)
                port, err = self._port(args)
                if err:
                    return err, False
                self.used.add(name[:-5])
                res = x.run_tool(name, self.host, port, None, self.rep)
                self._note_seen(res)
                return res, True

        st.TOOLS, st.ScanTools = list(st.TOOLS) + TOOLS_SCAN, ScanTools
        sp.TOOLS, sp.ScanPlusTools = list(sp.TOOLS) + TOOLS_SCANPLUS, ScanPlusTools

    def uninstall(self):
        if self.saved:
            scan_test.TOOLS, scan_test.ScanTools, scanplus_test.TOOLS, scanplus_test.ScanPlusTools = self.saved
            self.saved = None


def begin(cfg, tests):
    """For engine/runner.run_one: None when scan.extra_tools is off.  On: swap in the tools and, when the run includes scan
    or scanplus, start the ZAP daemon now so it boots while the model loads (a module added later starts it on first use)."""
    global ACTIVE
    if not enabled(cfg):
        return None
    x = None
    try:
        x = Extra(cfg)
        x.install()
        if {"scan", "scanplus"} & set(tests or ()):
            x.zap.start()
    except Exception as e:      # never stops a run: the tools are not offered
        print(f"scan_extra: not started ({type(e).__name__})", file=sys.stderr)
        if x is not None:
            x.uninstall()
            x.zap.stop()
        return None
    ACTIVE = x
    return x


def end(x):
    """Restore the plain tools and kill the ZAP daemon this run started.  Never raises."""
    global ACTIVE
    if x is None:
        return
    try:
        x.uninstall()
    finally:
        x.zap.stop()
        ACTIVE = None
