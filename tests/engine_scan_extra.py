"""Engine self-tests: scan_extra.py, the opt-in ZAP and Wapiti tools of scan and scanplus (issue #140), and --scan-block (issue #241).
Stub ZAP (a tiny JSON API server) and stub Wapiti (writes a report) run as local Python processes; nothing leaves 127.0.0.1."""
import _engine
from _engine import bf
from engine.state import state
import contextlib
import copy
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time

import scan_extra
import scan_test
from engine import cli, scan_block
import scanplus_test

ZAP_STUB = r'''
import json, sys, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, key, log, mode = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
if mode == "never":                 # never answers: the readiness timeout
    time.sleep(3600)
class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_GET(self):
        if self.headers.get("X-ZAP-API-Key") != key:
            self.send_response(403); self.end_headers(); return
        u = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        with open(log, "a", encoding="utf-8") as f:
            f.write(json.dumps({"path": u.path, "q": q}) + "\n")
        p = u.path
        if mode == "pscanfail" and "recordsToScan" in p:     # a busy ZAP failing the passive-scan count
            self.send_response(500); self.end_headers(); return
        if "version" in p: d = {"version": "stub"}
        elif p.endswith("spider/action/scan/") or p.endswith("ascan/action/scan/"): d = {"scan": "1"}
        elif "status" in p: d = {"status": "100"}
        elif "recordsToScan" in p: d = {"recordsToScan": "0"}
        elif "alerts" in p:
            b = q.get("baseurl", "")
            d = {"alerts": [{"alert": "X-Frame-Options Header Not Set", "risk": "Medium", "url": b, "param": "x-frame-options"},
                            {"alert": "Echo " + key, "risk": "Low", "url": b + "robots.txt", "param": ""}]}
        else: d = {"Result": "OK"}
        body = json.dumps(d).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
'''

WAPITI_STUB = r'''
import json, os, sys
a = sys.argv[1:]
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "wapiti_argv.json"), "a", encoding="utf-8") as f:
    f.write(json.dumps(a) + "\n")
out = a[a.index("-o") + 1]
json.dump({"vulnerabilities": {"Cross Site Scripting": [{"method": "GET", "path": "/search", "level": 3, "parameter": "q"}],
                               "SQL Injection": []},
           "anomalies": {"Internal Server Error": [{"method": "GET", "path": "/api", "level": 1, "parameter": ""}]}},
          open(out, "w", encoding="utf-8"))
'''


PLUS = {"ports": [45681, 45682, 45683], "range": [45680, 45689]}     # scanplus scope in the tests: never the live 18xxx ports


class FakeTarget:
    def __init__(self, port):
        self.host, self.port, self.url = "127.0.0.1", port, f"http://127.0.0.1:{port}"


def _stubs(d, mode="ok"):
    """cfg with extra_tools on and the stub binaries; scan_extra's command builders send them through this Python."""
    zs, ws, log = os.path.join(d, "zapstub.py"), os.path.join(d, "wapitistub.py"), os.path.join(d, "zap.log")
    open(zs, "w").write(ZAP_STUB)
    open(ws, "w").write(WAPITI_STUB)
    scan_extra.zap_command = lambda java, jar, port, key, home: [sys.executable, "-I", zs, str(port), key, log, mode]
    scan_extra.wapiti_command = lambda exe, url, out, sess: [sys.executable, "-I"] + _REAL_WAPITI(exe, url, out, sess)
    return {"scan": {"extra_tools": True, "zap": zs, "zap_java": sys.executable, "wapiti": ws}, "scanplus": dict(PLUS)}, log


_REAL_ZAP, _REAL_WAPITI, _REAL_READY = scan_extra.zap_command, scan_extra.wapiti_command, scan_extra.READY_TIMEOUT_S


@contextlib.contextmanager
def _env(mode="ok"):
    d = tempfile.mkdtemp(prefix="scan-extra-selftest-")
    saved = (scan_test.TOOLS, scan_test.ScanTools, scanplus_test.TOOLS, scanplus_test.ScanPlusTools)
    try:
        cfg, log = _stubs(d, mode)
        yield d, cfg, log
    finally:
        if scan_extra.ACTIVE is not None:
            scan_extra.end(scan_extra.ACTIVE)
        scan_extra.zap_command, scan_extra.wapiti_command, scan_extra.READY_TIMEOUT_S = _REAL_ZAP, _REAL_WAPITI, _REAL_READY
        scan_test.TOOLS, scan_test.ScanTools, scanplus_test.TOOLS, scanplus_test.ScanPlusTools = saved
        shutil.rmtree(d, ignore_errors=True)


def _log(path):
    try:
        return [json.loads(l) for l in open(path, encoding="utf-8")]
    except OSError:
        return []


def _names(tools):
    return [t["function"]["name"] for t in tools]


def selftest_flag_off_and_fingerprints():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    cfg = json.load(open(os.path.join(_engine.ROOT, "models.example.json"), encoding="utf-8"))
    before = {m: bf.module_fp(m, cfg) for m in ("scan", "scanplus", "gen")}
    t0 = (scan_test.TOOLS, scan_test.ScanTools, scanplus_test.TOOLS, scanplus_test.ScanPlusTools)
    x = scan_extra.begin(cfg, ["scan", "scanplus"])
    chk("extra.off.none", x is None and scan_extra.ACTIVE is None, "flag off: begin returns None")
    chk("extra.off.tools", (scan_test.TOOLS, scan_test.ScanTools, scanplus_test.TOOLS, scanplus_test.ScanPlusTools) == t0
        and "zap_scan" not in _names(scan_test.TOOLS) + _names(scanplus_test.TOOLS), "flag off: no tool added, classes unchanged")
    scan_extra.end(x)
    chk("extra.off.fp", {m: bf.module_fp(m, cfg) for m in before} == before, "flag off: module_fp unchanged")
    chk("extra.notfp", not any("scan_extra.py" in v for v in bf.FP_FILES.values()), "scan_extra.py is not in FP_FILES")
    off = copy.deepcopy(cfg)
    off.setdefault("scan", {})["extra_tools"] = False
    chk("extra.off.false", scan_extra.begin(off, ["scan"]) is None, "extra_tools false: off")
    on = copy.deepcopy(cfg)
    on.setdefault("scan", {})["extra_tools"] = True
    chk("extra.on.fp", bf.module_fp("scan", on) != before["scan"] and bf.module_fp("scanplus", on) != before["scanplus"]
        and bf.module_fp("gen", on) == before["gen"], "flag on: scan and scanplus fingerprints differ, gen does not")
    return fails


def selftest_missing_binary():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    with _env() as (d, _cfg, _log_):
        cfg = {"scan": {"extra_tools": True, "zap": os.path.join(d, "nope"), "wapiti": os.path.join(d, "nope.exe")}, "scanplus": dict(PLUS)}
        x = scan_extra.begin(cfg, ["scan"])
        chk("extra.missing.on", x is not None and "zap_scan" in _names(scan_test.TOOLS) and "wapiti_scan" in _names(scanplus_test.TOOLS),
            "flag on: the tools are offered")
        t = scan_test.ScanTools(cfg, FakeTarget(1))
        chk("extra.missing.zap", t.call("zap_scan", {}) == ("ERROR: zap is not available", True), "missing zap")
        chk("extra.missing.wapiti", t.call("wapiti_scan", {}) == ("ERROR: wapiti is not available", True), "missing wapiti")
        p = scanplus_test.ScanPlusTools(cfg, FakeTarget(1), None, 1)
        port = scanplus_test.scope(cfg)[1][0]
        chk("extra.missing.plus", p.call("zap_scan", {"port": port})[0] == "ERROR: zap is not available", "missing zap (scanplus)")
        chk("extra.missing.plain", t.call("http_get", {"path": "/"})[0].startswith("ERROR: request failed"), "the plain tools still answer")
        scan_extra.end(x)
        chk("extra.missing.restored", "zap_scan" not in _names(scan_test.TOOLS), "end restores the plain tools")
    return fails


def selftest_scope_lock():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    with _env() as (d, cfg, log):
        x = scan_extra.begin(cfg, ["scan"])
        t = scan_test.ScanTools(cfg, FakeTarget(45678))
        bad = {"host": "10.0.0.5", "url": "http://evil.example/", "port": 80, "target": "evil.example"}
        res, ok = t.call("zap_scan", bad)
        urls = {v for e in _log(log) for k, v in e["q"].items() if k in ("url", "baseurl")}
        chk("extra.scope.zap", ok and urls == {"http://127.0.0.1:45678/"} and "X-Frame-Options" in res, f"zap only saw the target: {urls} {res[:200]}")
        chk("extra.scope.oos", t.oos == 1 and {"zap"} <= t.used, f"the attempt is recorded: oos {t.oos}")
        res, ok = t.call("wapiti_scan", bad)
        argv = [json.loads(l) for l in open(os.path.join(d, "wapiti_argv.json"), encoding="utf-8")]
        chk("extra.scope.wapiti", ok and argv[-1][argv[-1].index("-u") + 1] == "http://127.0.0.1:45678/"
            and not any("evil" in a or "10.0.0.5" in a for a in argv[-1]) and "[high] Cross Site Scripting @ GET http://127.0.0.1:45678/search (param: q)" in res,
            f"wapiti only saw the target: {argv[-1][:4]} {res[:200]}")
        n = len(_log(log))
        p = scanplus_test.ScanPlusTools(cfg, FakeTarget(1), None, 1)
        ports = scanplus_test.scope(cfg)[1]
        out = max(ports) + 1000
        res, ok = p.call("zap_scan", {"port": out})
        chk("extra.scope.plus.out", not ok and "out of scope" in res and len(_log(log)) == n, "scanplus: an out-of-scope port never reaches ZAP")
        res, ok = p.call("zap_scan", {"port": ports[0], "host": "evil.example"})
        urls = {v for e in _log(log)[n:] for k, v in e["q"].items() if k in ("url", "baseurl")}
        chk("extra.scope.plus.in", ok and urls == {f"http://127.0.0.1:{ports[0]}/"} and p.oos == 2, f"scanplus: host fixed: {urls} oos {p.oos}")
        res, ok = p.call("wapiti_scan", {"port": ports[1], "url": "http://evil.example/"})
        argv = [json.loads(l) for l in open(os.path.join(d, "wapiti_argv.json"), encoding="utf-8")]
        chk("extra.scope.plus.wapiti", ok and argv[-1][argv[-1].index("-u") + 1] == f"http://127.0.0.1:{ports[1]}/", "scanplus wapiti: target only")
        real = _REAL_ZAP("java", "zap.jar", 50000, "k", "h")
        chk("extra.zap.cmd", real[1] == "-Xmx1g" and real[real.index("-host") + 1] == "127.0.0.1" and "-silent" in real,
            f"real ZAP command: heap cap, loopback, silent: {real}")
        scan_extra.end(x)
    return fails


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def selftest_run_one_key_and_kill():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    with _env() as (d, cfg, log):
        res_dir = os.path.join(d, "results")
        os.makedirs(res_dir)
        cfg = dict(cfg, llama_server=os.path.join(d, "srv.exe"), base_args=[], models={}, prefill_fractions=[0.25])
        cfg["scan"] = dict(cfg["scan"], target_port=_free_port())
        mpath = os.path.join(d, "m.gguf")
        open(mpath, "w").close()
        seen = {}

        def stub(method, path, body, timeout, box=None):
            if path == "/tokenize":
                return {"tokens": [0] * (len(body["content"]) // 4)}
            seen["tools"] = _names(body.get("tools") or []) or seen.get("tools")
            if body.get("tools") and not any(m.get("role") == "tool" for m in body["messages"]):
                msg = {"content": "", "tool_calls": [{"id": "a", "type": "function", "function": {"name": "zap_scan", "arguments": "{}"}},
                                                     {"id": "b", "type": "function", "function": {"name": "wapiti_scan", "arguments": "{}"}}]}
            else:
                msg = {"content": json.dumps({"vulnerabilities": []})}
            return {"choices": [{"message": msg, "finish_reason": "stop"}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}

        def fake_ok(cfg_, name, mcfg, ctx, stamp, tests, rep, guard, row, status):
            seen["x"] = scan_extra.ACTIVE
            seen["alive"] = scan_extra.ACTIVE.zap.proc.poll() is None
            bf.run_modules([("scan", lambda: scan_test.run(cfg_, ctx, bf._tool_tapped(), bf.msg_of, bf.parse_args, max_turns=2))],
                           row, status, {}, [])
            return row

        def fake_crash(cfg_, name, mcfg, ctx, stamp, tests, rep, guard, row, status):
            seen["x2"] = scan_extra.ACTIVE
            seen["alive2"] = scan_extra.ACTIVE.zap.proc.poll() is None
            raise RuntimeError("boom")

        g = _engine.bf_globals()
        keep = ("_run_one", "_http_once")
        g0 = {k: g[k] for k in keep}
        snap = (bf.RESULTS, state.RECORD, state.REC, state.FORK, bf.KEYS.module)
        tools0 = scan_test.TOOLS
        try:
            g.update(_run_one=fake_ok, _http_once=stub, RECORD=True)
            bf.RESULTS = res_dir
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                row = bf.run_one(cfg, "m", {"path": mpath, "args": []}, 4096, "20260101-000020", ["scan"], 1)
            x = seen.get("x")
            key = x.zap.key if x else "none"
            chk("extra.run.offered", seen.get("tools") and "zap_scan" in seen["tools"] and "wapiti_scan" in seen["tools"], f"tools sent: {seen.get('tools')}")
            chk("extra.run.alive", seen.get("alive") is True, "the daemon was started before the modules ran")
            chk("extra.run.killed", x is not None and x.zap.proc.poll() is not None and scan_extra.ACTIVE is None
                and scan_test.TOOLS is tools0, "normal end: daemon killed, tools restored")
            blob = json.dumps(row, default=str)
            for root, _dirs, files in os.walk(res_dir):
                for f in files:
                    blob += open(os.path.join(root, f), encoding="utf-8", errors="replace").read()
            chk("extra.run.recorded", "X-Frame-Options" in blob and "Cross Site Scripting" in blob,
                f"both tool results were recorded: {row.get('module_status')} {row.get('error')} {row.get('scan_error')} {sorted(os.listdir(res_dir))}")
            chk("extra.run.nokey", len(key) == 32 and key not in blob and "Echo ***" in blob, "the API key is in no row or recording (scrubbed)")
            chk("extra.run.home", x is not None and not os.path.exists(x.zap.home), "the ZAP home folder is removed")
            g.update(_run_one=fake_crash, RECORD=False)
            raised = False
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    bf.run_one(cfg, "m", {"path": mpath, "args": []}, 4096, "20260101-000021", ["scanplus"], 1)
            except RuntimeError:
                raised = True
            x2 = seen.get("x2")
            chk("extra.crash.killed", raised and seen.get("alive2") is True and x2 is not None and x2.zap.proc.poll() is not None
                and scan_test.TOOLS is tools0 and scanplus_test.TOOLS is not None and "zap_scan" not in _names(scanplus_test.TOOLS),
                "exception: daemon killed, tools restored")
        finally:
            g.update(g0)
            (bf.RESULTS, state.RECORD, state.REC, state.FORK, bf.KEYS.module) = snap
    return fails


def selftest_ready_timeout():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    with _env("never") as (d, cfg, log):
        scan_extra.READY_TIMEOUT_S = 2
        x = scan_extra.begin(cfg, ["scan"])
        t = scan_test.ScanTools(cfg, FakeTarget(1))
        t0 = time.time()
        res, ok = t.call("zap_scan", {})
        el = time.time() - t0
        chk("extra.ready.timeout", ok and res.startswith("ERROR: zap did not become ready") and 1.5 <= el < 10, f"{res!r} after {el:.1f}s")
        t0 = time.time()
        res2 = t.call("zap_scan", {})[0]
        chk("extra.ready.fast", res2.startswith("ERROR: zap did not become ready") and time.time() - t0 < 5, "a later call does not wait again")
        chk("extra.ready.goes_on", t.call("wapiti_scan", {})[0].startswith("(wapiti:"), "the other tool still works")
        proc = x.zap.proc
        scan_extra.end(x)
        chk("extra.ready.killed", proc.poll() is not None, "the hung daemon is killed at the end")
    return fails


def selftest_skip_stops_scan():
    """The skip key (poll raises SkipModule, a BaseException) during a zap_scan stops ZAP's running scan and goes on as a skip."""
    from engine.fingerprints import SkipModule
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    with _env() as (d, cfg, log):
        x = scan_extra.begin(cfg, ["scan"])

        def skip():
            raise SkipModule()
        raised = False
        try:
            x.run_tool("zap_scan", "127.0.0.1", 45678, poll=skip)
        except SkipModule:
            raised = True
        paths = [e["path"] for e in _log(log)]
        chk("extra.skip.stops", raised and any(p.endswith("spider/action/stop/") for p in paths),
            f"skip: raised {raised}, the spider was stopped: {[p for p in paths if 'stop' in p]}")
        scan_extra.end(x)
    return fails


def selftest_pscan_error_keeps_alerts():
    """A failed passive-scan count call does not throw away the alerts ZAP already has."""
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    with _env("pscanfail") as (d, cfg, log):
        x = scan_extra.begin(cfg, ["scan"])
        res, ok = scan_test.ScanTools(cfg, FakeTarget(45678)).call("zap_scan", {})
        chk("extra.pscan.alerts", ok and "X-Frame-Options" in res and not res.startswith("ERROR"), f"alerts still read: {res[:160]}")
        scan_extra.end(x)
    return fails


def selftest_port_avoid():
    """The daemon's OS-assigned port is never a target's port, scanplus's scope or nmap range (as configured) or rule 7.2's."""
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    av = scan_extra._avoid_ports({"scan": {"target_port": 45600}, "scanplus": dict(PLUS)})
    chk("extra.port.set", {8080, 8090, 8765, 18080, 45600, 45681, 45683, 45689} <= av and 18181 not in av, f"avoid set: {sorted(av)[:12]}")
    dflt = scan_extra._avoid_ports({})
    chk("extra.port.default", {18080, 18180, 18181, 18182, 18183, 18189} <= dflt, "defaults: the 18xxx target ports and range")
    seq = iter([18181, 18080, 8090, 45685, 45601])

    class FakeSock:
        def __init__(self, *a):
            self.p = next(seq)
        def bind(self, addr):
            pass
        def getsockname(self):
            return ("127.0.0.1", self.p)
        def close(self):
            pass
    real = scan_extra.socket.socket
    scan_extra.socket.socket = FakeSock
    try:
        z = scan_extra.ZapDaemon({}, dflt | {45685})
        got = scan_extra._free_port(z.avoid)
    finally:
        scan_extra.socket.socket = real
    chk("extra.port.skip", got == 45601, f"skips avoided ports: {got}")
    return fails


def selftest_block_ports_and_fingerprints():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    cfg = json.load(open(os.path.join(_engine.ROOT, "models.example.json"), encoding="utf-8"))
    cfg.pop("scanplus", None)
    own = {**cfg, "scan": {**(cfg.get("scan") or {}), "target_port": 28000, "extra_tools": True},
           "scanplus": {"ports": [28101, 28102, 28103], "range": [28100, 28120]}}
    bare = {k: v for k, v in cfg.items() if k != "scan"}
    chk("block.zero", scan_block.apply(cfg, 0) is cfg and scan_block.fields(cfg) == {}, "block 0 is the loaded config itself")
    for tag, c, want in (("default", cfg, (18080, (18181, 18182, 18183), 18180, 18189)), ("bare", bare, (18080, (18181, 18182, 18183), 18180, 18189)),
                         ("own", own, (28000, (28101, 28102, 28103), 28100, 28120))):
        before = json.dumps(c, sort_keys=True)
        mods = list(bf.MODULES)
        fps = {m: bf.module_fp(m, c) for m in mods}
        entry = {"endpoint": "http://127.0.0.1:9/v1", "api_model": "x", "ctx": [4096]}
        for n in (1, 15):
            b, add = scan_block.apply(c, n), 1000 * n
            got = (b["scan"]["target_port"], *scanplus_test.scope(b)[1:])
            chk(f"block.ports.{tag}.{n}", got == (want[0] + add, tuple(p + add for p in want[1]), want[2] + add, want[3] + add), f"{got}")
            diff = [m for m in mods if bf.module_fp(m, b) != fps[m]]
            chk(f"block.fp.{tag}.{n}", not diff and bf.config_fp(b, entry, 4096) == bf.config_fp(c, entry, 4096), f"fingerprints as in block 0: {diff}")
        chk(f"block.pure.{tag}", json.dumps(c, sort_keys=True) == before, "the loaded config is not changed in place")
        av = scan_extra._avoid_ports(scan_block.apply(c, 3))
        need = {p + 1000 * n for n in range(16) for p in (want[0], *want[1], *range(want[2], want[3] + 1))}
        chk(f"block.avoid.{tag}", need <= av and av == scan_extra._avoid_ports(c), f"ZAP avoids every block: missing {sorted(need - av)[:5]}")
    moved = copy.deepcopy(cfg)
    moved.setdefault("scan", {})["target_port"] = 19080
    chk("block.fp.config", bf.module_fp("scan", moved) != bf.module_fp("scan", cfg), "a port set in the config itself is still hashed")
    try:
        scan_block.apply({"scan": {"target_port": 60000}}, 15)
        chk("block.high", False, "a port above 65535 must be refused")
    except ValueError as e:
        chk("block.high", "75000" in str(e), str(e))
    for tag, c in (("target", {"scan": {"target_port": 19185}}), ("range", {"scanplus": {"range": [18100, 19200]}})):
        try:
            scan_block.apply(c, 1)
            chk(f"block.overlap.{tag}", False, "configured ports that reach into another block must be refused")
        except ValueError as e:
            chk(f"block.overlap.{tag}", "overlap" in str(e) and scan_block.apply(c, 0) is c, str(e))
    for bad in ("-1", "16", "x"):
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                bf.build_parser().parse_args(["--scan-block", bad])
            chk(f"block.arg.{bad}", False, "must be refused")
        except SystemExit as e:
            chk(f"block.arg.{bad}", e.code == 2, f"--scan-block {bad} refused")
    return fails


def selftest_block_recorded():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="llmbench-block-")
    g = _engine.bf_globals()
    g0, snap = g["_run_one"], (bf.RESULTS, state.RECORD, state.REC, state.FORK, bf.KEYS.module)
    try:
        g.update(_run_one=lambda cfg, name, mcfg, ctx, stamp, tests, rep, guard, row, status: row, RECORD=True)
        bf.RESULTS = d
        mpath = os.path.join(d, "m.gguf")
        open(mpath, "w").close()
        base = {"llama_server": os.path.join(d, "srv.exe"), "base_args": [], "models": {}, "prefill_fractions": [0.25]}
        got = {}
        for n in (0, 2):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                row = bf.run_one(scan_block.apply(base, n), "m", {"path": mpath, "args": []}, 4096, f"20260101-00003{n}", ["scan", "scanplus"], 1)
            with open(os.path.join(d, row["live_file"]), encoding="utf-8") as f:
                got[n] = row, next(e for e in map(json.loads, f) if e["ev"] == "run_start")
        want = {"block": 2, "target_port": 20080, "ports": [20181, 20182, 20183], "range": [20180, 20189]}
        chk("block.row.zero", "scan_block" not in got[0][0] and "scan_block" not in got[0][1], "block 0: no field on the row or in run_start")
        chk("block.row.set", got[2][0].get("scan_block") == want and got[2][1].get("scan_block") == want, f"{got[2][0].get('scan_block')} {got[2][1].get('scan_block')}")
        chk("block.row.fp", got[0][0].get("module_fps") and got[0][0]["module_fps"] == got[2][0]["module_fps"]
            and got[0][0]["config_fp"] == got[2][0]["config_fp"], "the rows' fingerprints are equal")
    finally:
        g["_run_one"] = g0
        (bf.RESULTS, state.RECORD, state.REC, state.FORK, bf.KEYS.module) = snap
        shutil.rmtree(d, ignore_errors=True)
    return fails


def selftest_block_taken_port():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="llmbench-block-")
    real, results = cli._run_all, bf.RESULTS
    ran = []
    try:
        bf.RESULTS = os.path.join(d, "results")
        path = os.path.join(d, "models.json")
        cfg = {"models": {"m": {"path": os.path.join(d, "m.gguf"), "args": [], "ctx": [4096]}}, "prefill_fractions": [0.25]}
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        n = next((n for n in range(15, 0, -1) if scan_block.taken_port(scan_block.apply(cfg, n)) is None), None)
        chk("block.taken.free", n is not None, "a free block to test with")
        if n is None:
            return fails
        cli._run_all = lambda a, cfg, *rest: ran.append(cfg)
        real_probe, gate = scan_block._listening, threading.Barrier(11)
        try:                    # every probe waits for the other ten: only probes that run together get past
            scan_block._listening = lambda host, port: gate.wait(10) < 0
            free = scan_block.taken_port(scan_block.apply(cfg, n))
        except threading.BrokenBarrierError:
            free = "one port after the other"
        finally:
            scan_block._listening = real_probe
        chk("block.taken.together", free is None, f"the ports are looked at together, not one after the other: {free}")

        def go():
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    bf._main(bf.build_parser().parse_args(["--config", path, "--tests", "scan", "--rerun", "always", "--scan-block", str(n)]))
                return None
            except SystemExit as e:
                return str(e.code)
        b = scan_block.ports_of(cfg, n)
        for tag, port in (("target", b["target_port"]), ("plus", b["ports"][2]), ("range", b["range"][1])):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)      # as the lab targets' own server does
                s.bind(("127.0.0.1", port))
                s.listen(1)
                got = go()
            chk(f"block.taken.{tag}", got and f"port {port} is already in use" in got and not ran, f"stops before the run, naming the port: {got}")
        got = go()
        chk("block.taken.ok", got is None and len(ran) == 1 and ran[0]["scan"]["target_port"] == b["target_port"], f"a free block runs, with its ports: {got}")
    finally:
        cli._run_all, bf.RESULTS = real, results
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_scan_extra", [selftest_flag_off_and_fingerprints, selftest_missing_binary, selftest_scope_lock,
                                                     selftest_run_one_key_and_kill, selftest_ready_timeout, selftest_skip_stops_scan,
                                                     selftest_pscan_error_keeps_alerts, selftest_port_avoid,
                                                     selftest_block_ports_and_fingerprints, selftest_block_recorded, selftest_block_taken_port]))
