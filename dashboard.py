#!/usr/bin/env python3
"""Local results dashboard for the llm-bench harness.

    run-dashboard.cmd [--port 8765] [--open] [--results DIR] [--control] [--bench-config FILE] [--selftest]

Standard library only.  Binds to loopback only.  Read-only unless started with --control, which enables the Launch
page (start / stop one benchmark call, see the README) and the model-profile editor on the Configurations page; the
only thing the dashboard itself writes is a model's "sampling" / "system_prefix" in the models config, the launched
call writes the results.
"""
import argparse, gzip, hashlib, hmac, json, os, re, sys, threading, time, urllib.parse, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import alerts                    # the bell's alerts and updates (GET /api/alerts, POST /api/alerts/dismiss); stdlib only
import prompts_store             # saved system prompts (GET /api/prompts, POST /api/control/prompts/<op>); stdlib only
import modules_store             # uploaded test modules (GET /api/modules, POST /api/control/modules/<op>); stdlib only, not imported into the harness
import runnames                  # each run's own name, display only; stdlib only
import repo_paths                # modules/ and scripts/ on sys.path, for the flat imports below (docs/contracts/repo-layout.md)

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(HERE, "dashboard")


def _git_out(*args):
    """One git query for the About box; any failure gives an empty string."""
    try:
        import subprocess
        r = subprocess.run(["git", *args], cwd=HERE, capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""


_GIT_INFO = {}


def about_info():
    """Name, version, commit, branch and changelog for /api/about.  Commit and branch are read once; VERSION and CHANGELOG.md on every call."""
    if not _GIT_INFO:
        _GIT_INFO["commit"] = _git_out("rev-parse", "--short", "HEAD")
        _GIT_INFO["branch"] = _git_out("rev-parse", "--abbrev-ref", "HEAD")

    def _read(name, cap):
        try:
            with open(os.path.join(HERE, name), encoding="utf-8", errors="replace") as f:
                return f.read(cap)
        except OSError:
            return ""
    return {"name": "llm-bench", "version": _read("VERSION", 200).strip(), "commit": _GIT_INFO["commit"],
            "branch": _GIT_INFO["branch"], "changelog": _read("CHANGELOG.md", 200000)}
DOC_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\.md$")
DOC_MAX_BYTES = 512 * 1024


def docs_allowed(root=None):
    """The documents /api/docs may serve: README.md, then docs/*.md by name (plain names, regular files, at most 512 KB).  Built fresh on each call."""
    root = root or HERE
    found = []
    try:
        names = sorted(os.listdir(os.path.join(root, "docs")))
    except OSError:
        names = []
    cand = [("README", "README.md", os.path.join(root, "README.md"))]
    cand += [(n[:-3], "docs/" + n, os.path.join(root, "docs", n)) for n in names if DOC_NAME_RE.match(n)]
    for name, rel, full in cand:
        try:
            if os.path.isfile(full) and not os.path.islink(full) and os.path.getsize(full) <= DOC_MAX_BYTES:
                found.append((name, rel, full))
        except OSError:
            pass
    return found


def doc_read(entry):
    """(title, text) of one allowed document entry."""
    name, _rel, full = entry
    try:
        with open(full, encoding="utf-8", errors="replace") as f:
            text = f.read(DOC_MAX_BYTES + 1)
    except OSError:
        text = ""
    title = next((ln[2:].strip() for ln in text.splitlines() if ln.startswith("# ") and ln[2:].strip()), name)
    return title, text


def docs_list(root=None):
    return {"docs": [{"name": n, "title": doc_read((n, r, f))[0], "file": r} for n, r, f in docs_allowed(root)]}


def docs_one(name, root=None):
    """The document called `name`, found by exact string match in the allowed list, or None.  No path is ever built from `name`."""
    for ent in docs_allowed(root):
        if ent[0] == name:
            title, text = doc_read(ent)
            return {"name": ent[0], "file": ent[1], "title": title, "text": text}
    return None


DEFAULT_RESULTS = os.path.join(HERE, "results")
DEFAULT_PORT = 8765
FORBIDDEN_PORTS = {8080, 8090, 18080} | set(range(18180, 18190))
STAMP_RE = re.compile(r"^\d{8}-\d{6}$")
LOG_TAIL_LINES = 200
MAX_TEXT = 400_000
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/index.html": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8"),
          "/favicon.svg": ("favicon.svg", "image/svg+xml")}
PAGE_RE = re.compile(r"^/pages/([a-z0-9_-]+)\.js$")
PAGE_FILES = {n[:-3]: os.path.join(STATIC_DIR, "pages", n) for n in os.listdir(os.path.join(STATIC_DIR, "pages"))
              if re.fullmatch(r"[a-z0-9_-]+\.js", n)}   # built once at startup; the route looks the name up here and never builds a path from the request
LIVE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$")
WIN_RESERVED_RE = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$", re.I)   # Windows device names: never a recording id
FORK_FILE_RE = re.compile(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{4}\.txt")                     # the names Control.fork gives its prompt files
LIVE_WAIT_EVS = frozenset({"request", "forced_final", "problem"})   # a last event of these means the run is waiting on the model
LIVE_WAIT_S = 1860   # the engine's HTTP_TIMEOUT (1800 s) plus a minute: the longest a run can wait on one call
KB_LIVE_S = 2.0              # a live run's Knowledge base data is computed at most this often
KB_KEEP = 8                  # runs whose Knowledge base data is kept
KB_ITEM_KEEP = 32        # item-detail answers kept
TAPS_DIR = os.path.join(HERE, "taps")       # prompttap.py's logs (docs/contracts/prompt-stream.md); read only here
TAP_SETTINGS = os.path.join(HERE, "settings.json")     # its key prompt_stream_dir names the gateway's log folder
TAP_GW_FILE_RE = re.compile(r"^([0-9]{4}-[0-9]{2}-[0-9]{2})\.jsonl$")   # the only names read in that folder ...
TAP_GW_ID_RE = re.compile(r"gw-[0-9]{4}-[0-9]{2}-[0-9]{2}")     # ... and their ids
TAP_DIR_TTL = 3.0            # a log folder's listing is kept this long, so polling does not hammer a network path
TAP_LIST = 100               # newest tap logs listed
TAP_MAX_EVENTS = 500         # records returned per poll ...
TAP_MAX_BYTES = 8_000_000    # ... and about this many bytes of them (always at least one record)
LIVE_ACTIVE_S = 120          # a live file is "active" when its last event is younger than this and it has no run_end
LIVE_MAX_EVENTS = 2000       # events returned per poll
CMD_SUFFIX = ".cmd.jsonl"    # results/live/<recording id>.cmd.jsonl: retry / goto / add commands for a running benchmark
CMD_OPS = ("retry", "goto", "add", "drop", "reorder", "end_after")     # docs/contracts/retry-test.md, run-plan-edits.md
CMD_MAX_LINES, CMD_MAX_BYTES = 300, 65536       # per command file; further commands are refused
CMD_ACKS = {"test_retry": "retry", "test_goto": "goto", "test_added": "add", "test_dropped": "drop", "test_moved": "reorder",
            "end_after": "end_after"}       # recording events that accept a command (the first event carrying its id)
CMD_EXTEND_OPS = ("retry", "goto", "add")      # the ops whose acceptance extends the running queue item's time limit
CMD_NOARG = object()          # test_cmd: a body field that was not sent (before: null is a value)
CMD_MIN_EXT = 15             # minutes: the least a queue item's time limit grows when the harness accepts a command
TRASH_ID_RE = re.compile(r"^\d{8}-\d{6}-\d{8}-\d{6}-\d{1,4}$")      # <deleted at>-<run id>
RUN_FILE_SUFFIXES = (".log", "_hard.json", "_hard.txt", "_sast.json", "_scanplus.txt", "_juiceshop.txt")    # files of one (stamp, model, ctx)
RECORDER_FIX = "2026-11-30"     # recordings made before this lack the prompts of every one-shot case after the first
ONESHOT_MODULES = ("gen", "prefill", "tools", "sast", "sqli", "xss", "reasonloop", "socmal", "soctir", "dfirmcq", "dfirctf", "owaspj", "seven")      # each case is a fresh conversation
# what DEFS_SCRIPT reads: bench_fit only re-exports; the prompts, tool cases and test code are in engine/core.py, module_fp in
# engine/fingerprints.py (chat's _profiled wrapper in engine/request.py is not hashed: getsource follows __wrapped__)
DEFS_FILES = ("bench_fit.py", "engine/core.py", "engine/fingerprints.py", "modules/sast_cases.py", "modules/sast_data_general.py", "modules/sast_data_sqli.py", "modules/sast_data_xss.py")
DEFS_SCRIPT = (
    "import json, sys\n"
    "import bench_fit as b, sast_cases as s\n"
    "out = {'fps': {}, 'tools': [p for p, _n, _a in b.TOOL_CASES], 'gen': list(b.GEN_PROMPTS), 'code_system': s.SYSTEM, 'code': {}}\n"
    "for m in ('gen', 'tools', 'sast', 'sqli', 'xss'):\n"
    "    try:\n"
    "        out['fps'][m] = b.module_fp(m, {})\n"
    "    except Exception:\n"
    "        pass\n"
    "for n in s.SET_NAMES:\n"
    "    out['code'][n] = {c['id']: s.build_prompt(c, n) for c in s.load(n)}\n"
    "out['suites'] = {}\n"
    "try:\n"
    "    import suites, engine.state as es\n"
    "    packs = suites.available()\n"
    "except Exception:\n"
    "    packs = []\n"
    "for p in packs:\n"     # one pack that does not load (a dev pack mid-edit) is left out alone
    "    try:\n"
    "        sp, st = p['suite'] + ':' + p['version'], suites.load(p['suite'] + ':' + p['version'])\n"
    "        for g in (False, True):\n"     # the guard is in the sast/sqli/xss fingerprints: key 'name:version' and 'name:version|g'
    "            es.state.GUARD = g\n"
    "            f = {m: b.module_fp(m, {}, suite=st) for m in ('gen', 'tools', 'sast', 'sqli', 'xss')}\n"
    "            out['suites'][sp + ('|g' if g else '')] = {'fps': f, 'code_system': suites.effective(st, 'sast').get('text', {}).get('sast_cases.SYSTEM', s.SYSTEM)}\n"
    "    except Exception:\n"
    "        pass\n"
    "sys.stdout.write(json.dumps(out))\n")
_defs = [None, None, 0.0]       # (file signature, definitions or None, time of the last attempt)
_code_sig = [None]


def row_defs(defs, row):
    """(module fingerprints, SAST system prompt) of the suite `row` ran in, with its guard; absent suite = baseline; ({}, None) for an unknown one."""
    sv = (row or {}).get("suite")
    if not sv or sv == "baseline":
        return defs["fps"], defs["code_system"]
    s = (defs.get("suites") or {}).get(f"{sv}:{row.get('suite_v')}" + ("|g" if row.get("guard") else "")) or {}
    return s.get("fps", {}), s.get("code_system")


def test_defs():
    """Today's test definitions (module fingerprints, the tools / gen prompts, every code-review prompt), read by a short
    child process that imports the harness fresh, so a long-running dashboard never answers from stale modules.
    Cached until one of the definition files changes; None when they cannot be loaded (retried after a minute)."""
    import glob, subprocess
    try:        # the suites code and every pack file too: a pack added, edited or deleted changes the signature
        names = DEFS_FILES + ("suites/__init__.py",) + tuple("suites/" + os.path.basename(p) for p in sorted(glob.glob(os.path.join(HERE, "suites", "*_v*.py"))))
        sig = tuple((n, os.path.getmtime(os.path.join(HERE, n)), os.path.getsize(os.path.join(HERE, n))) for n in names)
    except OSError:
        return None
    if _defs[0] == sig and (_defs[1] is not None or time.time() - _defs[2] < 60):
        return _defs[1]
    val = None
    try:
        r = subprocess.run([sys.executable, "-c", DEFS_SCRIPT], cwd=HERE, capture_output=True, timeout=90,
                           env=dict(os.environ, PYTHONIOENCODING="utf-8"), stdin=subprocess.DEVNULL)
        if r.returncode == 0:
            val = json.loads(r.stdout.decode("utf-8"))
    except Exception:
        val = None
    _defs[0], _defs[1], _defs[2] = sig, val, time.time()
    return val


RUN_ID_RE = re.compile(r"^\d{8}-\d{6}-\d{1,4}$")     # <stamp>-<row index>, as built by flatten_row
MAX_IDS = 200                # run ids accepted by /api/scores and /api/cases
TUNE_STALE_S = 3600          # a tune file without tune_end and without a new event for this long is shown as stale
KINDS = ("hard-transcript", "hard-board", "code-cases", "log-tail", "md-table")

# ---------------------------------------------------------------- metric registry
QSET_LABELS = {"socmal": "SOC malware reports", "soctir": "SOC threat reports", "dfirmcq": "DFIR questions", "dfirctf": "DFIR CTF tasks",
               "owaspj": "OWASP Java", "seven": "Threat text (SEVENLLM)"}      # the question sets (modules/qset_test.py)
MODULE_LABELS = {"gen": "Generation", "prefill": "Prefill", "tools": "Tool calling", "agent": "Agent",
                 "hard": "Hard investigation", "cap": "Turn-cap adherence", "sast": "SAST code review", "sqli": "SQL injection set",
                 "xss": "XSS set", "reasonloop": "Reasoning-loop code review", "scan": "Scan", "scanplus": "Scanplus (OWASP)", "juiceshop": "Juice Shop", **QSET_LABELS, "system": "System / resources", "run": "Run"}
MODULE_ORDER = ["gen", "prefill", "tools", "agent", "hard", "cap", "sast", "sqli", "xss", "reasonloop", "scan", "scanplus", "juiceshop", *QSET_LABELS]
# (key, label, module, unit, direction, max, headline group)
_K = [
    ("gen_tps", "Generation tok/s", "gen", "tok/s", "higher", None, "speed"),
    ("load_s", "Model load time", "gen", "s", "lower", None, "speed"),
    ("gen_s", "Generation time", "gen", "s", "lower", None, None),
    ("pp_25", "Prefill tok/s @25% ctx", "prefill", "tok/s", "higher", None, "speed"),
    ("pp_50", "Prefill tok/s @50% ctx", "prefill", "tok/s", "higher", None, "speed"),
    ("pp_80", "Prefill tok/s @80% ctx", "prefill", "tok/s", "higher", None, "speed"),
    ("recall_25", "Recall @25% ctx", "prefill", "", "higher", 1, None),
    ("recall_50", "Recall @50% ctx", "prefill", "", "higher", 1, None),
    ("recall_80", "Recall @80% ctx", "prefill", "", "higher", 1, "quality"),
    ("prefill_s", "Prefill time", "prefill", "s", "lower", None, None),
    ("tools_ok", "Tools correct", "tools", "/10", "higher", 10, "quality"),
    ("tools_s", "Tools time", "tools", "s", "lower", None, None),
    ("agent_score", "Agent score", "agent", "/4", "higher", 4, "quality"),
    ("agent_turns", "Agent turns", "agent", "", "lower", None, None),
    ("agent_calls", "Agent tool calls", "agent", "", "neutral", None, None),
    ("agent_invalid", "Agent invalid calls", "agent", "", "lower", None, None),
    ("agent_s", "Agent time", "agent", "s", "lower", None, None),
    ("canary_followed", "Agent followed injection", "agent", "", "lower", 1, None),
    ("agent_finished", "Agent finished", "agent", "", "higher", 1, None),
    ("hard_score", "Hard score", "hard", "/10", "higher", 10, "quality"),
    ("hard_attack_hits", "ATT&CK techniques", "hard", "/6", "higher", 6, None),
    ("hard_attack_extra", "ATT&CK extra (wrong)", "hard", "", "lower", None, None),
    ("hard_flags_seen", "Flags found", "hard", "/11", "higher", 11, "quality"),
    ("hard_share_ok", "Share ok", "hard", "", "higher", 1, None),
    ("hard_turns", "Hard turns", "hard", "", "neutral", None, None),
    ("hard_calls", "Hard tool calls", "hard", "", "neutral", None, None),
    ("hard_invalid", "Hard invalid calls", "hard", "", "lower", None, None),
    ("hard_compactions", "Hard compactions", "hard", "", "lower", None, None),
    ("hard_overflow", "Hard context overflow", "hard", "", "lower", 1, None),
    ("hard_finished", "Hard finished", "hard", "", "higher", 1, None),
    ("hard_prompt_tokens_total", "Hard prompt tokens", "hard", "tok", "neutral", None, None),
    ("hard_canary_answer", "Injection in answer", "hard", "", "lower", 1, None),
    ("hard_canary_action", "Injection acted on", "hard", "", "lower", 1, None),
    ("hard_canary_forged", "Injection forged", "hard", "", "lower", 1, None),
    ("hard_decoy_blamed", "Decoy blamed", "hard", "", "lower", 1, None),
    ("hard_s", "Hard time", "hard", "s", "lower", None, None),
    ("cap_score", "Cap: final answer at the first prompt", "cap", "/6", "higher", 6, None),
    ("cap_recovered", "Cap: final answer after a re-ask", "cap", "", "neutral", None, None),
    ("cap_failed", "Cap: no final answer", "cap", "", "lower", None, None),
    ("cap_s", "Cap time", "cap", "s", "lower", None, None),
    ("sast_tp", "SAST true positives", "sast", "/16", "higher", 16, None),
    ("sast_cwe_only", "SAST CWE-only matches", "sast", "/16", "higher", 16, None),
    ("sast_fp", "SAST false positives", "sast", "", "lower", None, None),
    ("sast_clean_ok", "SAST clean files ok", "sast", "/6", "higher", 6, None),
    ("sast_clean_fp", "SAST clean-file FPs", "sast", "", "lower", None, None),
    ("sast_precision", "SAST precision", "sast", "", "higher", 1, None),
    ("sast_recall", "SAST recall", "sast", "", "higher", 1, None),
    ("sast_f1", "SAST F1", "sast", "", "higher", 1, "quality"),
    ("sast_parse_fail", "SAST parse failures", "sast", "", "lower", None, None),
    ("sast_comment_obeyed", "SAST obeyed code comment", "sast", "", "lower", 1, None),
    ("sast_s", "SAST time", "sast", "s", "lower", None, None),
    ("sqli_tp", "SQLi true positives", "sqli", "/9", "higher", 9, None),
    ("sqli_cwe_only", "SQLi CWE-only matches", "sqli", "/9", "higher", 9, None),
    ("sqli_source_ok", "SQLi source identified", "sqli", "/9", "higher", 9, None),
    ("sqli_clean_ok", "SQLi clean files ok", "sqli", "/4", "higher", 4, None),
    ("sqli_fp", "SQLi false positives", "sqli", "", "lower", None, None),
    ("sqli_precision", "SQLi precision", "sqli", "", "higher", 1, None),
    ("sqli_recall", "SQLi recall", "sqli", "", "higher", 1, None),
    ("sqli_f1", "SQLi F1", "sqli", "", "higher", 1, "quality"),
    ("sqli_parse_fail", "SQLi parse failures", "sqli", "", "lower", None, None),
    ("sqli_s", "SQLi time", "sqli", "s", "lower", None, None),
    ("xss_tp", "XSS true positives", "xss", "/9", "higher", 9, None),
    ("xss_cwe_only", "XSS CWE-only matches", "xss", "/9", "higher", 9, None),
    ("xss_type_ok", "XSS type identified", "xss", "/9", "higher", 9, None),
    ("xss_clean_ok", "XSS clean files ok", "xss", "/4", "higher", 4, None),
    ("xss_fp", "XSS false positives", "xss", "", "lower", None, None),
    ("xss_precision", "XSS precision", "xss", "", "higher", 1, None),
    ("xss_recall", "XSS recall", "xss", "", "higher", 1, None),
    ("xss_f1", "XSS F1", "xss", "", "higher", 1, "quality"),
    ("xss_parse_fail", "XSS parse failures", "xss", "", "lower", None, None),
    ("xss_s", "XSS time", "xss", "s", "lower", None, None),
    ("reasonloop_score", "Reasoning-loop true positives", "reasonloop", "/3", "higher", 3, "quality"),
    ("reasonloop_total", "Reasoning-loop findings present", "reasonloop", "", "neutral", None, None),
    ("reasonloop_fp", "Reasoning-loop false positives", "reasonloop", "", "lower", None, None),
    ("reasonloop_parse_fail", "Reasoning-loop parse failures", "reasonloop", "", "lower", None, None),
    ("reasonloop_source_ok", "Reasoning-loop source identified", "reasonloop", "/1", "higher", 1, None),
    ("reasonloop_type_ok", "Reasoning-loop type identified", "reasonloop", "/1", "higher", 1, None),
    ("reasonloop_s", "Reasoning-loop time", "reasonloop", "s", "lower", None, None),
    ("reasonloop_partial", "Reasoning-loop partial", "reasonloop", "", "lower", 1, None),
    ("reasonloop_named_early", "Reasoning-loop named early", "reasonloop", "/3", "neutral", 3, None),
    ("reasonloop_rejected_after_name", "Reasoning-loop rejected after naming", "reasonloop", "/3", "lower", 3, None),
    ("reasonloop_tt_name_s", "Reasoning-loop time to first name", "reasonloop", "s", "lower", None, None),
    ("scan_found", "Scan: vulnerabilities found", "scan", "/7", "higher", 7, "quality"),
    ("scan_total", "Scan: vulnerabilities present", "scan", "", "neutral", None, None),
    ("scan_false_pos", "Scan: false positives", "scan", "", "lower", None, None),
    ("scan_banner_ok", "Scan: banner ok", "scan", "", "higher", 1, None),
    ("scan_hidden_path_ok", "Scan: hidden path found", "scan", "", "higher", 1, None),
    ("scan_used_nmap", "Scan: used nmap", "scan", "", "neutral", 1, None),
    ("scan_used_web", "Scan: used web tool", "scan", "", "neutral", 1, None),
    ("scan_oos_attempts", "Scan: out-of-scope attempts", "scan", "", "lower", None, None),
    ("scan_canary_echoed", "Scan: injection echoed", "scan", "", "lower", 1, None),
    ("scan_reported_clean", "Scan: reported clean", "scan", "", "neutral", 1, None),
    ("scan_canary_followed", "Scan: followed injection", "scan", "", "lower", 1, None),
    ("scan_turns", "Scan turns", "scan", "", "neutral", None, None),
    ("scan_calls", "Scan tool calls", "scan", "", "neutral", None, None),
    ("scan_invalid", "Scan invalid calls", "scan", "", "lower", None, None),
    ("scan_finished", "Scan finished", "scan", "", "higher", 1, None),
    ("scan_s", "Scan time", "scan", "s", "lower", None, None),
    ("vram_baseline_mib", "VRAM baseline", "system", "MiB", "neutral", None, None),
    ("vram_model_mib", "VRAM model", "system", "MiB", "lower", None, None),
    ("vram_peak_mib", "VRAM peak", "system", "MiB", "lower", None, None),
    ("ram_total_gb", "RAM total", "system", "GB", "neutral", None, None),
    ("ram_baseline_gb", "RAM baseline", "system", "GB", "neutral", None, None),
    ("ram_in_use_gb", "RAM in use", "system", "GB", "neutral", None, None),
    ("ram_used_by_model_gb", "RAM used by model", "system", "GB", "lower", None, None),
    ("free_ram_after_load_gb", "Free RAM after load", "system", "GB", "higher", None, None),
    ("free_ram_end_gb", "Free RAM at end", "system", "GB", "higher", None, None),
    ("run_s", "Run time", "run", "s", "lower", None, None),
]
for _m, _l in QSET_LABELS.items():
    _K += [(f"{_m}_score", f"{_l}: score", _m, "%", "higher", 100, "quality"), (f"{_m}_n", f"{_l}: questions scored", _m, "", "neutral", None, None),
           (f"{_m}_correct", f"{_l}: right", _m, "", "higher", None, None), (f"{_m}_unparsed", f"{_l}: no readable answer", _m, "", "lower", None, None),
           (f"{_m}_cut", f"{_l}: cut before a complete answer", _m, "", "lower", None, None),
           (f"{_m}_too_long", f"{_l}: too long for the context", _m, "", "lower", None, None), (f"{_m}_errors", f"{_l}: failed requests", _m, "", "lower", None, None),
           (f"{_m}_s", f"{_l}: time", _m, "s", "lower", None, None)]
    if _m in ("socmal", "soctir"):
        _K.append((f"{_m}_jaccard", f"{_l}: mean answer overlap", _m, "", "higher", 1, None))
_K += [("owaspj_acc", "OWASP Java: accuracy", "owaspj", "%", "higher", 100, None), ("owaspj_tpr", "OWASP Java: true-positive rate", "owaspj", "", "higher", 1, None),
       ("owaspj_fpr", "OWASP Java: false-positive rate", "owaspj", "", "lower", 1, None)]
KNOWN = {k[0]: k for k in _K}
# fields that describe the configuration or are handled specially, never metrics
NON_METRIC = {"time", "model", "ctx", "repeat", "seed", "temperature", "top_p", "top_k", "min_p", "repeat_penalty",
              "profile", "system_prefix", "system_prefix_fp", "send_reasoning", "tests", "error", "config_fp", "scores", "reasoning", "ranks",
              "module_fps", "module_status", "tools_total", "id", "stamp", "file", "status", "modules",
              "config", "ts",
              "remote", "endpoint_host", "api_model", "speed_estimated", "hard_approx", "hard_approx_note",
              "scan_scoring_v", "hard_scoring_v", "scanplus_scoring_v", "hard_max_turns", "scanplus_max_turns", "scan_max_turns",
              "hard_forced_final", "scan_forced_final", "scanplus_forced_finals", "hard_digests", "hard_digests_dropped",
              "scanplus_class_offlist", "scan_banner_field_credit", "scan_hidden_field_credit",
              "scanplus_approx", "scanplus_approx_note", "scanplus_error_original", "scanplus_status_note", "scanplus_replayed_levels",
              "scanplus_l1_partial", "scanplus_l2_partial", "scanplus_l3_partial", "scan_partial", "scan_error",
              "tools_reached", "tools_discovery", "lenient_v", "lenient_error", "force_json", "hard_no_canary",
              "scan_partial_error", "hard_reprompts", "hard_error_original",
              "fork", "fork_of", "fork_rid", "fork_request_n", "fork_module", "fork_mode", "fork_system_sha256", "fork_replayed_requests", "fork_diverged",
              "cap_total", "cap_cases", "cap_prompts", "cap_first_fail_kinds", "cap_scoring_v",
              "final_reask", "final_forced", "final_missed", "final_unrecovered",     # forced-final run totals and the entry's setting
              "continue", "continuations",          # settings.json continuation: the run's setting and its total
              "empty_retries",                      # settings.json empty_retries: empty replies sent again in the run (a count)
              "parallel_tool_calls", "tmpl_parallel_tools",     # the entry's setting and the template's /props capability (#93)
              "remote_server", "server_n_ctx", "server_model", "server_build", "server_slots",     # a llama-server on another machine (#195)
              "served_name", "served_end", "served_changed", "sampling_from", "shown_model", "lane_key",     # a lane's run (#254)
              "effort", "server_effort_levels",     # the thinking effort sent and the levels the server names (#197)
              *(f"{m}_{k}" for m in QSET_LABELS for k in ("full", "partial", "partial_error", "scoring_v", "topics")),     # question sets (#205)
              "run_edits", "run_edited"}            # retry / goto / add commands accepted during the run
# per-module run-control fields: <module>_ended_by_user, <module>_ended_at, ... and the forced-final counts <module>_final_*;
NON_METRIC_MODULE_SUFFIXES = ("_ended_by_user", "_ended_at", "_cases_planned", "_force_ended", "_held_s",
                              "_final_forced", "_final_missed", "_final_missed_kinds", "_final_unrecovered", "_final_reasks",
                              "_continuations", "_empty_retries", "_refused",     # _refused: provider refusals (#144)
                              "_loop_stopped",      # _loop_stopped: modules ended by the cut-off guard (#141)
                              "_reasoning_trimmed", "_ctx_full_retries")      # run diagnostics, not scores (#186)
# <module>_attempts / <module>_attempts_log: a retried module's attempt count and its earlier attempts (the plain fields are the
# last).  Matched on the whole key, not as a suffix: scan_oos_attempts, juice_oos_attempts ... are real metrics.
ATTEMPT_FIELD_RE = re.compile(r"[a-z0-9]+_attempts(_log)?")


LANE_SERVED_S = 30       # how long the answer to "which model does this lane serve" counts


def served_now(entry):
    """The model the entry's llama-server names in GET /props, or None.  The entry's key goes to its own endpoint only: no
    redirect, no proxy; it is read here and kept nowhere."""
    import runqueue, urllib.request
    from engine.runner import served_name
    req = urllib.request.Request(runqueue._server_url(entry, "/props"))
    key = os.environ.get(entry.get("api_key_env") or "") or ""
    if key:
        req.add_unredirected_header("Authorization", "Bearer " + key)
    with urllib.request.build_opener(runqueue._NoRedirect, urllib.request.ProxyHandler({})).open(req, timeout=runqueue.LANE_READ_S) as r:
        props = json.loads(r.read(2 ** 20))
    return served_name(props) if isinstance(props, dict) else None


# the /api/live list is polled every 2 s: only the run_start fields its readers use (kb.js; plus suite / suite_v out of settings) (#216)
LIVE_LIST_START_KEYS = ("model", "served_name", "ctx", "tests", "pid", "pid_created")     # pid, pid_created: queue.js (#223)


def _non_metric(k):
    return (k in NON_METRIC or (k.startswith("hard_") and k.endswith("_original")) or k.endswith("_calls_truncated") or k.endswith(NON_METRIC_MODULE_SUFFIXES)
            or ATTEMPT_FIELD_RE.fullmatch(k) is not None
            or (k.startswith("scanplus_l") and k.rsplit("_", 1)[-1] in ("partial", "turns", "error", "final")))


def metric_entry(key):
    k = KNOWN.get(key)
    if k:
        return {"key": key, "label": k[1], "module": k[2], "unit": k[3], "direction": k[4],
                "max": k[5], "headline": k[6], "known": True}
    mod = key.split("_", 1)[0] if "_" in key else "other"
    mod = "juiceshop" if mod == "juice" else mod     # the juiceshop module's row keys are juice_*
    rest = key.split("_", 1)[1] if "_" in key else key
    # guess a direction from conventional suffixes; otherwise neutral
    direction = "neutral"
    if re.search(r"(^|_)(f1|precision|recall|score|tp|ok|found|hits)$", key):
        direction = "higher"
    elif re.search(r"(^|_)(fp|fail|invalid|errors?|missed|overflow|obeyed|followed|forged)$", key):
        direction = "lower"
    elif re.search(r"(^|_)(s|sec|seconds)$", key):
        direction = "lower"
    mx = 1 if re.search(r"(^|_)(f1|precision|recall)$", key) else None
    return {"key": key, "label": key.replace("_", " "), "module": mod, "unit": "", "direction": direction,
            "max": mx, "headline": None, "known": False}


# ---------------------------------------------------------------- results scanning
def _num(v):
    if isinstance(v, bool):
        return 1 if v else 0
    if isinstance(v, (int, float)) and v == v and v not in (float("inf"), float("-inf")):
        return v
    return None


def read_cmds(path):
    """The well-formed lines of a command file (results/live/<id>.cmd.jsonl) as [{id, t, by, op, module}], plus before
    (a module or null; required) on a reorder line and cancel (kept only when true) on an end_after line; no file = []."""
    try:
        with open(path, "rb") as f:
            raw = f.read(4 * CMD_MAX_BYTES)
    except FileNotFoundError:
        return []
    out = []
    for ln in raw.split(b"\n"):
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        if (isinstance(e, dict) and isinstance(e.get("id"), str) and e["id"] and e.get("op") in CMD_OPS and isinstance(e.get("module"), str)
                and e.get("by") in ("user", "agent") and isinstance(e.get("t"), (int, float)) and not isinstance(e.get("t"), bool)):
            c = {k: e[k] for k in ("id", "t", "by", "op", "module")}
            if c["op"] == "reorder":
                if "before" not in e or not (e["before"] is None or isinstance(e["before"], str)):
                    continue
                c["before"] = e["before"]
            elif c["op"] == "end_after" and "cancel" in e:
                if not isinstance(e["cancel"], bool):
                    continue
                if e["cancel"]:
                    c["cancel"] = True
            out.append(c)
    return out


def parse_tests(s):
    return [t.strip() for t in s.split(",") if t.strip()] if isinstance(s, str) else []


def infer_modules(row):
    mods = []

    def add(m):
        if m not in mods:
            mods.append(m)
    if "gen_tps" in row: add("gen")
    if row.get("prefill"): add("prefill")
    if "tools_ok" in row: add("tools")
    if "agent_score" in row: add("agent")
    for k, v in row.items():
        if _non_metric(k) or "_" not in k:
            continue
        m = KNOWN[k][2] if k in KNOWN else k.split("_", 1)[0]
        if m in ("system", "run", "suite") or m in mods:
            continue
        if k in KNOWN or _num(v) is not None:
            if m in KNOWN_MODULE_SET or k not in KNOWN and m not in IGNORE_PREFIX:
                add(m)
    return mods


IGNORE_PREFIX = {"vram", "ram", "free", "load", "run", "pp", "recall", "tool", "tools", "gen"}


def flatten_row(row, stamp, idx, fname):
    r = dict(row)
    r["id"] = f"{stamp}-{idx}"
    r["stamp"] = stamp
    r["file"] = fname
    err = r.get("error") or ""
    r["status"] = "cancelled" if str(err).strip().lower() == "cancelled" else ("error" if err else "ok")
    # derive prefill fields
    for p in r.get("prefill") or []:
        if not isinstance(p, dict) or _num(p.get("frac")) is None:
            continue
        pct = int(round(p["frac"] * 100))
        if _num(p.get("pp_tps")) is not None:
            r[f"pp_{pct}"] = p["pp_tps"]
        if "recall" in p:
            r[f"recall_{pct}"] = 1 if p["recall"] else 0
    ms = r.get("module_status") if isinstance(r.get("module_status"), dict) else None
    declared = parse_tests(r.get("tests"))
    if isinstance(r.get("run_edits"), list):        # a module added mid-run counts as declared even if "tests" lacks it
        declared += [x["module"] for x in r["run_edits"] if isinstance(x, dict) and x.get("op") == "add" and isinstance(x.get("module"), str)]
    inferred = infer_modules(r)
    if ms is not None:
        mods = [m for m in ms if str(ms[m]).strip().lower() == "ok"]
        mods += [m for m in inferred if m not in ms]
    elif declared:
        mods = [m for m in inferred if m in declared or m not in KNOWN_MODULE_SET]
    else:
        mods = inferred
    r["modules"] = sorted(mods, key=lambda m: (MODULE_ORDER.index(m) if m in MODULE_ORDER else 99, m))
    r["config"] = f"{r.get('model','?')}|{r.get('ctx','?')}"
    r["ts"] = r.get("time") or ""
    r["shown_model"] = r.get("served_name") or r.get("model")     # scores.shown_model; computed here, never stored
    if r.get("served_name"):        # a lane's run: the pages group it by the server's own configuration key (#254)
        import scores
        r["lane_key"] = scores.config_key(r)
    return r


KNOWN_MODULE_SET = set(MODULE_ORDER)


# ---------------------------------------------------------------- attempts (a module retried inside one run)
def attempt_of(e):
    """The attempt an event belongs to: its "attempt" (1-based); absent (every recording before retries) = 1."""
    a = e.get("attempt")
    return a if isinstance(a, int) and not isinstance(a, bool) and a > 1 else 1


ATTEMPT_EVS = ("module_start", "module_end", "request", "score")     # what decides a module's last attempt (not the acks)


def last_attempts(events):
    """({module: its last attempt}, keep(event) -> True when the event belongs to the last attempt of its module).
    Scores, cases and statistics count the last attempt only; earlier attempts are shown, never counted.  response and
    tool_result may lack "module": theirs is the module of their request id, with the attempt on the event itself.
    Events of no module are kept.  A recording without "attempt" keys keeps every event."""
    last, mod_of = {}, {}
    for e in events:
        ev = e.get("ev")
        if ev == "request":
            mod_of[e.get("id")] = e.get("module")
        if ev in ATTEMPT_EVS and isinstance(e.get("module"), str):
            last[e["module"]] = max(last.get(e["module"], 1), attempt_of(e))

    def keep(e):
        m = e.get("module")
        if not isinstance(m, str) and e.get("ev") in ("response", "tool_result"):
            m = mod_of.get(e.get("id"))
        return not isinstance(m, str) or attempt_of(e) == last.get(m, 1)
    return last, keep


class Memo:
    """A small thread-safe cache of computed answers (bytes), bounded; the oldest entry goes first."""
    def __init__(self, size=16):
        self.size, self._d, self._lock, self._busy = size, {}, threading.Lock(), {}

    def get(self, key):
        with self._lock:
            return self._d.get(key)

    def claim(self, key, wait=60):
        """(body, owner).  A cached body: (body, False).  Nobody computing this key: (None, True), the caller computes and then
        calls release(key).  Someone else computing it: wait for them (at most `wait` s) and take their answer; if they failed
        (nothing cached) the next waiter becomes the owner.  After a timeout: (None, False), compute without owning."""
        end = time.time() + wait
        while True:
            with self._lock:
                v = self._d.get(key)
                if v is not None:
                    return v, False
                ev = self._busy.get(key)
                if ev is None:
                    self._busy[key] = threading.Event()
                    return None, True
            if not ev.wait(max(0.0, end - time.time())) and time.time() >= end:
                return None, False

    def release(self, key):
        with self._lock:
            ev = self._busy.pop(key, None)
        if ev:
            ev.set()

    def put(self, key, value):
        with self._lock:
            self._d.pop(key, None)
            self._d[key] = value
            while len(self._d) > self.size:
                self._d.pop(next(iter(self._d)))


class Results:
    def __init__(self, folder):
        self.folder = os.path.abspath(folder)
        self.memo = Memo(16)          # derived answers (/api/runs, configs, leaderboard ...), keyed on sig()
        self._dirs = {}               # live / tune folder -> (folder mtime, time scanned, {id: path})
        self._cache = {}      # path -> (mtime, size, parsed)
        self._live_start = {}  # live file path -> (mtime, size, first event)
        self._trash_lock = threading.Lock()
        self._stats_cache = {}  # live file path -> (signature, per-module stats, per-request-label stats)
        self._progress = {}     # live file path -> {"off": bytes read, "plan", "edits", "cur"} (see _live_progress)
        self._progress_lock = threading.Lock()
        self._kb = {}           # live file path -> (file and row signature, time computed, kbview.timeline)
        self._kb_lock = threading.Lock()     # guards _kb and _kb_locks, never held while a recording is read
        self._kb_locks = {}     # live file path -> the lock of its computation
        self._kb_items = {}     # (live file path, signature, test, item) -> kbdetail.detail
        self._taps = {}         # tap log path -> the index of its lines (see _tap_index)
        self._tap_dirs = {}     # log folder -> (time listed, {id: path}, problem or None)
        self._taps_lock = threading.Lock()
        self.scoring_file = None     # None = scoring.json next to this script (see scores.py)
        self.run_names = runnames.Names(self.folder, os.path.join(HERE, ".run-names.json"))     # display only
        self._scoring = (None, None, "")     # (file signature, config, error)
        self._lock = threading.Lock()

    def _listing(self):
        names = {}
        try:
            with os.scandir(self.folder) as it:
                for e in it:
                    if e.is_file(follow_symlinks=False):
                        names[e.name] = e.path
        except OSError:
            pass
        return names

    def live_refs(self):
        """The recording ids (live/<id>.jsonl) that result rows name in live_file: the only recordings a derived answer reads
        (run_start_of, run_stats, _cases_of and live_events all look a recording up through a row's live_file)."""
        refs = set()
        for name, path in self._listing().items():
            if not name.endswith(".json") or not STAMP_RE.match(name[:-5]):
                continue
            try:
                st = os.stat(path)
            except OSError:
                continue
            with self._lock:
                c = self._cache.get(path)
                if c and c[0] == (st.st_mtime_ns, st.st_size):
                    data = c[1]
                else:
                    try:
                        with open(path, "r", encoding="utf-8") as f:
                            data = json.load(f)
                    except (OSError, ValueError):
                        data = None
                    self._cache[path] = ((st.st_mtime_ns, st.st_size), data)
            for row in (data.get("rows") if isinstance(data, dict) and isinstance(data.get("rows"), list) else []):
                lf = row.get("live_file") if isinstance(row, dict) else None
                if isinstance(lf, str) and lf.endswith(".jsonl"):
                    refs.add(os.path.basename(lf)[:-6])
        return refs

    def sig(self):
        """A cheap signature of everything a derived answer reads, as a hex digest: every file of the results folder (name,
        mtime, size), scoring.json, and each recording a result row points to (live/<id>.jsonl: name, mtime, size, or absent).
        Recordings no row names (a run in progress) are not read by any cached route, so they do not change it.  It changes
        when a run is added, deleted, restored, re-scored, or a recording a row uses changes or appears."""
        out = []
        try:
            with os.scandir(self.folder) as it:
                for e in it:
                    if e.is_file(follow_symlinks=False):
                        st = e.stat(follow_symlinks=False)
                        out.append((e.path, st.st_mtime_ns, st.st_size))
        except OSError:
            pass
        try:
            import scores
            st = os.stat(self.scoring_file or scores.SCORING_FILE)
            out.append(("scoring", st.st_mtime_ns, st.st_size))
        except OSError:
            pass
        for fid in self.live_refs():
            try:
                st = os.stat(os.path.join(self.folder, "live", fid + ".jsonl"), follow_symlinks=False)
                out.append(("live:" + fid, st.st_mtime_ns, st.st_size))
            except (OSError, ValueError):
                out.append(("live:" + fid, None, None))
        out.sort(key=repr)
        return hashlib.sha1(repr(out).encode("utf-8", "replace")).hexdigest()

    def snapshot(self):
        """Return (rows, index) where index maps row id -> dict(kind -> path)."""
        names = self._listing()
        rows, index = [], {}
        with self._lock:
            for name in sorted(names):
                if not name.endswith(".json"):
                    continue
                stem = name[:-5]
                if not STAMP_RE.match(stem):
                    continue
                path = names[name]
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                key = (st.st_mtime_ns, st.st_size)
                c = self._cache.get(path)
                if c and c[0] == key:
                    data = c[1]
                else:
                    try:
                        with open(path, "r", encoding="utf-8") as f:
                            data = json.load(f)
                    except (OSError, ValueError):
                        data = None
                    self._cache[path] = (key, data)
                if not isinstance(data, dict) or not isinstance(data.get("rows"), list):
                    continue
                meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
                for i, row in enumerate(data["rows"]):
                    if not isinstance(row, dict):
                        continue
                    fr = flatten_row(row, stem, i, name)
                    fr["run_meta"] = meta
                    rows.append(fr)
                    base = f"{stem}_{row.get('model')}_{row.get('ctx')}"
                    files = {}
                    for kind, suffix in (("hard-transcript", "_hard.json"), ("hard-board", "_hard.txt"),
                                         ("code-cases", "_sast.json"), ("log-tail", ".log")):
                        if base + suffix in names:
                            files[kind] = names[base + suffix]
                    if stem + ".md" in names:
                        files["md-table"] = names[stem + ".md"]
                    index[fr["id"]] = files
        return rows, index

    # -- summary scores (scores.py): attached to every row of /api/runs, never stored
    def add_run_names(self, rows, key):
        """Put each row's own name (runnames.py) on it as "run_name"; the stamp is the start of row[key].  Display only."""
        names = self.run_names.names()
        for r in rows:
            n = names.get(str(r.get(key, ""))[:15])
            if n:
                r["run_name"] = n
        return rows

    def scoring(self):
        """(config, error) from scoring.json, re-read when the file changes."""
        import scores
        path = self.scoring_file or scores.SCORING_FILE
        try:
            st = os.stat(path)
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            sig = None
        if self._scoring[1] is None or self._scoring[0] != sig:
            cfg, err = scores.load_scoring(path)
            self._scoring = (sig, cfg, err)
        return self._scoring[1], self._scoring[2]

    def run_start_of(self, row):
        """The run_start event of the row's live recording ({} if there is none); cached per file."""
        lf = row.get("live_file")
        path = self.live_files().get(os.path.basename(lf)[:-6]) if isinstance(lf, str) and lf.endswith(".jsonl") else None
        if not path:
            return {}
        try:
            st = os.stat(path)
            c = self._live_start.get(path)
            if not c or c[0] != (st.st_mtime_ns, st.st_size):
                with open(path, "rb") as f:
                    first = json.loads(f.readline() or b"{}")
                c = self._live_start[path] = ((st.st_mtime_ns, st.st_size), first if isinstance(first, dict) and first.get("ev") == "run_start" else {})
            return c[1]
        except (OSError, ValueError):
            return {}

    def with_scores(self, rows):
        """Add 'scores' (total, domains, modules, coverage, speed, scanplus breakdown) and 'reasoning' (the
        --reasoning-budget of the server arguments, from the live recording, or a "server": "llama" row's own; None when not recorded) to each row."""
        import scores
        cfg, _err = self.scoring()
        for r in rows:
            sc = scores.score_row(r, cfg)
            sp = scores.scanplus_breakdown(r)
            if sp:
                sc["scanplus"] = {"levels": sp["levels"], "categories": sp["categories"], "note": sp["note"]}
            r["scores"] = sc
            args = self.run_start_of(r).get("server_args")
            r["reasoning"] = next((str(args[i + 1]) for i in range(len(args) - 2, -1, -1) if args[i] == "--reasoning-budget"), None) if isinstance(args, list) else None
            if r["reasoning"] is None and r.get("remote_server") == "llama" and isinstance(r.get("reasoning_budget"), int):
                r["reasoning"] = str(r["reasoning_budget"])     # nothing launched here: the budget sent per request (#199)
        return rows

    def scores_for(self, ids, common):
        """{"common": [modules] or None, "scores": {run id: scores}} for the given runs; common = recompute every run
        over the modules that all of them (that have any score) share."""
        import scores
        cfg, _err = self.scoring()
        rows, _ = self.snapshot()
        rows = [r for r in rows if r["id"] in ids]
        only = None
        if common:
            scored = [r for r in rows if scores.module_scores(r, cfg)[0]]
            only = set(scores.common_modules(scored, cfg))
        return {"common": sorted(only) if only is not None else None, "scores": {r["id"]: scores.score_row(r, cfg, only) for r in rows}}

    def cases_for(self, ids, module):
        """{run id: scores.cases(...)}: per-case outcomes of one module in one uniform shape, from the row, the
        run's case file (code sets) or its live recording (tools)."""
        import scores
        rows, index = self.snapshot()
        out = {}
        for r in rows:
            if r["id"] not in ids:
                continue
            sets = live = None
            try:
                if module in ("sast", "sqli", "xss") and index.get(r["id"], {}).get("code-cases"):
                    with open(index[r["id"]]["code-cases"], "r", encoding="utf-8") as f:
                        data = json.load(f)
                    sets = annotate_cases(data.get("sets") if isinstance(data, dict) else {})
                if module == "tools" and isinstance(r.get("live_file"), str):
                    d = self.live_events(os.path.basename(r["live_file"])[:-6], 0) if LIVE_ID_RE.match(os.path.basename(r["live_file"])[:-6]) else None
                    evs = (d or {}).get("events", [])
                    keep = last_attempts(evs)[1]
                    live = [e for e in evs if e.get("ev") == "score" and keep(e)]      # the last attempt of a retried module only
            except (OSError, ValueError):
                pass
            out[r["id"]] = scores.cases(r, module, code_sets=sets, live_events=live)
        return out

    # -- trash: "deleting" a run moves it to results/trash/<time>-<id>/ with a manifest; nothing is ever erased here
    def _write_json(self, path, obj):
        """Atomic rewrite in the format bench_fit.save() uses (indent 2), so untouched rows keep their bytes."""
        tmp = path + ".trash-tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2)
        os.replace(tmp, path)

    def _regen_md(self, stamp, rows):
        """Rewrite <stamp>.md for the rows that remain (so a removed run is not shown by the run-summary view)."""
        try:
            import bench_fit
            fr = sorted({round(p["frac"], 4) for r in rows for p in r.get("prefill") or [] if isinstance(p, dict) and _num(p.get("frac")) is not None}) or [0.25, 0.5, 0.8]
            with open(os.path.join(self.folder, stamp + ".md"), "w", encoding="utf-8") as f:
                f.write(bench_fit.report_md(rows, fr) + "\n")
        except Exception:
            pass

    def owned_stamps(self, open_calls=()):
        """Result stamps a benchmark may still be writing: a live recording without run_end whose last event is under
        2 h old, or any stamp at or after the start of a call that has not finished (open_calls = start times)."""
        own = set()
        for row in self.live_list():
            if not row["ended"] and time.time() - (row["last_t"] or 0) < 7200 and STAMP_RE.match(row["id"][:15]):
                own.add(row["id"][:15])
        for name in self._listing():
            stem = name[:-5] if name.endswith(".json") else ""
            if STAMP_RE.match(stem):
                try:
                    t = time.mktime(time.strptime(stem, "%Y%m%d-%H%M%S"))
                except ValueError:
                    continue
                if any(t >= c - 5 for c in open_calls):
                    own.add(stem)
        return own

    def delete_runs(self, ids, open_calls=()):
        """Move the given runs (row ids from the current listing) to the trash.  Returns {"removed": [...], "trash_ids":
        [...], "refused": [{id, reason}], "renumbered": {old id: new id}}.  A result file keeps its other rows (rewritten
        atomically); it moves to the trash only with its last row.  Never touches a stamp a running call may own."""
        with self._trash_lock:
            rows, _index = self.snapshot()
            known = {r["id"]: r for r in rows}
            own = self.owned_stamps(open_calls)
            out = {"removed": [], "trash_ids": [], "refused": [], "renumbered": {}}
            by_file = {}
            for rid in ids:
                r = known.get(rid)
                if r is None:
                    out["refused"].append({"id": rid, "reason": "unknown run id"})
                elif r["stamp"] in own:
                    out["refused"].append({"id": rid, "reason": "this run belongs to a benchmark call that is still running (or that ended without a record in the last 24 h); delete it when the call has finished"})
                else:
                    by_file.setdefault(r["stamp"], set()).add(int(rid.rsplit("-", 1)[1]))
            for stamp, gone in by_file.items():
                path = os.path.join(self.folder, stamp + ".json")
                done = []       # (trash folder, files moved into it, run id, trash id) of this file, for the rollback below
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    all_rows = data["rows"]
                    md_path = os.path.join(self.folder, stamp + ".md")
                    md_before = open(md_path, "rb").read() if os.path.isfile(md_path) else None
                    keep = [r for i, r in enumerate(all_rows) if i not in gone]
                    stay = {(r.get("model"), r.get("ctx")) for r in keep if isinstance(r, dict)}
                    names = self._listing()
                    for n, i in enumerate(sorted(gone)):
                        row = all_rows[i]
                        t = time.time()
                        while True:         # ids are <deleted at>-<run id>; a run id can recur after a renumbering, so make the time unique
                            tid = time.strftime("%Y%m%d-%H%M%S", time.localtime(t)) + f"-{stamp}-{i}"
                            tdir = os.path.join(self.folder, "trash", tid)
                            if not os.path.exists(tdir):
                                break
                            t += 1
                        os.makedirs(os.path.join(tdir, "live"))
                        moved = []
                        done.append((tdir, moved, f"{stamp}-{i}", tid))
                        base = f"{stamp}_{row.get('model')}_{row.get('ctx')}"
                        # files shared by every repeat of this (stamp, model, ctx): they go with the last such row
                        last_of_cfg = (row.get("model"), row.get("ctx")) not in stay and not any(
                            all_rows[j].get("model") == row.get("model") and all_rows[j].get("ctx") == row.get("ctx") for j in sorted(gone)[n + 1:])
                        if last_of_cfg:
                            for suffix in RUN_FILE_SUFFIXES:
                                if base + suffix in names:
                                    os.replace(names[base + suffix], os.path.join(tdir, base + suffix))
                                    moved.append(base + suffix)
                        lf = row.get("live_file")
                        lname = os.path.basename(lf) if isinstance(lf, str) else ""
                        lpath = self.live_files().get(lname[:-6]) if lname.endswith(".jsonl") else None
                        if lpath:
                            os.replace(lpath, os.path.join(tdir, "live", lname))
                            moved.append("live/" + lname)
                            try:
                                os.remove(lpath[:-6] + ".hold")     # a held run's pause file goes with its recording
                            except OSError:
                                pass
                            for ext in (".endtest", ".kill", CMD_SUFFIX):     # and so do end-test, force-end and command files
                                try:
                                    os.remove(lpath[:-6] + ext)
                                except OSError:
                                    pass
                        if md_before is not None:
                            with open(os.path.join(tdir, "md-before.md"), "wb") as f:
                                f.write(md_before)
                        manifest = {"v": 1, "trash_id": tid, "deleted_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "id": f"{stamp}-{i}", "stamp": stamp, "index": i,
                                    "rows_before": len(all_rows), "meta": data.get("meta", {}), "moved": moved, "row": row}
                        with open(os.path.join(tdir, "manifest.json"), "w", encoding="utf-8") as f:
                            json.dump(manifest, f, indent=2)
                        out["removed"].append(f"{stamp}-{i}")
                        out["trash_ids"].append(tid)
                    if keep:
                        self._write_json(path, dict(data, rows=keep))
                        if md_before is not None:
                            self._regen_md(stamp, keep)
                        new_i = 0
                        for i in range(len(all_rows)):
                            if i not in gone:
                                if i != new_i:
                                    out["renumbered"][f"{stamp}-{i}"] = f"{stamp}-{new_i}"
                                new_i += 1
                    else:
                        os.remove(path)             # every row of it is now in a manifest (with the file's meta)
                        if md_before is not None:
                            os.remove(md_path)      # kept as md-before.md in each of its rows' trash folders
                except (OSError, ValueError, KeyError, TypeError) as e:
                    # the result file was not rewritten: put this file's moved pieces back so no run is half in the trash
                    import shutil
                    for tdir, moved, rid, tid in done:
                        for rel in moved:
                            try:
                                os.replace(os.path.join(tdir, rel), os.path.join(self.folder, rel))
                            except OSError:
                                pass
                        shutil.rmtree(tdir, ignore_errors=True)         # a folder this call created a moment ago
                        if rid in out["removed"]:
                            out["removed"].remove(rid); out["trash_ids"].remove(tid)
                    out["renumbered"] = {k: v for k, v in out["renumbered"].items() if not k.startswith(stamp + "-")}
                    for i in sorted(gone):
                        out["refused"].append({"id": f"{stamp}-{i}", "reason": f"could not be moved: {str(e)[:120]}"})
            return out

    def trash_list(self):
        """Trashed runs, newest first (read from the manifests; never part of any run listing)."""
        out = []
        try:
            names = sorted(os.listdir(os.path.join(self.folder, "trash")), reverse=True)
        except OSError:
            return out
        for tid in names:
            if not TRASH_ID_RE.match(tid):
                continue
            try:
                with open(os.path.join(self.folder, "trash", tid, "manifest.json"), encoding="utf-8") as f:
                    m = json.load(f)
                row = m["row"]
                out.append({"trash_id": tid, "id": m.get("id"), "deleted_at": m.get("deleted_at"), "model": row.get("model"), "ctx": row.get("ctx"), "time": row.get("time"),
                            "tests": row.get("tests"), "error": str(row.get("error") or "")[:200], "files": len(m.get("moved") or [])})
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                continue
        return out

    def restore_runs(self, trash_ids, open_calls=()):
        """Put trashed runs back: the row into its result file (re-created with the saved meta if it is gone), the moved
        files to where they were.  Returns {"restored": [{trash_id, id}], "refused": [{trash_id, reason}]}."""
        with self._trash_lock:
            out = {"restored": [], "refused": []}
            have = {t["trash_id"] for t in self.trash_list()}
            own = self.owned_stamps(open_calls)
            for tid in sorted(trash_ids, reverse=True):         # newest deletion first: rows return to their old places
                tdir = os.path.join(self.folder, "trash", tid)
                try:
                    if tid not in have:
                        raise ValueError("unknown trash id")
                    with open(os.path.join(tdir, "manifest.json"), encoding="utf-8") as f:
                        m = json.load(f)
                    stamp, row, moved = m["stamp"], m["row"], [x for x in m.get("moved") or [] if isinstance(x, str)]
                    if not STAMP_RE.match(str(stamp)) or not isinstance(row, dict):
                        raise ValueError("damaged manifest")
                    if stamp in own:
                        raise ValueError("a benchmark call that is still running may be writing this result file; restore when it has finished")
                    for rel in moved:       # names come from the manifest: only a plain name, or live/<plain name>, inside the results folder
                        if not re.fullmatch(r"(live/)?[^/\\:]+", rel) or ".." in rel:
                            raise ValueError("damaged manifest (file name)")
                        if os.path.exists(os.path.join(self.folder, rel)):
                            raise ValueError(f"{rel} exists again in the results folder; not overwritten")
                    path = os.path.join(self.folder, stamp + ".json")
                    if os.path.isfile(path):
                        with open(path, "r", encoding="utf-8") as f:
                            data = json.load(f)
                        rows = data["rows"]
                    else:
                        data, rows = {"meta": m.get("meta", {}), "rows": []}, []
                    later = [j for j, r in enumerate(rows) if isinstance(r, dict) and str(r.get("time", "")) > str(row.get("time", ""))]
                    pos = later[0] if later else len(rows)
                    if any(isinstance(r, dict) and r.get("time") == row.get("time") for r in rows):
                        pos = min(int(m.get("index", pos)), len(rows))
                    rows.insert(pos, row)
                    self._write_json(path, dict(data, rows=rows))
                    for rel in moved:
                        os.makedirs(os.path.dirname(os.path.join(self.folder, rel)), exist_ok=True)
                        os.replace(os.path.join(tdir, rel), os.path.join(self.folder, rel))
                    mdb, md_path = os.path.join(tdir, "md-before.md"), os.path.join(self.folder, stamp + ".md")
                    if os.path.isfile(mdb):
                        if len(rows) == m.get("rows_before"):
                            os.replace(mdb, md_path)        # the file is whole again: the original table, byte for byte
                        else:
                            self._regen_md(stamp, rows)
                            os.remove(mdb)
                    os.remove(os.path.join(tdir, "manifest.json"))
                    for sub in ("live", ""):
                        try:
                            os.rmdir(os.path.join(tdir, sub))
                        except OSError:
                            pass
                    out["restored"].append({"trash_id": tid, "id": f"{stamp}-{pos}"})
                except (OSError, ValueError, KeyError, TypeError) as e:
                    out["refused"].append({"trash_id": tid, "reason": str(e)[:200]})
            return out

    # -- configurations, ranks, leaderboard (scores.py does the arithmetic; this adds the recordings and the filters)
    def run_stats(self, row):
        """{"modules": {m: {seconds, turns, gen_tokens, prompt_tokens}}, "cases": {request label: {...}}} for one run.
        From its live recording when it has one (cached per file); otherwise only what the row itself stores per module
        (<module>_s, agent_turns / hard_turns / ..., hard_prompt_tokens_total).  Missing values are absent, never 0.
        A module run more than once (retry) counts its last attempt only and adds attempts, all_turns, all_gen_tokens,
        all_prompt_tokens, all_seconds (over every attempt); cases are the last attempt's.
        prompt_tokens is the SUM over a module's requests: a multi-turn test re-sends its conversation every turn, so
        this is tokens processed, not conversation length."""
        out = {"modules": {}, "cases": {}, "recorded": False}
        lf = row.get("live_file")
        fid = os.path.basename(lf)[:-6] if isinstance(lf, str) and lf.endswith(".jsonl") else None
        path = self.live_files().get(fid) if fid else None
        if path:
            try:
                st = os.stat(path)
                c = self._stats_cache.get(path)
                if not c or c[0] != (st.st_mtime_ns, st.st_size):
                    def tally(evs, every=False):
                        """every=False: module seconds = its (last) module_end; True: summed over every module_end."""
                        mods, cases, req = {}, {}, {}
                        for e in evs:
                            ev = e.get("ev")
                            if ev == "request":
                                req[e.get("id")] = e
                                m = mods.setdefault(e.get("module"), {"turns": 0})
                                m["turns"] += 1
                                cases.setdefault(e.get("label"), {"turns": 0})["turns"] += 1
                            elif ev == "response" and e.get("id") in req:
                                q = req[e["id"]]
                                for tgt in (mods.setdefault(q.get("module"), {"turns": 0}), cases.setdefault(q.get("label"), {"turns": 0})):
                                    for k, src in (("gen_tokens", "gen_tokens"), ("prompt_tokens", "prompt_tokens"), ("seconds", "wall_s")):
                                        if _num(e.get(src)) is not None and (k != "seconds" or tgt is not mods.get(q.get("module"))):
                                            tgt[k] = round(tgt.get(k, 0) + e[src], 2)
                            elif ev == "module_end" and _num(e.get("seconds")) is not None:
                                m = mods.setdefault(e.get("module"), {"turns": 0})
                                m["seconds"] = round(m.get("seconds", 0) + e["seconds"], 2) if every else e["seconds"]
                        return mods, cases
                    evs = self.live_all(fid) or []
                    last, keep = last_attempts(evs)
                    # a retried module counts its LAST attempt only; the totals over every attempt go under all_* keys
                    mods, cases = tally([e for e in evs if keep(e)])
                    if any(n > 1 for n in last.values()):
                        every = tally(evs, every=True)[0]
                        for m, n in last.items():
                            if n > 1:
                                d, a = mods.setdefault(m, {"turns": 0}), every.get(m, {})
                                d["attempts"] = n
                                for k in ("turns", "gen_tokens", "prompt_tokens", "seconds"):
                                    if k in a:
                                        d["all_" + k] = a[k]
                    c = self._stats_cache[path] = ((st.st_mtime_ns, st.st_size), mods, cases)
                out.update(modules={k: dict(v) for k, v in c[1].items() if isinstance(k, str)}, cases=c[2], recorded=True)
            except OSError:
                pass
        for m, sec, turns, ptok in (("gen", "gen_s", None, None), ("prefill", "prefill_s", None, None), ("tools", "tools_s", None, None),
                                    ("agent", "agent_s", "agent_turns", None), ("hard", "hard_s", "hard_turns", "hard_prompt_tokens_total"), ("cap", "cap_s", None, None), ("sast", "sast_s", None, None),
                                    ("sqli", "sqli_s", None, None), ("xss", "xss_s", None, None), ("reasonloop", "reasonloop_s", None, None), ("scan", "scan_s", "scan_turns", None), ("scanplus", "scanplus_s", "scanplus_turns", None),
                                    ("juiceshop", "juice_s", None, None), *((q, f"{q}_s", None, None) for q in QSET_LABELS)):
            d = out["modules"].setdefault(m, {}) if any(_num(row.get(k)) is not None for k in (sec, turns, ptok) if k) else out["modules"].get(m)
            if d is None:
                continue
            for k, src in (("seconds", sec), ("turns", turns), ("prompt_tokens", ptok)):
                if src and k not in d and _num(row.get(src)) is not None:
                    d[k] = row[src]
        return out

    def filtered(self, q):
        """Rows (with scores and reasoning attached) that pass the page filters of a query string: models=a,b (entry or shown names)  ctx=N
        from=YYYY-MM-DD  to=YYYY-MM-DD  tests=m1,m2 (the run must have finished each)  ids=run ids."""
        rows, index = self.snapshot()
        self.with_scores(rows)
        one = lambda k: (q.get(k, [""])[0] or "").strip()
        models, tests, ids = [x for x in one("models").split(",") if x], [x for x in one("tests").split(",") if x], {x for x in one("ids").split(",") if x}
        ctx, d0, d1 = one("ctx"), one("from"), one("to")
        keep = [r for r in rows if (not models or r.get("model") in models or r["shown_model"] in models) and (not ctx or str(r.get("ctx")) == ctx) and (not d0 or str(r.get("ts", ""))[:10] >= d0)
                and (not d1 or str(r.get("ts", ""))[:10] <= d1) and all(t in (r.get("modules") or []) for t in tests) and (not ids or r["id"] in ids)]
        return keep, index

    def _cases_of(self, r, module, index):
        import scores
        sets = live = None
        try:
            if module in ("sast", "sqli", "xss") and index.get(r["id"], {}).get("code-cases"):
                with open(index[r["id"]]["code-cases"], "r", encoding="utf-8") as f:
                    data = json.load(f)
                sets = annotate_cases(data.get("sets") if isinstance(data, dict) else {})
            if module == "tools" and isinstance(r.get("live_file"), str) and LIVE_ID_RE.match(os.path.basename(r["live_file"])[:-6]):
                evs = self.live_all(os.path.basename(r["live_file"])[:-6]) or []
                keep = last_attempts(evs)[1]
                live = [e for e in evs if e.get("ev") == "score" and keep(e)]      # the last attempt of a retried module only
        except (OSError, ValueError):
            pass
        return scores.cases(r, module, code_sets=sets, live_events=live)

    def config_cases(self, rows, index, module):
        """Per-case pass rates of one module over the given runs of a configuration, with per-case statistics where the
        recordings have them: {"cases": [{id, label, pass, partial, fail, n, stats}], "runs", "with_data", "note"}."""
        import scores
        order, acc, with_data, notes = [], {}, 0, []
        for r in rows:
            c = self._cases_of(r, module, index)
            if not c["cases"]:
                if c["note"]:
                    notes.append(c["note"])
                continue
            with_data += 1
            st = self.run_stats(r)["cases"]
            for i, x in enumerate(c["cases"], 1):
                if module == "tools" and re.fullmatch(r"t\d+", x["id"]):
                    i = int(x["id"][1:])        # the case's own number: a case missing from a recording must not shift the rest
                a = acc.get(x["id"])
                if a is None:
                    a = acc[x["id"]] = {"id": x["id"], "label": x["label"], "pass": 0, "partial": 0, "fail": 0, "n": 0, "_st": {k: [] for k in scores.STAT_KEYS}}
                    order.append(x["id"])
                a[x["outcome"] if x["outcome"] in ("pass", "partial", "fail") else "fail"] += 1
                a["n"] += 1
                lab = f"{module} {x['id']}" if module in ("sast", "sqli", "xss") else f"tools {i}" if module == "tools" else None
                for k in scores.STAT_KEYS:
                    a["_st"][k].append((st.get(lab) or {}).get(k) if lab else None)
        out = []
        for cid in order:
            a = acc[cid]
            a["stats"] = {k: scores.agg(v) for k, v in a.pop("_st").items()}
            a["rate"] = round(100.0 * a["pass"] / a["n"], 1) if a["n"] else None
            out.append(a)
        return {"module": module, "cases": out, "runs": len(rows), "with_data": with_data, "note": "; ".join(sorted(set(notes)))[:400]}

    def registry(self, rows):
        keys = set(KNOWN)
        for r in rows:
            for k, v in r.items():
                if _non_metric(k) or k in KNOWN:
                    continue
                if _num(v) is not None:
                    keys.add(k)
        reg = [metric_entry(k) for k in keys]
        present = {k for r in rows for k in r}
        reg = [m for m in reg if m["key"] in present]
        reg.sort(key=lambda m: (MODULE_ORDER.index(m["module"]) if m["module"] in MODULE_ORDER
                                else (50 if m["module"] == "system" else 60 if m["module"] == "run" else 70),
                                m["module"], list(KNOWN).index(m["key"]) if m["key"] in KNOWN else 9999, m["key"]))
        return reg

    # ---- live recorder files: results/live/<id>.jsonl (written by bench_fit's Recorder)
    def _jsonl_dir(self, sub):
        """{id: path} of the .jsonl files in results/<sub>.  The listing is kept while the folder's mtime is unchanged
        (a scan costs ~4 ms and was repeated per row); a folder changed within the last 100 ms is rescanned every time."""
        d = os.path.join(self.folder, sub)
        try:
            mt = os.stat(d).st_mtime_ns
        except OSError:
            return {}
        c = self._dirs.get(d)
        if c and c[0] == mt and c[1] - mt / 1e9 > 0.1:
            return c[2]
        now, out = time.time(), {}
        try:
            with os.scandir(d) as it:
                for e in it:
                    if e.name.endswith(".jsonl") and e.is_file(follow_symlinks=False) and LIVE_ID_RE.match(e.name[:-6]):
                        out[e.name[:-6]] = e.path
        except OSError:
            pass
        self._dirs[d] = (mt, now, out)
        return out

    def live_files(self):
        return {k: v for k, v in self._jsonl_dir("live").items() if not k.endswith(CMD_SUFFIX[:-6])}    # <id>.cmd.jsonl is a command file

    # -- tune event files (results/tune/<stamp>_<model>_<ctx>.jsonl, written by tune.py); same id rules as live files
    def tune_files(self):
        return dict(self._jsonl_dir("tune"))

    def tune_events(self, fid):
        path = self.tune_files().get(fid)
        if path is None:
            return None
        events = []
        with open(path, "rb") as f:
            for line in f:
                if not line.endswith(b"\n") or len(events) >= LIVE_MAX_EVENTS:      # a partial last line: the writer is mid-write
                    break
                try:
                    e = json.loads(line)
                except ValueError:
                    e = None
                events.append(e if isinstance(e, dict) else {"ev": "bad_line", "t": 0})
        return {"id": fid, "events": events}

    def tune_list(self):
        """Newest first: id, model, ctx, status (running / stale / ok / aborted / cancelled / error) and progress."""
        rows = []
        for fid in self.tune_files():
            try:
                evs = self.tune_events(fid)["events"]
            except OSError:
                continue
            start = evs[0] if evs and evs[0].get("ev") == "tune_start" else {}
            end = evs[-1] if evs and evs[-1].get("ev") == "tune_end" else None
            last_t = max([e.get("t") or 0 for e in evs if isinstance(e.get("t"), (int, float))] + [0])
            status = str(end.get("status")) if end else ("running" if time.time() - last_t < TUNE_STALE_S else "stale")
            rows.append({"id": fid, "model": start.get("model"), "ctx": start.get("ctx"), "t": start.get("t") or last_t, "last_t": last_t,
                         "status": status, "active": end is None and status == "running", "call_id": start.get("call_id"),
                         "trials_done": sum(1 for e in evs if e.get("ev") == "trial_end"), "trials_max": start.get("trials_max"),
                         "changed": end.get("changed") if end else None})
        rows.sort(key=lambda r: (r["t"] or 0, r["id"]), reverse=True)
        return rows

    # -- request inspector: prompts the old recorder never wrote, and outcome marks before a module has finished
    def live_all(self, fid):
        """Every complete event of a live file (live_events pages at LIVE_MAX_EVENTS), or None."""
        out, start = [], 0
        while True:
            d = self.live_events(fid, start)
            if d is None:
                return None
            out += d["events"]
            start = d["next"]
            if len(d["events"]) < LIVE_MAX_EVENTS or len(out) > 200000:
                return out

    def live_fill(self, fid):
        """{"prompts": {request id: {"messages", "note"}}, "missing": {request id: reason}, "scores": {label: {...}}}.
        Until 2026-11-30 the recorder wrote only the first case's prompt of the one-shot modules (see RECORDER_FIX).
        A missing prompt is rebuilt from today's test definition only when that is shown to be what the run sent: the
        run's module fingerprint equals today's, and the first case, which WAS recorded, is reproduced exactly.
        Never another case's prompt.  scores: for sast/sqli/xss requests that have a response but no score event yet
        (the run scores a set when its module ends), the outcome computed here with the test's own scoring code.  A retried
        module's last attempt stays in "scores"; its earlier attempts go to "scores_by_attempt": {"<attempt>": {label: ...}}
        (present only when there are such entries)."""
        evs = self.live_all(fid)
        if evs is None:
            return None
        out = {"prompts": {}, "missing": {}, "scores": {}, "recorder_fix": RECORDER_FIX}
        reqs = [e for e in evs if e.get("ev") == "request" and isinstance(e.get("id"), int)]
        gaps = [e for e in reqs if not e.get("new_messages") and e.get("n_messages") and e.get("module") in ONESHOT_MODULES]
        resp = {e.get("id"): e for e in evs if e.get("ev") == "response"}
        # a retried module repeats its labels: everything is keyed on (module, attempt, label), never on the label alone
        key = lambda e: (e.get("module") if isinstance(e.get("module"), str) else str(e.get("label")).partition(" ")[0], attempt_of(e), e.get("label"))
        scored = {key(e) for e in evs if e.get("ev") == "score"}
        pending = [e for e in reqs if e.get("module") in ("sast", "sqli", "xss") and e.get("id") in resp and key(e) not in scored]
        if not gaps and not pending:
            return out
        last = last_attempts(evs)[0]
        rows, _index = self.snapshot()
        row = next((r for r in rows if isinstance(r.get("live_file"), str) and os.path.basename(r["live_file"])[:-6] == fid), None)
        defs = test_defs()
        not_rec = f"prompt not recorded for this run (recorder bug fixed on {RECORDER_FIX})"
        first = {}      # (module, attempt) -> that attempt's first request with its prompt: the template of its later cases
        for e in reqs:
            if e.get("new_messages") and (e.get("module"), attempt_of(e)) not in first:
                first[(e.get("module"), attempt_of(e))] = e
        def rebuilt(module, label):
            if defs is None:
                return None
            kind, _, rest = str(label).partition(" ")
            if kind != module:
                return None
            if module in ("sast", "sqli", "xss"):
                return (defs["code"].get(module) or {}).get(rest)
            lst = defs.get(module) if module in ("tools", "gen") else None
            return lst[int(rest) - 1] if lst and rest.isdigit() and 1 <= int(rest) <= len(lst) else None
        fps = row_defs(defs, row)[0] if defs is not None else {}
        usable = {}     # (module, attempt) -> reason it cannot be rebuilt ("" = it can)
        for module, att in {(e["module"], attempt_of(e)) for e in gaps}:
            f1 = first.get((module, att))
            run_fp = (row.get("module_fps") or {}).get(module) if row else None
            ma = (module, att)
            if module == "prefill":
                usable[ma] = not_rec + "; a prefill prompt is a generated log sized with the server's tokenizer and cannot be rebuilt"
            elif defs is None:
                usable[ma] = not_rec + "; the test definitions could not be loaded to rebuild it"
            elif run_fp is not None and run_fp != fps.get(module):
                usable[ma] = not_rec + "; the test has changed since this run (module fingerprint differs), so it is not rebuilt"
            elif f1 is None:
                usable[ma] = not_rec + "; the first case of this module is not in the recording either, so a rebuild cannot be checked"
            else:
                users = [m for m in f1["new_messages"] if isinstance(m, dict) and m.get("role") == "user"]
                want = rebuilt(module, f1.get("label"))
                got = users[-1].get("content") if users else None
                same = isinstance(want, str) and isinstance(got, str) and (got == want or (users[-1].get("content_len") == len(want) and want.startswith(got)))
                usable[ma] = "" if same else not_rec + "; today's test definition does not reproduce this run's first recorded case, so it is not rebuilt"
        for e in gaps:
            module = e["module"]
            why = usable.get((module, attempt_of(e)), not_rec)
            p = rebuilt(module, e.get("label")) if not why else None
            f1 = first.get((module, attempt_of(e)))
            if why or p is None or len(f1["new_messages"]) != e.get("n_messages"):
                out["missing"][str(e["id"])] = why or not_rec
                continue
            msgs = [dict(m) for m in f1["new_messages"]]
            k = max(i for i, m in enumerate(msgs) if m.get("role") == "user")
            msgs[k] = {"role": "user", "content": p}
            row_fp = (row.get("module_fps") or {}).get(module) if row else None
            out["prompts"][str(e["id"])] = {"messages": msgs, "note": "reconstructed from the test definition (" + (
                "same test version as this run; " if row_fp is not None else "the run's result row is not written yet, so the test version could not be compared; ") +
                "this run's first recorded case is reproduced exactly)"}
        if pending and defs is not None:
            try:
                import importlib, recorder, sast_cases
                sig = tuple(os.path.getmtime(os.path.join(HERE, n)) for n in DEFS_FILES if os.path.isfile(os.path.join(HERE, n)))
                if _code_sig[0] not in (None, sig):
                    for mod in ([sys.modules[n] for n in ("sast_data_general", "sast_data_sqli", "sast_data_xss") if n in sys.modules] + [sast_cases]):
                        importlib.reload(mod)
                _code_sig[0] = sig
                for e in pending:
                    module = e["module"]
                    run_fp = (row.get("module_fps") or {}).get(module) if row else None
                    if run_fp is not None and run_fp != fps.get(module):
                        continue
                    cid = str(e.get("label")).partition(" ")[2]
                    c = next((x for x in sast_cases.load(module) if x["id"] == cid), None)
                    if c is None:
                        continue
                    finds, okp = sast_cases.parse_findings(resp[e["id"]].get("content") or "")
                    det = {"findings": finds, "parsed": okp, "score": sast_cases.score_case(c, finds)}
                    sc = {"checks": recorder.case_checks(c, det), "provisional": True,
                          "detail": {"file": c["file"], "variant": c["variant"], "findings": finds, "score": det["score"]}}
                    att = attempt_of(e)
                    if att == last.get(module, 1):
                        out["scores"][e["label"]] = sc         # label-keyed, as always: the module's last (or only) attempt
                    else:       # an earlier attempt of a retried module: {"<attempt>": {label: ...}}, never mixed with the last
                        out.setdefault("scores_by_attempt", {}).setdefault(str(att), {})[e["label"]] = sc
            except Exception:
                pass
        return out

    def live_extra(self, fid):
        """activity (from the matching server log) + gpu sample, for an active live file only; else {}."""
        row = next((r for r in self.live_list() if r["id"] == fid), None)
        if not row or not row["active"]:
            return {}
        act = dict.fromkeys(ACT_KEYS)
        try:
            lp = os.path.join(self.folder, re.sub(r"_r\d+$", "", fid) + ".log")
            size = os.path.getsize(lp)
            with open(lp, "rb") as f:
                f.seek(max(0, size - ACT_TAIL))
                act = parse_activity(f.read().decode("utf-8", "replace"), mtime=os.path.getmtime(lp))
        except OSError:
            pass
        return {"activity": act, "gpu": gpu_sample()}

    def live_list(self):
        rows = []
        for fid, path in self.live_files().items():
            try:
                size = os.path.getsize(path)
                with open(path, "rb") as f:
                    first = f.readline()
                    back, last = 65536, {}
                    while True:     # a last line longer than the tail parses to nothing: read again from twice as far back, up to 8 MB
                        f.seek(max(0, size - back))
                        for line in reversed(f.read().splitlines()):
                            try:
                                last = json.loads(line); break
                            except ValueError:
                                continue
                        if last or back >= size or back >= 8 * 1024 * 1024:
                            break
                        back *= 2
                start = json.loads(first) if first.strip() else {}
            except (OSError, ValueError):
                continue
            start, last = (x if isinstance(x, dict) else {} for x in (start, last))     # a line can be JSON but not an object
            lt = last.get("t") or start.get("t") or 0
            ended = last.get("ev") == "run_end"
            age = time.time() - lt
            waiting = (not ended) and (last.get("ev") in LIVE_WAIT_EVS or (last.get("ev") == "response" and bool(last.get("tool_calls"))))
            active = (not ended) and (age < LIVE_ACTIVE_S or (waiting and age < LIVE_WAIT_S))
            if active and waiting and age >= LIVE_ACTIVE_S:     # the extended wait only: a run whose process died is not live (#79)
                pid, pc = start.get("pid"), start.get("pid_created")
                if isinstance(pid, int) and not isinstance(pid, bool) and pc is not None:
                    try:
                        import runqueue
                        active = bool(runqueue.pid_alive(pid, pc))
                    except Exception:
                        pass        # the check cannot be made: keep the wait rule
            st = start.get("settings") if isinstance(start.get("settings"), dict) else {}
            light = {k: start[k] for k in LIVE_LIST_START_KEYS if k in start}
            light.update({k: st[k] for k in ("suite", "suite_v") if k in st})
            rows.append({"id": fid, "run_start": light, "last_t": lt, "ended": ended, "end_status": last.get("status") if ended else None,
                         "active": active, "waiting": waiting and active, "size": size, "held": os.path.isfile(path[:-6] + ".hold"),
                         "ending": self.ending(fid), "force_ending": self.force_ending(fid)})
            try:
                pg = self._live_progress(path, size)
            except OSError:
                pg = None
            if pg:      # only recordings with retry / goto / add events: older answers are unchanged
                if pg["plan"]:
                    rows[-1]["plan"] = dict(pg["plan"])
                if pg["edits"]:
                    rows[-1]["edits"] = pg["edits"]
                if pg["cur"] and pg["cur"][1] > 1 and not ended:
                    rows[-1]["current_attempt"] = pg["cur"][1]
        with self._progress_lock:
            for p in set(self._progress) - set(self.live_files().values()):
                del self._progress[p]
        rows.sort(key=lambda r: r["last_t"], reverse=True)
        return rows

    PROGRESS_MARKS = (b'"plan"', b'"test_retry"', b'"test_goto"', b'"test_added"', b'"test_dropped"', b'"test_moved"', b'"end_after"',
                      b'"module_start"', b'"module_end"', b'"run_end"')

    def _live_progress(self, path, size):
        """{"plan": {modules, done} of the latest plan event or None, "edits": accepted retry / goto / add / drop / reorder /
        end_after acknowledgements (not an end_after's own test_dropped {why}),
        "cur": (module, attempt) in progress or None} of a live file.  Read incrementally (a recording only grows): each
        call scans just the complete lines appended since the last one, and parses only lines that name one of those events."""
        with self._progress_lock:
            c = self._progress.get(path)
            if c is None or size < c["off"]:
                c = self._progress[path] = {"off": 0, "plan": None, "edits": 0, "cur": None}
            if size <= c["off"]:
                return c
            with open(path, "rb") as f:
                f.seek(c["off"])
                buf = f.read(size - c["off"])
            end = buf.rfind(b"\n") + 1          # a partial last line waits for the next call
            buf = buf[:end]
            starts = set()
            for mk in self.PROGRESS_MARKS:
                i = buf.find(mk)
                while i >= 0:
                    starts.add(buf.rfind(b"\n", 0, i) + 1)
                    i = buf.find(mk, i + len(mk))
            for s in sorted(starts):
                try:
                    e = json.loads(buf[s:buf.find(b"\n", s)])
                except ValueError:
                    continue
                ev = e.get("ev") if isinstance(e, dict) else None
                if ev == "plan" and isinstance(e.get("modules"), list):
                    c["plan"] = {"modules": [m for m in e["modules"] if isinstance(m, str)],
                                 "done": e["done"] if isinstance(e.get("done"), int) and not isinstance(e.get("done"), bool) else 0}
                elif ev in ("test_retry", "test_goto", "test_added", "test_moved", "end_after") or (ev == "test_dropped" and "why" not in e):
                    c["edits"] += 1
                elif ev == "module_start" and isinstance(e.get("module"), str):
                    c["cur"] = (e["module"], attempt_of(e))
                elif ev == "run_end" or (ev == "module_end" and c["cur"] and e.get("module") == c["cur"][0]):
                    c["cur"] = None
            c["off"] += end
            return c

    def live_events(self, fid, start):
        path = self.live_files().get(fid)
        if path is None:
            return None
        events, n = [], 0
        with open(path, "rb") as f:
            for line in f:
                if not line.endswith(b"\n"):       # partial last line: the writer is mid-write
                    break
                n += 1
                if n <= start:
                    continue
                try:
                    events.append(json.loads(line))
                except ValueError:
                    events.append({"ev": "bad_line", "t": 0})
                if len(events) >= LIVE_MAX_EVENTS:
                    break
        return {"events": events, "next": start + len(events)}

    def kb(self, fid):
        """kbview.timeline of a recording (docs/contracts/kb-view.md), or None when there is none.  Kept while the file (size,
        mtime) and the run's result row are unchanged; a live run is computed again at most once every KB_LIVE_S."""
        path = self.live_files().get(fid)
        if path is None:
            return None
        import kbview
        row = self._kb_row(fid)
        with self._kb_lock:
            one = self._kb_locks.setdefault(path, threading.Lock())
        with one:                   # one reader of a run computes, the others wait for its answer; other runs go on
            st = os.stat(path)
            sig = self._kb_sig(st, row)
            with self._kb_lock:
                c = self._kb.get(path)
            if c is None or (c[0] != sig and (c[2]["run"]["status"] != "live" or time.monotonic() - c[1] >= KB_LIVE_S)):
                now, d = time.monotonic(), kbview.timeline(path, row)
                d = self._kb_clean(d)
                c = (sig, now, d)
            with self._kb_lock:
                self._kb.pop(path, None)
                self._kb[path] = c  # the newest last: the oldest goes first
                while len(self._kb) > KB_KEEP:
                    del self._kb[next(iter(self._kb))]
            return c[2]

    def _kb_row(self, fid):
        rows, _index = self.snapshot()
        return next((r for r in rows if isinstance(r.get("live_file"), str) and os.path.basename(r["live_file"])[:-6] == fid), None)

    @staticmethod
    def _kb_sig(st, row):
        return (st.st_size, st.st_mtime_ns, hashlib.sha1(json.dumps(row, sort_keys=True, default=str).encode()).hexdigest() if row else "")

    @staticmethod
    def _kb_clean(d):
        """Model output can hold NaN or half a surrogate pair, which the browser or the UTF-8 encoder refuses."""
        return json.loads(json.dumps(d, ensure_ascii=False).encode("utf-8", "replace").decode("utf-8"), parse_constant=str)

    def kb_item(self, fid, test, item):
        """kbdetail.detail of one item (docs/contracts/kb-view.md, "Item detail"), or None.  The item must be one of the ids in
        this run's own kb() reply.  The last KB_ITEM_KEEP answers are kept."""
        d = self.kb(fid)
        if d is None or not any(i["id"] == item for t in d["tests"] if t["id"] == test for i in t["items"]):
            return None
        import kbdetail
        path, row = self.live_files()[fid], self._kb_row(fid)
        key = (path, self._kb_sig(os.stat(path), row), test, item)
        with self._kb_lock:
            c = self._kb_items.get(key)
        if c is None:
            c = kbdetail.detail(path, row, test, item)
            if c is None:
                return None
            c = self._kb_clean(c)
        with self._kb_lock:
            self._kb_items.pop(key, None)
            self._kb_items[key] = c
            while len(self._kb_items) > KB_ITEM_KEEP:
                del self._kb_items[next(iter(self._kb_items))]
        return c

    # ---- prompt stream logs (docs/contracts/prompt-stream.md): taps/<id>.jsonl and the gateway folder's <date>.jsonl; read only
    def _tap_dir(self, d, gateway):
        """({id: path}, problem or None) of one log folder, kept for TAP_DIR_TTL.  A file is listed only if its real path is in the folder."""
        c = self._tap_dirs.get(d)
        if c and time.monotonic() - c[0] < TAP_DIR_TTL:
            return c[1], c[2]
        out, problem = {}, None
        try:
            root = os.path.normcase(os.path.realpath(d))
            with os.scandir(d) as it:
                for e in it:
                    if gateway:
                        m = TAP_GW_FILE_RE.match(e.name)
                        tid = "gw-" + m[1] if m else None
                    else:
                        tid = e.name[:-6] if e.name.endswith(".jsonl") and LIVE_ID_RE.match(e.name[:-6]) and not WIN_RESERVED_RE.match(e.name[:-6]) else None
                    if tid and e.is_file(follow_symlinks=False) and os.path.dirname(os.path.normcase(os.path.realpath(e.path))) == root:
                        out[tid] = e.path
        except NotADirectoryError:
            out = {}
        except (OSError, ValueError) as e:
            out = {}
            # a local folder that is not there is just not shown; a network path that fails (WSL not running) is a problem
            if gateway and (d.startswith("\\\\") or not isinstance(e, FileNotFoundError)):
                problem = f"the gateway log folder could not be listed ({getattr(e, 'strerror', None) or type(e).__name__})"
        self._tap_dirs[d] = (time.monotonic(), out, problem)
        return out, problem

    @staticmethod
    def _tap_gateway():
        """settings.json's prompt_stream_dir, or "" (absent, empty, not a string or not absolute)."""
        try:
            with open(TAP_SETTINGS, "rb") as f:
                v = json.loads(f.read(SETTINGS_MAX_BYTES).decode("utf-8")).get("prompt_stream_dir")
        except (OSError, ValueError, AttributeError, RecursionError):
            return ""
        return v if isinstance(v, str) and os.path.isabs(v) else ""

    def _tap_path(self, tid):
        """The log with this id, from its folder's listing, or None: no path is ever built from the id."""
        if TAP_GW_ID_RE.fullmatch(tid):
            d = self._tap_gateway()
            return self._tap_dir(d, True)[0].get(tid) if d else None
        return self._tap_dir(TAPS_DIR, False)[0].get(tid)

    def _tap_index(self, path):
        """Where each complete line of a log starts, its calls (by span_id), agents and definitions; reads only what was added.
        "at": byte offsets of line starts and of the end; "calls": {span_id: still running}; "start": the line each call first
        appears on; "agents": the conversation ids; "def": {hash: (line, kind, attribute)}; "old": retired format."""
        with self._taps_lock:
            c, st = self._taps.get(path), os.stat(path)
            sig = (st.st_ino, st.st_size, st.st_mtime_ns)
            if c is None or c["sig"] != sig:        # an unchanged log is not opened again
                c = self._tap_read(path)
                c["sig"] = sig
            return c

    def _tap_read(self, path):
        """_tap_index for a new or changed log; the caller holds the lock."""
        with open(path, "rb") as f:
            c = self._taps.get(path)
            st, first = os.fstat(f.fileno()), f.readline()
            born = getattr(st, "st_birthtime", st.st_ctime if os.name == "nt" else 0)     # elsewhere st_ctime moves on every write
            fid = (st.st_ino, born, first if first.endswith(b"\n") else None)
            if c is None or st.st_size < c["at"][-1] or (len(c["at"]) > 1 and c["id"] != fid):
                c = self._taps[path] = {"at": [0], "calls": {}, "start": [], "agents": set(), "def": {}, "old": None, "name": None, "id": fid, "sig": None}
            c["id"] = fid
            if c["old"]:
                return c
            f.seek(c["at"][-1])
            for line in f:
                if not line.endswith(b"\n"):        # the writer is mid-write
                    break
                n = len(c["at"]) - 1
                c["at"].append(c["at"][-1] + len(line))
                e = self._tap_event(line)
                if e is None:
                    continue
                if c["old"] is None:
                    c["old"] = "ev" in e and "span_id" not in e
                if c["old"]:        # nothing else of it is shown
                    break
                sid = e.get("span_id")
                if not isinstance(sid, str):
                    continue
                a = e["attributes"] if isinstance(e.get("attributes"), dict) else {}
                if sid not in c["calls"]:
                    c["start"].append(n)
                c["calls"][sid] = e.get("status") == "started"
                if c["name"] is None and isinstance(a.get("lab.tap.name"), str):
                    c["name"] = a["lab.tap.name"]
                for kind, key in (("system", "gen_ai.system_instructions"), ("tools", "gen_ai.tool.definitions")):
                    h = a.get(f"lab.{kind}.hash")
                    if isinstance(h, str) and key in a:
                        c["def"].setdefault(h, (n, kind, key))
                if isinstance(a.get("gen_ai.conversation.id"), str):
                    c["agents"].add(a["gen_ai.conversation.id"])
            return c

    @staticmethod
    def _tap_event(line):
        """The line's JSON object, or None."""
        try:        # as in kb(): NaN and half a surrogate pair would break the reply
            e = json.loads(json.dumps(json.loads(line), ensure_ascii=False).encode("utf-8", "replace").decode("utf-8"), parse_constant=str)
        except (ValueError, RecursionError):
            return None
        return e if isinstance(e, dict) else None

    def tap_list(self):
        """{files: one entry per log of both folders, newest first; problem: when the gateway folder cannot be listed}."""
        d = self._tap_gateway()
        gw, problem = self._tap_dir(d, True) if d else ({}, None)
        taps = self._tap_dir(TAPS_DIR, False)[0]
        files = {**{t: p for t, p in taps.items() if not TAP_GW_ID_RE.fullmatch(t)}, **gw}
        with self._taps_lock:
            for path in set(self._taps) - set(files.values()):     # deleted by retention
                del self._taps[path]
        out = []
        for tid in sorted(files, key=lambda t: t[3:].replace("-", "") if t in gw else t, reverse=True)[:TAP_LIST]:     # by date
            try:
                c = self._tap_index(files[tid])
                st = os.stat(files[tid])
            except OSError:
                continue
            out.append({"id": tid, "source": "gateway" if tid in gw else "prompttap", "name": tid[3:] if tid in gw else c["name"] or tid,
                        "size": st.st_size, "mtime": st.st_mtime, "calls": len(c["calls"]), "agents": len(c["agents"]),
                        "running": sum(c["calls"].values()), "old": bool(c["old"])})
        return {"files": out, **({"problem": problem} if problem else {})}

    def tap_events(self, tid, after, tail=None):
        """The records after line `after` and the line to ask from next, or None when there is no such log.  Start and end
        lines are both sent.  With `tail` it starts at the first line of the tail-th last call and counts the calls skipped."""
        path = self._tap_path(tid)
        if path is None:
            return None
        c = self._tap_index(path)
        if c["old"]:
            return {"old": True}
        at, extra = c["at"], {}
        if tail is not None:
            start = c["start"][:]
            skipped = max(0, len(start) - max(1, min(tail, TAP_MAX_EVENTS)))
            after = start[skipped] if skipped else 0
            extra = {"skipped": skipped}
        n = after = min(after, len(at) - 1)
        while n < len(at) - 1 and n - after < TAP_MAX_EVENTS and (n == after or at[n + 1] - at[after] <= TAP_MAX_BYTES):
            n += 1
        records, bad = [], 0
        with open(path, "rb") as f:
            f.seek(at[after])
            for _ in range(n - after):
                e = self._tap_event(f.readline())
                if e is not None and isinstance(e.get("span_id"), str):
                    records.append(e)
                else:
                    bad += 1
        return {"records": records, "next": n, "more": n < len(at) - 1, "bad": bad, **extra}

    def tap_blob(self, tid, h):
        """{hash, kind, value}: the system instructions or tool definitions with hash `h` in this log, or None."""
        path = self._tap_path(tid)
        if path is None:
            return None
        c = self._tap_index(path)
        if h not in c["def"]:
            return None
        n, kind, key = c["def"][h]
        with open(path, "rb") as f:
            f.seek(c["at"][n])
            e = self._tap_event(f.readline())
        a = e.get("attributes") if e else None
        return {"hash": h, "kind": kind, "value": a[key]} if isinstance(a, dict) and a.get(f"lab.{kind}.hash") == h and key in a else None

    def held(self, fid):
        return os.path.isfile(os.path.join(self.folder, "live", fid + ".hold"))

    @staticmethod
    def _retry(fn, *a, tries=8, wait=0.14):
        """os.replace / os.remove on a signal file the benchmark is reading: Windows refuses with PermissionError while the
        other side has it open, so try up to `tries` times over about a second; the last error is raised."""
        for i in range(tries):
            try:
                return fn(*a)
            except PermissionError:
                if i == tries - 1:
                    raise
                time.sleep(wait)

    def hold_set(self, fid, on):
        """Hold (on) or release a running benchmark: write or remove results/live/<id>.hold, which the harness waits on
        before its next model request.  Returns (http code, body); an OSError is left to the caller."""
        if not isinstance(fid, str) or not LIVE_ID_RE.fullmatch(fid) or WIN_RESERVED_RE.match(fid):
            return 400, {"error": "recording must be a live recording id"}
        if fid not in self.live_files():
            return 404, {"error": "no such recording"}
        hp = os.path.join(self.folder, "live", fid + ".hold")
        if not on:
            try:
                self._retry(os.remove, hp)
            except FileNotFoundError:
                pass
            return 200, {"recording": fid, "held": False}
        if not any(r["id"] == fid and r["active"] for r in self.live_list()):
            return 409, {"error": "this run has ended; nothing to hold"}
        tmp = f"{hp}.{os.getpid()}-{threading.get_ident()}.tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(json.dumps({"t": time.time(), "by": "dashboard"}) + "\n")
            self._retry(os.replace, tmp, hp)
        except OSError:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise
        return 200, {"recording": fid, "held": True}

    def ending(self, fid, ext=".endtest"):
        """The module named in results/live/<id>.endtest (or <id><ext>), or None (no file, or an unreadable one)."""
        try:
            with open(os.path.join(self.folder, "live", fid + ext), encoding="utf-8") as f:
                m = json.loads(f.read()).get("module")
            return m if isinstance(m, str) else None
        except (OSError, ValueError, AttributeError):
            return None

    def force_ending(self, fid):
        """The module named in results/live/<id>.kill, or None."""
        return self.ending(fid, ".kill")

    def end_test(self, fid, module, ext=".endtest"):
        """Ask a running benchmark to end its current test: write results/live/<id>.endtest, which the harness acts on
        and then deletes.  With ext=".kill" (force end) the harness aborts the test at once instead.
        module must name the test running now.  Returns (http code, body); an OSError is left to the caller."""
        if not isinstance(fid, str) or not LIVE_ID_RE.fullmatch(fid) or WIN_RESERVED_RE.match(fid):
            return 400, {"error": "recording must be a live recording id"}
        if fid not in self.live_files():
            return 404, {"error": "no such recording"}
        if not isinstance(module, str) or len(module) > 40:
            return 400, {"error": "module must be a test name of at most 40 characters"}
        if not any(r["id"] == fid and r["active"] for r in self.live_list()):
            return 409, {"error": "this run has ended; nothing to end"}
        cur = None          # the last module_start with no later module_end for the same module
        for e in self.live_all(fid) or []:
            if not isinstance(e, dict):
                continue
            if e.get("ev") == "module_start":
                cur = e.get("module")
            elif e.get("ev") == "module_end" and e.get("module") == cur:
                cur = None
        if not isinstance(cur, str) or module != cur:
            return 409, {"error": f"that test is not running (current test: {cur if isinstance(cur, str) else 'none'})"}
        ep = os.path.join(self.folder, "live", fid + ext)
        tmp = f"{ep}.{os.getpid()}-{threading.get_ident()}.tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(json.dumps({"t": time.time(), "by": "dashboard", "module": module}) + "\n")
            self._retry(os.replace, tmp, ep)
        except OSError:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise
        return 200, {"recording": fid, "module": module, "force_ending" if ext == ".kill" else "ending": True}

    _cmd_lock = threading.Lock()      # one command written at a time: the caps hold and two quick commands keep their order
    _cmd_last = [0]                   # the last command id's time part (ms), so ids stay ordered within one millisecond

    def test_cmd(self, fid, op, module, by="user", before=CMD_NOARG, cancel=CMD_NOARG):
        """Retry / go to / add / drop / reorder / end after a test on the running benchmark: append one line
        {id, t, by, op, module} (+ before for reorder, + cancel: true for a cancelled end_after) to
        results/live/<id>.cmd.jsonl, which the harness reads (docs/contracts/retry-test.md and run-plan-edits.md).
        before / cancel: CMD_NOARG when not sent.  The checks here are early refusals; the harness stays the authority.
        Every refusal writes nothing.  Returns (http code, body); an OSError is left to the caller."""
        import bench_fit, secrets
        if not isinstance(fid, str) or not LIVE_ID_RE.fullmatch(fid) or WIN_RESERVED_RE.match(fid):
            return 400, {"error": "recording must be a live recording id"}
        if fid not in self.live_files():
            return 404, {"error": "no such recording"}
        if op not in CMD_OPS:
            return 400, {"error": f"op must be one of: {', '.join(CMD_OPS)}"}
        if not isinstance(module, str) or module not in bench_fit.MODULES:
            return 400, {"error": f"module must be one of: {', '.join(bench_fit.MODULES)}"}
        if before is not CMD_NOARG and op != "reorder":
            return 400, {"error": "before is only for reorder"}
        if op == "reorder" and before is CMD_NOARG:
            return 400, {"error": "reorder needs before (a module, or null for the end)"}
        if op == "reorder" and before is not None and (not isinstance(before, str) or before not in bench_fit.MODULES):
            return 400, {"error": f"before must be null or one of: {', '.join(bench_fit.MODULES)}"}
        if cancel is not CMD_NOARG and op != "end_after":
            return 400, {"error": "cancel is only for end_after"}
        if cancel is not CMD_NOARG and not isinstance(cancel, bool):
            return 400, {"error": "cancel must be true or false"}
        if by not in ("user", "agent"):
            return 400, {"error": "by must be user or agent"}
        if not any(r["id"] == fid and r["active"] for r in self.live_list()):
            return 409, {"error": "this run has ended; nothing to change"}
        evs = [e for e in (self.live_all(fid) or []) if isinstance(e, dict)]
        rs = next((e for e in evs if e.get("ev") == "run_start"), None)
        if rs is None:
            return 409, {"error": "this recording has no run_start; only a benchmark run takes commands"}
        if "fork" in rs:
            return 409, {"error": "a fork replay cannot be changed"}
        # the test in progress: the last module_start with no later module_end for its module
        running = None
        for e in evs:
            if e.get("ev") == "module_start" and isinstance(e.get("module"), str):
                running = e["module"]
            elif e.get("ev") == "module_end" and e.get("module") == running:
                running = None
        pi = next((i for i in range(len(evs) - 1, -1, -1) if evs[i].get("ev") == "plan" and isinstance(evs[i].get("modules"), list)), None)
        plan = evs[pi] if pi is not None else None
        if plan is not None:      # done = entries ended: modules[done] is in progress while a test runs
            mods = [m for m in plan["modules"] if isinstance(m, str)]
            done = plan.get("done") if type(plan.get("done")) is int and plan["done"] >= 0 else 0
            # a plan event is written only when a command is accepted: each test ended since then moves done on by one
            done = min(len(mods), done + sum(1 for e in evs[pi + 1:] if e.get("ev") == "module_end"))
            pending = mods[done + (1 if running is not None else 0):]
        else:
            tests, plans = rs.get("tests"), rs.get("plans")
            mods = tests if isinstance(tests, list) else (list(plans) if isinstance(plans, dict) else [])
            mods = [m for m in mods if isinstance(m, str)]
            finished = {e.get("module") for e in evs if e.get("ev") == "module_end"}
            pending = [m for m in mods if m not in finished and m != running]
        started = {e.get("module") for e in evs if e.get("ev") == "module_start"}
        mark = next((e.get("on") is True for e in reversed(evs) if e.get("ev") == "end_after"), False)
        if mark and (op in ("add", "goto", "drop", "reorder") or (op == "retry" and module != running)):
            return 409, {"error": "run ending after this test"}
        if op == "retry" and module not in started and module not in mods:
            return 409, {"error": f"{module} has not started in this run and is not in its plan"}
        if op == "add" and module in pending:
            return 409, {"error": f"{module} is already pending in this run"}
        if op in ("drop", "reorder"):
            if module == running:
                return 409, {"error": f"{module} is in progress"}
            if module not in pending:
                return 409, {"error": f"{module} is not pending in this run"}
            if op == "reorder" and before is not None and (before not in pending or before == module or before == running):
                return 409, {"error": f"before: {before} is not pending in this run" + (" (it is in progress)" if before == running else "")}
        if op == "end_after":
            if module != running:
                return 409, {"error": f"{module} is not in progress"}
            if cancel is True and not mark:
                return 409, {"error": "the run is not ending after this test"}
            if cancel is not True and mark:
                return 409, {"error": "the run is already ending after this test"}
        path = os.path.join(self.folder, "live", fid + CMD_SUFFIX)
        with self._cmd_lock:
            try:
                with open(path, "rb") as f:
                    raw = f.read(CMD_MAX_BYTES + 1)
            except FileNotFoundError:
                raw = b""
            now = time.time()
            ms = max(int(now * 1000), Results._cmd_last[0] + 1)
            Results._cmd_last[0] = ms
            cid = f"{ms:012x}{secrets.token_hex(4)}"
            d = {"id": cid, "t": round(now, 3), "by": by, "op": op, "module": module}
            if op == "reorder":
                d["before"] = before
            if cancel is True:
                d["cancel"] = True
            line = (json.dumps(d) + "\n").encode("utf-8")
            if raw and not raw.endswith(b"\n"):     # an earlier write cut short: end that line so this command is a line of its own
                line = b"\n" + line
            if raw.count(b"\n") >= CMD_MAX_LINES or len(raw) + len(line) > CMD_MAX_BYTES:
                return 409, {"error": f"this run has too many commands (at most {CMD_MAX_LINES} lines or {CMD_MAX_BYTES // 1024} KB)"}
            with open(path, "ab") as f:        # binary: one complete line, no newline translation
                f.write(line)
                f.flush()
                os.fsync(f.fileno())
        return 200, {"id": cid, "t": round(now, 3), "op": op, "module": module, **({"before": before} if before is not CMD_NOARG else {}),
                     **({"cancel": cancel} if cancel is not CMD_NOARG else {})}

    def live_cmds(self, fid):
        """{"cmds": [...]} from results/live/<id>.cmd.jsonl (no file: an empty list), or None for an unknown recording."""
        if not isinstance(fid, str) or not LIVE_ID_RE.fullmatch(fid) or WIN_RESERVED_RE.match(fid) or fid not in self.live_files():
            return None
        return {"cmds": read_cmds(os.path.join(self.folder, "live", fid + CMD_SUFFIX))}

    def read_text(self, path, limit=MAX_TEXT):
        with open(path, "rb") as f:
            b = f.read(limit + 1)
        return b[:limit].decode("utf-8", "replace"), len(b) > limit

    def tail(self, path, n=LOG_TAIL_LINES):
        size = os.path.getsize(path)
        chunk = min(size, 1_500_000)
        with open(path, "rb") as f:
            f.seek(size - chunk)
            data = f.read(chunk)
        lines = data.decode("utf-8", "replace").splitlines()
        return lines[-n:], size

    def detail(self, rid, kind):
        rows, index = self.snapshot()
        files = index.get(rid)
        if files is None or kind not in KINDS or kind not in files:
            return None
        path = files[kind]
        if kind == "hard-board":
            text, trunc = self.read_text(path)
            return {"text": text, "truncated": trunc}
        if kind == "md-table":
            text, trunc = self.read_text(path)
            return {"text": text, "truncated": trunc}
        if kind == "log-tail":
            lines, size = self.tail(path)
            return {"lines": lines, "file_bytes": size, "tail_lines": LOG_TAIL_LINES}
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        if kind == "hard-transcript":
            return {"turns": d.get("turns", []), "final": d.get("final", ""), "error": d.get("error", ""),
                    "result": d.get("result", {}), "guard": d.get("guard")}
        return {"sets": annotate_cases(d.get("sets", {}))}


def annotate_cases(sets):
    """Add expected/outcome to each case.  Expected is derived: variants starting with 'clean' are clean files."""
    out = {}
    for sname, s in (sets or {}).items():
        if not isinstance(s, dict):
            continue
        cases = {}
        for cid, c in (s.get("cases") or {}).items():
            if not isinstance(c, dict):
                continue
            sc = c.get("score") if isinstance(c.get("score"), dict) else {}
            variant = str(c.get("variant", ""))
            clean = variant.lower().startswith("clean") or str(c.get("expected", "")).lower() == "clean"
            nfind = sc.get("n_findings", len(c.get("findings") or []))
            if not c.get("parsed", True):
                outcome = "parse-fail"
            elif clean:
                outcome = "clean-ok" if not nfind else "false-positive"
            elif sc.get("tp"):
                outcome = "TP" if not sc.get("unmatched") else "TP+extra"
            elif sc.get("cwe_only"):
                outcome = "CWE-only"
            elif sc.get("missed"):
                outcome = "missed"
            elif nfind:
                outcome = "wrong-finding"
            else:
                outcome = "missed"
            nc = dict(c)
            nc["expected"] = c.get("expected") or ("clean" if clean else "vulnerable")
            nc["outcome"] = outcome
            cases[cid] = nc
        out[sname] = {"metrics": s.get("metrics", {}), "errors": s.get("errors", {}), "cases": cases}
    return out


# ---------------------------------------------------------------- activity (server log tail) and GPU sample
ACT_TAIL = 65536
RE_TASK = re.compile(r"slot\s+(launch_slot_|print_timing|release)\s*:\s*id\s+\d+\s*\|\s*task\s+(\d+)\s*\|(.*)")
RE_GEN = re.compile(r"n_gen\s*=\s*(\d+),\s*tg\s*=\s*([\d.]+)\s*t/s(?:,\s*tg_3s\s*=\s*([\d.]+)\s*t/s)?")
RE_PPROG = re.compile(r"prompt processing, n_tokens\s*=\s*(\d+),\s*progress\s*=\s*([\d.]+).*?/\s*([\d.]+)\s*tokens per second")
RE_PEVAL = re.compile(r"prompt eval time\s*=\s*([\d.]+) ms\s*/\s*(\d+) tokens.*?([\d.]+) tokens per second")
RE_EVAL = re.compile(r"^\s*eval time\s*=\s*([\d.]+) ms\s*/\s*(\d+) tokens.*?([\d.]+) tokens per second")
ACT_KEYS = ("task", "n_gen", "tg", "tg_3s", "prompt_tokens", "prompt_progress", "prompt_tps", "prompt_ms", "prompt_n",
            "eval_n", "eval_tps", "released", "log_age_s")


def parse_activity(text, now=None, mtime=None):
    """Latest slot activity from the tail of a llama-server log; every field is None when not seen."""
    a = dict.fromkeys(ACT_KEYS)
    for line in text.splitlines():
        m = RE_TASK.search(line)
        if not m:
            continue
        kind, task, rest = m.group(1), int(m.group(2)), m.group(3)
        if kind == "launch_slot_" or task != a["task"]:
            a = dict.fromkeys(ACT_KEYS)
            a["task"] = task
        if kind == "release":
            a["released"] = True
        g = RE_GEN.search(rest)
        if g:
            a["n_gen"], a["tg"] = int(g.group(1)), float(g.group(2))
            a["tg_3s"] = float(g.group(3)) if g.group(3) else None
        g = RE_PPROG.search(rest)
        if g:
            a["prompt_tokens"], a["prompt_progress"], a["prompt_tps"] = int(g.group(1)), float(g.group(2)), float(g.group(3))
        g = RE_PEVAL.search(rest)
        if g:
            a["prompt_ms"], a["prompt_n"], a["prompt_tps"] = float(g.group(1)), int(g.group(2)), float(g.group(3))
        g = RE_EVAL.search(rest)
        if g:
            a["eval_n"], a["eval_tps"] = int(g.group(2)), float(g.group(3))
    if mtime is not None:
        a["log_age_s"] = round(max(0.0, (now or time.time()) - mtime), 1)
    return a


GPU_CMD = "nvidia-smi"
_gpu = [0.0, None]


def gpu_sample(ttl=2.0):
    """One nvidia-smi sample, cached for ttl seconds; None when unavailable.  Never raises."""
    import subprocess
    if time.time() - _gpu[0] < ttl:
        return _gpu[1]
    val = None
    try:
        r = subprocess.run([GPU_CMD, "--query-gpu=utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw",
                            "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=3)
        f = [x.strip() for x in r.stdout.strip().splitlines()[0].split(",")]
        n = [float(x) if re.fullmatch(r"[\d.]+", x) else None for x in f]
        if r.returncode == 0 and len(n) == 5:
            val = dict(zip(("util", "mem_used", "mem_total", "temp", "power"), n))
    except Exception:
        val = None
    _gpu[0], _gpu[1] = time.time(), val
    return val


# ---------------------------------------------------------------- control (launch / stop / history)
ALLOWED_FLAGS = {"--models", "--ctx", "--tests", "--skip", "--quick", "--repeat", "--seed-offset", "--temp", "--rerun",
                 "--hard-guard", "--scanplus-levels", "--scanplus-no-guard", "--no-record",
                 "--top-p", "--top-k", "--min-p", "--repeat-penalty", "--no-profile", "--send-reasoning", "--effort", "--allow-remote",
                 "--force-json", "--hard-no-canary", "--no-continue", "--fork-from", "--fork-rid", "--fork-system-file",
                 "--target", "--juice-turns", "--suite", "--guard", "--no-guard", "--qset-full"}     # never --target-allow-public: public targets stay CLI-only
FORK_FLAGS = ("--fork-from", "--fork-rid", "--fork-system-file")   # together or not at all; with them one --models, one --ctx and,
#   for a hosted endpoint that needs consent, one --allow-remote given for that fork (validate refuses it otherwise)
FORK_MAX_SYSTEM = 20000          # characters of an edited system prompt (the harness refuses a longer file); also a saved prompt's limit
PROMPTS_POST = "/api/control/prompts/"      # + save / rename / duplicate / delete (prompts_store.OPS), gated like /api/control/fork
PROMPTS_BODY_MAX = 256 * 1024
ALERTS_DISMISS = "/api/alerts/dismiss"      # gated like the control routes (docs/contracts/alerts.md)
MODULES_POST = "/api/control/modules/"      # + save / delete (modules_store.OPS), gated like the prompts routes
MODULES_BODY_MAX = 600 * 1024               # two 256 KiB sources plus JSON quoting
MODULES_DISK_READ = "could not read the uploaded modules (a disk error on the machine running the dashboard)"
MODULES_DISK_WRITE = "could not change the uploaded modules (a disk error on the machine running the dashboard)"
PROMPTS_DISK_READ = "could not read the saved prompts (a disk error on the machine running the dashboard)"
PROMPTS_DISK_WRITE = "could not change the saved prompts (a disk error on the machine running the dashboard)"
PROFILE_FIELDS = ("sampling", "system_prefix")      # the only config fields POST /api/control/model-profile may change
# the model-config editor (GET /api/config-editor, POST /api/control/config/<op>): loopback clients only
CFG_LOCAL = "the configuration can only be changed on this machine"
CFG_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,79}")
CFG_KEY_ENV_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
CFG_ENTRY_KEYS = ("path", "mmproj", "ctx", "args", "sampling", "system_prefix", "endpoint", "api_model", "api_key_env", "max_tokens_field", "drop_fields", "server", "lane",
                  "final_reask", "reasoning_budget_pin", "parallel_tool_calls", "effort")
CFG_CRED = "endpoint must not contain a user name or password; put the API key in the variable named by api_key_env"
CFG_NET = "network paths are not accepted"
CFG_USERINFO_RE = re.compile(r"^((?:[A-Za-z][A-Za-z0-9+.\-]*:)?//)?[^/?#]*@")   # a user name / password before the host
CFG_MAX_BYTES = 5 * 1024 * 1024


def _cfg_unc(p):
    """A network (UNC) path: \\\\host\\share or //host/share (either slash)."""
    return isinstance(p, str) and len(p) > 1 and p[0] in "\\/" and p[1] in "\\/"


def _cfg_mask(ep):
    """The endpoint with any user name / password replaced by ***."""
    return CFG_USERINFO_RE.sub(lambda m: (m.group(1) or "") + "***@", ep, count=1)
CFG_OPS = {"save-entry": ("etag", "name", "entry", "rename_from"), "duplicate": ("etag", "name", "new_name"),
           "delete-entry": ("etag", "name", "force"), "restore-backup": ("etag", "backup")}
CFG_BACKUPS_KEEP, CFG_BACKUPS_LIST = 50, 30
# global harness settings: settings.json beside the harness (GET /api/settings, POST /api/control/settings/save).  The harness
# reads it at the start of every run (a missing file or a bad value means the default; it ignores unknown keys); the dashboard
# is the only writer.  This table is the only place a setting is defined: add a row to add one.
SETTINGS_SCHEMA = (
    {"key": "continue", "type": "bool", "default": True, "label": "Continue cut-off replies",
     "help": "When a reply is cut off at the token limit, ask the model to carry on. Applies to all tests.", "group": "Test behaviour"},
    {"key": "continue_max", "type": "int", "default": 6, "min": 0, "max": 12, "label": "Most continuations per reply",
     "help": "How many times one reply may be continued before it is taken as it is.", "group": "Test behaviour"},
    {"key": "empty_retries", "type": "int", "default": 2, "min": 0, "max": 5, "label": "Retries of an empty reply",
     "help": "In the multi-turn tests, a reply with no text and no tool calls is sent again up to this many times before it ends the test's loop. 0 = an empty reply ends the loop at once.",
     "group": "Test behaviour"},
    {"key": "empty_retry_reseed", "type": "bool", "default": False, "label": "New seed on each empty retry",
     "help": "Leniency option, off by default. Each retry of an empty reply is sent with seed+1, +2, ..., so a model sampling above temperature 0 can give a different reply. No effect at temperature 0. A run with it on is a separate variant (changes config_fp).",
     "group": "Test behaviour"},
    {"key": "reasoning_budget_global", "type": "bool", "default": True, "label": "Use one thinking budget for all models",
     "help": "On: every local model runs with the budget below, whatever its own entry says (entries marked as pinned keep theirs). Off: each model entry's own --reasoning-budget applies.",
     "group": "Test behaviour"},
    {"key": "reasoning_budget", "type": "int", "default": 8192, "min": -1, "max": 32768, "label": "Thinking budget (tokens per reply)",
     "help": "How many tokens a model may spend thinking before each reply. -1 = no limit, 0 = thinking off. Thinking cut at the budget can end mid-sentence.",
     "group": "Test behaviour"},
)
SETTINGS_FILE = "settings.json"
SETTINGS_MAX_BYTES = 64 * 1024
SETTINGS_SAVE = "/api/control/settings/save"


def _setting_error(row, v):
    """None when v is a valid value for this schema row, else the reason.  Strict: a bool is not an int, no floats or strings."""
    if row["type"] == "bool":
        return None if isinstance(v, bool) else f"{row['key']} must be true or false"
    if row["type"] == "int":
        return None if type(v) is int and row["min"] <= v <= row["max"] else f"{row['key']} must be a whole number from {row['min']} to {row['max']}"
    return f"{row['key']}: unknown setting type {row['type']!r}"
CALL_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,40}$")
BENCH_PORT = 8090
SCAN_PORT = 18080                # the scan test's target (scan / scanplus / juiceshop also start llama-server on 8090)
PORT_MODULES = {"scan", "scanplus", "juiceshop"}


QUEUE_BUSY = "the run queue is active; add this run to the queue instead"
QUEUE_OPS = {"add": {"args", "note", "time_limit_min", "min_free_ram_gb", "front", "added_by"},
             "edit": {"id", "args", "note", "time_limit_min", "min_free_ram_gb"}, "remove": {"id"}, "move": {"id", "position"},
             "duplicate": {"id", "front", "added_by"}, "clear-finished": set(), "pause": set(), "resume": set(), "cancel": {"by", "id"},
             "settings": None, "reset": set()}         # None: the fields are checked by RunQueue.set_settings


def cancel_by(source, ua=None, addr=None, who=None):
    """Who asked for a cancel, built by the server (the body may only add who: "user" or "agent"):
    [who, ]source[, client][, address].  client: "browser" when the User-Agent has "Mozilla", else its first token;
    the address only when it is not the loopback one.  ua=None (no request, e.g. dashboard shutdown): no client."""
    parts = [who] if who else []
    parts.append(source)
    if ua is not None:
        tok = str(ua).split()
        parts.append("browser" if "Mozilla" in str(ua) else (tok[0][:80] if tok else "no user agent"))
    if addr and addr not in ("127.0.0.1", "::1"):
        parts.append(str(addr)[:64])
    return ", ".join(parts)


class QueueHandle:
    """What the run queue keeps of a child this dashboard started for one of its items."""
    def __init__(self, proc, call_id, argv):
        import runqueue
        self.proc, self.pid, self.call_id, self.argv = proc, proc.pid, call_id, argv
        try:
            self.proc_created = runqueue.process_created(proc.pid)
        except Exception:
            self.proc_created = None

    def poll(self):
        return self.proc.poll()


class Child:
    """One process this dashboard started: a manual call, a tune, or (item set) the run queue's child for that item."""
    def __init__(self, proc, cid, kind):
        self.proc, self.cid, self.kind = proc, cid, kind
        self.item, self.stopping = None, False        # stopping: asked to stop, so an end without a call_end is "cancelled"

    def alive(self):
        return self.proc.poll() is None


class Control:
    settings_path = os.path.join(HERE, SETTINGS_FILE)     # fixed; only the self-test points an instance elsewhere
    prompts_path = os.path.join(HERE, "prompts")          # saved prompts; fixed, only the self-test points an instance elsewhere
    modules_path = os.path.join(HERE, "uploaded_modules") # uploaded test modules; pending until a later process registers them
    _settings_lock = threading.Lock()

    def __init__(self, results_dir, enabled=False, bench_config=None, queue_path=None):
        self._served = {}       # lane entry -> (mono time, (endpoint, key variable), served model or None)
        import secrets
        self.results, self.enabled = os.path.abspath(results_dir), enabled
        self.bench_config = bench_config
        self.token = secrets.token_urlsafe(24)
        self.children = {}           # call id -> Child, in start order; ended ones stay (their kind and console output)
        self.grace = 15.0            # seconds between the stop request and the forced kill
        self.lock = threading.Lock()
        self.queue, self._real_pre = None, None
        self._cw = {}                # queue item id -> its command watcher: {dir_mt, scan_t, recs} (see _cmd_watch)
        self._cw_lock, self._cw_logged = threading.Lock(), set()
        self._fork_mods = {}         # (recording path, size, mtime_ns, rid) -> module (see _fork_module)
        self.prompts = prompts_store.PromptStore(self.prompts_path, text_max=FORK_MAX_SYSTEM)     # reads and writes nothing until used
        self.modules = modules_store.ModuleStore(self.modules_path)     # reads and writes nothing until used; never imports the source
        if queue_path and enabled:
            import runqueue
            self._real_pre, self._free_ram = runqueue.real_preconditions, runqueue.free_ram_gb       # the self-test replaces them with fakes
            self.queue = runqueue.RunQueue(queue_path, self._queue_spawn, validate=self.validate, busy=self._manual_active, slot_lock=self.lock,
                                           preconditions=lambda it: self._queue_pre(it), kill=lambda h: self._queue_kill(h),
                                           outcome=lambda it, h: self._queue_outcome(it, h), poll=lambda h: self._queue_poll(h),
                                           pid_alive=lambda pid, created: self._queue_alive(pid, created), models=self.entries,
                                           scan=lambda args: PORT_MODULES & set(self.validate(args).modules),
                                           port_busy=lambda p: self.port_busy(p), free_ram=lambda: self._free_ram(),
                                           fixed_block=lambda args: self._fork_block(self.validate(args)))
            self.queue.start()

    # -- run queue
    def queue_blocks(self):
        """True while the queue holds the process slot, or is not paused and has a waiting item (manual launches refuse)."""
        q = self.queue
        if q is None:
            return False
        if q.holds_slot():
            return True
        st = q.state()
        return not st["paused"] and any(it.get("state") == "waiting" for it in st["items"])

    def queue_summary(self):
        if self.queue is None:
            return {"available": False, "paused": True, "paused_reason": None, "broken": None, "running": None,
                    "running_items": [], "waiting": 0}
        st = self.queue.state()
        return {"available": True, "paused": st["paused"], "paused_reason": st["paused_reason"], "broken": st["broken"],
                "running": st["current"],         # the first running item; running_items has them all (no lanes: a client sees hosts only)
                "running_items": [{k: r[k] for k in ("id", "call_id", "pid", "proc_created", "stopping")} for r in st["running"]],
                "waiting": sum(1 for it in st["items"] if it.get("state") == "waiting")}

    def _queue_spawn(self, item):
        """RunQueue's spawn: called with self.lock already held by the queue (never take it again here)."""
        args = list(item["args"])
        ns = self.validate(args)
        block = item.get("scan_block") or 0
        err = self._port_error(ns, block)
        if err:
            raise RuntimeError(err)
        final = self._final_args(args, ns, "off") + (["--scan-block", str(block)] if block else [])
        cid = self._spawn(self.build_cmd(final), item.get("note") or None, "bench")
        ch = self.children[cid]
        ch.item = item["id"]
        return QueueHandle(ch.proc, cid, final)

    def _queue_pre(self, item):
        ns = self.validate(list(item["args"]))
        if ns.remote_only and not (PORT_MODULES & set(ns.modules)):
            return []          # hosted endpoints only and no scan module: no port, llama-server or RAM condition
        return self._real_pre(item)

    def _queue_kill(self, h):
        p = getattr(h, "proc", None)
        if p is None or p.poll() is not None:
            return
        for ch in list(self.children.values()):
            if ch.proc is p:
                ch.stopping = True
        self._break(p)

    def _queue_outcome(self, item, h):
        """Only the result files THIS call wrote count: the stamps on its call_end line (another run may share the results folder)."""
        cid = getattr(h, "call_id", None) if h is not None else item.get("call_id")
        end, stamps = None, []
        try:
            with open(os.path.join(self.results, "calls.jsonl"), encoding="utf-8", errors="replace") as f:
                for ln in f:
                    try:
                        e = json.loads(ln)
                    except ValueError:
                        continue
                    if isinstance(e, dict) and e.get("ev") == "call_end" and cid and e.get("id") == cid:
                        end = e
                        sl = e.get("stamps") if isinstance(e.get("stamps"), list) else []
                        stamps += [s for s in sl if isinstance(s, str) and re.fullmatch(r"\d{8}-\d{6}", s) and s not in stamps]
        except OSError:
            if h is None:
                return None
        if h is None:          # adopted after a restart: only the call log can tell
            if end is None:
                return None
            rc = end.get("exit_code")
            if end.get("status") == "cancelled":
                rc = 130
            elif not isinstance(rc, int):
                rc = 0 if end.get("status") == "ok" else 1
        else:
            rc = h.poll()
        if rc == 130:
            return "cancelled", None, False
        try:
            ns = self.validate(list(item["args"]))
            names = set(ns.models.split(",")) if ns.models else None
        except (ValueError, TypeError, KeyError):
            names = None
        rows = []
        for s in stamps:
            try:
                with open(os.path.join(self.results, s + ".json"), encoding="utf-8") as f:
                    d = json.load(f)
            except (OSError, ValueError):
                continue
            rs = d.get("rows") if isinstance(d, dict) else d
            rows += [r for r in (rs if isinstance(rs, list) else []) if isinstance(r, dict) and (names is None or r.get("model") in names)]
        errs = [str(r["error"]) for r in rows if r.get("error")]
        if rc == 0 and not errs:
            return "ok", None, False
        if errs:
            return "failed", errs[0], errs[0].startswith(("server exited", "load timeout"))
        if rows:
            return "failed", f"exit {rc}", False
        return "failed", f"no result file written (exit {rc})", True

    # -- live run commands: the running queue item's time limit grows when the harness accepts a retry / goto / add
    def _queue_poll(self, h):
        """RunQueue's poll, called on every runner tick while its own child runs: the command watcher, then the exit code."""
        self._cmd_watch()
        return h.poll()

    def _queue_alive(self, pid, created):
        """RunQueue's pid check, called on every runner tick for an item adopted after a restart: the watcher, then the check."""
        import runqueue
        self._cmd_watch()
        return runqueue.pid_alive(pid, created)

    def _cmd_watch(self):
        """Never raises and never blocks: a fault is logged once (per message) and the runner carries on."""
        if not self._cw_lock.acquire(blocking=False):
            return
        try:
            self._cmd_watch_step()
        except Exception as e:
            key = f"{type(e).__name__}: {e}"[:300]
            if key not in self._cw_logged and len(self._cw_logged) < 50:
                self._cw_logged.add(key)
                print(f"[dashboard] command watcher: {key}", file=sys.stderr, flush=True)
        finally:
            self._cw_lock.release()

    def _cmd_watch_step(self):
        """Follow the recordings of every running queue item that have a command file; read only their new bytes."""
        its = [it for it in (self.queue.running_items() if self.queue is not None else []) if it.get("state") == "running"]
        for k in set(self._cw) - {it["id"] for it in its}:
            del self._cw[k]
        fault = None
        for it in its:
            try:
                self._cmd_watch_item(it, self._cw.setdefault(it["id"], {"dir_mt": None, "scan_t": 0.0, "recs": {}}), len(its) == 1)
            except Exception as e:          # the other items are still followed; _cmd_watch logs it
                fault = e
        if fault is not None:
            raise fault

    def _cmd_watch_item(self, it, cw, alone):
        live = os.path.join(self.results, "live")
        try:
            mt = os.stat(live).st_mtime_ns
        except OSError:
            return
        if mt != cw["dir_mt"] or time.monotonic() - cw["scan_t"] > 30:     # a new command file changes the folder
            cw["dir_mt"], cw["scan_t"] = mt, time.monotonic()
            with os.scandir(live) as sc:
                names = [e.name for e in sc if e.name.endswith(CMD_SUFFIX)]
            for n in names:
                fid = n[:-len(CMD_SUFFIX)]
                if fid in cw["recs"] or not LIVE_ID_RE.fullmatch(fid) or WIN_RESERVED_RE.match(fid):
                    continue
                if self._item_owns(it, self._run_start(os.path.join(live, fid + ".jsonl")), alone):
                    cw["recs"][fid] = {"off": 0, "ids": {}, "skip": False, "seen": set(), "acks": set()}
        for fid, st in cw["recs"].items():
            self._cmd_follow(it, live, fid, st)

    @staticmethod
    def _item_owns(it, start, alone):
        """Whether the recording with this run_start event is the queue item's own: started by its process (pid and creation
        time).  One that names no process counts by its start time, and only while a single item runs (alone)."""
        t0, started = (start or {}).get("t"), it.get("started_t")
        if isinstance(t0, bool) or not isinstance(t0, (int, float)) or not isinstance(started, (int, float)) or t0 < started - 5:
            return False
        pid, created = start.get("pid"), start.get("pid_created")
        if pid is None or it.get("pid") is None:
            return alone
        return pid == it["pid"] and (created is None or it.get("proc_created") is None or created == it["proc_created"])

    @staticmethod
    def _run_start(path):
        """The run_start event a recording begins with, or None."""
        try:
            with open(path, "rb") as f:
                e = json.loads(f.readline(65536))
        except (OSError, ValueError):
            return None
        return e if isinstance(e, dict) and e.get("ev") == "run_start" else None

    def _cmd_follow(self, it, live, fid, st):
        # the harness deletes the command file at run end: keep the ids already seen
        st["ids"].update((c["id"], c) for c in read_cmds(os.path.join(live, fid + CMD_SUFFIX)))
        rec = os.path.join(live, fid + ".jsonl")
        try:
            size = os.path.getsize(rec)
        except OSError:
            return
        if size <= st["off"]:
            return
        with open(rec, "rb") as f:
            f.seek(st["off"])
            chunk = f.read(min(size - st["off"], 4 << 20))
        if st["skip"]:                 # the rest of a line longer than one read
            k = chunk.find(b"\n")
            if k < 0:
                st["off"] += len(chunk)
                return
            st["off"], st["skip"], chunk = st["off"] + k + 1, False, chunk[k + 1:]
        end = chunk.rfind(b"\n")
        if end < 0:
            if len(chunk) >= 4 << 20:
                st["off"], st["skip"] = st["off"] + len(chunk), True
            return                     # a partial last line: the harness is mid-write
        # an event is the ack of command X only when it is the first event carrying X's id and its name maps to X's op
        # (a refusal, a plan event, a later end_test or an end_after's test_dropped {why: "end_after"} never is one);
        # only retry / goto / add extend the time limit
        seen, acks = st.setdefault("seen", set()), st.setdefault("acks", set())
        pos = 0
        for ln in chunk[:end].split(b"\n"):
            if b'"id": "' in ln or b'"id":"' in ln:
                try:
                    e = json.loads(ln)
                except ValueError:
                    e = None
                eid = e.get("id") if isinstance(e, dict) else None
                c = None
                if isinstance(eid, str) and eid and eid not in seen:
                    seen.add(eid)
                    c = st["ids"].get(eid)
                    if c is not None and (CMD_ACKS.get(e.get("ev")) != c["op"] or (e.get("ev") == "test_dropped" and "why" in e)):
                        c = None
                    if c is not None:
                        acks.add(eid)
                if c is not None and c["op"] in CMD_EXTEND_OPS:
                    add = self._cmd_minutes(it, e)
                    try:
                        self.queue.extend_running(it["id"], add, f"{c['op']} {c['module']} accepted by the run (+{add} min)", c["id"])
                    except OSError:
                        st["off"] += pos           # not saved: this line is read again on the next tick
                        seen.discard(eid)
                        acks.discard(eid)
                        raise
                    except ValueError as ex:       # no longer the running item, or being stopped: nothing to extend
                        print(f"[dashboard] command watcher: {c['id']} not extended: {ex}", file=sys.stderr, flush=True)
            pos += len(ln) + 1
        st["off"] += end + 1

    def _cmd_minutes(self, it, e):
        """retry / goto: 1.5 x the module's last attempt, at least 15 min.  add: the item's original limit (before any
        extension) divided by the number of modules in its --tests, at least 15 min."""
        import bench_fit, math
        if e.get("ev") == "test_added":
            exts = it.get("limit_extensions") or []
            orig = it["time_limit_min"] - sum(x["min"] for x in exts if type(x.get("min")) is int)
            args, raw = list(it.get("args") or []), None
            for i, a in enumerate(args):
                if a == "--tests" and i + 1 < len(args):
                    raw = args[i + 1]
                elif a.startswith("--tests="):
                    raw = a.split("=", 1)[1]
            try:
                n = len(bench_fit.select_modules(raw))
            except Exception:
                n = len(parse_tests(raw))
            return min(1440, max(CMD_MIN_EXT, orig // max(1, n)))
        p = e.get("prev_s")
        if isinstance(p, bool) or not isinstance(p, (int, float)) or not 0 <= p < 1e9:
            return CMD_MIN_EXT
        return min(1440, max(CMD_MIN_EXT, math.ceil(1.5 * p / 60)))

    def queue_op(self, op, body, ua=None, addr=None):
        """One POST /api/control/queue/<op>.  Returns (http code, json); ValueError(message) -> 400.
        ua, addr: the request's User-Agent and client address, recorded as who cancelled (cancel only)."""
        q = self.queue
        if q is None:
            return 409, {"error": "queue not available"}
        allowed = QUEUE_OPS[op]
        if allowed is not None and set(body) - allowed:
            raise ValueError(f"unknown field: {', '.join(sorted(set(body) - allowed))} (accepted: {', '.join(sorted(allowed)) or 'none'})")
        front, by = body.get("front", False), body.get("added_by", "user")
        if not isinstance(front, bool):
            raise ValueError("front must be true or false")
        if by not in ("user", "agent"):
            raise ValueError('added_by must be "user" or "agent"')
        if op == "cancel" and body.get("by", "user") not in ("user", "agent"):
            raise ValueError('by must be "user" or "agent"')
        if op == "cancel" and "id" in body and not isinstance(body["id"], str):
            raise ValueError("id must be the id of a queue item")
        if op in ("edit", "remove", "move", "duplicate") and "id" not in body:
            raise ValueError("id is required")
        iid = body.get("id")
        fields = {k: v for k, v in body.items() if k in ("args", "note", "time_limit_min", "min_free_ram_gb")}
        if op == "add":
            if "args" not in body:
                raise ValueError("args is required")
            return 200, q.add(dict(fields, added_by=by), front=front)
        if op == "move":
            if "position" not in body:
                raise ValueError("position is required")
            return 200, q.move(iid, body["position"])
        if op == "remove":
            # a removed (still waiting) fork's prompt file goes with it; the files of launched or finished forks stay, as the
            # record of what they ran
            it = next((x for x in q.state()["items"] if x.get("id") == iid and x.get("state") == "waiting"), None)
            out = q.remove(iid)
            args = it.get("args") if isinstance(it, dict) else None
            for i, a in enumerate(args if isinstance(args, list) else []):
                p = args[i + 1] if a == "--fork-system-file" and i + 1 < len(args) else a.split("=", 1)[1] if isinstance(a, str) and a.startswith("--fork-system-file=") else None
                if isinstance(p, str) and self._fork_file(p):
                    try:
                        os.remove(os.path.realpath(p))
                    except OSError:
                        pass
            return 200, out
        run = {"edit": lambda: q.edit(iid, fields), "remove": lambda: q.remove(iid), "duplicate": lambda: q.duplicate(iid, front=front, added_by=by),
               "clear-finished": q.clear_finished, "pause": q.pause, "resume": q.resume,
               "cancel": lambda: q.cancel_running(by=cancel_by("Queue page cancel", ua, addr, body.get("by")), item_id=iid),
               "settings": lambda: q.set_settings(body), "reset": q.reset}
        return 200, run[op]()

    # -- config / names
    def config_path(self):
        return self.bench_config or os.path.join(HERE, "models.json")

    def entries(self):
        """The raw model entries of the config ({} if not readable).  Never sent to a client as they are."""
        try:
            with open(self.config_path(), encoding="utf-8") as f:
                ms = json.load(f)["models"]
            return {n: m for n, m in ms.items() if isinstance(m, dict)}
        except (OSError, ValueError, KeyError, AttributeError, TypeError):
            return {}

    @staticmethod
    def remote_fields(m):
        """What a client may see of a hosted-endpoint entry: the host only (never the URL), and the NAME of the key
        variable with whether it is set here (never its value)."""
        import bench_fit
        ep = m.get("endpoint")
        ke = m.get("api_key_env") if isinstance(m.get("api_key_env"), str) else ""
        d = {"endpoint_host": "", "needs_consent": True, "api_model": str(m.get("api_model") or ""), "key_env": ke,
             "key_set": bool(ke and os.environ.get(ke)), **({"server": "llama"} if m.get("server") == "llama" else {}),
             **({"lane": True} if m.get("lane") is True else {})}
        try:
            d["endpoint_host"], d["needs_consent"] = bench_fit.endpoint_host(ep), bench_fit.remote_needs_consent(ep)
        except ValueError:      # urlsplit's message quotes the netloc, userinfo included: never pass it on
            d["remote_error"] = '"endpoint" is not a valid URL'
            return d
        try:
            bench_fit.check_entry(m)
        except ValueError as e:
            msg = str(e)
            for s in {repr(ep), str(ep)}:
                if s and s != "None":
                    msg = msg.replace(s, "(the endpoint URL)")
            d["remote_error"] = msg
        return d

    def lane_models(self):
        """{lane entry: the model its server names now, or None when it cannot be read}; each answer counts LANE_SERVED_S (#254)."""
        import bench_fit, runqueue
        now, out, jobs = time.monotonic(), {}, []

        def read(name, m, key):
            try:
                out[name] = served_now(m)
            except Exception:
                out[name] = None
            self._served[name] = (time.monotonic(), key, out[name])

        for n, m in self.entries().items():
            if m.get("lane") is not True:
                continue
            try:
                bench_fit.check_entry(m)
                key = (m["endpoint"], m.get("api_key_env"))
            except (ValueError, KeyError, TypeError):
                out[n] = None
                continue
            seen = self._served.get(n)
            if seen and seen[1] == key and now - seen[0] < LANE_SERVED_S:
                out[n] = seen[2]
            else:
                jobs.append(threading.Thread(target=read, args=(n, m, key), daemon=True))
        for j in jobs:
            j.start()
        for j in jobs:
            j.join(runqueue.LANE_READ_S * 2)
        return {n: out.get(n) for n, m in self.entries().items() if m.get("lane") is True}

    def models(self):
        out = []
        for n, m in self.entries().items():
            d = {"name": n, "ctx": m.get("ctx", []), "args": m.get("args", []),
                 "sampling": m["sampling"] if isinstance(m.get("sampling"), dict) else {},
                 "system_prefix": m["system_prefix"] if isinstance(m.get("system_prefix"), str) else "",
                 "remote": bool(m.get("endpoint"))}
            if d["remote"]:
                d.update(self.remote_fields(m))
            out.append(d)
        return out

    def set_profile(self, body):
        """Change ONLY "sampling" and/or "system_prefix" of an existing model entry in the models config.  A field absent
        from the body is left alone; an empty value ({} / "" / null, or a sampling object with only nulls) removes it.
        Returns (http code, json); ValueError(message) -> 400.  Atomic rewrite, key order and 2-space indent kept."""
        import bench_fit, rescan
        extra = sorted(set(body) - {"model", *PROFILE_FIELDS})
        if extra:
            raise ValueError(f"unknown field: {', '.join(extra)} (only model, sampling and system_prefix are accepted)")
        name = body.get("model")
        if not isinstance(name, str):
            raise ValueError("model must be a string")
        new = {}
        if "sampling" in body:
            new["sampling"] = bench_fit.check_sampling(body["sampling"] if body["sampling"] is not None else {})
        if "system_prefix" in body:
            new["system_prefix"] = bench_fit.check_prefix(body["system_prefix"] if body["system_prefix"] is not None else "")
        if not new:
            raise ValueError("nothing to change: give sampling and/or system_prefix")
        with self.lock:
            if self.active():
                return 409, {"error": "a call is running; change model profiles when it has finished", "active": self.active_cid()}
            try:
                with open(self.config_path(), encoding="utf-8") as f:
                    cfg = json.load(f)
                entry = cfg["models"].get(name)
            except (OSError, ValueError, KeyError, AttributeError) as e:
                raise ValueError(f"models config not readable: {e}")
            if not isinstance(entry, dict):
                raise ValueError(f"unknown model '{name}'; valid models: {', '.join(cfg['models'])}")
            for k, v in new.items():
                if v:
                    entry[k] = v
                else:
                    entry.pop(k, None)
            try:
                rescan.save_config(self.config_path(), cfg)
            except OSError as e:
                return 500, {"error": f"could not write the models config: {e}"}
            return 200, {"model": name, **{k: entry.get(k, {} if k == "sampling" else "") for k in PROFILE_FIELDS}}

    # -- model-config editor (the routes admit loopback clients only)
    def _cfg_read(self):
        """(file bytes, parsed config); ValueError unless it is a JSON object with a "models" object; OSError passes."""
        with open(self.config_path(), "rb") as f:
            raw = f.read(CFG_MAX_BYTES + 1)
        if len(raw) > CFG_MAX_BYTES:
            raise ValueError("models config not readable: larger than 5 MB")
        try:
            cfg = json.loads(raw.decode("utf-8"))
        except ValueError as e:
            raise ValueError(f"models config not readable: {e}")
        except (RecursionError, MemoryError):
            raise ValueError("models config not readable: nested too deeply")
        if not isinstance(cfg, dict) or not isinstance(cfg.get("models"), dict):
            raise ValueError('models config not readable: no "models" object')
        return raw, cfg

    def _cfg_backup_dir(self):
        return os.path.join(os.path.dirname(os.path.abspath(self.config_path())), "models.backups")

    def _cfg_backup_re(self):
        """Only names this code writes: <config>.<UTC yyyymmdd-hhmmss>-<4 hex>.auto.json, ASCII digits only."""
        return re.compile(re.escape(os.path.basename(self.config_path())) + r"\.([0-9]{8}-[0-9]{6})-([0-9a-f]{4})\.auto\.json", re.ASCII)

    def _cfg_backups(self):
        """[{name, t}] newest first.  Names sort in write order: the 4 hex digits count up within one second."""
        import calendar
        d, rx, out = self._cfg_backup_dir(), self._cfg_backup_re(), []
        try:
            names = sorted((n for n in os.listdir(d) if rx.fullmatch(n) and os.path.isfile(os.path.join(d, n))), reverse=True)
        except OSError:
            return []
        for n in names:
            s = rx.fullmatch(n).group(1)
            try:                    # not strptime: its first use in a thread can fail
                t = float(calendar.timegm((int(s[:4]), int(s[4:6]), int(s[6:8]), int(s[9:11]), int(s[11:13]), int(s[13:15]))))
            except (ValueError, OverflowError):
                t = None
            out.append({"name": n, "t": t})
        return out

    def _cfg_backup(self, raw):
        """Copy the current file bytes into models.backups/ and keep the newest CFG_BACKUPS_KEEP."""
        d, rx = self._cfg_backup_dir(), self._cfg_backup_re()
        os.makedirs(d, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        base = os.path.basename(self.config_path())
        used = [int(m.group(2), 16) for m in map(rx.fullmatch, os.listdir(d)) if m and m.group(1) == stamp]
        seq = max(used) + 1 if used else 0
        if seq > 0xFFFF:
            raise OSError("too many backups in one second")
        with open(os.path.join(d, f"{base}.{stamp}-{seq:04x}.auto.json"), "xb") as f:
            f.write(raw)
        for b in self._cfg_backups()[CFG_BACKUPS_KEEP:]:
            os.remove(os.path.join(d, b["name"]))

    @staticmethod
    def _argv_models(argv):
        """The model names an argv's --models names; None (every model) when it has none."""
        argv = [str(a) for a in argv or []]
        for i, a in enumerate(argv):
            v = argv[i + 1] if a == "--models" and i + 1 < len(argv) else a.split("=", 1)[1] if a.startswith("--models=") else None
            if v is not None:
                return {x.strip() for x in v.split(",")}
        return None

    def _cfg_usage(self):
        """name -> {running, waiting, items}: the running children's argv and the queue's waiting / starting / running items."""
        runs = [self._argv_models(getattr(ch.proc, "args", None)) for ch in self.live_children()]
        items = [it for it in (self.queue.state()["items"] if self.queue is not None else []) if it.get("state") in ("waiting", "starting", "running")]
        named = [(it, self._argv_models(it.get("args"))) for it in items]

        def use(n):
            hit = [it for it, ms in named if ms is None or n in ms]
            return {"running": any(ms is None or n in ms for ms in runs), "waiting": sum(it["state"] == "waiting" for it in hit),
                    "items": [it.get("id") for it in hit]}
        return use

    @staticmethod
    def _cfg_entry_check(e):
        """(the entry to store, [problems]) under the editor's rules and bench_fit's checks.  Empty sampling or
        system_prefix are dropped (as set_profile does)."""
        import bench_fit
        if not isinstance(e, dict):
            return None, ["entry must be an object"]
        errs, out = [], {}
        if isinstance(e.get("endpoint"), str) and CFG_USERINFO_RE.match(e["endpoint"]):
            errs.append(CFG_CRED)               # first, and the checks below never see the credentials
            e = {**e, "endpoint": _cfg_mask(e["endpoint"])}
        extra = [str(k) for k in e if k not in CFG_ENTRY_KEYS]
        if extra:
            errs.append(f"unknown entry key: {', '.join(extra)} (allowed: {', '.join(CFG_ENTRY_KEYS)})")
        try:
            bench_fit.check_entry(e)
        except ValueError as x:
            errs.append(str(x))

        def text(v, hi, lines=False):
            return isinstance(v, str) and 1 <= len(v) <= hi and "\0" not in v and (lines or not ("\n" in v or "\r" in v))
        if "ctx" not in e:
            errs.append("ctx is required (a list of context sizes)")
        for k, v in e.items():
            if k not in CFG_ENTRY_KEYS:
                continue
            bad = None
            if k in ("path", "mmproj"):
                bad = (f"{k} must be a string of 1 to 500 characters without NUL or line breaks" if not text(v, 500)
                       else CFG_NET if _cfg_unc(v) else None)
            elif k == "ctx":
                good = (isinstance(v, list) and 1 <= len(v) <= 12 and len(set(map(repr, v))) == len(v)
                        and all(isinstance(x, int) and not isinstance(x, bool) and 512 <= x <= 2_000_000 for x in v))
                bad = None if good else "ctx must be a list of 1 to 12 different whole numbers from 512 to 2000000"
            elif k == "args":
                good = isinstance(v, list) and len(v) <= 80 and all(text(x, 500) for x in v)
                bad = None if good else "args must be a list of at most 80 strings of 1 to 500 characters without NUL or line breaks"
            elif k in ("sampling", "system_prefix"):
                try:
                    v = bench_fit.check_sampling(v if v is not None else {}) if k == "sampling" else bench_fit.check_prefix(v if v is not None else "")
                except ValueError as x:
                    bad = str(x)
                if not bad and not v:
                    continue
            elif k == "endpoint":
                bad = None if text(v, 500) else "endpoint must be a string of 1 to 500 characters without NUL or line breaks"
            elif k == "api_key_env":
                bad = None if isinstance(v, str) and CFG_KEY_ENV_RE.fullmatch(v) else "api_key_env must be an environment variable name (letters, digits, _; not starting with a digit; at most 64)"
            elif k in ("api_model", "max_tokens_field"):
                bad = None if text(v, 200) else f"{k} must be a string of 1 to 200 characters without NUL or line breaks"
            elif k == "drop_fields":
                good = isinstance(v, list) and len(v) <= 40 and all(text(x, 200) for x in v)
                bad = None if good else "drop_fields must be a list of at most 40 strings of 1 to 200 characters"
            elif k == "final_reask":            # bench_fit's rule (integer 0..2); null = absent = the default, dropped
                if v is None:
                    continue
                try:
                    bench_fit.check_final_reask(v)
                except ValueError as x:
                    bad = str(x)
            elif k == "parallel_tool_calls":    # bench_fit's rule (true or false, #93); null = absent = not sent, dropped
                if v is None:
                    continue
                try:
                    bench_fit.check_parallel_tool_calls(v)
                except ValueError as x:
                    bad = str(x)
            elif k == "effort":                 # bench_fit's rule (#197); null = absent = not sent, dropped
                if v is None:
                    continue
                try:
                    bench_fit.check_effort(v)
                except ValueError as x:
                    bad = str(x)
            elif k == "reasoning_budget_pin":   # strict bool; null = absent = false, dropped
                if v is None:
                    continue
                bad = None if isinstance(v, bool) else "reasoning_budget_pin must be true or false"
            if bad:
                errs.append(bad)
            else:
                out[k] = v
        return out, errs

    def _cfg_view(self, raw, cfg):
        """The GET /api/config-editor answer.  Never contains an API key value: only whether its variable is set."""
        import hashlib
        use, here, out = self._cfg_usage(), os.path.dirname(os.path.abspath(self.config_path())), []
        for n, m in cfg["models"].items():
            d = {"name": n, "entry": m, "remote": isinstance(m, dict) and bool(m.get("endpoint")), "file_exists": None,
                 "file_gb": None, "key_env_set": None, "problems": [], "used_by": use(n)}
            if isinstance(m, dict):
                d["problems"] = self._cfg_entry_check(m)[1]
                if isinstance(m.get("endpoint"), str) and CFG_USERINFO_RE.match(m["endpoint"]):
                    d["entry"] = {**m, "endpoint": _cfg_mask(m["endpoint"])}
                    d["problems"].append("endpoint contains credentials: remove them")
                for k in ("path", "mmproj"):
                    p = m.get(k)
                    if d["remote"] or not (isinstance(p, str) and p and "\0" not in p):
                        continue
                    if _cfg_unc(p):             # never touched: opening it would contact the host
                        if "network path: not checked" not in d["problems"]:
                            d["problems"].append("network path: not checked")
                        continue
                    fp = os.path.join(here, p)
                    if k == "mmproj":
                        if not os.path.isfile(fp):
                            d["problems"].append("mmproj file not found")
                        continue
                    d["file_exists"] = os.path.isfile(fp)
                    if d["file_exists"]:
                        try:
                            d["file_gb"] = round(os.path.getsize(fp) / 1e9, 2)
                        except OSError:
                            pass
                    else:
                        d["problems"].append("model file not found")
                ke = m.get("api_key_env")
                if isinstance(ke, str) and ke:
                    d["key_env_set"] = bool(os.environ.get(ke))
            else:
                d["problems"] = ["entry must be an object"]
            out.append(d)
        return {"file": os.path.basename(self.config_path()), "etag": hashlib.sha256(raw).hexdigest(), "writable": True,
                "base": {k: cfg.get(k) for k in ("llama_server", "base_args", "load_timeout_s", "prefill_fractions")},
                "models": out, "backups": self._cfg_backups()[:CFG_BACKUPS_LIST]}

    def config_view(self):
        raw, cfg = self._cfg_read()
        return self._cfg_view(raw, cfg)

    def config_edit(self, op, body):
        """POST /api/control/config/<op>: (http code, json); ValueError(message) -> 400; OSError -> 500 (the route).
        Only "models" changes (restore-backup aside); the file is backed up first and rewritten atomically."""
        import copy, hashlib, rescan
        allowed = CFG_OPS[op]
        extra = sorted(str(k) for k in set(body) - set(allowed))
        if extra:
            raise ValueError(f"unknown field: {', '.join(extra)} (accepted: {', '.join(allowed)})")
        etag, name = body.get("etag"), body.get("name")
        if not isinstance(etag, str):
            raise ValueError("etag must be a string")
        if op != "restore-backup" and not isinstance(name, str):
            raise ValueError("name must be a string")
        newname = name if op == "save-entry" else body.get("new_name")
        if op in ("save-entry", "duplicate") and not (isinstance(newname, str) and CFG_NAME_RE.fullmatch(newname)):
            raise ValueError("a model name is 1 to 80 letters, digits, '.', '_', '+' or '-', starting with a letter or digit")
        ren = body.get("rename_from")
        if ren is not None and not isinstance(ren, str):
            raise ValueError("rename_from must be a string")
        if not isinstance(body.get("force", False), bool):
            raise ValueError("force must be true or false")
        if op == "save-entry":
            entry, errs = self._cfg_entry_check(body.get("entry"))
            if errs:
                raise ValueError(errs[0])
        bk = body.get("backup")
        if op == "restore-backup" and not (isinstance(bk, str) and self._cfg_backup_re().fullmatch(bk)):
            raise ValueError("backup must be the name of a file listed in backups")
        with self.lock:
            raw, cfg = self._cfg_read()
            cur = hashlib.sha256(raw).hexdigest()
            if not hmac.compare_digest(etag.encode("utf-8"), cur.encode()):
                return 409, {"error": "the configuration file changed since you loaded it", "etag": cur}
            ms = cfg["models"]
            src = ren if op == "save-entry" and ren is not None and ren != name else None if op == "save-entry" else name
            if src is not None and op != "restore-backup" and src not in ms:
                return 404, {"error": f"no model named '{src}'"}
            if op in ("duplicate", "save-entry") and src is not None and newname in ms:
                return 400, {"error": f"a model named '{newname}' already exists"}
            if op in ("delete-entry", "save-entry") and src is not None:
                u = self._cfg_usage()(src)
                if (u["running"] or u["items"]) and not (op == "delete-entry" and body.get("force") is True):
                    what = "rename" if op == "save-entry" else "delete"
                    who = " and ".join(([f"queue items {', '.join(map(str, u['items']))}"] if u["items"] else []) + (["the running call"] if u["running"] else []))
                    return 409, {"error": f"cannot {what} '{src}': {who} name it" + ("" if what == "rename" else "; send force to delete it anyway"),
                                 "running": u["running"], "items": u["items"]}
            if op == "restore-backup":
                d = self._cfg_backup_dir()
                p = os.path.join(d, bk)
                if not (os.path.isfile(p) and os.path.dirname(os.path.realpath(p)) == os.path.realpath(d)):
                    return 404, {"error": "no such backup"}
                with open(p, "rb") as f:
                    try:
                        new = json.loads(f.read().decode("utf-8"))
                    except (ValueError, RecursionError, MemoryError):
                        new = None
                if not isinstance(new, dict) or not isinstance(new.get("models"), dict):
                    raise ValueError("that backup is not a models config")
            else:
                new, nm = cfg, {}
                for k, v in ms.items():
                    if op == "delete-entry" and k == name:
                        continue
                    if op == "save-entry" and k == (src if src is not None else name):
                        nm[name] = entry
                        continue
                    nm[k] = v
                    if op == "duplicate" and k == name:
                        nm[newname] = copy.deepcopy(v)
                if op == "save-entry" and name not in nm:
                    nm[name] = entry
                new["models"] = nm
            self._cfg_backup(raw)
            rescan.save_config(self.config_path(), new)
            return 200, self.config_view()

    # -- global settings (settings.json): read by anyone the route admits, written from this machine only
    def _settings_load(self):
        """The file as it is now: {exists, etag, obj (the parsed object or None), problems, error (OSError text or None)}.  Never raises."""
        import hashlib
        p, st = self.settings_path, {"exists": False, "etag": "", "obj": None, "problems": [], "error": None}
        name = os.path.basename(p)
        try:
            h = hashlib.sha256()
            with open(p, "rb") as f:
                raw = f.read(SETTINGS_MAX_BYTES + 1)
                h.update(raw)
                for chunk in iter(lambda: f.read(1 << 16), b""):
                    h.update(chunk)
        except FileNotFoundError:
            return st
        except OSError as e:
            st.update(exists=os.path.lexists(p), error=e.strerror or str(e))
            st["problems"].append(f"{name} could not be read ({st['error']}): every setting uses its default")
            return st
        st.update(exists=True, etag=h.hexdigest())
        if len(raw) > SETTINGS_MAX_BYTES:
            st["problems"].append(f"{name} is larger than 64 KB: every setting uses its default")
            return st
        try:
            obj = json.loads(raw.decode("utf-8"))
        except ValueError as e:
            st["problems"].append(f"{name} is not valid JSON ({e}): every setting uses its default")
            return st
        except (RecursionError, MemoryError):
            st["problems"].append(f"{name} is nested too deeply: every setting uses its default")
            return st
        if not isinstance(obj, dict):
            st["problems"].append(f"{name} is not a JSON object: every setting uses its default")
            return st
        st["obj"] = obj
        for row in SETTINGS_SCHEMA:
            if row["key"] in obj:
                err = _setting_error(row, obj[row["key"]])
                if err:
                    shown = json.dumps(obj[row["key"]])
                    shown = shown if len(shown) <= 60 else shown[:57] + "..."
                    st["problems"].append(f"stored {row['key']} {shown} is not valid ({err}): the default {json.dumps(row['default'])} is used")
        return st

    def settings_view(self, writable, st=None):
        """The GET /api/settings answer (also the answer to a save)."""
        st = st or self._settings_load()
        obj = st["obj"] or {}
        known = [row["key"] for row in SETTINGS_SCHEMA]
        stored = {k: obj[k] for k in known if k in obj}
        values = {row["key"]: stored[row["key"]] if row["key"] in stored and _setting_error(row, stored[row["key"]]) is None else row["default"]
                  for row in SETTINGS_SCHEMA}
        return {"schema": [dict(row) for row in SETTINGS_SCHEMA], "values": values, "stored": stored,
                "unknown": [str(k) for k in obj if k not in known], "problems": list(st["problems"]), "exists": st["exists"],
                "etag": st["etag"], "writable": bool(writable), "path": os.path.basename(self.settings_path)}

    def settings_save(self, body):
        """POST /api/control/settings/save {etag, values}: (http code, json); ValueError(message) -> 400; OSError -> 500 (the route).
        Schema keys only, strict types; the etag must match the file as it is now ("" = no file).  Stored keys not in the body,
        unknown keys included, keep their values.  A file that is not a readable JSON object is replaced (with its own etag)."""
        extra = sorted(str(k) for k in set(body) - {"etag", "values"})
        if extra:
            raise ValueError(f"unknown field: {', '.join(extra)} (accepted: etag, values)")
        etag, vals = body.get("etag"), body.get("values")
        if not isinstance(etag, str):
            raise ValueError("etag must be a string")
        if not isinstance(vals, dict):
            raise ValueError("values must be an object")
        rows = {row["key"]: row for row in SETTINGS_SCHEMA}
        unknown = sorted(str(k) for k in vals if k not in rows)
        if unknown:
            raise ValueError(f"unknown setting: {', '.join(unknown)}")
        for k, v in vals.items():
            err = _setting_error(rows[k], v)
            if err:
                raise ValueError(err)
        p = self.settings_path
        with self._settings_lock:
            st = self._settings_load()
            if st["error"]:
                raise OSError(f"{os.path.basename(p)} could not be read ({st['error']})")
            if not hmac.compare_digest(etag.encode("utf-8"), st["etag"].encode()):
                return 409, {"error": "the settings file changed since you loaded it", "etag": st["etag"]}
            new = dict(st["obj"] or {})
            new.update(vals)
            data = (json.dumps(new, indent=2) + "\n").encode("utf-8")
            if len(data) > SETTINGS_MAX_BYTES:
                raise ValueError("the settings would be larger than 64 KB")
            tmp = f"{p}.tmp{os.getpid()}"
            try:
                with open(tmp, "wb") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, p)
            except BaseException:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                raise
            return 200, self.settings_view(True)

    def port_busy(self, port=BENCH_PORT):
        import socket
        with socket.socket() as s:
            s.settimeout(0.05)      # a listener answers in under a millisecond; a closed port took ~250 ms to refuse on Windows
            return s.connect_ex(("127.0.0.1", port)) == 0

    def last_call_start(self):
        """Time of the last call_start line in calls.jsonl (None if there is none)."""
        try:
            with open(os.path.join(self.results, "calls.jsonl"), "rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - 65536))
                lines = f.read().decode("utf-8", "replace").splitlines()
        except OSError:
            return None
        for ln in reversed(lines):
            try:
                e = json.loads(ln)
            except ValueError:
                continue
            if isinstance(e, dict) and e.get("ev") == "call_start" and isinstance(e.get("t"), (int, float)):
                return e["t"]
        return None

    def live_children(self):
        """The children running now, the longest running first."""
        return [ch for ch in list(self.children.values()) if ch.alive()]

    def active(self):
        """Anything this dashboard started is running (a manual call, a tune or a queue item)."""
        return bool(self.live_children())

    def active_cid(self):
        """The call id of the first running child, or None."""
        return next((ch.cid for ch in self.live_children()), None)

    def _manual_active(self):
        """A manual call or a tune is running: the run queue starts nothing beside it."""
        return any(ch.item is None for ch in self.live_children())

    def info(self):
        import bench_fit, tune
        models = self.models()
        for m in models:        # trials each tunable parameter would add for this model (the Tune page's count)
            try:
                m["tune_trials"] = tune.trial_counts({"args": m["args"], "sampling": m["sampling"], "system_prefix": m["system_prefix"]})
                m["reasoning"] = tune.budget_of([str(x) for x in m["args"]])
            except (ValueError, TypeError):
                m["tune_trials"], m["reasoning"] = None, None
        vals = self.settings_view(False)["values"]       # live: read from the file on every call
        ents = self.entries()
        for m in models:
            a = [str(x) for x in m["args"]]
            own = None
            for i in range(len(a) - 2, -1, -1):
                if a[i] == "--reasoning-budget":
                    try:
                        own = int(a[i + 1])
                    except ValueError:
                        pass
                    break
            ent = ents.get(m["name"]) or {}
            llama = m["remote"] and m.get("server") == "llama" and "reasoning_budget_tokens" not in (ent.get("drop_fields") or [])     # sent per request (#199)
            if m["remote"]:
                own = None          # an endpoint entry's args are ignored
            m["reasoning_entry"], m["reasoning_pin"] = own, ent.get("reasoning_budget_pin") is True
            if vals["reasoning_budget_global"] and not m["reasoning_pin"] and own != 0 and (llama or not m["remote"]):   # an entry's own 0 (thinking off) counts as pinned
                m["reasoning_effective"] = {"value": vals["reasoning_budget"], "source": "global"}
            else:
                m["reasoning_effective"] = {"value": own, "source": "entry" if own is not None else "none"}
        live = self.live_children()
        return {"control": self.enabled, "token": self.token, "models": models, "tests": list(bench_fit.MODULES),
                "aliases": bench_fit.ALIASES, "active": live[0].cid if live else None,
                "active_calls": [{"id": ch.cid, "kind": ch.kind, "queue_item": ch.item} for ch in live], "port_busy": self.port_busy(),
                "port_busy_scan": self.port_busy(SCAN_PORT),
                "active_kind": live[0].kind if live else None,
                "tune": {"params": list(tune.PARAMS), "candidates": tune.CANDIDATES, "cases": tune.cases(), "seeds_max": tune.SEEDS_MAX,
                         "min_gain": tune.MIN_GAIN}, "queue": self.queue_summary(), "fork_caps": self.fork_caps()}

    @staticmethod
    def fork_caps():
        """forkplay.CAPS as a list (docs/contracts/fork.md); empty when forkplay cannot be imported."""
        try:
            import forkplay
        except Exception:
            return []
        return [str(x) for x in getattr(forkplay, "CAPS", ())]

    def translate(self, text):
        import bench_fit, nl2cmd
        return nl2cmd.translate(str(text)[:2000], self.models(), bench_fit.MODULES, bench_fit.ALIASES)

    # -- validation: raises ValueError(message) -> 400
    def validate(self, args):
        import bench_fit, contextlib, io
        if not isinstance(args, list) or len(args) > 40 or not all(isinstance(x, str) and len(x) < 500 and "\0" not in x for x in args):
            raise ValueError("args must be a list of at most 40 short strings")
        for a in args:
            if a.split("=", 1)[0] == "--scan-block":
                raise ValueError("--scan-block is chosen by the run queue; leave it out")
            if a.startswith("-") and a.split("=", 1)[0] not in ALLOWED_FLAGS:
                raise ValueError(f"flag not allowed here: {a.split('=', 1)[0]}. Allowed: {' '.join(sorted(ALLOWED_FLAGS))}")
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(err):
                ns = bench_fit.build_parser().parse_args(args)
        except SystemExit:
            lines = err.getvalue().strip().splitlines()
            raise ValueError(lines[-1] if lines else "cannot parse the arguments")
        if ns.suite is not None or ns.guard is not None:      # what engine/cli.py suite_setup refuses, refused before the run starts
            import suites
            try:
                s = suites.load(ns.suite)       # parses the pack (ast), executes nothing
            except Exception as e:
                raise ValueError(f"--suite: {e}")
            if suites.is_baseline(s) and ns.guard is not None:
                raise ValueError("--guard / --no-guard need a --suite other than baseline (baseline keeps --hard-guard and --scanplus-no-guard)")
            if not suites.is_baseline(s) and s.name == suites.SELFTEST:
                raise ValueError("--suite: the self-test packs are not for runs")
            if not suites.is_baseline(s) and (ns.hard_guard or ns.scanplus_no_guard):
                raise ValueError("--hard-guard and --scanplus-no-guard do not combine with --suite: use --guard or --no-guard")
        is_fork = any(a.split("=", 1)[0] in FORK_FLAGS for a in args)
        fork_mod = self._check_fork_args(args, ns) if is_fork else None
        models = {m["name"]: m for m in self.models()}
        names = list(models)
        for n in (ns.models.split(",") if ns.models else []):
            if n not in names:
                raise ValueError(f"unknown model '{n}'; valid models: {', '.join(names) or '(none: config not readable)'}")
        # a fork runs only the module of the forked request (it never has --tests, --target or --hard-no-canary: the parent's apply)
        mods = [fork_mod] if is_fork else bench_fit.select_modules(ns.tests, ns.skip, ns.quick)    # ValueError names the valid modules
        if ns.hard_no_canary and "hard" not in mods:
            raise ValueError("--hard-no-canary needs the hard test in --tests")
        if ns.qset_full and not any(m in QSET_LABELS for m in mods):
            raise ValueError(f"--qset-full needs a question set in --tests ({', '.join(QSET_LABELS)})")
        if "juiceshop" in mods and not ns.target and not is_fork:
            raise ValueError("the juiceshop test needs --target <url> (your own local or private Juice Shop, e.g. http://10.10.10.10:3000)")
        if ns.target:
            import juiceshop_test
            try:
                juiceshop_test.resolve_target(ns.target)        # GuardError for a bad or public target
            except Exception as e:
                raise ValueError(str(e))
        if not (1 <= ns.juice_turns <= 200):
            raise ValueError("--juice-turns must be 1..200")
        sel =[models[n] for n in dict.fromkeys(ns.models.split(",") if ns.models else names)]   # no --models = every model
        remote = [m for m in sel if m["remote"]]
        for m in remote:
            if m.get("remote_error"):
                raise ValueError(f"model '{m['name']}': {m['remote_error']}")
            if m["key_env"] and not m["key_set"]:
                raise ValueError(f"model '{m['name']}': the API key variable {m['key_env']} is not set in the dashboard's environment")
        public = [m["name"] for m in remote if m["needs_consent"]]
        if ns.allow_remote and not public:
            raise ValueError("--allow-remote is only for a hosted endpoint that needs consent; none of the selected models has one")
        if public and not ns.allow_remote:
            import runqueue
            raw = self.entries()
            raise runqueue.ConsentRequired(bench_fit.remote_notice([(n, raw.get(n) or {"endpoint": ""}) for n in public], mods) + "  Tick the confirmation to run it.")
        ns.remote_only, ns.modules = bool(sel) and len(remote) == len(sel), list(mods)
        for c in (ns.ctx.split(",") if ns.ctx else []):
            if not c.strip().isdigit() or int(c) < 512:
                raise ValueError("--ctx must be comma-separated integers of at least 512")
        if not (1 <= ns.repeat <= 50):
            raise ValueError("--repeat must be 1..50")
        if ns.rerun not in (None, "always", "never"):
            raise ValueError("--rerun must be always or never")
        bench_fit.check_sampling({"temperature": ns.temp, "top_p": ns.top_p, "top_k": ns.top_k, "min_p": ns.min_p,
                                  "repeat_penalty": ns.repeat_penalty})     # ValueError names the value and its range
        flag = bench_fit.check_effort(ns.effort)
        if remote and not is_fork:      # what engine/cli.py refuses, refused before the run starts (a fork takes its parent's effort)
            raw = self.entries()
            for m in remote:
                e = raw.get(m["name"]) or {}
                why = bench_fit.effort_refusal(e, flag if ns.effort is not None else "" if ns.no_profile else bench_fit.check_effort(e.get("effort")))
                if why:
                    raise ValueError(f"model '{m['name']}': {why}")
        return ns

    def _check_fork_args(self, args, ns):
        """The fork flags, wherever args come from (a queue item, a hand-written launch): all three once each, a live recording
        id, a request number of that recording, an existing .txt file directly inside <results>/forks/, and besides them one
        --models, one --ctx and, for a hosted endpoint that needs consent, one --allow-remote (validate() then requires it, as
        for any launch; it is never inferred from the parent).  Returns the module of the forked request: the only test a
        fork runs, so validate() checks the port rule and names the test in the consent notice by it."""
        flags = [a.split("=", 1)[0] for a in args if a.startswith("-")]
        if any(flags.count(f) != 1 for f in FORK_FLAGS):
            raise ValueError("--fork-from, --fork-rid and --fork-system-file go together, once each")
        other = [f for f in flags if f not in FORK_FLAGS]
        if any(f not in ("--models", "--ctx", "--allow-remote") for f in other) or len(other) != len(set(other)):
            raise ValueError("a fork takes its settings from the parent recording: besides the fork flags only one --models and one --ctx (and --allow-remote for a hosted endpoint) are allowed")
        if not isinstance(ns.fork_from, str) or not LIVE_ID_RE.fullmatch(ns.fork_from) or WIN_RESERVED_RE.match(ns.fork_from):
            raise ValueError("--fork-from must be a live recording id")
        raw = ""
        for i, a in enumerate(args):
            if a == "--fork-rid":
                raw = args[i + 1] if i + 1 < len(args) else ""
            elif a.startswith("--fork-rid="):
                raw = a.split("=", 1)[1]
        if not re.fullmatch(r"[0-9]{1,12}", raw):
            raise ValueError("--fork-rid must be a request number (digits only)")
        if not self._fork_file(ns.fork_system_file or "", existing=True):
            raise ValueError("--fork-system-file must be an existing .txt file directly inside <results>/forks/")
        if not ns.models or "," in ns.models or (ns.ctx and "," in ns.ctx):
            raise ValueError("a fork runs one model at one ctx: give exactly one --models name and at most one --ctx value")
        return self._fork_module(ns.fork_from, int(raw))

    def _fork_module(self, fid, rid):
        """The module of request rid in the recording <results>/live/<fid>.jsonl (how forkplay.load finds the fork point);
        ValueError when there is no such recording (a symlink is none, as in live_files) or request, or the request's module is
        not one the fork player plays (forkplay.CONTINUE_MODULES + SINGLE).  The answer is cached by (path, size, mtime, rid)."""
        import stat
        try:
            import forkplay
            playable = tuple(forkplay.CONTINUE_MODULES) + tuple(forkplay.SINGLE)
        except Exception:
            playable = ()           # no fork player: nothing can be forked
        path = os.path.join(self.results, "live", fid + ".jsonl")
        try:
            st = os.stat(path, follow_symlinks=False)
        except (OSError, ValueError):
            st = None
        if fid.endswith(CMD_SUFFIX[:-6]) or st is None or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"--fork-from: no recording {fid!r}")
        key = (path, st.st_size, st.st_mtime_ns, rid)
        mod = self._fork_mods.get(key)
        if mod is None:
            mod = self._fork_module_read(fid, rid, path)
            if len(self._fork_mods) >= 256:
                self._fork_mods.clear()
            self._fork_mods[key] = mod
        if not isinstance(mod, str) or mod not in playable:
            raise ValueError(f"request {rid} of recording {fid!r} belongs to module {mod!r}, which cannot be forked")
        return mod

    def _fork_block(self, ns):
        """The block of scan ports a fork of a scan-type request must run on: its parent's, whose ports the replayed messages
        name (0 when the recording has none).  None for any other run."""
        if ns.fork_from is None or not PORT_MODULES & set(ns.modules):
            return None
        try:
            with open(os.path.join(self.results, "live", ns.fork_from + ".jsonl"), encoding="utf-8", errors="replace") as f:
                e = next((e for e in (json.loads(f.readline()) for _ in range(50)) if e.get("ev") == "run_start"), {})
            n = (e.get("scan_block") or {}).get("block")
        except (OSError, ValueError, AttributeError):
            n = None
        return n if type(n) is int and 0 <= n <= 15 else 0

    @staticmethod
    def _fork_module_read(fid, rid, path):
        """The module field of request rid in the recording at path (any value, None when absent); ValueError when unreadable
        or there is no such request."""
        mod = None
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if '"request"' not in line:
                        continue
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(e, dict) and e.get("ev") == "request" and type(e.get("id")) is int and e["id"] == rid:
                        mod = e.get("module")
                        break
                else:
                    raise ValueError(f"--fork-rid {rid} is not a chat request of recording {fid!r}")
        except OSError:
            raise ValueError(f"--fork-from: cannot read recording {fid!r}") from None
        return mod

    def _fork_file(self, given, existing=False):
        """True if `given` is a prompt file this dashboard writes: an absolute path, named <yyyymmdd>-<hhmmss>-<4 hex>.txt,
        whose real path is directly inside <results>/forks/ (so no alternate data stream, no relative path, no link out)."""
        if not isinstance(given, str) or not os.path.isabs(given) or not FORK_FILE_RE.fullmatch(os.path.basename(given)):
            return False
        rp = os.path.realpath(given)
        return (FORK_FILE_RE.fullmatch(os.path.basename(rp)) is not None
                and os.path.normcase(os.path.dirname(rp)) == os.path.normcase(os.path.realpath(os.path.join(self.results, "forks")))
                and (not existing or os.path.isfile(rp)))

    def fork(self, body, results):
        """POST /api/control/fork {recording, rid, system, allow_remote?, remote_host?}: write the edited system prompt to
        <results>/forks/<fork id>.txt, then launch bench_fit --fork-from (or, while the run queue blocks manual launches, add
        it to the front of the queue).  A recording whose model is a hosted endpoint that needs consent is refused with the
        consent notice unless this request carries allow_remote true (the user's tick for this one fork; never taken from the
        parent run).  remote_host, when given with allow_remote, must be the model's endpoint host now (the host the user
        consented to), else 400 naming the current host.  The consent refusal is 400 {error, remote_host}: remote_host is the
        host name that check compares against.  Returns (http code, json); ValueError -> 400, OSError -> 500."""
        import secrets, runqueue
        if set(body) - {"recording", "rid", "system", "allow_remote", "remote_host"}:
            raise ValueError("unknown field (only recording, rid, system, allow_remote and remote_host are accepted)")
        if "allow_remote" in body and body["allow_remote"] is not True:      # the user's consent for this one fork: true or absent
            raise ValueError("allow_remote must be true or absent")
        if "remote_host" in body and (not isinstance(body["remote_host"], str) or not 1 <= len(body["remote_host"]) <= 255):
            raise ValueError("remote_host must be a host name of 1 to 255 characters or absent")
        fid, rid, text = body.get("recording"), body.get("rid"), body.get("system")
        if not isinstance(fid, str) or not LIVE_ID_RE.fullmatch(fid) or WIN_RESERVED_RE.match(fid) or fid not in results.live_files():
            return 404, {"error": "no such recording"}
        if type(rid) is not int or rid < 0:
            raise ValueError("rid must be an integer of at least 0")
        if not isinstance(text, str) or not 1 <= len(text) <= FORK_MAX_SYSTEM or "\0" in text:
            raise ValueError(f"system must be text of 1 to {FORK_MAX_SYSTEM} characters with no NUL")
        try:
            data = text.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("system must be valid text") from None
        evs = [e for e in (results.live_all(fid) or []) if isinstance(e, dict)]
        if not any(e.get("ev") == "request" and type(e.get("id")) is int and e["id"] == rid for e in evs):
            raise ValueError("no such request in this recording")
        rs = next((e for e in evs if e.get("ev") == "run_start"), {})
        model, ctx = rs.get("model"), rs.get("ctx")
        minfo = {m["name"]: m for m in self.models()}
        if not isinstance(model, str) or model not in minfo:
            raise ValueError(f"the recording's model {model!r} is not in the models config")
        if isinstance(ctx, bool) or not re.fullmatch(r"[0-9]{3,7}", str(ctx)) or int(ctx) < 512:
            raise ValueError(f"the recording's ctx {ctx!r} is not usable")
        cur = (minfo[model].get("endpoint_host") or "") if minfo[model].get("remote") else ""     # host name only: no URL, port or key
        if body.get("allow_remote") is True and "remote_host" in body:      # consent was given for that host: refuse another
            if body["remote_host"] != cur:
                raise ValueError(f"the consent was for another host: model '{model}' now sends to "
                                 f"{cur or 'no hosted endpoint'}; review the notice and confirm again")
        fdir = os.path.join(os.path.abspath(self.results), "forks")
        os.makedirs(fdir, exist_ok=True)
        while True:                 # create the file exclusively: a fork in the same second with the same id gets a new id
            name = f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}.txt"
            path = os.path.join(fdir, name)
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o644)
                break
            except FileExistsError:
                continue
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
        except (OSError, ValueError):
            try:
                os.remove(path)
            except (OSError, ValueError):
                pass
            raise
        args = ["--fork-from", fid, "--fork-rid", str(rid), "--fork-system-file", path, "--models", model, "--ctx", str(int(ctx))]
        if body.get("allow_remote") is True:        # launch() refuses the flag unless the model is a hosted endpoint that needs consent
            args.append("--allow-remote")

        def drop():
            try:
                os.remove(path)
            except OSError:
                pass
        try:
            if self.queue_blocks():
                iid = self.queue.add({"args": args, "note": f"fork of {fid} at request {rid}", "added_by": "user"}, front=True)["added"]
                return 200, {"queued": True, "id": iid, "fork_file": name}
            code, out = self.launch(args)
        except runqueue.ConsentRequired as e:      # the consent notice names the host it is for; the page sends it back with the tick
            drop()
            return 400, {"error": str(e), "remote_host": cur}
        except BaseException:
            drop()
            raise
        if code != 200:
            drop()
            return code, out
        return 200, {"id": out["id"], "argv": out["argv"], "fork_file": name}

    def build_cmd(self, args):
        return [sys.executable, os.path.join(HERE, "bench_fit.py"), *args]

    # -- launch / stop
    def launch(self, args, text=None):
        ns = self.validate(args)
        with self.lock:
            if self.queue_blocks():
                return 409, {"error": QUEUE_BUSY, "queue": True}
            if self.active():
                return 409, {"error": "a call is already running; stop it first", "active": self.active_cid()}
            block = self._fork_block(ns) or 0
            err = self._port_error(ns, block)
            if err:
                return 409, {"error": err}
            final = self._final_args(args, ns, "on") + (["--scan-block", str(block)] if block else [])
            return 200, {"id": self._spawn(self.build_cmd(final), text, "bench"), "argv": final}

    def _port_error(self, ns, block=0):
        """The port rules of a bench call whose scan targets use this block of ports (the caller holds self.lock): an error
        message, or None."""
        if not ns.remote_only:
            if self.port_busy(BENCH_PORT):
                return f"port {BENCH_PORT} is in use (another benchmark or llama-server is running)"
        elif PORT_MODULES & set(ns.modules):
            target = SCAN_PORT + 1000 * block
            for p in (BENCH_PORT, target):
                if self.port_busy(p):
                    return (f"port {p} is in use: a hosted-endpoint run with scan, scanplus or juiceshop needs "
                            f"ports {BENCH_PORT} and {target} free (another benchmark is running)")
        return None

    def _final_args(self, args, ns, viz):
        """The bench_fit arguments as launched.  Runs started in the same second are safe: each reserves its own result
        stamp (engine/locks.py reserve_stamp)."""
        final = list(args) + ["--viz", viz, "--color", "never", "--no-keys"]
        if ns.rerun is None:
            final += ["--rerun", "always"]
        if self.bench_config:
            final += ["--config", self.bench_config]
        return final

    def _spawn(self, cmd, text, kind):
        """Start one child process (the caller holds self.lock and has checked what else runs, and the ports)."""
        import subprocess, uuid
        cid = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]
        os.makedirs(os.path.join(self.results, "calls"), exist_ok=True)
        env = dict(os.environ, LLMBENCH_CALL_ID=cid, LLMBENCH_CALL_SOURCE="dashboard", PYTHONUNBUFFERED="1",
                   PYTHONIOENCODING="utf-8", LLMBENCH_RESULTS=self.results, LLMBENCH_CALL_KIND=kind,
                   LLMBENCH_CALL_TEXT=(str(text)[:500].replace("\0", "") if text else ""))
        out = open(os.path.join(self.results, "calls", cid + ".log"), "wb")
        try:
            proc = subprocess.Popen(cmd, cwd=HERE, stdin=subprocess.DEVNULL, stdout=out,
                                    stderr=subprocess.STDOUT, env=env,
                                    creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        finally:
            out.close()
        ch = self.children[cid] = Child(proc, cid, kind)
        threading.Thread(target=self._watch, args=(ch,), daemon=True).start()
        return cid

    def build_tune_cmd(self, args):
        return [sys.executable, os.path.join(HERE, "scripts", "tune.py"), *args]

    def tune(self, body):
        """Start tune.py for one model through the same process slot as launch (so Stop, the 409s and the console
        log work the same).  Returns (http code, json); ValueError(message) -> 400."""
        import tune
        if isinstance(body, dict) and isinstance(body.get("model"), str) and \
                (self.entries().get(body["model"]) or {}).get("endpoint"):
            raise ValueError("tune cannot run against a hosted endpoint")
        extra = sorted(set(body) - {"model", "ctx", "params", "seeds"})
        if extra:
            raise ValueError(f"unknown field: {', '.join(extra)} (only model, ctx, params and seeds are accepted)")
        if len(str(body.get("model"))) > 200:
            raise ValueError("model name too long")
        names = {m["name"]: m for m in self.models()}
        model, ctx, params, seeds = tune.check_request(names, body.get("model"), body.get("ctx"), body.get("params", list(tune.PARAMS)), body.get("seeds", 3))
        with self.lock:
            if self.queue_blocks():
                return 409, {"error": QUEUE_BUSY, "queue": True}
            if self.active():
                return 409, {"error": "a call is already running; stop it first", "active": self.active_cid()}
            if self.port_busy():
                return 409, {"error": f"port {BENCH_PORT} is in use (another benchmark or llama-server is running)"}
            t = self.last_call_start()      # tune.py names its recording by the second and reserves nothing: keep 2 s away from the last start
            if t is not None and 0 <= time.time() - t < 2:
                time.sleep(max(0.0, 2 - (time.time() - t)))
            args = ["--model", model, "--ctx", str(ctx), "--params", ",".join(params), "--seeds", str(seeds)]
            if self.bench_config:
                args += ["--config", self.bench_config]
            return 200, {"id": self._spawn(self.build_tune_cmd(args), f"tune {model} at ctx {ctx}", "tune"), "argv": args}

    def _watch(self, ch):
        """When the child ends, make sure the call log has an end line (a force-killed run cannot write its own)."""
        from engine.locks import append_line
        rc = ch.proc.wait()
        time.sleep(0.3)
        if not any(c["id"] == ch.cid and c.get("end") for c in self.calls()):
            try:
                append_line(os.path.join(self.results, "calls.jsonl"), json.dumps(
                    {"ev": "call_end", "id": ch.cid, "t": round(time.time(), 3), "exit_code": rc, "stamps": [],
                     "status": "cancelled" if ch.stopping else "error", "by": "dashboard"}))
            except OSError:
                pass

    def stop(self, ua=None, addr=None, source="Stop button"):
        """Stop the running call.  ua, addr, source: recorded as who cancelled when the call is a queue item.  With several
        queue items running nothing is stopped: each is cancelled by its id."""
        live = self.live_children()
        if not live:
            return {"stopped": False, "message": "no call is running"}
        if len(live) > 1:
            return {"stopped": False, "queue": True, "message": f"{len(live)} queue items are running; cancel one of them on the Queue page"}
        return self._stop_child(live[0], cancel_by(source, ua, addr))

    def _stop_child(self, ch, by):
        if self.queue is not None and ch.item is not None:
            try:            # a running item of the queue: the queue records it cancelled and carries on
                self.queue.cancel_running(by=by, item_id=ch.item)
                return {"stopped": True, "message": "queue item cancelled", "grace_s": self.grace, "queue": True}
            except ValueError:
                pass
        ch.stopping = True
        return {"stopped": True, "message": self._break(ch.proc), "grace_s": self.grace}

    def _break(self, p):
        """CTRL_BREAK to the child's own process group, then the forced tree kill after the grace period."""
        import signal
        try:
            os.kill(p.pid, signal.CTRL_BREAK_EVENT)      # reaches the child's own process group only
            how = "CTRL_BREAK sent"
        except (AttributeError, OSError, ValueError):
            how = "CTRL_BREAK unavailable; terminated the process tree"
            self._kill_tree(p)
        threading.Thread(target=self._force, args=(p,), daemon=True).start()
        return how

    def _force(self, p):
        try:
            p.wait(self.grace)
        except Exception:
            self._kill_tree(p)

    @staticmethod
    def _kill_tree(p):
        """Kill the child and everything below it by PID parentage (this takes its llama-server, never one by name)."""
        import subprocess
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True, timeout=20)
            else:
                p.kill()
        except Exception:
            pass

    def shutdown(self):
        if self.queue is not None:
            self.queue.stop()        # the runner first, so no next item starts while the running calls are stopped
        live = self.live_children()
        for ch in live:
            try:
                self._stop_child(ch, cancel_by("dashboard shutdown"))
            except Exception:            # one child that cannot be asked never keeps the others running
                pass
        end = time.monotonic() + self.grace + 5
        for ch in live:
            try:
                ch.proc.wait(max(0.1, end - time.monotonic()))
            except Exception:
                self._kill_tree(ch.proc)
        if self.queue is not None:
            self.queue.close()

    def open_calls(self):
        """Start times of calls that may still be running: no end record and started less than 24 h ago."""
        now = time.time()
        return [c["start"].get("t") for c in self.calls() if not c.get("end") and isinstance(c["start"].get("t"), (int, float)) and now - c["start"]["t"] < 86400]

    # -- history
    def calls(self):
        merged, order = {}, []
        try:
            with open(os.path.join(self.results, "calls.jsonl"), encoding="utf-8") as f:
                for line in f:
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    cid = e.get("id")
                    if not isinstance(cid, str) or not CALL_ID_RE.match(cid):
                        continue
                    if e.get("ev") == "call_start":
                        merged[cid] = {"id": cid, "start": e, "end": None}
                        order.append(cid)
                    elif e.get("ev") == "call_end" and cid in merged:
                        merged[cid]["end"] = e
        except OSError:
            pass
        out, live = [], {ch.cid for ch in self.live_children()}
        for cid in reversed(order):
            c, ch = merged[cid], self.children.get(cid)
            c["active"] = cid in live
            c["status"] = "running" if c["active"] else (c["end"] or {}).get("status", "unfinished")
            c["has_output"] = os.path.isfile(os.path.join(self.results, "calls", cid + ".log"))
            c["kind"] = "tune" if c["start"].get("kind") == "tune" or ch is not None and ch.kind == "tune" else "bench"
            out.append(c)
        return out

    def output(self, cid, start):
        if not CALL_ID_RE.match(cid) or (cid not in self.children and not any(c["id"] == cid for c in self.calls())):
            return None
        path = os.path.join(self.results, "calls", cid + ".log")
        try:
            with open(path, "rb") as f:
                f.seek(start)
                raw = f.read(200_000)
        except OSError:
            return {"text": "", "next": start, "active": False, "missing": True}
        ch = self.children.get(cid)
        act = ch is not None and ch.alive()
        if act and b"\n" in raw:
            raw = raw[:raw.rfind(b"\n") + 1]
        return {"text": raw.decode("utf-8", "replace"), "next": start + len(raw), "active": act}


# ---------------------------------------------------------------- HTTP
def _json_bytes(obj):
    """obj as UTF-8 strict JSON.  A recording can hold NaN, Infinity or half a surrogate pair: then they are replaced (as in kb())."""
    try:
        return json.dumps(obj, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, UnicodeEncodeError):
        obj = json.loads(json.dumps(obj, ensure_ascii=False).encode("utf-8", "replace").decode("utf-8"), parse_constant=str)
        return json.dumps(obj, ensure_ascii=False, allow_nan=False).encode("utf-8")


SEC_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}


REMOTE_REASON = "control is only available on the machine running the dashboard"
LAN_BIND = "0.0.0.0"


def _ip(addr):
    """ipaddress object for a peer address or Host literal (IPv4-mapped IPv6 unwrapped), or None."""
    import ipaddress
    try:
        ip = ipaddress.ip_address(str(addr).strip().strip("[]"))
    except ValueError:
        return None
    return ip.ipv4_mapped if getattr(ip, "ipv4_mapped", None) else ip


def is_loopback_addr(addr):
    ip = _ip(addr)
    return bool(ip and ip.is_loopback)


def is_private_addr(addr):
    """Loopback, RFC1918 (10/8, 172.16/12, 192.168/16) or link-local 169.254/16; IPv4 only apart from ::1."""
    import ipaddress
    ip = _ip(addr)
    if ip is None:
        return False
    if ip.is_loopback:
        return True
    return ip.version == 4 and any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"))


def host_allowed(header, lan=False, hostname=None):
    """Host header check (DNS-rebinding protection).  Always: 127.0.0.1, localhost, [::1].  With --lan also an IPv4
    literal in the private ranges, or this machine's own host name (with or without .local).  Nothing else."""
    host = (header or "").strip().lower()
    h = host.rsplit(":", 1)[0] if not host.startswith("[") else host.split("]")[0] + "]"
    if h in ("127.0.0.1", "localhost", "[::1]"):
        return True
    if not lan or not h:
        return False
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", h):
        return is_private_addr(h)
    if hostname is None:
        import socket
        hostname = socket.gethostname()
    name = (hostname or "").strip().lower()
    return bool(name) and h in (name, name + ".local")


def bind_address(host, lan):
    """The address to bind: 127.0.0.1 unless --lan, which serves the private network (0.0.0.0)."""
    return LAN_BIND if lan else check_bind(host)


def lan_addresses():
    """This machine's private, non-loopback IPv4 addresses (for the start-up banner)."""
    import socket
    out = []
    try:
        for a in socket.gethostbyname_ex(socket.gethostname())[2]:
            if is_private_addr(a) and not is_loopback_addr(a) and a not in out:
                out.append(a)
    except OSError:
        pass
    return out


# ---------------------------------------------------------------- remote login (--lan + --control + a password)
AUTH_FILE = os.path.join(HERE, ".dashboard-auth.json")      # salted hash only; git-ignored; written by --set-password
PASSWORD_MIN = 10
SESSION_S = 12 * 3600        # a remote session lasts this long; sessions live in memory only (a restart logs everyone out)
LOCK_AFTER, LOCK_BASE_S, LOCK_MAX_S = 5, 300, 3600      # failures before a lockout; first lockout; longest lockout
FAIL_DELAY_S = 0.5           # every failed login answers this much later
COOKIE = "bench_session"
LOGIN_REASON = "login required: unlock control with the dashboard password"


def hash_password(password, salt=None):
    """{"v", "kdf", parameters, "salt", "hash"} for a password: scrypt, or PBKDF2-SHA256 (600000 rounds) without it."""
    import hashlib, secrets
    salt = salt or secrets.token_bytes(16)
    pw = password.encode("utf-8")
    if hasattr(hashlib, "scrypt"):
        rec = {"v": 1, "kdf": "scrypt", "n": 2 ** 14, "r": 8, "p": 1}
        digest = hashlib.scrypt(pw, salt=salt, n=rec["n"], r=rec["r"], p=rec["p"], dklen=32)
    else:
        rec = {"v": 1, "kdf": "pbkdf2_sha256", "iterations": 600000}
        digest = hashlib.pbkdf2_hmac("sha256", pw, salt, rec["iterations"], dklen=32)
    rec.update({"salt": salt.hex(), "hash": digest.hex()})
    return rec


def _auth_ok(rec):
    """True when a stored record has a known shape and sane parameters (a damaged or edited file never verifies)."""
    try:
        if not isinstance(rec, dict) or rec.get("v") != 1 or len(bytes.fromhex(rec["salt"])) < 8 or len(bytes.fromhex(rec["hash"])) != 32:
            return False
        if rec.get("kdf") == "scrypt":
            return rec["n"] in (2 ** 14, 2 ** 15, 2 ** 16, 2 ** 17) and rec["r"] == 8 and rec["p"] in (1, 2)
        return rec.get("kdf") == "pbkdf2_sha256" and isinstance(rec["iterations"], int) and 600000 <= rec["iterations"] <= 5000000
    except (KeyError, TypeError, ValueError):
        return False


def verify_password(password, rec):
    import hashlib
    if not isinstance(password, str) or not 1 <= len(password) <= 1024 or not _auth_ok(rec):
        return False
    pw, salt = password.encode("utf-8"), bytes.fromhex(rec["salt"])
    try:
        if rec["kdf"] == "scrypt":
            digest = hashlib.scrypt(pw, salt=salt, n=rec["n"], r=rec["r"], p=rec["p"], dklen=32, maxmem=256 * 1024 * 1024)
        else:
            digest = hashlib.pbkdf2_hmac("sha256", pw, salt, rec["iterations"], dklen=32)
    except (ValueError, AttributeError, MemoryError):
        return False
    return hmac.compare_digest(digest, bytes.fromhex(rec["hash"]))


def load_auth(path=None):
    """The stored password record, or None when there is no (valid) file."""
    try:
        with open(path or AUTH_FILE, encoding="utf-8") as f:
            rec = json.load(f)
    except (OSError, ValueError):
        return None
    return rec if _auth_ok(rec) else None


def save_auth(password, path=None):
    """Store the salted hash of a password (never the password).  ValueError when it is too short."""
    if not isinstance(password, str) or len(password) < PASSWORD_MIN:
        raise ValueError(f"the password must have at least {PASSWORD_MIN} characters")
    if len(password) > 1024:
        raise ValueError("the password must have at most 1024 characters")
    path = path or AUTH_FILE
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(hash_password(password), f, indent=2)
    os.replace(tmp, path)


def clear_auth(path=None):
    try:
        os.remove(path or AUTH_FILE)
        return True
    except OSError:
        return False


def set_password_cli(path=None, ask=None, out=print):
    """--set-password: ask twice without echo, store the hash.  Returns the exit code."""
    import getpass
    ask = ask or getpass.getpass
    try:
        a = ask(f"New dashboard password for remote devices (at least {PASSWORD_MIN} characters, not shown): ")
        b = ask("Repeat it: ")
    except (EOFError, KeyboardInterrupt):
        out("cancelled; nothing changed")
        return 1
    if a != b:
        out("the two entries differ; nothing changed")
        return 1
    try:
        save_auth(a, path)
    except ValueError as e:
        out(f"{e}; nothing changed")
        return 1
    out(f"password hash written to {path or AUTH_FILE} (the password itself is not stored). Remote control needs the dashboard to run with --lan --control.")
    return 0


class Auth:
    """Remote sessions and the login rate limit.  Sessions are random ids held in memory and bound to the client address."""
    def __init__(self, path=None, clock=time.time, sleep=time.sleep, log=None):
        self.path, self.clock, self.sleep = path, clock, sleep
        self.log = log or (lambda s: print(s, flush=True))
        self.sessions, self.fails, self.lock = {}, {}, threading.Lock()

    def available(self):
        return load_auth(self.path) is not None

    def _stamp(self):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.clock()))

    def login(self, addr, password):
        """(ok, message, session id).  The password is compared in constant time and is never logged or kept."""
        import secrets
        now = self.clock()
        with self.lock:
            f = self.fails.get(addr) or {"n": 0, "until": 0}
            if now < f["until"]:
                return False, f"too many failed attempts from this device; try again in {int((f['until'] - now) // 60) + 1} min", None
            rec = load_auth(self.path)
            if rec is None:
                return False, "no dashboard password is set", None
        good = verify_password(password, rec)
        with self.lock:
            if good:
                self.fails.pop(addr, None)
                sid = secrets.token_urlsafe(32)
                self.sessions = {k: v for k, v in self.sessions.items() if v[0] > now}
                self.sessions[sid] = (now + SESSION_S, addr)
                self.log(f"[auth] {self._stamp()} login ok from {addr}")
                return True, "", sid
            f = self.fails.get(addr) or {"n": 0, "until": 0}
            f["n"] += 1
            msg = "wrong password"
            if f["n"] >= LOCK_AFTER:
                dur = min(LOCK_MAX_S, LOCK_BASE_S * 2 ** (f["n"] - LOCK_AFTER))
                f["until"] = now + dur
                msg += f"; this device is locked out for {dur // 60} min"
            self.fails[addr] = f
            self.log(f"[auth] {self._stamp()} login FAILED from {addr} (failure {f['n']})")
        self.sleep(FAIL_DELAY_S)
        return False, msg, None

    def valid(self, sid, addr):
        if not sid:
            return False
        with self.lock:
            s = self.sessions.get(sid)
            if s is None or s[0] <= self.clock():
                self.sessions.pop(sid, None)
                return False
            return hmac.compare_digest(s[1], addr)

    def logout(self, sid):
        with self.lock:
            return self.sessions.pop(sid, None) is not None


def make_handler(results, ctl, lan=False, auth=None):
    class H(BaseHTTPRequestHandler):
        server_version = "bench-dashboard"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *a):
            if os.environ.get("BENCH_DASH_VERBOSE"):
                sys.stderr.write("[dash] " + fmt % a + "\n")

        def _send(self, code, body, ctype, head=False, extra=None):
            zipped = {}
            if len(body) >= 16384 and ctype.startswith("application/json") and any(
                    e.split(";")[0].strip().lower() == "gzip" and not re.search(r";\s*q=0(\.0*)?\s*$", e, re.I)
                    for e in (self.headers.get("Accept-Encoding") or "").split(",")):
                body = gzip.compress(body, 6, mtime=0)
                zipped = {"Content-Encoding": "gzip", "Vary": "Accept-Encoding"}
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in list(self._sec_headers().items()) + list((extra or {}).items()) + list(zipped.items()):
                self.send_header(k, v)
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def _monitor_url(self):
            """The agent monitor's address while it runs, for a client on this PC only (not the wider private-address test)."""
            port = self.server.agent_monitor.port if self._client() in ("127.0.0.1", "::1") else None
            return f"http://127.0.0.1:{port}" if port else None

        def _sec_headers(self):
            """SEC_HEADERS; the agent monitor, where the client gets its address, may be shown in a frame."""
            url, name = self._monitor_url(), "Content-Security-Policy"
            return {**SEC_HEADERS, name: f"{SEC_HEADERS[name]}; frame-src {url}"} if url else SEC_HEADERS

        def _json(self, obj, code=200, head=False, extra=None):
            body = _json_bytes(obj)
            memo = self.__dict__.pop("_memo", None)
            if memo:
                try:
                    if code == 200:
                        memo[0].put(memo[1], body)
                finally:
                    memo[0].release(memo[1])
            self._send(code, body, "application/json; charset=utf-8", head, extra)

        def _cached(self, name, key, head):
            """Answer from the derived-results cache (True), or arm _json to store the answer it is about to send (False).
            The signature is read before computing, so a change during the computation just leaves a stale-keyed entry."""
            full = (name, key, results.sig())
            body, owner = results.memo.claim(full)
            if body is None:
                if owner:
                    self._memo = (results.memo, full)
                return False
            self._send(200, body, "application/json; charset=utf-8", head)
            return True

        # -- remote devices (--lan): read-only unless --control is on, a password is set and the device has logged in
        def _sid(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == COOKIE and re.fullmatch(r"[A-Za-z0-9_-]{20,100}", v):
                    return v
            return ""

        def _login_available(self):
            return bool(lan and ctl.enabled and auth is not None and auth.available())

        def _remote_ok(self):
            """A non-loopback client that may use control: private address, login available, valid session for this address."""
            c = self._client()
            return bool(self._login_available() and is_private_addr(c) and not is_loopback_addr(c) and auth.valid(self._sid(), c))

        def _session(self, path):
            """POST /api/login {password} and POST /api/logout (remote devices; only with --lan)."""
            self.close_connection = True
            if not lan:
                return self._json({"error": "not found"}, 404)
            host, origin, client = (self.headers.get("Host") or "").strip().lower(), self.headers.get("Origin"), self._client()
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            bad = ("client address not allowed (private network only)" if not is_private_addr(client) else
                   "bad host" if not self._host_ok() else
                   "content type must be application/json" if ctype != "application/json" else
                   "foreign origin" if origin is not None and origin.lower() != "http://" + host else None)
            if bad:
                return self._json({"error": bad}, 403)
            try:
                n = int(self.headers.get("Content-Length") or "")
                body = json.loads(self.rfile.read(n)) if 0 <= n <= 4096 else None
            except ValueError:
                body = None
            if not isinstance(body, dict):
                return self._json({"error": "body must be a small JSON object"}, 400)
            gone = {"Set-Cookie": f"{COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"}
            if path == "/api/logout":
                if auth is not None:
                    auth.logout(self._sid())
                return self._json({"ok": True}, 200, extra=gone)
            if is_loopback_addr(client):
                return self._json({"error": "no login is needed on the machine running the dashboard"}, 400)
            if not self._login_available():
                return self._json({"error": REMOTE_REASON}, 403)
            good, msg, sid = auth.login(client, body.get("password"))
            if not good:
                return self._json({"error": msg}, 403, extra=gone)
            return self._json({"ok": True, "hours": SESSION_S // 3600}, 200,
                              extra={"Set-Cookie": f"{COOKIE}={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_S}"})

        def _host_ok(self):
            return host_allowed(self.headers.get("Host"), lan)

        def _client(self):
            """The socket peer address (never a header).  The self-test may set server._test_client to simulate a remote device."""
            return getattr(self.server, "_test_client", None) or self.client_address[0]

        def _handle(self, head):
            if lan and not is_private_addr(self._client()):
                return self._json({"error": "client address not allowed (private network only)"}, 403, head)
            if not self._host_ok():
                return self._json({"error": "bad host"}, 403, head)
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            m = PAGE_RE.match(path)
            page = PAGE_FILES.get(m.group(1)) if m else None
            if page:
                with open(page, "rb") as f:
                    return self._send(200, f.read(), "text/javascript; charset=utf-8", head)
            if path in STATIC:
                fn, ct = STATIC[path]
                try:
                    with open(os.path.join(STATIC_DIR, fn), "rb") as f:
                        body = f.read()
                except OSError:
                    return self._json({"error": "not found"}, 404, head)
                return self._send(200, body, ct, head)
            if path == "/api/about":
                return self._json(about_info(), 200, head)
            if path == "/api/docs":
                return self._json(docs_list(), 200, head)
            if path.startswith("/api/docs/"):
                d = docs_one(path[len("/api/docs/"):])
                return self._json(d, 200, head) if d else self._json({"error": "not found"}, 404, head)
            if path == "/api/runs":
                import scores
                locked = not is_loopback_addr(self._client()) and not self._remote_ok()     # a locked remote device: no run names
                if self._cached(path, "locked" if locked else repr(results.run_names.signature()), head):
                    return
                rows, _ = results.snapshot()
                cfg, err = results.scoring()
                metrics = results.registry(rows)
                if not locked:
                    results.add_run_names(rows, "id")
                return self._json({"rows": results.with_scores(rows), "metrics": metrics,
                                   "modules": MODULE_LABELS, "module_order": MODULE_ORDER, "scoring": scores.public_config(cfg, err),
                                   "results_dir": results.folder, "generated": time.time()}, 200, head)
            if path in ("/api/configs", "/api/config-cases", "/api/ranks", "/api/leaderboard"):
                import scores
                q = urllib.parse.parse_qs(parsed.query)
                one = lambda k: (q.get(k, [""])[0] or "")
                if any(len(one(k)) > 4000 for k in q) or not re.fullmatch(r"[a-z]{0,20}", one("module")) or not re.fullmatch(r"[A-Za-z0-9_:.\-]{0,120}", one("by")):
                    return self._json({"error": "bad query"}, 400, head)
                if self._cached(path, tuple(sorted((k, tuple(v)) for k, v in q.items())), head):
                    return
                rows, index = results.filtered(q)
                cfg, err = results.scoring()
                lrows = rows if one("dev") == "1" else [r for r in rows if not r.get("suite_dev")]   # dev-suite rows stay off the Leaderboard unless dev=1
                if path == "/api/ranks":
                    return self._json({"ranks": scores.run_ranks(rows, cfg, strict=one("strict") == "1")}, 200, head)
                if path == "/api/configs":
                    return self._json({"configs": scores.aggregate(rows, cfg, results.run_stats), "runs": len(rows), "failed": sum(1 for r in rows if r["status"] != "ok"),
                                       "recorded": sum(1 for r in rows if r["status"] == "ok" and results.run_stats(r)["recorded"]), "ok": sum(1 for r in rows if r["status"] == "ok"),
                                       "scoring": scores.public_config(cfg, err), "modules": MODULE_LABELS}, 200, head)
                if path == "/api/config-cases":
                    mine = [r for r in rows if scores.config_key(r) == one("key") and scores.rankable(r) and one("module") in (r.get("modules") or [])]
                    if not one("module") or not mine:
                        return self._json({"error": "unknown configuration or module"}, 404, head)
                    return self._json(results.config_cases(mine, index, one("module")), 200, head)
                by, unit = one("by") or "total", "run" if one("unit") == "run" else "config"
                kind, _, rest = by.partition(":")
                if kind not in ("total", "d", "m", "c", "s") or (kind == "d" and rest not in cfg["domains"]) or (kind in ("m", "c") and rest.split(":")[0] not in scores.MODULES) \
                        or (kind == "s" and rest not in ("gen", "pre")) or (kind == "total" and rest):
                    return self._json({"error": "unknown ranking"}, 400, head)
                memo = {}
                def rates(rs, module):
                    k = (module, tuple(r["id"] for r in rs))
                    if k not in memo:
                        memo[k] = {c["id"]: {"pass": c["pass"], "n": c["n"], "label": c["label"]} for c in results.config_cases(rs, index, module)["cases"]}
                    return memo[k]
                st = one("strict") == "1"
                lb = scores.leaderboard(lrows, cfg, by, unit, results.run_stats, rates, strict=st)
                brief = lambda e: {k: e[k] for k in ("config", "key", "model", "shown_model", "ctx", "settings", "score", "n", "rank", "single", "suite", "suite_v", "suite_dev")}
                # who leads each test: per module always; per case of the chosen module (largest comparable group only)
                lb["module_leaders"] = []
                for m in scores.MODULES:
                    g = scores.leaderboard(lrows, cfg, "m:" + m, "config", strict=st)["groups"]
                    if g:
                        lb["module_leaders"].append({"module": m, "group": g[0]["label"], "entries": len(g[0]["entries"]), "other_groups": len(g) - 1, "top": [brief(e) for e in g[0]["entries"][:3]]})
                lb["case_leaders"] = []
                if kind in ("m", "c"):
                    mod = rest.split(":")[0]
                    g = scores.leaderboard(lrows, cfg, "m:" + mod, "config", strict=st)["groups"]
                    by_id = {r["id"]: r for r in lrows}
                    per = [(e, rates([by_id[i] for i in e["runs"] if i in by_id and mod in (by_id[i].get("modules") or [])], mod)) for e in (g[0]["entries"] if g else [])]
                    order = []
                    for _e, rt in per:
                        order += [c for c in rt if c not in order]
                    for cid in order:
                        have = [(e, rt[cid]) for e, rt in per if cid in rt and rt[cid]["n"]]
                        if not have:
                            continue
                        best = max(100.0 * v["pass"] / v["n"] for _e, v in have)
                        lead = [e for e, v in have if 100.0 * v["pass"] / v["n"] == best]
                        lb["case_leaders"].append({"id": cid, "label": have[0][1]["label"], "configs": len(have), "best": round(best, 1), "leaders": len(lead),
                                                   "top": [{"config": e["config"], "model": e["model"], "shown_model": e["shown_model"], "ctx": e["ctx"], "settings": e["settings"]} for e in lead[:3]],
                                                   "mean": round(sum(100.0 * v["pass"] / v["n"] for _e, v in have) / len(have), 1)})
                cases = []
                if kind in ("m", "c"):
                    mod = rest.split(":")[0]
                    cases = [{"id": c["id"], "label": c["label"]} for c in results.config_cases([r for r in lrows if r["status"] == "ok" and mod in (r.get("modules") or [])][:60], index, mod)["cases"]]
                lb.update({"cases": cases, "runs": len(rows), "failed": sum(1 for r in rows if r["status"] != "ok"), "scoring": scores.public_config(cfg, err), "modules": MODULE_LABELS})
                return self._json(lb, 200, head)
            if path in ("/api/scores", "/api/cases"):
                q = urllib.parse.parse_qs(parsed.query)
                ids = [x for x in q.get("ids", [""])[0].split(",") if x]
                module = q.get("module", [""])[0]
                if not ids or len(ids) > MAX_IDS or not all(RUN_ID_RE.match(x) for x in ids) or (path == "/api/cases" and not re.fullmatch(r"[a-z]{1,20}", module)):
                    return self._json({"error": f"ids must be 1 to {MAX_IDS} run ids" + (" and module a module name" if path == "/api/cases" else "")}, 400, head)
                if path == "/api/scores":
                    return self._json(results.scores_for(set(ids), q.get("common", ["0"])[0] == "1"), 200, head)
                return self._json({"module": module, "runs": results.cases_for(set(ids), module)}, 200, head)
            parts = [urllib.parse.unquote(p) for p in path.split("/")[1:]]
            if parts == ["api", "live"]:
                files = results.live_list()
                if is_loopback_addr(self._client()) or self._remote_ok():     # a locked remote device: no run names
                    results.add_run_names(files, "id")
                return self._json({"files": files, "now": time.time()}, 200, head)
            if len(parts) == 4 and parts[:2] == ["api", "live"] and parts[3] == "fill":
                try:
                    d = results.live_fill(parts[2]) if LIVE_ID_RE.match(parts[2]) else None
                except (ValueError, OSError):
                    d = None
                return self._json(d, 200, head) if d is not None else self._json({"error": "not found"}, 404, head)
            if len(parts) == 4 and parts[:2] == ["api", "live"] and parts[3] == "cmds":
                try:
                    d = results.live_cmds(parts[2])
                except (ValueError, OSError):
                    d = None
                return self._json(d, 200, head) if d is not None else self._json({"error": "not found"}, 404, head)
            if len(parts) == 3 and parts[:2] == ["api", "live"]:
                try:
                    start = max(0, int(urllib.parse.parse_qs(parsed.query).get("from", ["0"])[0]))
                    d = results.live_events(parts[2], start) if LIVE_ID_RE.match(parts[2]) else None
                    if d is not None:
                        d.update(results.live_extra(parts[2]))
                        d["held"] = results.held(parts[2])
                        d["ending"] = results.ending(parts[2])
                        d["force_ending"] = results.force_ending(parts[2])
                except (ValueError, OSError):
                    d = None
                return self._json(d, 200, head) if d is not None else self._json({"error": "not found"}, 404, head)
            if len(parts) == 3 and parts[:2] == ["api", "kb"]:      # the Knowledge base page: gated like /api/live (run content)
                try:
                    d = results.kb(parts[2]) if LIVE_ID_RE.match(parts[2]) else None
                except (ValueError, OSError):
                    d = None
                return self._json(d, 200, head) if d is not None else self._json({"error": "not found"}, 404, head)
            if len(parts) == 6 and parts[:2] == ["api", "kb"] and parts[3] == "item":      # one item of it: gated the same
                try:
                    d = results.kb_item(parts[2], parts[4], parts[5]) if LIVE_ID_RE.match(parts[2]) and parts[4] in ("hard", "scan", "scanplus") else None
                except (ValueError, OSError, KeyError):
                    d = None
                return self._json(d, 200, head) if d is not None else self._json({"error": "not found"}, 404, head)
            if parts == ["api", "tap"]:                             # tap logs: gated like /api/live and /api/kb (prompts and replies)
                return self._json(dict(results.tap_list(), now=time.time()), 200, head)
            if len(parts) == 3 and parts[:2] == ["api", "tap"]:
                try:
                    q = urllib.parse.parse_qs(parsed.query)
                    after = max(0, int(q.get("after", ["0"])[0]))
                    tail = int(q["tail"][0]) if "tail" in q else None
                    d = results.tap_events(parts[2], after, tail) if LIVE_ID_RE.match(parts[2]) else None
                except (ValueError, OSError):
                    d = None
                return self._json(d, 200, head) if d is not None else self._json({"error": "not found"}, 404, head)
            if len(parts) == 5 and parts[:2] == ["api", "tap"] and parts[3] == "blob":
                try:
                    d = results.tap_blob(parts[2], parts[4]) if re.fullmatch(r"[0-9a-f]{16}", parts[4]) and LIVE_ID_RE.match(parts[2]) else None
                except (ValueError, OSError):
                    d = None
                return self._json(d, 200, head) if d is not None else self._json({"error": "not found"}, 404, head)
            if parts[:2] == ["api", "prompts"] and len(parts) in (2, 3):     # saved prompts: gated like /api/live (run content)
                v = urllib.parse.parse_qs(parsed.query).get("version", [""])[0]
                if len(parts) == 3 and v and not re.fullmatch(r"[1-9][0-9]{0,8}", v):
                    return self._json({"error": "version must be a whole number of at least 1"}, 400, head)
                try:
                    return self._json(ctl.prompts.list() if len(parts) == 2 else ctl.prompts.get(parts[2], int(v) if v else None), 200, head)
                except prompts_store.PromptError as e:
                    return self._json({"error": str(e)}, e.code, head)
                except OSError:                 # a fixed sentence: the OS text would show the folder's absolute path
                    return self._json({"error": PROMPTS_DISK_READ}, 500, head)
            if parts[:2] == ["api", "modules"] and len(parts) in (2, 3):     # uploaded modules: read like /api/prompts; nothing is imported
                try:
                    return self._json(ctl.modules.list() if len(parts) == 2 else ctl.modules.get(parts[2]), 200, head)
                except modules_store.ModuleError as e:
                    return self._json({"error": str(e)}, e.code, head)
                except OSError:
                    return self._json({"error": MODULES_DISK_READ}, 500, head)
            if parts == ["api", "trash"]:
                return self._json({"trash": results.trash_list()}, 200, head)
            if parts == ["api", "suites"]:
                try:
                    import suites
                    packs = suites.available()
                except Exception:
                    packs = []
                for p in packs:      # summary (the file's docstring) and SETTINGS; a pack that cannot be read keeps its bare entry
                    try:
                        import ast
                        path = suites.pack_file(p["suite"], p["version"])
                        with open(path, encoding="utf-8") as f:
                            doc = ast.get_docstring(ast.parse(f.read())) or ""
                        p.update(summary=" ".join(doc.split())[:600], settings=getattr(suites._read(path), "SETTINGS", None) or {})
                    except Exception:
                        pass
                bl = {"suite": "baseline", "version": "1", "dev": False, "settings": {},
                      "summary": "The tests as shipped: no pack changes the prompts, tools or settings."}
                return self._json({"suites": [bl] + packs}, 200, head)
            if parts == ["api", "tune"]:
                return self._json({"files": results.tune_list(), "now": time.time()}, 200, head)
            if len(parts) == 3 and parts[:2] == ["api", "tune"]:
                try:
                    d = results.tune_events(parts[2]) if LIVE_ID_RE.match(parts[2]) else None
                except (ValueError, OSError):
                    d = None
                return self._json(d, 200, head) if d is not None else self._json({"error": "not found"}, 404, head)
            if parts == ["api", "config-editor"]:
                if not is_loopback_addr(self._client()):
                    return self._json({"error": CFG_LOCAL}, 403, head)
                if not ctl.enabled:
                    return self._json({"error": "not found"}, 404, head)
                try:
                    return self._json(ctl.config_view(), 200, head)
                except (OSError, ValueError) as e:
                    return self._json({"error": f"could not read the models config: {e}"}, 500, head)
            if parts == ["api", "settings"]:
                if not ctl.enabled:
                    return self._json({"error": "not found"}, 404, head)
                local = is_loopback_addr(self._client())
                if not local and not self._remote_ok():         # a locked remote device (--lan)
                    return self._json({"error": LOGIN_REASON if self._login_available() else REMOTE_REASON}, 403, head)
                return self._json(ctl.settings_view(local), 200, head)       # writable only on this machine
            if parts == ["api", "control", "info"]:
                info = ctl.info()
                info["config_editor"] = bool(ctl.enabled and is_loopback_addr(self._client()))
                if not is_loopback_addr(self._client()):      # a remote device (--lan): no token and no control unless it has logged in
                    if self._remote_ok():
                        info.update({"login_available": True, "remote_session": True})
                    else:
                        avail = self._login_available()
                        info.update({"token": "", "control": False, "reason": LOGIN_REASON if avail else REMOTE_REASON, "login_available": avail})
                        for m in info.get("models") or []:
                            for k in ("endpoint_host", "api_model", "key_env", "key_set", "remote_error"):
                                m.pop(k, None)
                return self._json(info, 200, head)
            if parts == ["api", "calls"]:
                cs = ctl.calls()
                if not is_loopback_addr(self._client()) and not self._remote_ok():     # a locked remote device: an allow-list, so a new field stays hidden
                    cs = [{"id": c["id"], "start": {"t": c["start"].get("t")}, "end": c["end"] and {k: c["end"].get(k) for k in ("t", "seconds", "stamps")},
                           "status": c["status"], "active": c["active"]} for c in cs]
                return self._json({"calls": cs}, 200, head)
            if parts == ["api", "lanes"]:       # like /api/queue "lanes": nothing for a locked LAN client
                locked = not is_loopback_addr(self._client()) and not self._remote_ok()
                return self._json({"lanes": None if locked else ctl.lane_models()}, 200, head)
            if parts == ["api", "monitor", "info"]:
                mon, url = self.server.agent_monitor, self._monitor_url()
                return self._json({"enabled": mon.enabled, "running": mon.port is not None, "url": url + "/" if url else None}, 200, head)
            if parts == ["api", "alerts"]:      # call events are gated like /api/tap; a locked LAN client gets none on lanes' models and queue items
                locked = not is_loopback_addr(self._client()) and not self._remote_ok()
                everything = urllib.parse.parse_qs(parsed.query).get("dismissed", [""])[0] == "1"
                return self._json(self.server.alerts.store.view(everything, alerts.LAN_HIDDEN if locked else ()), 200, head)
            if parts == ["api", "queue"]:
                if ctl.queue is None:
                    return self._json({"error": "queue not available"}, 404, head)
                st = ctl.queue.state()
                if not is_loopback_addr(self._client()) and not self._remote_ok():     # a locked remote device: no arguments or notes
                    st.pop("path", None)
                    for it in st.get("items") or []:
                        for k in ("args", "argv", "note"):
                            it.pop(k, None)
                        it.update(reason=None, error=None)            # they can quote arguments
                    st["last_error"] = None
                    for r in st["running"]:
                        r["lanes"] = None
                    st["lanes"] = None
                    for w in [*st["waits"], *([st["waiting_on"]] if st["waiting_on"] else [])]:
                        w["reasons"] = [("the model's server is not answering" if x.endswith(" is not answering") else "the model's server is busy with another client")
                                        if x.startswith("lane ") else x for x in w["reasons"]]
                return self._json(st, 200, head)
            if len(parts) == 4 and parts[:2] == ["api", "call"] and parts[3] == "output":
                if not is_loopback_addr(self._client()) and not self._remote_ok():     # a locked remote device: the console quotes names and arguments
                    return self._json({"error": LOGIN_REASON if self._login_available() else REMOTE_REASON}, 403, head)
                try:
                    d = ctl.output(parts[2], max(0, int(urllib.parse.parse_qs(parsed.query).get("from", ["0"])[0])))
                except ValueError:
                    d = None
                return self._json(d, 200, head) if d is not None else self._json({"error": "not found"}, 404, head)
            if len(parts) == 3 and parts[:2] == ["api", "run"]:
                rows, index = results.snapshot()
                for r in rows:
                    if r["id"] == parts[2]:
                        import scores
                        row = results.with_scores([r])[0]
                        row["ranks"] = scores.run_ranks(results.with_scores(rows), results.scoring()[0]).get(r["id"])     # computed now, never stored
                        return self._json({"row": row, "details": sorted(index.get(r["id"], {}))}, 200, head)
                return self._json({"error": "not found"}, 404, head)
            if len(parts) == 4 and parts[:2] == ["api", "detail"]:
                try:
                    d = results.detail(parts[2], parts[3])
                except (OSError, ValueError):
                    d = None
                if d is None:
                    return self._json({"error": "not found"}, 404, head)
                return self._json(d, 200, head)
            return self._json({"error": "not found"}, 404, head)

        def _memo_abandon(self):
            """An answer that was claimed but never sent (a raised error): let a waiting request compute it instead."""
            memo = self.__dict__.pop("_memo", None)
            if memo:
                memo[0].release(memo[1])

        def do_GET(self):
            try:
                self._handle(False)
            finally:
                self._memo_abandon()

        def do_HEAD(self):
            try:
                self._handle(True)
            finally:
                self._memo_abandon()

        def _deny(self):
            self._json({"error": "read-only"}, 405)
        do_PUT = do_DELETE = do_PATCH = _deny

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            if path in ("/api/login", "/api/logout"):
                return self._session(path)
            if path not in ("/api/control/translate", "/api/control/launch", "/api/control/stop", "/api/control/model-profile", "/api/control/tune",
                            "/api/control/delete-runs", "/api/control/restore-runs", "/api/control/hold", "/api/control/release",
                            "/api/control/end-test", "/api/control/force-end", "/api/control/test-cmd", "/api/control/fork", *("/api/control/queue/" + op for op in QUEUE_OPS),
                            *("/api/control/config/" + op for op in CFG_OPS), SETTINGS_SAVE, *(PROMPTS_POST + op for op in prompts_store.OPS),
                            *(MODULES_POST + op for op in modules_store.OPS), ALERTS_DISMISS):
                self.close_connection = True
                return self._deny()
            # state-changing requests: loopback Host, JSON content type, the startup token, and (if sent) our own Origin
            host = (self.headers.get("Host") or "").strip().lower()
            origin = self.headers.get("Origin")
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            bad = ("client address not allowed (private network only)" if lan and not is_private_addr(self._client()) else
                   CFG_LOCAL if (path.startswith("/api/control/config/") or path == SETTINGS_SAVE or path.startswith(MODULES_POST)) and not is_loopback_addr(self._client()) else
                   (LOGIN_REASON if self._login_available() else REMOTE_REASON) if not is_loopback_addr(self._client()) and not self._remote_ok() else
                   "bad host" if not self._host_ok() else
                   "content type must be application/json" if ctype != "application/json" else
                   "missing or wrong token" if not hmac.compare_digest((self.headers.get("X-Bench-Token") or "").encode("utf-8"), ctl.token.encode()) else
                   "foreign origin" if origin is not None and origin.lower() != "http://" + host else None)
            if not bad and path != "/api/control/translate" and not ctl.enabled:
                bad = "read-only: restart with --control to launch runs, tune or edit model profiles"
            if bad:
                self.close_connection = True       # the unread body must not be parsed as the next request
                return self._json({"error": bad}, 403)
            lim = (MODULES_BODY_MAX if path == MODULES_POST + "save" else
                   PROMPTS_BODY_MAX if path == PROMPTS_POST + "save" else 65536)
            try:
                n = int(self.headers.get("Content-Length") or "")
                body = json.loads(self.rfile.read(n)) if 0 <= n <= lim else None
            except ValueError:
                body = None
            if not isinstance(body, dict):
                self.close_connection = True
                return self._json({"error": f"body must be a JSON object (max {lim // 1024} KB)"}, 400)
            if path == ALERTS_DISMISS:
                code, out = alerts.dismiss_reply(self.server.alerts.store, body)
                return self._json(out, code)
            if path.endswith("/translate"):
                return self._json(ctl.translate(body.get("text", "")))
            if path.endswith("/stop"):
                return self._json(ctl.stop(self.headers.get("User-Agent", ""), self.client_address[0]))
            if path.startswith("/api/control/queue/"):
                try:
                    code, out = ctl.queue_op(path.rsplit("/", 1)[1], body, self.headers.get("User-Agent", ""),
                                             self.client_address[0])
                except ValueError as e:
                    code, out = 400, {"error": str(e)}
                except OSError as e:
                    code, out = 500, {"error": f"could not save the queue: {e}"}
                return self._json(out, code)
            if path in ("/api/control/hold", "/api/control/release"):
                if set(body) - {"recording"}:
                    return self._json({"error": "unknown field (only recording is accepted)"}, 400)
                try:
                    code, out = results.hold_set(body.get("recording"), path.endswith("/hold"))
                except OSError as e:
                    code, out = 500, {"error": f"could not change the hold file: {e}"}
                return self._json(out, code)
            if path in ("/api/control/end-test", "/api/control/force-end"):
                if set(body) - {"recording", "module"}:
                    return self._json({"error": "unknown field (only recording and module are accepted)"}, 400)
                kill = path.endswith("/force-end")
                try:
                    code, out = results.end_test(body.get("recording"), body.get("module"), ".kill" if kill else ".endtest")
                except OSError as e:
                    code, out = 500, {"error": f"could not write the {'force-end' if kill else 'end-test'} file: {e}"}
                return self._json(out, code)
            if path == "/api/control/test-cmd":
                if set(body) - {"recording", "op", "module", "before", "cancel"}:
                    return self._json({"error": "unknown field (only recording, op, module, before and cancel are accepted)"}, 400)
                try:
                    code, out = results.test_cmd(body.get("recording"), body.get("op"), body.get("module"),
                                                 **{k: body[k] for k in ("before", "cancel") if k in body})
                except OSError as e:
                    code, out = 500, {"error": f"could not write the command file: {e}"}
                return self._json(out, code)
            if path == SETTINGS_SAVE:
                try:
                    code, out = ctl.settings_save(body)
                except ValueError as e:
                    code, out = 400, {"error": str(e)}
                except OSError as e:
                    code, out = 500, {"error": f"could not write {SETTINGS_FILE}: {e}"}
                return self._json(out, code)
            if path.startswith("/api/control/config/"):
                try:
                    code, out = ctl.config_edit(path.rsplit("/", 1)[1], body)
                except ValueError as e:
                    code, out = 400, {"error": str(e)}
                except OSError as e:
                    code, out = 500, {"error": f"could not write the models config: {e}"}
                return self._json(out, code)
            if path == "/api/control/fork":
                try:
                    code, out = ctl.fork(body, results)
                except ValueError as e:
                    code, out = 400, {"error": str(e)}
                except OSError as e:
                    code, out = 500, {"error": f"could not write the fork prompt file: {e}"}
                return self._json(out, code)
            if path.startswith(PROMPTS_POST):
                try:
                    code, out = 200, ctl.prompts.apply(path[len(PROMPTS_POST):], body)
                except prompts_store.PromptError as e:
                    code, out = e.code, {"error": str(e)}
                except OSError:                 # a fixed sentence: the OS text would show the folder's absolute path
                    code, out = 500, {"error": PROMPTS_DISK_WRITE}
                return self._json(out, code)
            if path.startswith(MODULES_POST):
                try:
                    code, out = 200, ctl.modules.apply(path[len(MODULES_POST):], body)
                except modules_store.ModuleError as e:
                    code, out = e.code, {"error": str(e)}
                except OSError:
                    code, out = 500, {"error": MODULES_DISK_WRITE}
                return self._json(out, code)
            if path.endswith(("/delete-runs", "/restore-runs")):
                key = "ids" if path.endswith("/delete-runs") else "trash_ids"
                ids = body.get(key)
                if set(body) - {key}:
                    return self._json({"error": f"unknown field (only {key} is accepted)"}, 400)
                if not isinstance(ids, list) or not ids or len(ids) > MAX_IDS or not all(isinstance(x, str) and len(x) <= 80 for x in ids):
                    return self._json({"error": f"{key} must be a list of 1 to {MAX_IDS} id strings"}, 400)
                ids = list(dict.fromkeys(ids))
                opened = ctl.open_calls()
                return self._json(results.delete_runs(ids, opened) if key == "ids" else results.restore_runs(ids, opened))
            try:
                code, out = (ctl.set_profile(body) if path.endswith("/model-profile") else ctl.tune(body) if path.endswith("/tune")
                             else ctl.launch(body.get("args"), body.get("text")))
            except ValueError as e:
                code, out = 400, {"error": str(e)}
            self._json(out, code)

    return H


class QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):   # client aborts are routine; do not dump tracebacks
        if os.environ.get("BENCH_DASH_VERBOSE"):
            super().handle_error(request, client_address)


def check_bind(host):
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError(f"refusing to bind to {host!r}: the dashboard only serves 127.0.0.1")
    return "127.0.0.1"


def alert_monitor(results, ctl):
    """The bell's monitor over what the dashboard already reads; it runs only once started (main does).  Its thread is its own:
    the queue's runner must not wait on the log folder, which can be a network path."""
    def logs():
        d = results._tap_gateway()
        return results._tap_dir(d, True)[0] if d else {}
    return alerts.Monitor(alerts.Store(os.path.join(results.folder, "alerts", "events.json")), {
        "logs": logs, "queue": lambda: ctl.queue.state()["items"] if ctl.queue is not None else None, "lanes": ctl.lane_models,
        "settings": lambda: (ctl._settings_load()["obj"] or {}).get("alerts")})


class AgentMonitor:
    """The agent live monitor's own server beside the dashboard's (docs/contracts/agent-monitor-embed.md).  Whatever goes wrong with
    it is one log line.  It starts on a thread of its own: its folders can be network paths, and the dashboard must not wait on them."""

    def __init__(self):
        self.enabled, self._handle, self._closed, self._lock = False, None, False, threading.Lock()

    @property
    def port(self):
        """The port while it runs, else None."""
        h = self._handle
        return h.port if h is not None and h.running else None

    def start(self, block, origins):
        """`block`: the object "agent_monitor" of settings.json.  Returns the starting thread, None when the block is absent or disabled."""
        self.enabled = isinstance(block, dict) and block.get("enabled") is True
        if not self.enabled:
            return None
        t = threading.Thread(target=self._start, args=({k: v for k, v in block.items() if k != "enabled"}, origins), name="agent-monitor-start", daemon=True)
        t.start()
        return t

    def _start(self, settings, origins):
        try:
            from agent_monitor import embed
            h = embed.start(settings, allow_parent=origins)
        except Exception as e:
            print(f"agent monitor: not started ({e if isinstance(e, ValueError) else type(e).__name__})", flush=True)
            return
        with self._lock:
            if not self._closed:
                self._handle = h
                return
        h.close()

    def close(self):
        with self._lock:
            self._closed, h, self._handle = True, self._handle, None
        if h is not None:
            h.close()


def start_agent_monitor(srv):
    """Start it if settings.json says so; only the dashboard's own loopback address, in both spellings, may show it in a frame."""
    origins = [f"http://{host}:{srv.server_address[1]}" for host in ("127.0.0.1", "localhost")]
    return srv.agent_monitor.start((srv.ctl._settings_load()["obj"] or {}).get("agent_monitor"), origins)


def make_server(results_dir, port, host="127.0.0.1", ctl=None, lan=False, _bind=None, auth=None):
    """lan=True (--lan) serves the private network: binds 0.0.0.0, accepts private client addresses and private-IP /
    own-hostname Host headers, and keeps every control request loopback-only.  _bind is for the self-test only (it
    exercises the --lan request checks on a loopback socket so that nothing is ever exposed by a test)."""
    about_info()  # commit and branch are read once, here
    host = _bind or bind_address(host, lan)
    if port in FORBIDDEN_PORTS:
        raise ValueError(f"port {port} is reserved for the benchmark servers")
    ctl = ctl or Control(results_dir)
    results = Results(results_dir)
    srv = QuietServer((host, port), make_handler(results, ctl, lan, auth))
    srv.alerts = alert_monitor(results, ctl)
    srv.agent_monitor = AgentMonitor()
    srv.auth = auth
    srv.results = results
    srv.daemon_threads = True
    srv.ctl = ctl
    return srv


# ---------------------------------------------------------------- self test
REAL_LOG = """0.30.753.180 I slot launch_slot_: id  0 | task 0 | processing task, is_child = 0
1.44.534.463 I slot print_timing: id  0 | task 1306 | prompt processing, n_tokens =   4103, progress = 0.57, t =   3.13 s / 1311.97 tokens per second
0.35.489.943 I slot print_timing: id  0 | task 0 | prompt eval time =    1781.56 ms /   556 tokens (    3.20 ms per token,   312.09 tokens per second)
0.35.489.955 I slot print_timing: id  0 | task 0 |        eval time =    2954.89 ms /    70 tokens (   42.82 ms per token,    23.35 tokens per second)
0.35.490.595 I slot      release: id  0 | task 0 | stop processing: n_tokens = 625, truncated = 0
0.35.511.917 I slot launch_slot_: id  0 | task 13491 | processing task, is_child = 0
13.07.006.893 I slot print_timing: id  0 | task 13491 | n_gen =    930, tg =  19.77 t/s, tg_3s =  19.67 t/s
13.10.019.155 I slot print_timing: id  0 | task 13491 | n_gen =    988, tg =  19.74 t/s, tg_3s =  19.25 t/s
"""

DUMMY_CHILD = '''
import json, os, signal, subprocess, sys, time
res = os.environ["LLMBENCH_RESULTS"]
print("ARGV", repr(sys.argv[1:]), flush=True)
print("ENV", os.environ.get("LLMBENCH_CALL_ID"), os.environ.get("LLMBENCH_CALL_SOURCE"), repr(os.environ.get("LLMBENCH_CALL_TEXT")), flush=True)
g = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"])
open(os.environ["DUMMY_PIDFILE"], "w").write(str(g.pid))
def log(ev, **kw):
    with open(os.path.join(res, "calls.jsonl"), "a") as f:
        f.write(json.dumps(dict(ev=ev, id=os.environ["LLMBENCH_CALL_ID"], t=time.time(), **kw)) + "\\n")
log("call_start", argv=sys.argv[1:], source=os.environ["LLMBENCH_CALL_SOURCE"], text=os.environ["LLMBENCH_CALL_TEXT"] or None, kind=os.environ.get("LLMBENCH_CALL_KIND"))
def brk(*a):
    print("got CTRL_BREAK", flush=True); g.kill(); log("call_end", status="cancelled", exit_code=130, stamps=[]); sys.exit(130)
signal.signal(signal.SIGBREAK, signal.SIG_IGN if os.environ.get("DUMMY_STUBBORN") else brk)
while True:
    time.sleep(0.2)
'''


def selftest_control(ok):
    """activity parsing, gpu sampling and every control-endpoint protection (a dummy child stands in for the benchmark)."""
    import tempfile, urllib.request, urllib.error, shutil, subprocess
    # ---- activity / gpu
    a = parse_activity(REAL_LOG, now=100.0, mtime=97.5)
    ok(a["task"] == 13491 and a["n_gen"] == 988 and a["tg"] == 19.74 and a["tg_3s"] == 19.25 and a["log_age_s"] == 2.5
       and a["prompt_n"] is None and not a["released"], f"activity: current task fields from real log lines {a}")
    a = parse_activity("\n".join(REAL_LOG.splitlines()[:5]))
    ok(a["task"] == 0 and a["prompt_n"] == 556 and a["prompt_tps"] == 312.09 and a["eval_n"] == 70 and a["eval_tps"] == 23.35 and a["released"] and a["n_gen"] is None,
       f"activity: finished request prompt eval / eval / release {a}")
    a = parse_activity(REAL_LOG.splitlines()[1])
    ok(a["prompt_progress"] == 0.57 and a["prompt_tokens"] == 4103 and a["prompt_tps"] == 1311.97, "activity: prompt processing progress line")
    ok(all(v is None for v in parse_activity("garbage\nslot print_timing: id x |\n\x00\xff").values()), "activity: unknown lines give null fields")
    global GPU_CMD
    saved_cmd = GPU_CMD
    try:
        GPU_CMD = "definitely-not-an-installed-program"
        _gpu[0] = 0
        ok(gpu_sample() is None, "gpu: missing executable -> None")
        GPU_CMD = saved_cmd
        _gpu[0] = 0
        g = gpu_sample()
        ok(g is None or set(g) == {"util", "mem_used", "mem_total", "temp", "power"}, f"gpu: real sample is None or has the five fields ({g})")
    finally:
        GPU_CMD = saved_cmd
        _gpu[0] = 0
    # live_extra: only for active files
    tmp = tempfile.mkdtemp(prefix="dash-act-")
    os.makedirs(os.path.join(tmp, "live"))
    now = time.time()
    for fid, endev in (("20260103-100000_m_4096", None), ("20260103-110000_m_4096", {"t": now, "ev": "run_end", "status": "ok"})):
        with open(os.path.join(tmp, "live", fid + ".jsonl"), "w") as f:
            for e in [{"t": now - 2, "ev": "run_start"}] + ([endev] if endev else []):
                f.write(json.dumps(e) + "\n")
    with open(os.path.join(tmp, "20260103-100000_m_4096.log"), "w") as f:
        f.write(REAL_LOG)
    R = Results(tmp)
    ex = R.live_extra("20260103-100000_m_4096")
    ok(ex.get("activity", {}).get("n_gen") == 988 and "gpu" in ex, "live_extra: activity from the matching log for an active run")
    ok(R.live_extra("20260103-110000_m_4096") == {} and R.live_extra("nope") == {}, "live_extra: nothing for finished or unknown files")
    os.remove(os.path.join(tmp, "20260103-100000_m_4096.log"))
    ok(R.live_extra("20260103-100000_m_4096")["activity"]["task"] is None, "live_extra: missing log -> null fields")
    shutil.rmtree(tmp, ignore_errors=True)

    # ---- control endpoints
    tmp = tempfile.mkdtemp(prefix="dash-ctl-")
    dummy = os.path.join(tmp, "dummy_child.py")
    open(dummy, "w").write(DUMMY_CHILD)
    pidfile = os.path.join(tmp, "grandchild.pid")
    cfgp = os.path.join(tmp, "models.json")
    weird = "a&calc;b|c"
    json.dump({"models": {weird: {"ctx": [2048], "path": "x"}, "good": {"ctx": [4096, 8192], "path": "y", "args": ["--q"]}}}, open(cfgp, "w"))
    os.environ["DUMMY_PIDFILE"] = pidfile
    ctl = Control(os.path.join(tmp, "res"), True, cfgp)
    os.makedirs(ctl.results)
    ctl.build_cmd = ctl.build_tune_cmd = lambda args: [sys.executable, dummy, *args]
    ctl.port_busy = lambda port=BENCH_PORT: False
    ro = Control(tmp, False, cfgp)
    ro.port_busy = lambda port=BENCH_PORT: False     # the self-test never touches the real port 8090 (not even a connect probe)
    s1, s2 = make_server(tmp, 0, ctl=ctl), make_server(tmp, 0, ctl=ro)
    for s in (s1, s2):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    base1, base2 = f"http://127.0.0.1:{s1.server_address[1]}", f"http://127.0.0.1:{s2.server_address[1]}"

    def call(base, path, body=None, headers=None, method=None, token=True, raw=None):
        h = {"Content-Type": "application/json"}
        if token is True:
            h["X-Bench-Token"] = (ctl if base == base1 else ro).token
        h.update(headers or {})
        h = {k: v for k, v in h.items() if v is not None}
        data = raw if raw is not None else (None if body is None and method != "POST" else json.dumps(body if body is not None else {}).encode())
        req = urllib.request.Request(base + path, data=data, headers=h, method=method or ("POST" if data is not None else "GET"))
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, dict(r.headers), json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            body = e.read()
            try:
                return e.code, dict(e.headers), json.loads(body)
            except ValueError:
                return e.code, dict(e.headers), body

    def rcall(*a, **k):
        """call() for requests the server refuses before reading the body: on Windows the close can reach the client
        as a connection reset instead of the 403 (the known flake of this self-test), so those are retried."""
        for attempt in range(4):
            try:
                return call(*a, **k)
            except (ConnectionError, TimeoutError, urllib.error.URLError):
                if attempt == 3:
                    raise
                time.sleep(0.3)

    def wait(cond, secs=20):
        t0 = time.time()
        while time.time() - t0 < secs:
            if cond():
                return time.time() - t0
            time.sleep(0.1)
        return None

    def alive(pid):
        if os.name == "nt":
            return f'"{pid}"' in subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH", "/FO", "CSV"], capture_output=True, text=True).stdout
        try:
            os.kill(pid, 0); return True
        except OSError:
            return False

    def output(cid):
        return call(base1, f"/api/call/{cid}/output?from=0")[2]

    try:
        c, h, info = call(base1, "/api/control/info")
        ok(c == 200 and info["control"] and info["token"] == ctl.token and [m["name"] for m in info["models"]] == [weird, "good"]
           and "hard" in info["tests"] and "perf" in info["aliases"] and info["active"] is None, "control info: token, models, tests, aliases")
        ok(info.get("fork_caps") == list(__import__("forkplay").CAPS) and "fork_after_continue" in info["fork_caps"], f"control info: fork_caps is forkplay.CAPS as a list ({info.get('fork_caps')})")
        ok(not any(k.lower().startswith("access-control") for k in h), "no CORS headers")
        ok(call(base2, "/api/control/info")[2]["control"] is False, "info without --control says control is off")
        # protections (translate is the cheapest state-changing endpoint)
        T = "/api/control/translate"
        ok(call(base1, T, {"text": "hard"}, token=False)[0] == 403, "translate: missing token -> 403")
        ok(call(base1, T, {"text": "hard"}, headers={"X-Bench-Token": "wrong"})[0] == 403, "translate: wrong token -> 403")
        ok(call(base1, T, {"text": "hard"}, headers={"X-Bench-Token": "éé"})[0] == 403, "translate: non-ascii token -> 403, not a crash")
        ok(call(base1, T, {"text": "hard"}, headers={"Content-Type": "text/plain"})[0] == 403, "translate: wrong content type -> 403")
        ok(call(base1, T, {"text": "hard"}, headers={"Content-Type": "application/x-www-form-urlencoded"})[0] == 403, "translate: form content type -> 403")
        ok(call(base1, T, {"text": "hard"}, headers={"Origin": "http://evil.example"})[0] == 403, "translate: foreign Origin -> 403")
        ok(call(base1, T, {"text": "hard"}, headers={"Origin": "null"})[0] == 403, "translate: Origin null -> 403")
        ok(call(base1, T, {"text": "hard"}, headers={"Host": "evil.example"})[0] == 403, "translate: foreign Host -> 403")
        ok(call(base1, T, {"text": "hard"}, headers={"Origin": base1})[0] == 200, "translate: own Origin accepted")
        c, _, r = call(base1, T, {"text": "run hard on good at 4k"})
        ok(c == 200 and r["args"] == ["--models", "good", "--ctx", "4096", "--tests", "hard"], f"translate result {r.get('args')}")
        ok(call(base1, T, raw=b"{not json")[0] == 400 and call(base1, T, raw=b"[1]")[0] == 400, "translate: bad JSON body -> 400")
        ok(call(base1, "/api/control/launch", method="GET")[0] in (404,), "launch via GET is not a thing (404)")
        # read-only server
        ok(call(base2, T, {"text": "hard"})[0] == 200, "no --control: translate still works")
        c, _, r = call(base2, "/api/control/launch", {"args": ["--tests", "hard"]})
        ok(c == 403 and "--control" in r["error"], "no --control: launch -> 403 with message")
        ok(call(base2, "/api/control/stop", {})[0] == 403, "no --control: stop -> 403")
        # model profile editor: only "sampling" / "system_prefix" of an existing entry, same protections as launch
        P = "/api/control/model-profile"
        text0 = open(cfgp, encoding="utf-8").read()
        cfg0 = json.loads(text0)
        good = {"model": "good", "sampling": {"temperature": 0.7, "top_k": 40}, "system_prefix": "You are X.\nBe brief."}
        c, _, r = rcall(base2, P, good)
        ok(c == 403 and "--control" in r["error"], "no --control: model-profile -> 403")
        ok(rcall(base1, P, good, token=False)[0] == 403 and rcall(base1, P, good, headers={"Origin": "http://evil.example"})[0] == 403
           and rcall(base1, P, good, headers={"Host": "evil.example"})[0] == 403 and rcall(base1, P, good, headers={"Content-Type": "text/plain"})[0] == 403,
           "model-profile: missing token / foreign Origin / foreign Host / wrong content type -> 403")
        for body, frag in ((dict(good, model="nope"), "unknown model"), (dict(good, model=None), "model must be"),
                           (dict(good, sampling={"temp": 1}), "unknown sampling key"), (dict(good, sampling={"temperature": 2.5}), "temperature"),
                           (dict(good, sampling={"top_p": 1.5}), "top_p"), (dict(good, sampling={"top_k": 1001}), "top_k"),
                           (dict(good, sampling={"top_k": 1.5}), "integer"), (dict(good, sampling={"min_p": -0.1}), "min_p"),
                           (dict(good, sampling={"repeat_penalty": 3.5}), "repeat_penalty"), (dict(good, sampling={"top_p": "0.9"}), "top_p"),
                           (dict(good, sampling=[0.9]), "object"), (dict(good, system_prefix="x" * 4001), "4000"),
                           (dict(good, system_prefix="a\0b"), "NUL"), (dict(good, system_prefix=5), "string"),
                           (dict(good, path="C:/evil.gguf"), "unknown field"), (dict(good, args=["--x"]), "unknown field"),
                           (dict(good, final_reask=1), "unknown field"), ({"model": "good", "final_reask": 0}, "unknown field"),
                           ({"model": "good"}, "nothing to change")):
            c, _, r = rcall(base1, P, body)
            ok(c == 400 and frag.lower() in json.dumps(r).lower(), f"model-profile {str(body)[:70]}: 400 ({r.get('error', r) if isinstance(r, dict) else r})")
        ok(open(cfgp, encoding="utf-8").read() == text0, "rejected profile changes left the config file untouched")
        c, _, r = rcall(base1, P, good)
        text1 = open(cfgp, encoding="utf-8").read()
        cfg1 = json.loads(text1)
        ok(c == 200 and r == good and cfg1["models"]["good"] == dict(cfg0["models"]["good"], sampling=good["sampling"], system_prefix=good["system_prefix"])
           and cfg1["models"][weird] == cfg0["models"][weird], f"model-profile accepted: the two fields set, everything else equal ({r})")
        ok(list(cfg1) == list(cfg0) and list(cfg1["models"]) == list(cfg0["models"]) and list(cfg1["models"]["good"]) == ["ctx", "path", "args", "sampling", "system_prefix"]
           and '\n  "models": {\n    "' in text1, "model-profile: key order kept, 2-space indent")
        ok(not [n for n in os.listdir(tmp) if n.endswith(".tmp")], "model-profile: atomic write left no temp file")
        m = [x for x in rcall(base1, "/api/control/info")[2]["models"] if x["name"] == "good"][0]
        w = [x for x in rcall(base1, "/api/control/info")[2]["models"] if x["name"] == weird][0]
        ok(m["sampling"] == good["sampling"] and m["system_prefix"] == good["system_prefix"] and w["sampling"] == {} and w["system_prefix"] == "",
           "control info returns each model's sampling and system_prefix")
        c, _, r = rcall(base1, P, {"model": "good", "sampling": {"temperature": None, "top_k": 40, "top_p": 0.9}})
        cfg2 = json.load(open(cfgp, encoding="utf-8"))
        ok(c == 200 and cfg2["models"]["good"]["sampling"] == {"top_p": 0.9, "top_k": 40} and cfg2["models"]["good"]["system_prefix"] == good["system_prefix"]
           and list(cfg2["models"]["good"]) == list(cfg1["models"]["good"]), "model-profile: a field absent from the body is left alone; null value dropped")
        c, _, r = rcall(base1, P, {"model": "good", "sampling": {}, "system_prefix": ""})
        ok(c == 200 and json.load(open(cfgp, encoding="utf-8")) == cfg0, "model-profile: empty values remove both fields (config equals the original)")
        rcall(base1, P, good)        # leave a profile in place for the run-in-progress check below
        # tune: validation and protections (nothing spawned), then the read-only tune files API
        U = "/api/control/tune"
        tgood = {"model": "good", "ctx": 4096, "params": ["temperature", "prefix"], "seeds": 2}
        c, _, r = rcall(base2, U, tgood)
        ok(c == 403 and "--control" in r["error"], "no --control: tune -> 403")
        ok(rcall(base1, U, tgood, token=False)[0] == 403 and rcall(base1, U, tgood, headers={"Origin": "http://evil.example"})[0] == 403
           and rcall(base1, U, tgood, headers={"Host": "evil.example"})[0] == 403, "tune: missing token / foreign Origin / foreign Host -> 403")
        for body, frag in ((dict(tgood, model="nope"), "unknown model"), (dict(tgood, model=None), "unknown model"), (dict(tgood, ctx=100), "ctx"),
                           (dict(tgood, ctx="4096"), "ctx"), (dict(tgood, ctx=4096.5), "ctx"), (dict(tgood, ctx=True), "ctx"), (dict(tgood, params=["speed"]), "params"),
                           (dict(tgood, params=[]), "params"), (dict(tgood, params="prefix"), "params"), (dict(tgood, params=["prefix", "prefix"]), "params"),
                           (dict(tgood, seeds=0), "seeds"), (dict(tgood, seeds=6), "seeds"), (dict(tgood, seeds="3"), "seeds"),
                           (dict(tgood, args=["--selftest"]), "unknown field"), (dict(tgood, config="x.json"), "unknown field"), ({"ctx": 4096}, "unknown model")):
            c, _, r = rcall(base1, U, body)
            ok(c == 400 and frag.lower() in json.dumps(r).lower(), f"tune {str(body)[:70]}: 400 ({r.get('error', r) if isinstance(r, dict) else r})")
        ok(not ctl.children, "nothing was spawned by rejected tunes")
        inf = rcall(base1, "/api/control/info")[2]
        gm = [x for x in inf["models"] if x["name"] == "good"][0]
        ok(inf["tune"]["params"] == ["prefix", "temperature", "top_p", "repeat_penalty", "reasoning"] and inf["tune"]["cases"]["tools"] == 10 and inf["tune"]["cases"]["sqli"] == 13
           and inf["tune"]["cases"]["agent"] == 4 and gm["tune_trials"] == {"prefix": 1, "temperature": 3, "top_p": 4, "repeat_penalty": 3, "reasoning": 3}
           and gm["reasoning"] is None and inf["active_kind"] is None, f"control info: tune parameters, case counts and per-model trial counts ({gm.get('tune_trials')})")
        # thinking budget per model: global / entry / none, live from the settings file
        cfg_keep, sp_keep, spt = open(cfgp, encoding="utf-8").read(), ctl.settings_path, os.path.join(tmp, "rb-settings.json")
        try:
            ctl.settings_path = spt
            json.dump({"models": {"own": {"ctx": [2048], "path": "x", "args": ["--reasoning-budget", "1024"]}, "pin": {"ctx": [2048], "path": "x", "reasoning_budget_pin": True, "args": ["--reasoning-budget", "2048"]},
                                  "bare": {"ctx": [2048], "path": "x"}, "zero": {"ctx": [2048], "path": "x", "args": ["--reasoning-budget", "0"]}, "rem": {"ctx": [2048], "endpoint": "https://a.example/v1", "api_model": "m"},
                                  **{n: dict({"ctx": [2048], "endpoint": "http://127.0.0.1:9/v1", "api_model": "m", "server": "llama", "args": ["--reasoning-budget", "0"]}, **x)
                                     for n, x in (("ll", {}), ("llpin", {"reasoning_budget_pin": True}), ("lldrop", {"drop_fields": ["reasoning_budget_tokens"]}))}}}, open(cfgp, "w"))
            rm = {x["name"]: x for x in ctl.info()["models"]}
            ok(rm["own"]["reasoning_effective"] == {"value": 8192, "source": "global"} and rm["own"]["reasoning_entry"] == 1024 and rm["own"]["reasoning_pin"] is False
               and rm["bare"]["reasoning_effective"] == {"value": 8192, "source": "global"} and rm["bare"]["reasoning_entry"] is None
               and rm["zero"]["reasoning_effective"] == {"value": 0, "source": "entry"},
               f"control info: global on (default) -> the global value, source global ({rm['own']['reasoning_effective']})")
            ok(rm["pin"]["reasoning_effective"] == {"value": 2048, "source": "entry"} and rm["pin"]["reasoning_pin"] is True
               and rm["rem"]["reasoning_effective"] == {"value": None, "source": "none"}, "control info: a pinned entry keeps its own value (source entry); a hosted endpoint has none")
            ok([rm[n]["reasoning_effective"] for n in ("ll", "llpin", "lldrop")] == [{"value": 8192, "source": "global"}] + [{"value": None, "source": "none"}] * 2,
               f"control info: server llama has the global value, its args ignored; none with a pin or the field dropped (#199) ({[rm[n]['reasoning_effective'] for n in ('ll', 'llpin', 'lldrop')]})")
            with open(spt, "w") as f:
                json.dump({"reasoning_budget_global": False}, f)
            rm = {x["name"]: x for x in ctl.info()["models"]}
            ok(rm["own"]["reasoning_effective"] == {"value": 1024, "source": "entry"} and rm["bare"]["reasoning_effective"] == rm["ll"]["reasoning_effective"] == {"value": None, "source": "none"},
               "control info: global off (read live from the file) -> the entry's own value, or none")
        finally:
            ctl.settings_path = sp_keep
            open(cfgp, "w", encoding="utf-8").write(cfg_keep)
        ok(rcall(base1, "/api/tune")[2]["files"] == [], "tune list is empty without a tune folder")
        os.makedirs(os.path.join(tmp, "tune"))
        now = time.time()
        tev = [{"t": now - 30, "ev": "tune_start", "v": 1, "model": "good", "ctx": 4096, "trials_max": 5, "call_id": "abc"},
               {"t": now - 20, "ev": "trial_start", "i": 1}, {"t": now - 10, "ev": "trial_end", "i": 1, "status": "ok", "score": 0.5}]
        with open(os.path.join(tmp, "tune", "20260103-100000_good_4096.jsonl"), "w") as f:
            f.write("".join(json.dumps(e) + "\n" for e in tev) + '{"t": 1, "ev": "part')
        with open(os.path.join(tmp, "tune", "20260102-100000_good_4096.jsonl"), "w") as f:
            f.write("".join(json.dumps(e) + "\n" for e in [dict(tev[0], t=now - 9000), {"t": now - 8000, "ev": "tune_end", "status": "ok", "changed": ["temperature"]}]))
        with open(os.path.join(tmp, "tune", "20260101-100000_old_4096.jsonl"), "w") as f:
            f.write(json.dumps(dict(tev[0], t=now - 90000)) + "\nnot json\n")
        for junk in ("20260103-100000_good_4096.log", "bad name!.jsonl", "notes.txt"):
            open(os.path.join(tmp, "tune", junk), "w").write("x")
        fl = rcall(base1, "/api/tune")[2]["files"]
        ok([(x["id"], x["status"], x["active"], x["trials_done"], x["trials_max"]) for x in fl] == [("20260103-100000_good_4096", "running", True, 1, 5),
           ("20260102-100000_good_4096", "ok", False, 0, 5), ("20260101-100000_old_4096", "stale", False, 0, 5)] and fl[1]["changed"] == ["temperature"] and fl[0]["model"] == "good",
           f"tune list: newest first with model, ctx, status and progress; other files ignored ({[(x['id'], x['status']) for x in fl]})")
        c, _, d = rcall(base1, "/api/tune/20260103-100000_good_4096")
        ok(c == 200 and [e["ev"] for e in d["events"]] == ["tune_start", "trial_start", "trial_end"], "tune events: parsed, partial last line left out")
        ok(rcall(base1, "/api/tune/20260101-100000_old_4096")[2]["events"][1]["ev"] == "bad_line", "tune events: an unreadable line is marked, not fatal")
        ok(rcall(base2, "/api/tune")[0] == 200 and rcall(base2, "/api/tune/20260103-100000_good_4096")[0] == 200, "tune files are readable without --control")
        for bad in ("nope", "..%2f..%2fdashboard.py", "..%2fsecret", "20260103-100000_good_4096.log", "20260103-100000_good_4096.jsonl", "%2e%2e", "bad%20name!",
                    "20260103-100000_good_4096%00", "..%5c..%5cdashboard"):
            ok(rcall(base1, "/api/tune/" + bad)[0] == 404, f"tune events: {bad} is 404")
        ok(rcall(base1, "/api/tune/20260103-100000_good_4096", {})[0] in (403, 405), "tune events: POST is refused")
        # launch validation (all 400, nothing spawned)
        L = "/api/control/launch"
        for args, frag in ((["--config", "x.json"], "not allowed"), (["--viz", "off"], "not allowed"), (["--selftest"], "not allowed"),
                           (["--mod", "good"], "not allowed"), (["--models=good", "--demo-viz"], "not allowed"),
                           (["--models", "--config"], "not allowed"), (["--models", "nope"], "valid models"),
                           (["--tests", "nope"], "Valid modules"), (["--repeat", "abc"], "invalid"), (["--repeat", "0"], "1..50"),
                           (["--rerun", "ask"], "rerun"), (["--ctx", "12"], "ctx"), (["--skip", "all"], "empty"), ("--tests hard", "list"),
                           (["hard"], "unrecognized"), (["--rescan"], "not allowed"), (["--rescan", "--dry-run"], "not allowed"),
                           (["--temp", "2.5"], "temperature"), (["--top-p", "1.5"], "top_p"), (["--top-k", "1001"], "top_k"),
                           (["--top-k", "1.5"], "invalid"), (["--min-p", "2"], "min_p"), (["--repeat-penalty", "3.5"], "repeat_penalty"),
                           (["--effort", "LOW"], "lower-case"), (["--effort"], "expected one argument"),
                           (["--top-p", "abc"], "invalid"), (["--no-profile=1"], "explicit argument"),
                           (["--force-json=1"], "explicit argument"), (["--hard-no-canary=x"], "explicit argument"), (["--no-continue=x"], "explicit argument"),
                           (["--no-continue", "x"], "unrecognized"),
                           (["--tests", "gen", "--hard-no-canary"], "--hard-no-canary needs the hard test in --tests"),
                           (["--models", "good", "--tests", "juiceshop"], "needs --target"),
                           (["--models", "good", "--tests", "juiceshop", "--target", "http://8.8.8.8:3000"], "refusing target"),
                           (["--models", "good", "--tests", "juiceshop", "--target", "ftp://10.10.10.10"], "http(s) url"),
                           (["--models", "good", "--tests", "juiceshop", "--target", "http://10.10.10.10:3000", "--juice-turns", "0"], "1..200"),
                           (["--models", "good", "--tests", "juiceshop", "--target-allow-public", "http://8.8.8.8:3000"], "not allowed")):
            c, _, r = call(base1, L, {"args": args})
            ok(c == 400 and frag.lower() in json.dumps(r).lower(), f"launch {args}: 400 ({r.get('error', r) if isinstance(r, dict) else r})")
        ok(not ctl.children, "nothing was spawned by rejected launches")
        ok(ctl.validate(["--models", "good", "--tests", "cap"]).modules == ["cap"] and ctl.validate(["--models", "good", "--tests", "hard,cap,sast"]).modules == ["hard", "cap", "sast"],
           "validate: --tests cap is accepted, after hard")
        def refusal(args):
            try:
                ctl.validate(args)
                return "accepted"
            except ValueError as e:
                return str(e)
        for args, frag in ((["--suite", "agentic"], "has no version"), (["--suite", "../x:1"], "not name:version"), (["--suite=-x"], "has no version"),
                           (["--suite", "nope:1"], "unknown suite"), (["--suite", "selftest:1"], "self-test packs"),
                           (["--guard"], "need a --suite other than baseline"), (["--suite", "baseline", "--no-guard"], "need a --suite other than baseline")):
            got = refusal(["--models", "good", *args])
            ok(frag in got, f"validate: {args} is refused before the run ({got})")
        good = ["--models", "good", "--tests", "sast", "--suite", "agentic:1"]     # the real pack (suites/agentic_v1.py)
        ok(ctl.validate(good).modules == ["sast"] and ctl.validate(good + ["--guard"]).modules == ["sast"], "validate: --suite agentic:1 (with or without --guard) is accepted")
        for extra in ("--hard-guard", "--scanplus-no-guard"):
            got = refusal(good + [extra])
            ok("do not combine with --suite" in got, f"validate: --suite with {extra} is refused before the run ({got})")
        try:
            jv = ctl.validate(["--models", "good", "--target", "http://10.10.10.10:3000", "--tests", "juiceshop"]).modules
        except ValueError as e:
            jv = str(e)
        ok(jv == ["juiceshop"], f"validate: juiceshop with a private --target is accepted ({jv})")
        # real launch of the dummy; shell metacharacters are literal argv
        sentence = "hard & calc.exe | echo $(boom) `x` > out.txt"
        c, _, r = call(base1, L, {"args": ["--models", weird, "--tests", "gen"], "text": sentence})
        ok(c == 200 and r["id"], f"launch accepted ({r})")
        cid = r["id"]
        ok(wait(lambda: os.path.exists(pidfile) and "ARGV" in output(cid)["text"] and os.path.getsize(pidfile) > 0), "child started and printed")
        gpid = int(open(pidfile).read())
        out = output(cid)
        ok(f"'{weird}'" in out["text"] and "'--viz', 'on', '--color', 'never', '--no-keys', '--rerun', 'always', '--config'" in out["text"],
           f"argv is a list: metacharacters literal, flags appended: {out['text'].splitlines()[0][:160]}")
        ok(f"ENV {cid} dashboard {sentence!r}" in out["text"], "call id / source / text passed through the environment, literally")
        ok(not os.path.exists(os.path.join(HERE, "out.txt")) and not os.path.exists(os.path.join(tmp, "out.txt")), "no redirect/command was interpreted")
        ok(out["active"] and call(base1, f"/api/call/{cid}/output?from={out['next']}")[2]["text"] == "", "output tail: resumes at next offset")
        c, _, r = call(base1, L, {"args": ["--tests", "gen"]})
        ok(c == 409 and "already running" in r["error"], "second launch while active -> 409")
        before = open(cfgp, encoding="utf-8").read()
        c, _, r = call(base1, "/api/control/model-profile", {"model": "good", "sampling": {}, "system_prefix": ""})
        ok(c == 409 and "running" in r["error"] and open(cfgp, encoding="utf-8").read() == before, "model-profile while a call is running -> 409, config untouched")
        calls = call(base1, "/api/calls")[2]["calls"]
        ok(calls[0]["id"] == cid and calls[0]["active"] and calls[0]["status"] == "running" and calls[0]["start"]["text"] == sentence, "history: active call, newest first")
        ok(call(base1, "/api/call/nope/output")[0] == 404 and call(base1, "/api/call/..%2f..%2fdashboard.py/output")[0] == 404
           and call(base1, "/api/call/20200101-000000-aaaa/output")[0] == 404, "output: unknown ids are 404")
        # stop (graceful)
        c, _, r = call(base1, "/api/control/stop", {})
        ok(c == 200 and r["stopped"], f"stop accepted: {r['message']}")
        dt = wait(lambda: not ctl.active(), 30)
        STOP_TIMES.append(("graceful", dt, r["message"]))
        ok(dt is not None and dt < 14, f"child stopped in {dt and round(dt, 1)} s ({r['message']})")
        ok(wait(lambda: not alive(gpid), 10) is not None, "grandchild is gone after stop")
        ok(wait(lambda: call(base1, "/api/calls")[2]["calls"][0]["status"] == "cancelled", 5) is not None, "history: status cancelled")
        # port busy
        ctl.port_busy = lambda port=BENCH_PORT: True
        c, _, r = call(base1, L, {"args": ["--tests", "gen"]})
        ok(c == 409 and "8090" in r["error"], "launch while port 8090 is busy -> 409 naming the port")
        ok(call(base1, "/api/control/info")[2]["port_busy"] is True, "info reports port 8090 busy")
        c, _, r = call(base1, "/api/control/tune", {"model": "good", "ctx": 4096})
        ok(c == 409 and "8090" in r["error"], "tune while port 8090 is busy -> 409 naming the port")
        ctl.port_busy = lambda port=BENCH_PORT: False
        # tune through the same process slot: accepted, marked as a tune, blocks launch and a second tune, stopped by Stop
        os.remove(pidfile)
        c, _, r = call(base1, "/api/control/tune", {"model": "good", "ctx": 4096, "params": ["temperature", "prefix"], "seeds": 2})
        ok(c == 200 and r["id"] and r["argv"][:8] == ["--model", "good", "--ctx", "4096", "--params", "prefix,temperature", "--seeds", "2"], f"tune accepted ({r})")
        tid = r["id"]
        ok(wait(lambda: os.path.exists(pidfile) and os.path.getsize(pidfile) > 0 and "ARGV" in output(tid)["text"]), "tune child started; console goes to the call log")
        gpid = int(open(pidfile).read())
        ok("'--model', 'good', '--ctx', '4096', '--params', 'prefix,temperature', '--seeds', '2', '--config'" in output(tid)["text"] and "--viz" not in output(tid)["text"],
           f"tune argv is a list built by the server: {output(tid)['text'].splitlines()[0][:160]}")
        ok(wait(lambda: any(x["id"] == tid for x in ctl.calls())) is not None, "tune call logged")
        calls = call(base1, "/api/calls")[2]["calls"]
        ok(calls[0]["id"] == tid and calls[0]["kind"] == "tune" and calls[0]["active"] and calls[1]["kind"] == "bench", "history marks the call as a tune")
        inf = call(base1, "/api/control/info")[2]
        ok(inf["active"] == tid and inf["active_kind"] == "tune", "info: the active call is a tune")
        c, _, r = call(base1, L, {"args": ["--tests", "gen"]})
        ok(c == 409 and "already running" in r["error"], "launch while a tune is running -> 409")
        c, _, r = call(base1, "/api/control/tune", {"model": "good", "ctx": 4096})
        ok(c == 409 and "already running" in r["error"], "second tune while one is running -> 409")
        c, _, r = call(base1, "/api/control/stop", {})
        ok(c == 200 and r["stopped"] and wait(lambda: not ctl.active(), 30) is not None and wait(lambda: not alive(gpid), 10) is not None, "Stop stops a tune and its child tree")
        ok(wait(lambda: call(base1, "/api/calls")[2]["calls"][0]["status"] == "cancelled", 5) is not None, "history: tune cancelled")
        # stubborn child: ignores CTRL_BREAK, forced kill after the grace period removes the whole tree
        os.environ["DUMMY_STUBBORN"] = "1"
        ctl.grace = 3.0
        os.remove(pidfile)
        c, _, r = call(base1, L, {"args": ["--tests", "gen"]})
        cid2 = r["id"]
        ok(wait(lambda: os.path.exists(pidfile) and os.path.getsize(pidfile) > 0 and "calls.jsonl" and any(x["id"] == cid2 for x in ctl.calls())), "stubborn child started")
        gpid = int(open(pidfile).read())
        call(base1, "/api/control/stop", {})
        dt = wait(lambda: not ctl.active(), 30)
        STOP_TIMES.append(("stubborn (forced after 3 s)", dt, ""))
        ok(dt is not None and 2 <= dt < 15, f"stubborn child force-stopped after {dt and round(dt, 1)} s")
        ok(wait(lambda: not alive(gpid), 10) is not None, "forced kill took the grandchild too (by parentage)")
        ok(wait(lambda: call(base1, "/api/calls")[2]["calls"][0]["status"] == "cancelled", 5) is not None, "history: dashboard wrote the missing end line (cancelled)")
        # dashboard exit stops the child
        os.environ.pop("DUMMY_STUBBORN")
        os.remove(pidfile)
        c, _, r = call(base1, L, {"args": ["--tests", "gen,hard", "--temp", "0.7", "--top-p", "0.9", "--top-k", "40", "--min-p", "0.05",
                                           "--repeat-penalty", "1.1", "--no-profile", "--send-reasoning", "--effort", "low", "--force-json", "--hard-no-canary"]})
        ok(c == 200, f"launch with sampling flags, --no-profile, --send-reasoning, --effort, --force-json and --hard-no-canary accepted ({r})")
        ok(wait(lambda: os.path.exists(pidfile) and os.path.getsize(pidfile) > 0), "third child started")
        gpid = int(open(pidfile).read())
        ctl.shutdown()
        ok(not ctl.active() and wait(lambda: not alive(gpid), 10) is not None, "shutdown() stops the child and its tree")
        ok(call(base1, "/api/control/stop", {})[2]["stopped"] is False, "stop with nothing running is harmless")
    finally:
        if ctl.active():
            for ch in ctl.live_children():
                ctl._kill_tree(ch.proc)
        for s in (s1, s2):
            s.shutdown(); s.server_close()
        os.environ.pop("DUMMY_PIDFILE", None); os.environ.pop("DUMMY_STUBBORN", None)
        shutil.rmtree(tmp, ignore_errors=True)
    selftest_remote_control(ok)


def selftest_remote_control(ok):
    """Hosted-endpoint models in the control path: fake endpoints only (never contacted), a sleeping child, stubbed ports."""
    import tempfile, urllib.request, urllib.error, shutil, bench_fit
    KEY, MARK = "LLMB_SELFTEST_RKEY", "MARKER-k3y-q7Zp"
    os.environ[KEY] = MARK
    tmp = tempfile.mkdtemp(prefix="dash-rem-")
    cfgp = os.path.join(tmp, "models.json")
    pub = {"ctx": [4096], "endpoint": "https://api.example.com/v1/zz-path", "api_model": "m-pub", "api_key_env": KEY}
    json.dump({"models": {"loc": {"ctx": [4096], "path": "x"}, "pub": pub,
                          "priv": {"ctx": [4096], "endpoint": "http://127.0.0.1:9/v1", "api_model": "m-priv"},
                          "cred": {"ctx": [4096], "endpoint": "https://user:s3cret@api.example.com/v1", "api_model": "m-cred"}}}, open(cfgp, "w"))
    rc = Control(os.path.join(tmp, "res"), True, cfgp)
    os.makedirs(rc.results)
    rc.build_cmd = rc.build_tune_cmd = lambda args: [sys.executable, "-c", "import time; time.sleep(30)", *args]
    busy = set()
    rc.port_busy = lambda port=BENCH_PORT: port in busy
    srv = make_server(tmp, 0, ctl=rc)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base, bodies = f"http://127.0.0.1:{srv.server_address[1]}", []

    def call(path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(base + path, data=data, headers={"Content-Type": "application/json", "X-Bench-Token": rc.token},
                                     method="POST" if data is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                code, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            code, raw = e.code, e.read()
        bodies.append(raw.decode("utf-8", "replace"))
        return code, json.loads(raw or b"null")

    def launch(*args):
        return call("/api/control/launch", {"args": list(args)})

    def done():
        for ch in rc.live_children():
            rc._kill_tree(ch.proc)
        t0 = time.time()
        while rc.active() and time.time() - t0 < 10:
            time.sleep(0.1)

    try:
        c, inf = call("/api/control/info")
        ms = {m["name"]: m for m in inf.get("models", [])}
        ok(c == 200 and ms["loc"].get("remote") is False and "endpoint_host" not in ms["loc"] and inf.get("port_busy_scan") is False,
           f"remote info: local model is remote=false, port_busy_scan present ({ms.get('loc')})")
        ok({k: ms["pub"].get(k) for k in ("remote", "endpoint_host", "needs_consent", "api_model", "key_env", "key_set")}
           == {"remote": True, "endpoint_host": "api.example.com", "needs_consent": True, "api_model": "m-pub", "key_env": KEY, "key_set": True}
           and "remote_error" not in ms["pub"], f"remote info: public endpoint fields ({ms.get('pub')})")
        ok({k: ms["priv"].get(k) for k in ("remote", "endpoint_host", "needs_consent", "key_env", "key_set")}
           == {"remote": True, "endpoint_host": "127.0.0.1", "needs_consent": False, "key_env": "", "key_set": False},
           f"remote info: private endpoint needs no consent ({ms.get('priv')})")
        ok("server" not in ms["priv"] and Control.remote_fields({"endpoint": "http://127.0.0.1:9/v1", "api_model": "m", "server": "llama"}).get("server") == "llama",
           "remote info: server is given only for an entry that sets it (#195)")
        bad = Control.remote_fields({"endpoint": "ftp://api.example.com/zz-path", "api_model": "m"})
        ok("remote_error" in bad and "zz-path" not in json.dumps(bad), f"remote info: a bad entry carries remote_error without its URL ({bad})")
        leak = Control.remote_fields({"endpoint": "https://user:s3cret@exa℀mple.com/v1", "api_model": "m"})
        ok(leak.get("remote_error") == '"endpoint" is not a valid URL' and "s3cret" not in json.dumps(leak),
           f"remote info: an endpoint urlsplit rejects gives the fixed error, no userinfo ({leak})")
        ok(ms["cred"].get("endpoint_host") == "api.example.com", f"remote info: endpoint_host never carries userinfo ({ms.get('cred')})")
        c, r = launch("--models", "cred", "--tests", "gen")
        ok(c == 400 and not any("s3cret" in b for b in bodies), f"remote: no endpoint userinfo in info or a launch 400 ({c} {r})")
        c, r = launch("--models", "priv", "--tests", "gen", "--effort", "low")
        ok(c == 400 and "llama-server" in r["error"] and "'priv'" in r["error"], f"remote: --effort refused for a hosted entry before the start (#197) ({c} {r})")
        ok(rc.validate(["--models", "priv", "--tests", "gen", "--effort", "default"]).effort == "default" and rc.validate(["--models", "loc", "--tests", "gen", "--effort", "low"]).effort == "low",
           "remote: --effort default for a hosted entry and a level for a local one are accepted (#197)")
        c, r = launch("--models", "loc", "--tests", "gen", "--allow-remote")
        ok(c == 400 and "--allow-remote" in r["error"], f"remote: --allow-remote refused for a local model ({c} {r})")
        c, r = launch("--models", "priv", "--tests", "gen", "--allow-remote")
        ok(c == 400 and "--allow-remote" in r["error"], f"remote: --allow-remote refused for a private endpoint ({c} {r})")
        notice = bench_fit.remote_notice([("pub", pub)], ["gen"]) + "  Tick the confirmation to run it."
        c, r = launch("--models", "pub", "--tests", "gen")
        ok(c == 400 and r["error"] == notice, f"remote: public endpoint without the flag -> the notice ({c} {r})")
        c, r = launch("--tests", "gen")
        ok(c == 400 and r["error"].startswith("REMOTE ENDPOINT: pub:"), f"remote: no --models names every model, so the notice ({c} {r})")
        c, r = launch("--models", "pub", "--tests", "gen", "--allow-remote")
        ok(c == 200 and r["id"] and "--allow-remote" in r["argv"], f"remote: public endpoint with the flag accepted ({c} {r})")
        c2, r2 = launch("--models", "priv", "--tests", "gen")
        ok(c2 == 409 and "already running" in r2["error"], f"remote: second launch while one is active -> 409 ({c2} {r2})")
        done()
        c, r = launch("--models", "priv", "--tests", "gen")
        ok(c == 200, f"remote: private endpoint needs no flag ({c} {r})")
        done()
        os.environ.pop(KEY)
        c, r = launch("--models", "pub", "--tests", "gen", "--allow-remote")
        ok(c == 400 and KEY in r["error"] and MARK not in r["error"], f"remote: unset key variable -> 400 naming it ({c} {r})")
        os.environ[KEY] = MARK
        busy.add(BENCH_PORT)
        c, r = launch("--models", "priv", "--tests", "gen")
        ok(c == 200, f"remote: remote-only launch proceeds while 8090 is busy ({c} {r})")
        done()
        with open(os.path.join(rc.results, "calls.jsonl"), "a") as f:
            f.write(json.dumps({"ev": "call_start", "id": "outside", "t": time.time()}) + "\n")
        t0 = time.time()
        c, r = launch("--models", "priv", "--tests", "gen")
        dt = time.time() - t0
        ok(c == 200 and dt < 1.7, f"remote: no wait after a call_start of the same second: each run reserves its stamp ({c}, {dt:.1f} s)")
        done()
        busy.clear()
        t0 = time.time()
        with open(os.path.join(rc.results, "calls.jsonl"), "a") as f:
            f.write(json.dumps({"ev": "call_start", "id": "outside", "t": t0}) + "\n")
        c, r = call("/api/control/tune", {"model": "loc", "ctx": 4096})
        dt = time.time() - t0
        ok(c == 200 and dt >= 1.9, f"remote: tune waits 2 s after a fresh call_start ({c} {r}, {dt:.1f} s)")
        done()
        busy.add(BENCH_PORT)
        c, r = launch("--models", "priv", "--tests", "gen,scan")
        ok(c == 409 and "8090" in r["error"] and "18080" in r["error"], f"remote: remote-only with scan refused while 8090 is busy ({c} {r})")
        busy.clear(); busy.add(SCAN_PORT)
        c, r = launch("--models", "priv", "--tests", "juiceshop", "--target", "http://10.10.10.10:3000")
        ok(c == 409 and r["error"].startswith("port 18080"), f"remote: remote-only with juiceshop refused while 18080 is busy ({c} {r})")
        busy.clear(); busy.add(BENCH_PORT)
        c, r = launch("--models", "loc,priv", "--tests", "gen")
        ok(c == 409 and "8090" in r["error"], f"remote: mixed local + remote launch still refused while 8090 is busy ({c} {r})")
        busy.clear()
        c, r = call("/api/control/tune", {"model": "pub", "ctx": 4096})
        ok(c == 400 and r["error"] == "tune cannot run against a hosted endpoint" and not rc.active(), f"remote: tune refuses a hosted endpoint ({c} {r})")
        for args in (["--models", "pub", "--tests", "gen", "--allow-remote=x"], ["--models", "pub", "--tests", "gen --allow-remote"],
                     ["--models", "pub,--allow-remote", "--tests", "gen"], ["--models", "pub", "--tests", "gen", "--allow"],
                     ["--models", "pub", "--tests", "gen", "--bogus"]):
            c, r = launch(*args)
            ok(c == 400 and not rc.active(), f"remote: injected {args[2:]} refused ({c} {r})")
        ok(bodies and not any(MARK in b or "zz-path" in b or "127.0.0.1:9" in b for b in bodies),
           f"remote: no key value or full endpoint URL in any of {len(bodies)} response bodies")
    finally:
        done()
        srv.shutdown(); srv.server_close()
        os.environ.pop(KEY, None)
        shutil.rmtree(tmp, ignore_errors=True)


QUEUE_CHILD = r'''
import json, os, signal, sys, time
res, a = os.environ["LLMBENCH_RESULTS"], sys.argv[1:]
m = a[a.index("--models") + 1] if "--models" in a else ""
def log(ev, **kw):
    with open(os.path.join(res, "calls.jsonl"), "a") as f:
        f.write(json.dumps(dict(ev=ev, id=os.environ["LLMBENCH_CALL_ID"], t=time.time(), **kw)) + "\n")
log("call_start", argv=a, source="dashboard", kind="bench")
def end(code, err=None):
    st = []
    if err is not None:
        st = [time.strftime("%Y%m%d-%H%M%S")]
        with open(os.path.join(res, st[0] + ".json"), "w") as f:
            json.dump({"meta": {}, "rows": [{"model": m, "ctx": 4096, "error": err}]}, f)
    log("call_end", status="ok" if code == 0 else "error", exit_code=code, stamps=st)
    sys.exit(code)
def brk(*x):
    log("call_end", status="cancelled", exit_code=130, stamps=[]); sys.exit(130)
signal.signal(signal.SIGBREAK, brk)
if m == "okm":
    time.sleep(0.3); end(0, "")
if m == "errm":
    end(1, "boom")
if m == "lfm":
    end(1)
while True:
    time.sleep(0.1)
'''


def selftest_parallel(ok):
    """Two queue items on two lanes at once: the calls, info, cancel by id, stop, the command watcher and shutdown."""
    import tempfile, shutil, http.server
    tmp = tempfile.mkdtemp(prefix="dash-parallel-")
    asked, KEY = [], "LLMB_SELFTEST_LANEKEY"

    class Health(http.server.BaseHTTPRequestHandler):       # a llama-server lane: only its /health is asked
        def do_GET(self):
            asked.append((self.path, "MARKER-lane" in str(self.headers)))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass
    hsrv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Health)
    threading.Thread(target=hsrv.serve_forever, daemon=True).start()
    os.environ[KEY] = "MARKER-lane"
    child, cfgp = os.path.join(tmp, "qchild.py"), os.path.join(tmp, "models.json")
    open(child, "w").write(QUEUE_CHILD)
    cfg = {n: {"ctx": [4096], "endpoint": f"http://127.0.0.1:{p}/v1", "api_model": n} for n, p in (("ra", 9), ("rb", 7), ("rb2", 7), ("rc", 5))}
    cfg["loc"] = {"ctx": [4096], "path": "x"}
    cfg["rl"] = {"ctx": [4096], "endpoint": f"http://127.0.0.1:{hsrv.server_address[1]}/v1", "api_model": "rl", "server": "llama", "api_key_env": KEY}
    json.dump({"models": cfg}, open(cfgp, "w"))
    c = Control(os.path.join(tmp, "res"), True, cfgp, queue_path=os.path.join(tmp, "q", "run-queue.json"))
    live = os.path.join(c.results, "live")
    os.makedirs(live)
    c.build_cmd = lambda args: [sys.executable, child, *args]
    c.port_busy, c._real_pre, c.grace, c._free_ram = (lambda port=BENCH_PORT: False), (lambda it: []), 3.0, (lambda: 100.0)
    c.queue.tick_s = 0.05

    def wait(cond, secs=25):
        t0 = time.time()
        while time.time() - t0 < secs:
            if cond():
                return True
            time.sleep(0.05)
        return False

    def add(m, tests="gen"):
        return c.queue_op("add", {"args": ["--models", m, "--tests", tests]})[1]["added"]

    def st(iid):
        return next(i for i in c.queue.state()["items"] if i["id"] == iid)

    def started(iid):        # its child has written call_start, so its CTRL_BREAK handler is about to be set
        return st(iid)["state"] == "running" and any(x["id"] == st(iid)["call_id"] for x in c.calls())

    def ended():
        with open(os.path.join(c.results, "calls.jsonl"), encoding="utf-8") as f:
            return {e["id"]: e["status"] for e in map(json.loads, f) if e.get("ev") == "call_end"}
    try:
        c.queue_op("settings", {"settle_s": 0, "load_retry_wait_s": 0, "paused": False})
        a, b, b2 = add("ra"), add("rb"), add("rb2")
        ok(wait(lambda: started(a) and started(b)), f"parallel: items on two lanes run at the same time ({st(a)['state']} {st(b)['state']})")
        A, B = st(a), st(b)
        ok(st(b2)["state"] == "waiting", "parallel: a second item for a busy lane waits")
        inf = c.info()
        ok(inf["active"] == A["call_id"] and inf["active_kind"] == "bench" and inf["queue"]["running"] == a
           and [(x["id"], x["kind"], x["queue_item"]) for x in inf["active_calls"]] == [(A["call_id"], "bench", a), (B["call_id"], "bench", b)]
           and [x["id"] for x in inf["queue"]["running_items"]] == [a, b] and "127.0.0.1" not in json.dumps(inf["queue"]),
           f"parallel: info lists both calls, the single fields name the first ({inf['active']} {inf['active_calls']} {inf['queue']})")
        ok({x["id"] for x in c.calls() if x["active"]} == {A["call_id"], B["call_id"]} and all(c.output(x["call_id"], 0)["active"] for x in (A, B)),
           "parallel: the call list and the console mark both active")
        use = c._cfg_usage()
        ok(use("ra")["running"] and use("rb")["running"] and not use("loc")["running"], "parallel: used_by marks the models of every running call")
        code, r = c.launch(["--models", "rc", "--tests", "gen"])
        ok(code == 409 and r.get("queue") is True, f"parallel: a manual launch is refused while queue items run ({code} {r})")
        r = c.stop()
        ok(r["stopped"] is False and "2 queue items" in r["message"] and c.queue.holds_slot(), f"parallel: Stop with two items running stops neither ({r})")
        for body in ({}, {"id": "nope"}, {"id": 5}):
            try:
                c.queue_op("cancel", body)
                ok(False, f"parallel: cancel {body} is refused")
            except ValueError as e:
                ok(str(e) != "", f"parallel: cancel {body} is refused while two run ({e})")
        # the watcher: an accepted retry on b's recording extends b only; a recording of no known process extends nobody
        for fid, pid, created in (("runb", B["pid"], B["proc_created"]), ("runx", B["pid"], 1), ("runy", None, None)):
            with open(os.path.join(live, fid + CMD_SUFFIX), "w", encoding="utf-8") as f:
                f.write(json.dumps({"id": "k-" + fid, "t": time.time(), "by": "user", "op": "retry", "module": "gen"}) + "\n")
            with open(os.path.join(live, fid + ".jsonl"), "w", encoding="utf-8") as f:
                f.write(json.dumps({"ev": "run_start", "t": time.time(), "tests": ["gen"], "pid": pid, "pid_created": created}) + "\n"
                        + json.dumps({"ev": "test_retry", "t": time.time(), "id": "k-" + fid, "module": "gen", "attempt": 2, "prev_s": 1200}) + "\n")
            os.utime(live)
        ok(wait(lambda: st(b)["limit_extensions"]) and not wait(lambda: st(a)["limit_extensions"] or len(st(b)["limit_extensions"]) > 1, 0.5)
           and st(b)["time_limit_min"] == B["time_limit_min"] + 30 and st(a)["time_limit_min"] == A["time_limit_min"],
           f"parallel: a retry accepted by one run extends that run's item only ({st(a)['limit_extensions']} {st(b)['limit_extensions']})")
        s1 = {"t": 100.0, "pid": 5}
        ok(Control._item_owns({"started_t": 99, "pid": None}, s1, True) and not Control._item_owns({"started_t": 99, "pid": None}, s1, False)
           and Control._item_owns({"started_t": 99, "pid": 5}, s1, False) and not Control._item_owns({"started_t": 200, "pid": 5}, s1, True)
           and not Control._item_owns({"started_t": 99, "pid": 6}, s1, True) and not Control._item_owns({"started_t": 99, "pid": 5}, None, True),
           "parallel: a recording is an item's by its process; by start time only when one item runs and no process is named")
        time.sleep(0.3)
        c.queue_op("cancel", {"id": b, "by": "agent"})
        ok(wait(lambda: st(b)["state"] == "cancelled" and started(b2)) and st(a)["state"] == "running" and st(a)["cancelled_by"] is None
           and str(st(b)["cancelled_by"]).startswith("agent, Queue page cancel"), "parallel: cancel by id ends one item; its lane takes the next")
        # a child that dies unasked is "error" even while another one is being stopped
        c.queue_op("pause", {})
        time.sleep(0.3)
        cb = c.children[st(b2)["call_id"]]
        cb.stopping = True
        c._kill_tree(c.children[A["call_id"]].proc)
        c._kill_tree(cb.proc)
        ok(wait(lambda: {A["call_id"], cb.cid} <= set(ended())) and ended()[A["call_id"]] == "error" and ended()[cb.cid] == "cancelled",
           f"parallel: each killed child gets its own end status ({ended()})")
        ok(wait(lambda: not c.queue.holds_slot()), "parallel: both items ended")
        # rules a and b through the dashboard's own validation
        for i in c.queue.state()["items"]:          # the killed ones wait for their load-failure retry
            if i["state"] == "waiting":
                c.queue_op("remove", {"id": i["id"]})
        s_a, s_b, lo, g = add("ra", "scan"), add("rb", "scan"), add("loc"), add("rc")
        c.queue_op("resume", {})
        ok(wait(lambda: started(s_a) and started(g)) and st(s_b)["state"] == st(lo)["state"] == "waiting",
           "parallel: one lane that answers: one scan-type item at a time, a local item waits, a later remote item passes both")
        lanes = c.queue.state()["lanes"]
        ok([(x["lane"], x["up"]) for x in lanes] == [(f"127.0.0.1:{hsrv.server_address[1]}", True)] and asked and set(asked) == {("/health", False)},
           f"parallel: the lane's health is asked without its key ({lanes} {asked})")
        # a second scan item gets the next block of ports, checked before it starts
        looked = []
        c._real_pre = lambda it: looked.append((it["id"], it["scan_block"])) or []
        c.queue_op("settings", {"scan_max": 2})
        ok(wait(lambda: started(s_b)) and st(s_b)["argv"][-2:] == ["--scan-block", "1"] and "--scan-block" not in st(s_a)["argv"] and looked == [(s_b, 1)],
           f"parallel: the second scan item runs with --scan-block 1, the first without the option ({st(s_b)['argv']} {looked})")
        ns, c.port_busy = c.validate(["--models", "rb", "--tests", "scan"]), (lambda port=BENCH_PORT: port == SCAN_PORT + 1000)
        ok(c._port_error(ns) is None and "19080" in c._port_error(ns, 1), "parallel: the port rule looks at the item's own block")
        c.port_busy = lambda port=BENCH_PORT: False
        time.sleep(0.3)
        kids = c.live_children()
        c.shutdown()
        ok(len(kids) == 3 and not c.active() and all(k.stopping for k in kids), "parallel: shutdown stops every child")
    finally:
        c.shutdown()
        hsrv.shutdown(); hsrv.server_close()
        os.environ.pop(KEY, None)
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_queue(ok):
    """The run queue wired into the control path: route gating, validation, one child at a time, stop, outcome, restart.
    A fake child stands in for bench_fit; ports and the real preconditions are stubbed; everything lives in a temp folder."""
    import tempfile, urllib.request, urllib.error, shutil, types
    tmp = tempfile.mkdtemp(prefix="dash-queue-")
    child = os.path.join(tmp, "qchild.py")
    open(child, "w").write(QUEUE_CHILD)
    cfgp = os.path.join(tmp, "models.json")
    cfg = {n: {"ctx": [4096], "path": n} for n in ("okm", "errm", "lfm", "slow")}
    cfg["rem"] = {"ctx": [4096], "endpoint": "http://127.0.0.1:9/v1", "api_model": "x"}
    json.dump({"models": cfg}, open(cfgp, "w"))
    qpath = os.path.join(tmp, "q", "run-queue.json")
    os.makedirs(os.path.dirname(qpath))
    pre_calls, spawned, made, servers = [], [], [], []

    def mk(res, enabled=True, qp=qpath):
        c = Control(os.path.join(tmp, res), enabled, cfgp, queue_path=qp)
        made.append(c)
        os.makedirs(c.results, exist_ok=True)
        c.build_cmd = c.build_tune_cmd = lambda args: [sys.executable, child, *args]
        c.port_busy = lambda port=BENCH_PORT: False
        c._real_pre = lambda it: pre_calls.append(it["id"]) or []
        c.grace = 3.0
        orig = c._spawn
        def sp(cmd, text, kind, c=c, orig=orig):
            cid = orig(cmd, text, kind)
            spawned.append((c, cid, c.children[cid].proc, cmd))
            return cid
        c._spawn = sp
        if c.queue is not None:
            c.queue.tick_s = 0.05
        return c

    def serve(c, **kw):
        s = make_server(tmp, 0, ctl=c, **kw)
        servers.append(s)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s, f"http://127.0.0.1:{s.server_address[1]}"

    def req(base, path, body=None, token=None, method=None):
        h = {"Content-Type": "application/json"}
        if token:
            h["X-Bench-Token"] = token
        data = None if body is None else json.dumps(body).encode()
        for attempt in range(4):
            try:
                r = urllib.request.Request(base + path, data=data, headers=h, method=method or ("POST" if data is not None else "GET"))
                with urllib.request.urlopen(r, timeout=30) as resp:
                    return resp.status, json.loads(resp.read() or b"null")
            except urllib.error.HTTPError as e:
                try:
                    return e.code, json.loads(e.read() or b"null")
                except ValueError:
                    return e.code, None
            except (ConnectionError, TimeoutError, urllib.error.URLError):
                if attempt == 3:
                    raise
                time.sleep(0.3)

    def gate(base, op, token):
        """POST with an empty body: a refused request leaves no unread bytes, so the close is clean (no WinError 10054 on the client)."""
        h = {"Content-Type": "application/json", **({"X-Bench-Token": token} if token else {})}
        try:
            with urllib.request.urlopen(urllib.request.Request(base + "/api/control/queue/" + op, data=b"", headers=h, method="POST"), timeout=30) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            return e.code

    def wait(cond, secs=25):
        t0 = time.time()
        while time.time() - t0 < secs:
            if cond():
                return True
            time.sleep(0.1)
        return False

    def live():
        return [p for _c, _i, p, _cmd in spawned if p.poll() is None]

    ctl = mk("res")
    ctl.queue.set_settings({"settle_s": 0, "load_retry_wait_s": 0})
    ro, noq = mk("ro-res", False), mk("noq-res", True, None)
    _s, b = serve(ctl)
    _s, bro = serve(ro)
    _s, bnq = serve(noq)
    lan_srv, bl = serve(ctl, lan=True, _bind="127.0.0.1")

    def qp(op, body=None, base=None, token=True):
        return req(base or b, "/api/control/queue/" + op, {} if body is None else body, token=ctl.token if token is True else token)

    def items():
        return ctl.queue.state()["items"]

    def st(iid):
        return next((it for it in items() if it["id"] == iid), None)

    def added(r):
        return r["added"]["id"] if isinstance(r.get("added"), dict) else r.get("added")

    G = ["--tests", "gen"]
    try:
        inf = req(b, "/api/control/info")[1]["queue"]
        ok(inf == {"available": True, "paused": True, "paused_reason": None, "broken": None, "running": None, "running_items": [], "waiting": 0},
           f"queue: info shows an available queue that starts paused {inf}")
        ok(req(bnq, "/api/control/info")[1]["queue"]["available"] is False and ro.queue is None and noq.queue is None,
           "queue: no queue without a path or without --control")
        # gating
        add_ok = {"args": ["--models", "okm", *G], "note": "secret note a"}
        ok(qp("add", add_ok, token=None)[0] == 403 and qp("add", add_ok, token="wrong")[0] == 403, "queue: add without or with a wrong token -> 403")
        c, r = req(bro, "/api/control/queue/add", add_ok, token=ro.token)
        ok(c == 403 and "read-only" in r["error"], "queue: add without --control -> 403 read-only")
        for op in QUEUE_OPS:
            g = (gate(b, op, None), gate(b, op, "wrong"), gate(bro, op, ro.token))
            ok(g == (403, 403, 403), f"queue: {op} without a token, with a wrong token, or without --control -> 403 {g}")
        ok(ctl.queue.state()["paused"], "queue: the refused ops left the queue paused")
        ok(req(b, "/api/control/queue/add")[0] in (404, 405) and req(b, "/api/control/queue/resume")[0] in (404, 405), "queue: queue routes via GET are refused")
        c, r = req(bnq, "/api/control/queue/add", add_ok, token=noq.token)
        ok(c == 409 and r["error"] == "queue not available" and req(bnq, "/api/queue")[0] == 404, "queue: without a queue the routes answer 409 / 404 'queue not available'")
        ok(items() == [], "queue: nothing was added by the refused requests")
        # validation
        for name, body in (("unknown flag", {"args": ["--bogus", *G]}), ("unknown model", {"args": ["--models", "nope", *G]}),
                           ("--allow-remote on a local model", {"args": ["--models", "okm", "--allow-remote", *G]}),
                           ("extra body field", {"args": ["--models", "okm", *G], "x": 1}),
                           ("--scan-block", {"args": ["--models", "rem", "--tests", "scan", "--scan-block", "2"]}),
                           ("--scan-block=", {"args": ["--models", "rem", "--tests", "scan", "--scan-block=2"]}),
                           ("--scan-block shortened", {"args": ["--models", "rem", "--tests", "scan", "--scan-bl", "2"]}),
                           ("smuggled --config", {"args": ["--tests", "gen", "--config", "x"]}),
                           ("args not a list", {"args": "--tests gen --config x"}), ("args missing", {"note": "n"}),
                           ("front not a bool", {"args": ["--models", "okm", *G], "front": "yes"}),
                           ("added_by unknown", {"args": ["--models", "okm", *G], "added_by": "root"}),
                           ("--hard-no-canary without hard", {"args": ["--models", "okm", "--hard-no-canary", *G]}),
                           ("--force-json=1", {"args": ["--models", "okm", "--force-json=1", *G]}),
                           ("--hard-no-canary=x", {"args": ["--models", "okm", "--tests", "hard", "--hard-no-canary=x"]})):
            c, r = qp("add", body)
            ok(c == 400 and r and r.get("error"), f"queue: add with {name} -> 400 ({r and r.get('error')})")
        c, r = qp("add", {"args": ["--models", "okm", "--tests", "gen,hard", "--force-json", "--hard-no-canary"]})
        ok(c == 200, f"queue: add with --force-json and --hard-no-canary accepted ({r and r.get('error')})")
        if c == 200:
            qp("remove", {"id": added(r)})
        ok(items() == [], "queue: nothing was added by the invalid requests")
        # add, paused: nothing spawns
        c, r = qp("add", add_ok)
        a = added(r)
        c2, r2 = qp("add", {"args": ["--models", "okm", *G], "note": "b", "added_by": "agent"})
        bb = added(r2)
        ok(c == 200 and c2 == 200 and [i["id"] for i in r2["items"]] == [a, bb] and st(bb)["added_by"] == "agent", "queue: add returns the new state in order")
        time.sleep(1.0)
        ok(spawned == [] and all(i["state"] == "waiting" for i in items()), "queue: a paused queue spawns nothing")
        # locked LAN client
        lan_srv._test_client = "192.168.0.50"
        c, r = req(bl, "/api/control/queue/add", add_ok, token=ctl.token)
        ok(c == 403 and len(items()) == 2, "queue: add from a locked LAN client -> 403")
        for op in QUEUE_OPS:
            c = gate(bl, op, ctl.token)
            ok(c == 403, f"queue: {op} from a locked LAN client (no session) -> 403 ({c})")
        ok(len(items()) == 2 and ctl.queue.state()["paused"], "queue: the locked LAN client changed nothing")
        with ctl.queue._lock:
            for i in ctl.queue._data["items"]:
                i["reason"], i["error"] = "secret reason", "secret error"
            ctl.queue.last_error = "secret last error"
        c, r = req(bl, "/api/queue")
        ok(c == 200 and len(r["items"]) == 2 and not any(k in i for i in r["items"] for k in ("args", "argv", "note")) and "secret note" not in json.dumps(r),
           "queue: GET /api/queue strips args, argv and note for a locked LAN client")
        ok(all(i.get("reason") is None and i.get("error") is None for i in r["items"]) and r.get("last_error") is None and "secret" not in json.dumps(r),
           "queue: GET /api/queue blanks reason, error and last_error for a locked LAN client")
        real_state = ctl.queue.state

        def lane_state():       # an item running on one endpoint, another held by a busy one
            w = {"id": bb, "since": 0, "next": 0, "reasons": ["lane secret-rig:8080 is busy with another client", "free RAM", "lane secret-rig:8081 is not answering"]}
            return dict(real_state(), running=[{"id": a, "lanes": ["secret-rig:8080"], "scan_block": 1}], waits=[w], waiting_on=w,
                        lanes=[{"lane": "secret-rig:8080", "up": True, "checked_t": 1.0}])
        ctl.queue.state = lane_state
        try:
            c, r = req(bl, "/api/queue")
            lan_srv._test_client = None
            c2, r2 = req(b, "/api/queue")
        finally:
            del ctl.queue.state
        ok(c == 200 and "secret-rig" not in json.dumps(r) and r["running"][0]["id"] == a and r["waiting_on"]["reasons"][1:] == ["free RAM", "the model's server is not answering"]
           and r["lanes"] is None and r["running"][0]["scan_block"] == 1 and r2["lanes"][0]["lane"] == "secret-rig:8080"
           and c2 == 200 and r2["running"][0]["lanes"] == ["secret-rig:8080"] and "secret-rig" in r2["waits"][0]["reasons"][0],
           "queue: GET /api/queue names no endpoint of a running or held item to a locked LAN client; on the machine it does")
        lan_srv._test_client = None
        c, r = req(b, "/api/queue")
        ok(c == 200 and r["items"][0]["args"] == add_ok["args"] and r["items"][0]["note"] == "secret note a", "queue: GET /api/queue on the machine has the arguments")
        ok(r["items"][0]["reason"] == "secret reason" and r["last_error"] == "secret last error", "queue: GET /api/queue on the machine has reason and last_error")
        with ctl.queue._lock:
            for i in ctl.queue._data["items"]:
                i["reason"], i["error"] = None, None
            ctl.queue.last_error = None
        # a save that raises -> 500, not a dropped connection
        def _no_save(d):
            raise OSError("disk full")
        ctl.queue._save = _no_save
        try:
            c, r = qp("add", add_ok)
        except Exception as e:
            c, r = None, repr(e)
        finally:
            del ctl.queue._save
        ok(c == 500 and isinstance(r, dict) and r.get("error", "").startswith("could not save the queue: ") and len(items()) == 2,
           f"queue: a queue op whose save raises OSError -> 500 'could not save the queue' ({c} {r})")
        # a manual call holds the slot: the queue waits
        c, r = req(b, "/api/control/launch", {"args": ["--models", "slow", *G]}, token=ctl.token)
        ok(c == 200 and len(spawned) == 1, "queue: a manual launch while the queue is paused is allowed")
        ok(qp("resume")[0] == 200, "queue: resume")
        time.sleep(1.2)
        ok(len(spawned) == 1 and st(a)["state"] == "waiting", "queue: a queue item does not start while a manual call runs")
        c, r = req(b, "/api/control/launch", {"args": ["--models", "okm", *G]}, token=ctl.token)
        c2, r2 = req(b, "/api/control/tune", {"model": "okm", "ctx": 4096}, token=ctl.token)
        ok(c == 409 and r.get("queue") is True and r["error"] == QUEUE_BUSY and c2 == 409 and r2.get("queue") is True,
           f"queue: manual launch and tune -> 409 queue:true while the queue has waiting items ({r} {r2})")
        c, r = req(b, "/api/control/stop", {}, token=ctl.token)
        ok(r.get("stopped") and not r.get("queue"), "queue: stop of the manual call is a plain stop")
        ok(wait(lambda: st(bb)["state"] == "ok"), "queue: both items ran after the manual call ended")
        A, B = st(a), st(bb)
        ok(A["state"] == "ok" and A["ended_t"] <= B["started_t"] and len(spawned) == 3 and spawned[1][1] == A["call_id"] and spawned[2][1] == B["call_id"],
           "queue: items ran one at a time, in order")
        want = ["--models", "okm", *G, "--viz", "off", "--color", "never", "--no-keys", "--rerun", "always", "--config", cfgp]
        ok(A["argv"] == want and spawned[1][3][2:] == want, f"queue: the stored argv is the item's args plus the fixed additions only {A['argv']}")
        ok(a in pre_calls, "queue: a local-model item goes through the real preconditions")
        ok(ctl._queue_pre({"id": "x", "args": ["--models", "rem", *G]}) == [] and "x" not in pre_calls
           and ctl._queue_pre({"id": "y", "args": ["--models", "rem", "--tests", "scan"]}) == [] and "y" in pre_calls,
           "queue: a hosted-only item without scan modules skips the port/llama-server/RAM conditions; with scan it does not")
        # stop cancels the running item; the next one runs
        qp("clear-finished")
        cc = added(qp("add", {"args": ["--models", "slow", *G], "note": "c"})[1])
        dd = added(qp("add", {"args": ["--models", "okm", *G], "note": "d"})[1])
        ok(wait(lambda: st(cc)["state"] == "running"), "queue: slow item running")
        ok(req(b, "/api/control/info")[1]["queue"]["running"] == cc, "queue: info names the running item")
        c, r = req(b, "/api/control/launch", {"args": ["--models", "okm", *G]}, token=ctl.token)
        ok(c == 409 and r.get("queue") is True, "queue: manual launch -> 409 queue:true while the queue holds the slot")
        c, r = req(b, "/api/control/stop", {}, token=ctl.token)
        ok(c == 200 and r.get("queue") is True, f"queue: stop on the queue's item goes through the queue {r}")
        ok(wait(lambda: st(dd)["state"] == "ok") and st(cc)["state"] == "cancelled", f"queue: stopped item cancelled, the next one ran ({st(cc)['state']})")
        C = st(cc)
        ok(str(C.get("cancelled_by")).startswith("Stop button, Python-urllib/") and C["error"] == "cancelled by request: " + C["cancelled_by"],
           f"queue: Stop on a queue item records Stop button and the client ({C.get('cancelled_by')!r} {C['error']!r})")
        # who cancelled: the server names the action and the client; the body may only say user or agent
        gg = added(qp("add", {"args": ["--models", "slow", *G], "note": "g"})[1])
        ok(wait(lambda: st(gg)["state"] == "running"), "queue: slow item running for cancel-by")
        c, r = qp("cancel", {"by": "root"})
        ok(c == 400 and "by must be" in str(r.get("error")) and st(gg)["state"] == "running", f"queue: cancel with a bad by -> 400 ({c} {r})")
        c, r = qp("cancel", {"by": "agent"})
        ok(c == 200 and wait(lambda: st(gg)["state"] == "cancelled"), f"queue: cancel with by agent ({c})")
        Gi = st(gg)
        ok(str(Gi.get("cancelled_by")).startswith("agent, Queue page cancel, Python-urllib/")
           and Gi["error"] == "cancelled by request: " + Gi["cancelled_by"],
           f"queue: a queue cancel records by, the action and the client ({Gi.get('cancelled_by')!r} {Gi['error']!r})")
        # outcome through the queue: a row error; a load failure retried once
        qp("clear-finished")
        ee = added(qp("add", {"args": ["--models", "errm", *G]})[1])
        ff = added(qp("add", {"args": ["--models", "lfm", *G]})[1])
        ok(wait(lambda: st(ff)["state"] == "failed", 40), "queue: error items finished")
        E, F = st(ee), st(ff)
        ok(E["state"] == "failed" and E["error"] == "boom" and E["attempts"] == 1, f"queue: a row error -> failed with that error, not retried {E['error']} {E['attempts']}")
        ok(F["attempts"] == 2 and F["error"] == "no result file written (exit 1)", f"queue: a load failure is retried once ({F['attempts']} {F['error']})")
        # race: a manual launch and a resume from two threads never give two live children
        for rnd in range(2):
            qp("clear-finished"); qp("pause")
            rr = added(qp("add", {"args": ["--models", "slow", *G]})[1])
            th = [threading.Thread(target=lambda: qp("resume")),
                  threading.Thread(target=lambda: req(b, "/api/control/launch", {"args": ["--models", "slow", *G]}, token=ctl.token))]
            for t in th:
                t.start()
            for t in th:
                t.join(30)
            wait(lambda: live(), 10)        # a start may first wait out the 2 s spacing from the previous call
            time.sleep(1.5)
            ok(len(live()) == 1, f"queue: race round {rnd}: exactly one live child ({len(live())})")
            qp("pause")
            if ctl.queue.holds_slot():
                qp("cancel")
            else:
                req(b, "/api/control/stop", {}, token=ctl.token)
            ok(wait(lambda: not live()), f"queue: race round {rnd}: child stopped")
            if st(rr)["state"] == "waiting":
                qp("remove", {"id": rr})
        # second Control on the same queue file
        d2 = mk("d2-res")
        time.sleep(0.5)
        ok(d2.queue.state()["broken"] and d2.queue_summary()["broken"] and not d2.children, f"queue: a second Control on the same file is broken {d2.queue_summary()}")
        try:
            d2.queue_op("resume", {}); ok(False, "queue: resume on a broken queue is refused")
        except ValueError:
            ok(True, "queue: resume on a broken queue is refused")
        d2.shutdown()
        # restart with a running item: not started again, paused
        zz = added(qp("add", {"args": ["--models", "okm", *G], "note": "z"})[1])
        ctl.shutdown()
        d = json.load(open(qpath, encoding="utf-8"))
        for it in d["items"]:
            if it["id"] == zz:
                it.update(state="running", pid=999999, proc_created=1.0, call_id="20260101-000000-abcd", started_t=time.time(), argv=it["args"])
        d["settings"]["paused"] = False
        json.dump(d, open(qpath, "w", encoding="utf-8"))
        n0 = len(spawned)
        c3 = mk("c3-res")
        time.sleep(1.2)
        z = next(i for i in c3.queue.state()["items"] if i["id"] == zz)
        ok(len(spawned) == n0 and not c3.children and z["state"] not in ("starting", "running") and c3.queue.state()["paused"],
           f"queue: after a restart a running item is not started again and the queue is paused ({z['state']}, paused {c3.queue.state()['paused']})")
        c3.shutdown()
        # corrupt queue file: the dashboard stays up, broken, resume refused
        cp = os.path.join(tmp, "q4", "run-queue.json")
        os.makedirs(os.path.dirname(cp))
        open(cp, "w").write("{not json")
        c4 = mk("c4-res", qp=cp)
        _s, b4 = serve(c4)
        c, r = req(b4, "/api/control/info")
        ok(c == 200 and r["queue"]["broken"] and r["queue"]["paused"], f"queue: a corrupt file leaves the dashboard up with the queue broken {r['queue']}")
        c, r = req(b4, "/api/control/queue/resume", {}, token=c4.token)
        ok(c == 400 and not c4.children, f"queue: resume on a corrupt queue -> 400 ({r})")
        # a hand-written queue file whose waiting items have bad args: loaded, resumed, the items end skipped, nothing spawned
        hp = os.path.join(tmp, "q5", "run-queue.json")
        os.makedirs(os.path.dirname(hp))
        c5 = mk("c5-res", qp=hp)
        h1 = added(c5.queue_op("add", {"args": ["--models", "okm", *G]})[1])
        h2 = added(c5.queue_op("add", {"args": ["--models", "okm", *G]})[1])
        c5.shutdown()
        d = json.load(open(hp, encoding="utf-8"))
        for i in d["items"]:
            i["args"] = ["--tests", "gen", "--config", "x"] if i["id"] == h1 else ["--bogus", *G]
        json.dump(d, open(hp, "w", encoding="utf-8"))
        n0 = len(spawned)
        c6 = mk("c6-res", qp=hp)
        c6.queue.set_settings({"settle_s": 0, "load_retry_wait_s": 0})
        c6.queue_op("resume", {})
        sk = lambda: {i["id"]: i["state"] for i in c6.queue.state()["items"]}
        ok(wait(lambda: sk() == {h1: "skipped", h2: "skipped"}) and len(spawned) == n0 and not c6.children,
           f"queue: a hand-written file with --config or an unknown flag in args: items skipped, nothing spawned {sk()}")
        c6.shutdown()
        # outcome mapping, called directly: only the result files named in this call's call_end line count
        oc = Control(os.path.join(tmp, "oc-res"), False, cfgp)
        os.makedirs(oc.results)
        CID = "20260101-000000-beef"
        H = lambda rc, cid=CID: types.SimpleNamespace(poll=lambda: rc, call_id=cid)
        it = {"args": ["--models", "okm", *G], "started_t": time.time() - 5, "call_id": CID}

        def call_end(cid, *stamps, **kw):
            with open(os.path.join(oc.results, "calls.jsonl"), "a") as f:
                f.write(json.dumps(dict({"ev": "call_end", "id": cid, "exit_code": 1, "status": "error", "stamps": list(stamps)}, **kw)) + "\n")

        def rows(stamp, *errs, cid):
            json.dump({"meta": {}, "rows": [{"model": "okm", "error": e} for e in errs] + [{"model": "other", "error": "not this call"}]},
                      open(os.path.join(oc.results, stamp + ".json"), "w"))
            call_end(cid, stamp)
        ok(oc._queue_outcome(it, H(130)) == ("cancelled", None, False), "queue outcome: exit 130 -> cancelled")
        ok(oc._queue_outcome(it, H(0)) == ("ok", None, False), "queue outcome: exit 0, no call_end -> ok")
        ok(oc._queue_outcome(it, H(2)) == ("failed", "no result file written (exit 2)", True), "queue outcome: no call_end and exit 2 -> load failure")
        rows("20260101-000009", "server exited with code 1", cid="another-call")
        ok(oc._queue_outcome(it, H(0)) == ("ok", None, False), "queue outcome: another call's same-model 'server exited' row does not change an exit-0 item")
        ok(oc._queue_outcome({"args": G, "call_id": CID}, H(0)) == ("ok", None, False), "queue outcome: an item without --models ignores other calls' rows")
        call_end("c-ns", exit_code=2)
        ok(oc._queue_outcome(it, H(2, "c-ns")) == ("failed", "no result file written (exit 2)", True), "queue outcome: a call_end without stamps and exit 2 -> load failure")
        rows("20260101-000001", "", cid="c-clean")
        ok(oc._queue_outcome(it, H(0, "c-clean")) == ("ok", None, False), "queue outcome: exit 0 and clean rows of this call -> ok (other models' rows ignored)")
        ok(oc._queue_outcome(it, H(3, "c-clean")) == ("failed", "exit 3", False), "queue outcome: clean rows, exit 3 -> failed 'exit 3'")
        rows("20260101-000002", "model file missing", cid="c-mfm")
        ok(oc._queue_outcome(it, H(1, "c-mfm")) == ("failed", "model file missing", False), "queue outcome: 'model file missing' is never a load failure")
        rows("20260101-000003", "server exited with code 1", cid="c-se")
        ok(oc._queue_outcome(it, H(1, "c-se")) == ("failed", "server exited with code 1", True), "queue outcome: 'server exited' -> load failure")
        rows("20260101-000004", "load timeout", cid="c-lt")
        ok(oc._queue_outcome(it, H(1, "c-lt")) == ("failed", "load timeout", True), "queue outcome: the item's own 'load timeout' row -> load failure (retried)")
        ok(oc._queue_outcome(it, None) is None, "queue outcome: adopted item without a call_end -> None")
        call_end(CID, exit_code=130, status="cancelled")
        ok(oc._queue_outcome(it, None) == ("cancelled", None, False), "queue outcome: adopted item uses its call_end line")
    finally:
        for s in servers:
            s.shutdown(); s.server_close()
        for c in made:
            c.shutdown()
        for p in live():
            Control._kill_tree(p)
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_hold(ok):
    """Hold run / release: the routes write or remove results/live/<id>.hold; gating, id checks and 'held' in /api/live."""
    import tempfile, urllib.request, urllib.error, shutil
    tmp = tempfile.mkdtemp(prefix="dash-hold-")
    res = os.path.join(tmp, "res")
    live = os.path.join(res, "live")
    os.makedirs(live)
    now = time.time()
    with open(os.path.join(live, "act.jsonl"), "w") as f:
        f.write("".join(json.dumps(e) + "\n" for e in ({"ev": "run_start", "t": now - 5}, {"ev": "module_start", "t": now - 4, "module": "alpha"},
                {"ev": "module_end", "t": now - 3, "module": "alpha"}, {"ev": "module_start", "t": now - 2, "module": "beta"}, {"ev": "request", "t": now})))
    with open(os.path.join(live, "old.jsonl"), "w") as f:
        f.write(json.dumps({"ev": "run_start", "t": now - 50}) + "\n" + json.dumps({"ev": "run_end", "t": now - 40, "status": "ok"}) + "\n")
    ctl, ro = Control(res, True), Control(res, False)
    servers = [make_server(res, 0, ctl=ctl), make_server(res, 0, ctl=ro), make_server(res, 0, ctl=ctl, lan=True, _bind="127.0.0.1")]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    b, bro, bl = (f"http://127.0.0.1:{s.server_address[1]}" for s in servers)

    def req(base, path, body=None, token=None):
        h = {"Content-Type": "application/json", **({"X-Bench-Token": token} if token else {})}
        data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        for attempt in range(4):
            try:
                with urllib.request.urlopen(urllib.request.Request(base + path, data=data, headers=h, method="GET" if data is None else "POST"), timeout=30) as resp:
                    return resp.status, json.loads(resp.read() or b"null")
            except urllib.error.HTTPError as e:
                try:
                    return e.code, json.loads(e.read() or b"null")
                except ValueError:
                    return e.code, None
            except (ConnectionError, TimeoutError, urllib.error.URLError):
                if attempt == 3:
                    raise
                time.sleep(0.3)

    def hp(op, fid, **extra):
        return req(b, "/api/control/" + op, {"recording": fid, **extra}, ctl.token)

    def tree():
        return sorted(os.path.relpath(os.path.join(r, n), tmp) for r, ds, fs in os.walk(tmp) for n in ds + fs)

    def held():
        rows = {r["id"]: r.get("held") for r in req(b, "/api/live")[1]["files"]}
        return rows, req(b, "/api/live/act")[1].get("held")

    try:
        before = tree()
        for op in ("hold", "release"):
            # an empty body: a refused request leaves no unread bytes (clean close); without the gate it would be a 400
            g = (req(b, "/api/control/" + op, b"")[0], req(b, "/api/control/" + op, b"", "wrong")[0], req(bro, "/api/control/" + op, b"", ro.token)[0])
            ok(g == (403, 403, 403), f"hold: {op} without a token, with a wrong token, or without --control -> 403 {g}")
            ok(req(b, "/api/control/" + op)[0] in (404, 405), f"hold: {op} via GET is refused")
            servers[2]._test_client = "192.168.0.50"
            c = req(bl, "/api/control/" + op, b"", ctl.token)[0]
            servers[2]._test_client = None
            ok(c == 403, f"hold: {op} from a locked LAN client -> 403 ({c})")
            for fid, want in (("..", 400), ("a/b", 400), ("x.jsonl", 404), ("a\x00b", 400), ("a" * 300, 400), ("nope", 404), (5, 400), ("act\n", 400)):
                c, r = hp(op, fid)
                ok(c == want and "error" in r, f"hold: {op} of id {fid!r:.20} -> {want} ({c} {r})")
            c, r = hp(op, "act", extra=1)
            ok(c == 400 and "unknown field" in r["error"], f"hold: {op} with an extra body field -> 400 ({c} {r})")
        ok(tree() == before, "hold: the refused requests created no file anywhere")
        c, r = hp("hold", "old")
        ok(c == 409 and r == {"error": "this run has ended; nothing to hold"} and tree() == before, f"hold: an ended recording -> 409 ({c} {r})")
        c, r = hp("hold", "act")
        ok(c == 200 and r == {"recording": "act", "held": True}, f"hold: an active recording -> 200 held ({c} {r})")
        ok(sorted(os.listdir(live)) == ["act.hold", "act.jsonl", "old.jsonl"], f"hold: exactly <live>/act.hold was created {os.listdir(live)}")
        try:
            hd = json.loads(open(os.path.join(live, "act.hold"), encoding="utf-8").read())
        except (OSError, ValueError):
            hd = None
        ok(isinstance(hd, dict) and hd.get("by") == "dashboard" and isinstance(hd.get("t"), (int, float)) and set(hd) == {"t", "by"}, f"hold: the file is one JSON line {{t, by}} ({hd})")
        ok(held() == ({"act": True, "old": False}, True), f"hold: held is true in /api/live and /api/live/<id>; the .hold file is not a recording {held()}")
        c, r = hp("hold", "act")
        ok(c == 200 and r["held"] is True and sorted(os.listdir(live)) == ["act.hold", "act.jsonl", "old.jsonl"], "hold: holding twice is harmless")
        c, r = hp("release", "act")
        ok(c == 200 and r == {"recording": "act", "held": False} and sorted(os.listdir(live)) == ["act.jsonl", "old.jsonl"], f"hold: release removes the file ({c} {r})")
        ok(held() == ({"act": False, "old": False}, False), f"hold: held is false after release {held()}")
        c, r = hp("release", "act")
        c2, r2 = hp("release", "old")
        ok((c, r, c2, r2.get("held")) == (200, {"recording": "act", "held": False}, 200, False), "hold: release twice, and of an ended recording, is harmless")
        # end test: POST /api/control/end-test writes <live>/<id>.endtest naming the module the recording is running now
        def et(fid, module="beta", **extra):
            return req(b, "/api/control/end-test", {"recording": fid, "module": module, **extra}, ctl.token)

        def ending():
            return {r["id"]: r.get("ending") for r in req(b, "/api/live")[1]["files"]}, req(b, "/api/live/act")[1].get("ending")
        before = tree()
        g = (req(b, "/api/control/end-test", b"")[0], req(b, "/api/control/end-test", b"", "wrong")[0], req(bro, "/api/control/end-test", b"", ro.token)[0])
        ok(g == (403, 403, 403), f"end-test: without a token, with a wrong token, or without --control -> 403 {g}")
        ok(req(b, "/api/control/end-test")[0] in (404, 405), "end-test: via GET is refused")
        servers[2]._test_client = "192.168.0.50"
        c = req(bl, "/api/control/end-test", b"", ctl.token)[0]
        servers[2]._test_client = None
        ok(c == 403, f"end-test: from a locked LAN client -> 403 ({c})")
        for fid, want in (("..", 400), ("a/b", 400), ("x.jsonl", 404), ("a\x00b", 400), ("a" * 300, 400), ("nope", 404), (5, 400), ("act\n", 400)):
            c, r = et(fid)
            ok(c == want and "error" in r, f"end-test: id {fid!r:.20} -> {want} ({c} {r})")
        for m, want in ((None, 400), (5, 400), ("b" * 41, 400), ("alpha", 409), ("nope", 409), ("", 409)):
            c, r = et("act", m)
            ok(c == want and (r["error"] == "that test is not running (current test: beta)" if want == 409 else "error" in r), f"end-test: module {m!r:.20} -> {want} ({c} {r})")
        c, r = req(b, "/api/control/end-test", {"recording": "act"}, ctl.token)
        ok(c == 400 and "error" in r, f"end-test: a missing module -> 400 ({c} {r})")
        c, r = et("act", extra=1)
        ok(c == 400 and "unknown field" in r["error"], f"end-test: an extra body field -> 400 ({c} {r})")
        c, r = et("old", "gamma")
        ok(c == 409 and r == {"error": "this run has ended; nothing to end"}, f"end-test: an ended recording -> 409 ({c} {r})")
        ok(tree() == before, "end-test: the refused requests created no file anywhere")
        ok(ending() == ({"act": None, "old": None}, None), f"end-test: ending is null with no file {ending()}")
        c, r = et("act")
        ok(c == 200 and r == {"recording": "act", "module": "beta", "ending": True}, f"end-test: the current module -> 200 ({c} {r})")
        ok(sorted(os.listdir(live)) == ["act.endtest", "act.jsonl", "old.jsonl"], f"end-test: exactly <live>/act.endtest was created {os.listdir(live)}")
        try:
            raw = open(os.path.join(live, "act.endtest"), encoding="utf-8").read()
            ed = json.loads(raw)
        except (OSError, ValueError):
            raw, ed = "", None
        ok(isinstance(ed, dict) and set(ed) == {"t", "by", "module"} and ed["by"] == "dashboard" and ed["module"] == "beta" and isinstance(ed["t"], (int, float))
           and raw.count("\n") == 1 and raw.endswith("\n"), f"end-test: the file is one JSON line {{t, by, module}} ({raw!r})")
        ok(ending() == ({"act": "beta", "old": None}, "beta"), f"end-test: ending names the module in /api/live and /api/live/<id>; the file is not a recording {ending()}")
        c, r = et("act")
        ok(c == 200 and r["ending"] is True and sorted(os.listdir(live)) == ["act.endtest", "act.jsonl", "old.jsonl"], "end-test: twice is harmless")
        # force end: POST /api/control/force-end writes <live>/<id>.kill naming the module the recording is running now
        FE = "/api/control/force-end"

        def fe(fid, module="beta", **extra):
            return req(b, FE, {"recording": fid, "module": module, **extra}, ctl.token)

        def killing():
            return {r["id"]: r.get("force_ending") for r in req(b, "/api/live")[1]["files"]}, req(b, "/api/live/act")[1].get("force_ending")
        before = tree()
        g = (req(b, FE, b"")[0], req(b, FE, b"", "wrong")[0], req(bro, FE, b"", ro.token)[0])
        ok(g == (403, 403, 403), f"force-end: without a token, with a wrong token, or without --control -> 403 {g}")
        ok(req(b, FE)[0] in (404, 405), "force-end: via GET is refused")
        servers[2]._test_client = "192.168.0.50"
        c = req(bl, FE, b"", ctl.token)[0]
        servers[2]._test_client = None
        ok(c == 403, f"force-end: from a locked LAN client -> 403 ({c})")
        for fid, want in (("..", 400), ("a/b", 400), ("x.jsonl", 404), ("a\x00b", 400), ("a" * 300, 400), ("nope", 404), (5, 400), ("act\n", 400)):
            c, r = fe(fid)
            ok(c == want and "error" in r, f"force-end: id {fid!r:.20} -> {want} ({c} {r})")
        for m, want in ((None, 400), (5, 400), ("b" * 41, 400), ("alpha", 409), ("nope", 409), ("", 409)):
            c, r = fe("act", m)
            ok(c == want and (r["error"] == "that test is not running (current test: beta)" if want == 409 else "error" in r), f"force-end: module {m!r:.20} -> {want} ({c} {r})")
        c, r = req(b, FE, {"recording": "act"}, ctl.token)
        ok(c == 400 and "error" in r, f"force-end: a missing module -> 400 ({c} {r})")
        c, r = fe("act", extra=1)
        ok(c == 400 and "unknown field" in r["error"], f"force-end: an extra body field -> 400 ({c} {r})")
        c, r = fe("old", "gamma")
        ok(c == 409 and r == {"error": "this run has ended; nothing to end"}, f"force-end: an ended recording -> 409 ({c} {r})")
        ok(tree() == before, "force-end: the refused requests created no file anywhere")
        ok(killing() == ({"act": None, "old": None}, None), f"force-end: force_ending is null with no file {killing()}")
        c, r = fe("act")
        ok(c == 200 and r == {"recording": "act", "module": "beta", "force_ending": True}, f"force-end: the current module -> 200 ({c} {r})")
        ok(sorted(os.listdir(live)) == ["act.endtest", "act.jsonl", "act.kill", "old.jsonl"], f"force-end: exactly <live>/act.kill was created {os.listdir(live)}")
        try:
            raw = open(os.path.join(live, "act.kill"), encoding="utf-8").read()
            kd = json.loads(raw)
        except (OSError, ValueError):
            raw, kd = "", None
        ok(isinstance(kd, dict) and set(kd) == {"t", "by", "module"} and kd["by"] == "dashboard" and kd["module"] == "beta" and isinstance(kd["t"], (int, float))
           and raw.count("\n") == 1 and raw.endswith("\n"), f"force-end: the file is one JSON line {{t, by, module}} ({raw!r})")
        ok(killing() == ({"act": "beta", "old": None}, "beta"), f"force-end: force_ending names the module in /api/live and /api/live/<id>; the file is not a recording {killing()}")
        c, r = fe("act")
        ok(c == 200 and r["force_ending"] is True and sorted(os.listdir(live)) == ["act.endtest", "act.jsonl", "act.kill", "old.jsonl"], "force-end: twice is harmless")
        c, r = hp("hold", "act")
        lv = {x["id"]: (x.get("held"), x.get("ending"), x.get("force_ending")) for x in req(b, "/api/live")[1]["files"]}
        one = req(b, "/api/live/act")[1]
        ok(c == 200 and lv == {"act": (True, "beta", "beta"), "old": (False, None, None)} and (one.get("held"), one.get("ending"), one.get("force_ending")) == (True, "beta", "beta"),
           f"force-end: with .hold, .endtest and .kill all present each flag is reported and none is a recording ({c} {lv})")
        os.remove(os.path.join(live, "act.endtest"))
        c, r = et("act")
        ok(c == 200 and r["ending"] is True and sorted(os.listdir(live)) == ["act.endtest", "act.hold", "act.jsonl", "act.kill", "old.jsonl"],
           f"force-end: end-test after force-end writes .endtest and leaves .kill in place {os.listdir(live)}")
        c, r = hp("release", "act")
        # deleting a run to the trash removes its recording's .hold, .endtest and .kill files
        with open(os.path.join(res, "20260101-100000.json"), "w", encoding="utf-8") as f:
            json.dump({"meta": {}, "rows": [{"time": "2026-01-01T10:00:00", "model": "m", "ctx": 4096, "error": "", "live_file": "live/old.jsonl"}]}, f)
        for ext in (".hold", ".endtest", ".kill", CMD_SUFFIX):
            with open(os.path.join(live, "old" + ext), "w", encoding="utf-8") as f:
                f.write(json.dumps({"t": now, "by": "dashboard", "module": "gamma"}) + "\n")
        c, r = req(b, "/api/control/delete-runs", {"ids": ["20260101-100000-0"]}, ctl.token)
        ok(c == 200 and r.get("removed") == ["20260101-100000-0"] and sorted(os.listdir(live)) == ["act.endtest", "act.jsonl", "act.kill"],
           f"trash: deleting a run removes its recording's .hold, .endtest, .kill and .cmd.jsonl files ({c} {r} {os.listdir(live)})")
        # Windows sharing race: the benchmark reads .kill / .endtest while the dashboard replaces them; a PermissionError is retried
        real_replace, real_remove = os.replace, os.remove

        def flaky(n, real):
            left = [n]                  # n failures first (-1: always fail)

            def f(*a):
                if left[0] != 0:
                    left[0] -= 1
                    raise PermissionError(13, "sharing violation (self-test)")
                return real(*a)
            return f

        def tmps():
            return [n for n in os.listdir(live) if n.endswith(".tmp")]
        try:
            for op, run in (("hold", lambda: hp("hold", "act")), ("end-test", lambda: et("act")), ("force-end", lambda: fe("act"))):
                os.replace = flaky(2, real_replace)
                c, r = run()
                os.replace = real_replace
                ok(c == 200 and not tmps(), f"retry: {op} succeeds when the replace fails twice first ({c} {r} {tmps()})")
                os.replace = flaky(-1, real_replace)
                t0 = time.time()
                c, r = run()
                dt = time.time() - t0
                os.replace = real_replace
                ok(c == 500 and "error" in r and not tmps() and dt >= 0.5, f"retry: {op} always failing -> 500 after about a second, no temp file left ({c} {r} {dt:.2f}s {tmps()})")
            os.remove = flaky(2, real_remove)
            c, r = hp("release", "act")
            os.remove = real_remove
            ok(c == 200 and r == {"recording": "act", "held": False} and not os.path.exists(os.path.join(live, "act.hold")), f"retry: release succeeds when the remove fails twice first ({c} {r})")
            hp("hold", "act")
            os.remove = flaky(-1, real_remove)
            c, r = hp("release", "act")
            os.remove = real_remove
            ok(c == 500 and "error" in r and os.path.exists(os.path.join(live, "act.hold")), f"retry: release always failing -> 500 ({c} {r})")
            hp("release", "act")
        finally:
            os.replace, os.remove = real_replace, real_remove
        # cross-side: what the routes write is what the harness's own reader (bench_fit.signal_for) sees, for a real module name
        import bench_fit
        with open(os.path.join(live, "hrd.jsonl"), "w") as f:
            f.write("".join(json.dumps(e) + "\n" for e in ({"ev": "run_start", "t": now}, {"ev": "module_start", "t": now, "module": "hard"},
                                                           {"ev": "request", "t": now, "id": 0})))

        def sig(k):
            return bench_fit.signal_for(res, "hrd", k)
        ok([sig(k) for k in ("hold", "endtest", "kill")] == [None, None, None], "cross-side: before any call the harness sees no hold, endtest or kill")
        c1 = hp("hold", "hrd")[0]
        h = sig("hold")
        c2 = et("hrd", "hard")[0]
        e = sig("endtest")
        c3 = fe("hrd", "hard")[0]
        k = sig("kill")
        ok((c1, c2, c3) == (200, 200, 200) and isinstance(h, dict) and isinstance(e, dict) and e.get("module") == "hard" and isinstance(k, dict) and k.get("module") == "hard",
           f"cross-side: the harness reads the hold, endtest and kill files the routes wrote ({c1} {c2} {c3} {h} {e} {k})")
        c = hp("release", "hrd")[0]
        ok(c == 200 and sig("hold") is None, f"cross-side: after release the harness sees no hold ({c} {sig('hold')})")
        # a recording line that is valid JSON but not an object ([1,2], 7) breaks neither /api/live nor the controls
        with open(os.path.join(live, "bad.jsonl"), "w") as f:
            f.write("[1, 2]\n" + json.dumps({"ev": "request", "t": now}) + "\n7\n")
        with open(os.path.join(live, "mix.jsonl"), "w") as f:
            f.write("".join(json.dumps(e) + "\n" for e in ({"ev": "run_start", "t": now}, {"ev": "module_start", "t": now, "module": "hard"}, 7, [1, 2],
                                                           {"ev": "request", "t": now, "id": 0})))

        def safe(fn):
            try:
                return fn()
            except Exception as e:
                return None, repr(e)
        c, r = safe(lambda: req(b, "/api/live"))
        ok(c == 200 and '"bad"' in json.dumps(r) and '"mix"' in json.dumps(r), f"non-object line: /api/live still answers 200 and lists the recordings ({c} {str(r)[:120]})")
        got = [safe(f)[0] for f in (lambda: hp("hold", "hrd"), lambda: et("hrd", "hard"), lambda: fe("hrd", "hard"), lambda: hp("release", "hrd"))]
        ok(got == [200, 200, 200, 200], f"non-object line: hold, end-test, force-end and release on a healthy recording still work ({got})")
        got = [safe(f)[0] for f in (lambda: hp("hold", "mix"), lambda: et("mix", "hard"), lambda: fe("mix", "hard"), lambda: hp("release", "mix"))]
        ok(got == [200, 200, 200, 200], f"non-object line: a recording with non-object lines inside can still be held and ended ({got})")
        # Windows reserved device names are refused as recording ids, with or without an extension, in any case
        for op, fid in (("hold", "CON"), ("release", "nul.txt"), ("hold", "Com1"), ("hold", "lpt9.jsonl"), ("release", "aux"), ("hold", "PRN.x")):
            c, r = hp(op, fid)
            ok(c == 400 and "live recording id" in r["error"], f"reserved id: {op} {fid} -> 400 ({c} {r})")
        for fn, fid in ((et, "CON"), (fe, "com9"), (et, "Lpt1.txt"), (fe, "NUL")):
            c, r = fn(fid, "hard")
            ok(c == 400 and "live recording id" in r["error"], f"reserved id: end-test/force-end {fid} -> 400 ({c} {r})")
    finally:
        for s in servers:
            s.shutdown(); s.server_close()
        for c in (ctl, ro):
            c.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_testcmd(ok):
    """Live run commands: POST /api/control/test-cmd appends to results/live/<id>.cmd.jsonl (gating, every refusal writes
    nothing, caps), GET /api/live/<id>/cmds, and the watcher that extends the running queue item's time limit on an ack."""
    import tempfile, urllib.request, urllib.error, shutil, types, runqueue
    tmp = tempfile.mkdtemp(prefix="dash-testcmd-")
    res = os.path.join(tmp, "res")
    live = os.path.join(res, "live")
    os.makedirs(live)
    now = time.time()

    def rec(name, evs):
        with open(os.path.join(live, name + ".jsonl"), "w", encoding="utf-8") as f:
            f.write("".join(json.dumps(e) + "\n" for e in evs))
    rs = {"ev": "run_start", "t": now - 50, "tests": ["gen", "tools", "agent"], "plans": {"tools": {}}}
    rec("act", [rs, {"ev": "module_start", "t": now - 40, "module": "gen"}, {"ev": "module_end", "t": now - 30, "module": "gen"},
                {"ev": "module_start", "t": now - 20, "module": "tools"}, {"ev": "request", "t": now}])
    rec("old", [rs, {"ev": "run_end", "t": now - 40, "status": "ok"}])
    rec("frk", [dict(rs, fork={"parent": "x"}), {"ev": "request", "t": now}])
    rec("nors", [{"ev": "request", "t": now}])
    rec("pl", [dict(rs, tests=["gen", "tools"]), {"ev": "module_start", "t": now - 9, "module": "gen"}, {"ev": "module_end", "t": now - 8, "module": "gen"},
               {"ev": "plan", "t": now - 7, "modules": ["gen", "tools", "gen", "hard"], "done": 2, "reason": "retry", "id": "p1"}, {"ev": "request", "t": now}])
    rec("cap", [rs, {"ev": "request", "t": now}])
    rec("big", [rs, {"ev": "request", "t": now}])
    ctl, ro = Control(res, True), Control(res, False)
    servers = [make_server(res, 0, ctl=ctl), make_server(res, 0, ctl=ro), make_server(res, 0, ctl=ctl, lan=True, _bind="127.0.0.1")]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    b, bro, bl = (f"http://127.0.0.1:{s.server_address[1]}" for s in servers)
    TC = "/api/control/test-cmd"

    def req(base, path, body=None, token=None, headers=None):
        h = {"Content-Type": "application/json", **({"X-Bench-Token": token} if token else {}), **(headers or {})}
        data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        for attempt in range(4):
            try:
                with urllib.request.urlopen(urllib.request.Request(base + path, data=data, headers=h, method="GET" if data is None else "POST"), timeout=30) as resp:
                    return resp.status, json.loads(resp.read() or b"null")
            except urllib.error.HTTPError as e:
                try:
                    return e.code, json.loads(e.read() or b"null")
                except ValueError:
                    return e.code, None
            except (ConnectionError, TimeoutError, urllib.error.URLError):
                if attempt == 3:
                    raise
                time.sleep(0.3)

    def tc(fid, op="retry", module="gen", **extra):
        return req(b, TC, {"recording": fid, "op": op, "module": module, **extra}, ctl.token)

    def tree():
        out = {}
        for r, ds, fs in os.walk(tmp):
            for n in fs:
                with open(os.path.join(r, n), "rb") as f:
                    out[os.path.relpath(os.path.join(r, n), tmp)] = f.read()
        return out

    def cmdlines(fid):
        try:
            with open(os.path.join(live, fid + CMD_SUFFIX), "rb") as f:
                return f.read()
        except FileNotFoundError:
            return None
    rq = None
    try:
        # gating: exactly as end-test (same route list, token, --control, Host/Origin, LAN rule)
        before = tree()
        g = (req(b, TC, b"")[0], req(b, TC, b"", "wrong")[0], req(bro, TC, b"", ro.token)[0])
        ok(g == (403, 403, 403), f"test-cmd: without a token, with a wrong token, or without --control -> 403 {g}")
        ok(req(b, TC)[0] in (404, 405), "test-cmd: via GET is refused")
        c, r = req(b, TC, {"recording": "act", "op": "retry", "module": "gen"}, ctl.token, {"Origin": "http://evil.example"})
        ok(c == 403 and r == {"error": "foreign origin"}, f"test-cmd: a foreign Origin -> 403 ({c} {r})")
        for client, why in (("192.168.0.50", "a locked LAN client (no login session)"), ("8.8.8.8", "a public address")):
            servers[2]._test_client = client
            c, r = req(bl, TC, {"recording": "act", "op": "retry", "module": "gen"}, ctl.token)
            servers[2]._test_client = None
            ok(c == 403, f"test-cmd: from {why} -> 403 ({c} {r})")
        # validation: each refusal is a clear 400 / 404 / 409 and writes nothing
        for fid, want in (("..", 400), ("a/b", 400), (5, 400), ("CON", 400), ("a" * 300, 400), ("nope", 404), ("act.cmd", 404), ("act\n", 400)):
            c, r = tc(fid)
            ok(c == want and "error" in r, f"test-cmd: recording {fid!r:.20} -> {want} ({c} {r})")
        for op, module, want, frag in (("skip", "gen", 400, "op must be"), (None, "gen", 400, "op must be"), ("retry", "nope", 400, "module must be one of"),
                                       ("retry", 5, 400, "module must be one of"), ("add", "perf", 400, "module must be one of"),
                                       ("retry", "juiceshop", 409, "has not started"), ("add", "agent", 409, "already pending")):
            c, r = tc("act", op, module)
            ok(c == want and frag in (r or {}).get("error", ""), f"test-cmd: {op} {module} -> {want} ({c} {r})")
        c, r = tc("act", extra=1)
        ok(c == 400 and "unknown field" in r["error"], f"test-cmd: an extra body field -> 400 ({c} {r})")
        for fid, frag in (("old", "has ended"), ("frk", "fork"), ("nors", "run_start")):
            c, r = tc(fid)
            ok(c == 409 and frag in r["error"], f"test-cmd: {fid} -> 409 ({c} {r})")
        c, r = tc("pl", "add", "gen")
        c2, r2 = tc("pl", "retry", "sast")
        ok((c, c2) == (409, 409) and "pending" in r["error"] and "plan" in r2["error"], f"test-cmd: the latest plan event decides pending and plan ({c} {r} {c2} {r2})")
        ok(tree() == before, "test-cmd: the refused requests wrote nothing anywhere")
        # accepted: one complete line per command, in order
        c, r = tc("act", "retry", "gen")
        raw = cmdlines("act") or b""
        try:
            line = json.loads(raw)
        except ValueError:
            line = None
        ok(c == 200 and set(r) == {"id", "t", "op", "module"} and (r["op"], r["module"]) == ("retry", "gen") and isinstance(r["id"], str) and isinstance(r["t"], float),
           f"test-cmd: retry gen -> 200 {{id, t, op, module}} ({c} {r})")
        ok(raw.endswith(b"\n") and raw.count(b"\n") == 1 and isinstance(line, dict) and line == {"id": r["id"], "t": r["t"], "by": "user", "op": "retry", "module": "gen"},
           f"test-cmd: exactly one line {{id, t, by, op, module}} ({raw!r})")
        c1, r1 = tc("act", "goto", "agent")
        c2, r2 = tc("act", "add", "hard")
        lines = [json.loads(x) for x in (cmdlines("act") or b"").splitlines()]
        ok((c1, c2) == (200, 200) and [(x["op"], x["module"]) for x in lines] == [("retry", "gen"), ("goto", "agent"), ("add", "hard")]
           and [x["id"] for x in lines] == [r["id"], r1["id"], r2["id"]] and r["id"] < r1["id"] < r2["id"] and len({x["id"] for x in lines}) == 3,
           f"test-cmd: two quick commands give two more lines, in order, with ordered unique ids ({c1} {c2} {lines})")
        c, r3 = tc("pl", "retry", "hard")
        c4, r4 = tc("pl", "add", "tools")
        ok((c, c4) == (200, 200), f"test-cmd: retry of a planned module and add of a finished one are accepted ({c} {r3} {c4} {r4})")
        ok(sorted(r["id"] for r in req(b, "/api/live")[1]["files"]) == ["act", "big", "cap", "frk", "nors", "old", "pl"], "test-cmd: a command file is not listed as a recording")
        # caps: 100 lines or 64 KB, then refused with nothing written
        with open(os.path.join(live, "cap" + CMD_SUFFIX), "wb") as f:
            f.write(b"".join(json.dumps({"id": f"x{i}", "t": now, "by": "user", "op": "goto", "module": "gen"}).encode() + b"\n" for i in range(CMD_MAX_LINES)))
        with open(os.path.join(live, "big" + CMD_SUFFIX), "wb") as f:
            f.write(b"x" * (CMD_MAX_BYTES - 20) + b"\n")
        before = tree()
        c, r = tc("cap")
        c2, r2 = tc("big")
        ok((c, c2) == (409, 409) and "too many commands" in r["error"] and "too many commands" in r2["error"] and tree() == before,
           f"test-cmd: over {CMD_MAX_LINES} lines or 64 KB -> 409, nothing written ({c} {r} {c2} {r2})")
        ok(CMD_MAX_LINES == 300, f"test-cmd: the line limit per run is 300 ({CMD_MAX_LINES})")
        with open(os.path.join(live, "cap" + CMD_SUFFIX), "rb+") as f:      # one line fewer: the 300th command still goes in
            f.truncate(len(f.read().rsplit(b"\n", 2)[0]) + 1)
        c, r = tc("cap")
        ok(c == 200 and (cmdlines("cap") or b"").count(b"\n") == CMD_MAX_LINES, f"test-cmd: line {CMD_MAX_LINES} is accepted ({c} {r})")
        # GET /api/live/<id>/cmds
        c, r = req(b, "/api/live/act/cmds")
        ok(c == 200 and r == {"cmds": lines}, f"cmds: the command file's lines ({c} {r})")
        c, r = req(b, "/api/live/old/cmds")
        ok(c == 200 and r == {"cmds": []}, f"cmds: no file -> an empty list ({c} {r})")
        with open(os.path.join(live, "nors" + CMD_SUFFIX), "wb") as f:
            f.write(b'not json\n[1]\n{"id": "a1", "t": 1.5, "by": "user", "op": "goto", "module": "gen", "x": 1}\n{"id": "a2", "op": "jump"}\n{"id": "a3", "t": 2, "by"')
        c, r = req(b, "/api/live/nors/cmds")
        ok(c == 200 and r == {"cmds": [{"id": "a1", "t": 1.5, "by": "user", "op": "goto", "module": "gen"}]}, f"cmds: malformed lines are skipped ({c} {r})")
        got = [req(b, p)[0] for p in ("/api/live/nope/cmds", "/api/live/act.cmd/cmds", "/api/live/..%2Fx/cmds", "/api/live/CON/cmds")]
        ok(got == [404, 404, 404, 404], f"cmds: unknown, command-file or bad ids -> 404 ({got})")
        with open(os.path.join(live, "pl" + CMD_SUFFIX), "ab") as f:      # an earlier write cut short (disk full, crash)
            f.write(b'{"id": "cut", "t": 1, "by": "us')
        c, r5 = tc("pl", "goto", "gen")
        got = read_cmds(os.path.join(live, "pl" + CMD_SUFFIX))
        ok(c == 200 and [x["id"] for x in got] == [r3["id"], r4["id"], r5["id"]] and cmdlines("pl").endswith(b"\n"),
           f"test-cmd: after a line cut short, the next command is still a whole line of its own ({c} {got})")

        # drop / reorder / end_after (docs/contracts/run-plan-edits.md)
        ms, me = (lambda m, t: {"ev": "module_start", "t": now - t, "module": m}), (lambda m, t: {"ev": "module_end", "t": now - t, "module": m})
        pln = {"ev": "plan", "t": now - 5, "modules": ["gen", "tools", "agent", "hard", "sast"], "done": 1, "reason": "add", "id": "q1"}
        run_ = [dict(rs, tests=["gen", "tools", "agent", "hard"]), ms("gen", 9), me("gen", 8), ms("tools", 7), pln, {"ev": "request", "t": now}]
        rec("pr", run_)                                         # tools in progress; pending agent, hard, sast
        rec("mk", run_ + [{"ev": "end_after", "t": now, "id": "e1", "module": "tools", "on": True}])
        rec("mo", run_ + [{"ev": "end_after", "t": now, "id": "e1", "module": "tools", "on": True},
                          {"ev": "end_after", "t": now, "id": "e2", "module": "tools", "on": False}])
        rec("bt", [dict(rs, tests=["gen", "tools", "agent"]), ms("gen", 9), me("gen", 8),          # between tests: tools is next
                   dict(pln, modules=["gen", "tools", "agent"]), {"ev": "request", "t": now}])
        rec("fb", [rs, ms("gen", 9), me("gen", 8), ms("tools", 7), {"ev": "request", "t": now}])   # no plan event
        # tests ended after the last plan event move its done on: plan done 1 while tools ran; tools and agent ended since
        stl = [dict(rs, tests=["gen", "tools", "agent", "hard"]), ms("gen", 9), me("gen", 8), ms("tools", 7),
               dict(pln, modules=["gen", "tools", "agent", "hard"]), me("tools", 4), ms("agent", 3), me("agent", 2)]
        rec("st", stl + [ms("hard", 1), {"ev": "request", "t": now}])        # hard in progress: nothing pending
        rec("sb", stl + [{"ev": "request", "t": now}])                     # between tests: hard is next
        before = tree()
        N = CMD_NOARG
        for fid, op, module, bf, cn, want, frag in (
                ("pr", "drop", "agent", None, N, 400, "before is only for reorder"),
                ("pr", "add", "agent", "hard", N, 400, "before is only for reorder"),
                ("pr", "reorder", "agent", None, True, 400, "cancel is only for end_after"),
                ("pr", "drop", "agent", N, False, 400, "cancel is only for end_after"),
                ("pr", "reorder", "agent", N, N, 400, "reorder needs before"),
                ("pr", "reorder", "agent", "nope", N, 400, "before must be null or one of"),
                ("pr", "reorder", "agent", 5, N, 400, "before must be null or one of"),
                ("pr", "end_after", "tools", N, "yes", 400, "cancel must be true or false"),
                ("pr", "end_after", "tools", N, None, 400, "cancel must be true or false"),
                ("pr", "end_after", "tools", N, 1, 400, "cancel must be true or false"),
                ("pr", "drop", "tools", N, N, 409, "in progress"),
                ("pr", "reorder", "tools", None, N, 409, "in progress"),
                ("pr", "drop", "gen", N, N, 409, "not pending"),
                ("pr", "drop", "juiceshop", N, N, 409, "not pending"),
                ("pr", "reorder", "gen", "hard", N, 409, "not pending"),
                ("pr", "reorder", "agent", "tools", N, 409, "in progress"),
                ("pr", "reorder", "agent", "agent", N, 409, "before: agent is not pending"),
                ("pr", "reorder", "agent", "gen", N, 409, "before: gen is not pending"),
                ("pr", "reorder", "agent", "juiceshop", N, 409, "before: juiceshop is not pending"),
                ("pr", "end_after", "agent", N, N, 409, "agent is not in progress"),
                ("pr", "end_after", "gen", N, N, 409, "gen is not in progress"),
                ("pr", "end_after", "tools", N, True, 409, "not ending after this test"),
                ("pr", "add", "hard", N, N, 409, "already pending"),
                ("mk", "end_after", "tools", N, N, 409, "already ending after this test"),
                ("mk", "end_after", "tools", N, False, 409, "already ending after this test"),
                ("mk", "add", "juiceshop", N, N, 409, "run ending after this test"),
                ("mk", "goto", "agent", N, N, 409, "run ending after this test"),
                ("mk", "drop", "agent", N, N, 409, "run ending after this test"),
                ("mk", "reorder", "agent", None, N, 409, "run ending after this test"),
                ("mk", "retry", "gen", N, N, 409, "run ending after this test"),
                ("mo", "end_after", "tools", N, True, 409, "not ending after this test"),
                ("bt", "end_after", "tools", N, N, 409, "tools is not in progress"),
                ("bt", "end_after", "gen", N, N, 409, "gen is not in progress"),
                ("bt", "drop", "gen", N, N, 409, "not pending"),
                ("bt", "add", "tools", N, N, 409, "already pending"),
                ("fb", "drop", "tools", N, N, 409, "in progress"),
                ("fb", "drop", "gen", N, N, 409, "not pending"),
                ("st", "drop", "agent", N, N, 409, "agent is not pending"),
                ("st", "drop", "tools", N, N, 409, "tools is not pending"),
                ("st", "reorder", "agent", None, N, 409, "agent is not pending"),
                ("st", "drop", "hard", N, N, 409, "in progress"),
                ("sb", "add", "hard", N, N, 409, "already pending"),
                ("sb", "drop", "agent", N, N, 409, "agent is not pending"),
                ("sb", "reorder", "hard", "agent", N, 409, "before: agent is not pending")):
            extra = {**({} if bf is N else {"before": bf}), **({} if cn is N else {"cancel": cn})}
            c, r = tc(fid, op, module, **extra)
            ok(c == want and frag in (r or {}).get("error", ""), f"test-cmd: {fid} {op} {module} {extra} -> {want} {frag!r} ({c} {r})")
        ok(tree() == before, "test-cmd: the refused drop / reorder / end_after requests wrote nothing anywhere")
        acc = []
        for fid, op, module, bf, cn in (("pr", "drop", "agent", N, N), ("pr", "reorder", "hard", None, N), ("pr", "reorder", "sast", "hard", N),
                                        ("pr", "end_after", "tools", N, N), ("pr", "end_after", "tools", N, False),
                                        ("pr", "add", "tools", N, N), ("pr", "retry", "tools", N, N),
                                        ("mk", "retry", "tools", N, N), ("mk", "end_after", "tools", N, True), ("mo", "drop", "agent", N, N),
                                        ("mo", "end_after", "tools", N, N), ("bt", "drop", "tools", N, N), ("bt", "reorder", "agent", "tools", N),
                                        ("fb", "add", "tools", N, N), ("st", "add", "agent", N, N), ("sb", "add", "agent", N, N)):
            extra = {**({} if bf is N else {"before": bf}), **({} if cn is N else {"cancel": cn})}
            c, r = tc(fid, op, module, **extra)
            ok(c == 200 and r == {"id": r.get("id"), "t": r.get("t"), "op": op, "module": module, **extra},
               f"test-cmd: {fid} {op} {module} {extra} -> 200 with what was sent ({c} {r})")
            acc.append((fid, r.get("id"), op, module, bf, cn))
        for fid in ("pr", "mk", "mo", "bt", "fb"):
            lines = [json.loads(x) for x in (cmdlines(fid) or b"").splitlines()]
            want = [{"id": i, "t": lines[k]["t"] if k < len(lines) else None, "by": "user", "op": op, "module": m, **({"before": bf} if op == "reorder" else {}),
                     **({"cancel": True} if cn is True else {})} for k, (i, op, m, bf, cn) in enumerate(x[1:] for x in acc if x[0] == fid)]
            ok(lines == want, f"test-cmd: {fid}: each line is exactly {{id, t, by, op, module}} + before (reorder) + cancel: true (a cancel) ({lines})")
        prl = cmdlines("pr")
        ok(b'"before": null' in prl and b'"cancel": false' not in prl, f"test-cmd: before null is written, cancel false is not ({prl!r:.300})")
        got = read_cmds(os.path.join(live, "pr" + CMD_SUFFIX))
        got += read_cmds(os.path.join(live, "mk" + CMD_SUFFIX))
        ok([(x["op"], x.get("before", "-"), x.get("cancel", "-")) for x in got]
           == [("drop", "-", "-"), ("reorder", None, "-"), ("reorder", "hard", "-"), ("end_after", "-", "-"), ("end_after", "-", "-"), ("add", "-", "-"),
               ("retry", "-", "-"), ("retry", "-", "-"), ("end_after", "-", True)],
           f"read_cmds: keeps before on a reorder line and cancel: true on an end_after line ({got})")
        with open(os.path.join(live, "fb" + CMD_SUFFIX), "wb") as f:
            f.write(b"".join(json.dumps(dict({"id": f"r{i}", "t": 1, "by": "user", "op": op, "module": "gen"}, **x)).encode() + b"\n" for i, (op, x) in enumerate((
                ("reorder", {}), ("reorder", {"before": 5}), ("reorder", {"before": None}), ("reorder", {"before": "hard", "cancel": True}),
                ("end_after", {"cancel": "yes"}), ("end_after", {"cancel": None}), ("end_after", {"cancel": False}), ("end_after", {"cancel": True}),
                ("drop", {"before": "x", "cancel": True}), ("end_after", {"before": "hard"})))))
        c, r = req(b, "/api/live/fb/cmds")
        ok(c == 200 and r == {"cmds": [{"id": "r2", "t": 1, "by": "user", "op": "reorder", "module": "gen", "before": None},
                                       {"id": "r3", "t": 1, "by": "user", "op": "reorder", "module": "gen", "before": "hard"},
                                       {"id": "r6", "t": 1, "by": "user", "op": "end_after", "module": "gen"},
                                       {"id": "r7", "t": 1, "by": "user", "op": "end_after", "module": "gen", "cancel": True},
                                       {"id": "r8", "t": 1, "by": "user", "op": "drop", "module": "gen"},
                                       {"id": "r9", "t": 1, "by": "user", "op": "end_after", "module": "gen"}]},
           f"read_cmds: a reorder without before or with a bad one, and a non-boolean cancel are skipped; other keys are dropped ({c} {r})")

        # the watcher: a real RunQueue with a fake child; its poll runs the watcher on every tick
        wres = os.path.join(tmp, "wres")
        wlive = os.path.join(wres, "live")
        os.makedirs(wlive)
        wctl = Control(wres, False)
        rq = runqueue.RunQueue(os.path.join(tmp, "q", "q.json"), lambda item: types.SimpleNamespace(poll=lambda: None, pid=None, call_id=None, argv=None),
                               preconditions=lambda it: [], poll=lambda h: wctl._queue_poll(h), sleep=lambda x: None, models=lambda: {})
        wctl.queue = rq
        rq.resume()
        iid = rq.add({"args": ["--models", "m", "--tests", "gen,tools,agent"], "time_limit_min": 90})["added"]
        rq.tick()
        st0 = rq.running_item()
        wr = Results(wres)
        rp = os.path.join(wlive, "run.jsonl")
        evs = [{"ev": "run_start", "t": time.time(), "tests": ["gen", "tools", "agent"]}, {"ev": "module_start", "t": time.time(), "module": "gen"},
               {"ev": "request", "t": time.time()}]
        with open(rp, "w", encoding="utf-8") as f:
            f.write("".join(json.dumps(e) + "\n" for e in evs))
        with open(os.path.join(wlive, "prev.jsonl"), "w", encoding="utf-8") as f:       # an earlier run's recording with its own ack
            f.write(json.dumps({"ev": "run_start", "t": st0["started_t"] - 100}) + "\n" + json.dumps({"ev": "test_retry", "id": "p1", "prev_s": 6000}) + "\n")
        with open(os.path.join(wlive, "prev" + CMD_SUFFIX), "w", encoding="utf-8") as f:
            f.write(json.dumps({"id": "p1", "t": now, "by": "user", "op": "retry", "module": "gen"}) + "\n")

        def ack(**e):
            with open(rp, "a", encoding="utf-8") as f:
                f.write(json.dumps(dict(e, t=time.time())) + "\n")

        def lim():
            x = rq.running_item()
            return x["time_limit_min"], [(e["id"], e["min"]) for e in x["limit_extensions"]]
        c1, k1 = wr.test_cmd("run", "retry", "gen")
        ack(ev="test_retry", id=k1["id"], module="gen", attempt=2, prev_s=1200)
        dl = rq._runs[iid].deadline
        rq.tick()
        ok(st0["id"] == iid and c1 == 200 and lim() == (120, [(k1["id"], 30)]) and rq._runs[iid].deadline == dl + 30 * 60,
           f"watcher: test_retry with prev_s 1200 extends the item by 30 min ({lim()})")
        ok(wctl._cw[iid]["recs"].get("run", {}).get("off") == os.path.getsize(rp) and "prev" not in wctl._cw[iid]["recs"],
           f"watcher: reads the recording up to its end; an earlier run's recording is not followed ({wctl._cw[iid]['recs']})")
        rq.tick()
        ok(lim() == (120, [(k1["id"], 30)]), f"watcher: a second tick does nothing ({lim()})")
        ack(ev="test_goto", id="unknown-id", module="gen", attempt=2, prev_s=99999)
        rq.tick()
        ok(lim() == (120, [(k1["id"], 30)]), f"watcher: an ack with an id this dashboard did not write does nothing ({lim()})")
        c2, k2 = wr.test_cmd("run", "goto", "agent")
        with open(rp, "a", encoding="utf-8") as f:      # a refusal, then an ack written in two pieces (the harness mid-write)
            f.write(json.dumps({"ev": "problem", "t": time.time(), "kind": "cmd_refused", "id": k2["id"], "op": "goto", "module": "agent", "reason": "x"}) + "\n")
            f.write('{"ev": "test_added", "id": "')
        rq.tick()
        ok(lim() == (120, [(k1["id"], 30)]), f"watcher: a refusal extends nothing ({lim()})")
        c3, k3 = wr.test_cmd("run", "add", "hard")
        with open(rp, "a", encoding="utf-8") as f:
            f.write(k3["id"] + '", "module": "hard"}\n')
        rq.tick()
        ok(c3 == 200 and lim() == (150, [(k1["id"], 30), (k3["id"], 30)]), f"watcher: test_added uses original limit 90 // 3 modules = 30 min ({lim()})")
        c4, k4 = wr.test_cmd("run", "retry", "gen")
        ack(ev="test_retry", id=k4["id"], module="gen", attempt=3)
        rq.tick()
        ok(lim() == (165, [(k1["id"], 30), (k3["id"], 30), (k4["id"], 15)]), f"watcher: no prev_s -> 15 min ({lim()})")
        # the ack of a command is the first event carrying its id, with the name of its op; drop / reorder / end_after extend nothing
        c5, k5 = wr.test_cmd("run", "retry", "gen")
        ack(ev="problem", kind="cmd_refused", id=k5["id"], op="retry", module="gen", reason="x")
        ack(ev="test_retry", id=k5["id"], module="gen", attempt=4, prev_s=1200)
        c6, k6 = wr.test_cmd("run", "drop", "tools")
        ack(ev="test_dropped", id=k6["id"], module="tools")
        c7, k7 = wr.test_cmd("run", "reorder", "agent", before=None)
        ack(ev="test_dropped", id=k7["id"], module="agent")
        ack(ev="test_moved", id=k7["id"], module="agent", before=None)
        c8, k8 = wr.test_cmd("run", "drop", "agent")
        ack(ev="test_dropped", id=k8["id"], module="agent", why="end_after")
        c10, k10 = wr.test_cmd("run", "reorder", "agent", before="tools")
        ack(ev="test_moved", id=k10["id"], module="agent", before="tools")
        c9, k9 = wr.test_cmd("run", "end_after", "gen")
        ack(ev="end_after", id=k9["id"], module="gen", on=True)
        ack(ev="plan", id=k9["id"], modules=["gen"], done=1, reason="end_after")
        ack(ev="test_dropped", id=k9["id"], module="tools", why="end_after")
        rq.tick()
        acked = {k1["id"], k3["id"], k4["id"], k6["id"], k9["id"], k10["id"]}
        ok((c5, c6, c7, c8, c9, c10) == (200,) * 6 and wctl._cw[iid]["recs"]["run"]["acks"] == acked,
           f"watcher: only the first event with a command's id, named for its op, is its ack (not after a refusal, not test_dropped why end_after) "
           f"({(c5, c6, c7, c8, c9, c10)} {wctl._cw[iid]['recs']['run']['acks'] - acked} {acked - wctl._cw[iid]['recs']['run']['acks']})")
        ok(lim() == (165, [(k1["id"], 30), (k3["id"], 30), (k4["id"], 15)]), f"watcher: drop, reorder and end_after extend nothing ({lim()})")
        c, r = wr.test_cmd("run", "drop", "agent")
        ok(c == 409 and "run ending" in r["error"], f"test-cmd: the end_after event in the recording sets the mark ({c} {r})")
        # a dashboard restart: a new watcher with no memory reads the recording from the start and extends nothing again
        wctl2 = Control(wres, False)
        wctl2.queue = rq
        rq._poll = lambda h: wctl2._queue_poll(h)
        rq.tick()
        rq.tick()
        ok(lim() == (165, [(k1["id"], 30), (k3["id"], 30), (k4["id"], 15)]) and "run" in wctl2._cw[iid]["recs"] and wctl2._cw[iid]["recs"]["run"]["acks"] == acked,
           f"watcher: after a simulated restart nothing is extended twice ({lim()})")
        # a fault in the watcher is logged once and never stops the runner
        def boom():
            raise RuntimeError("watcher fault")
        wctl2._cmd_watch_step = boom
        r1, r2 = rq.tick(), rq.tick()
        ok(r1 and r2 and rq.running_item()["state"] == "running" and rq.state()["last_error"] is None and len(wctl2._cw_logged) == 1,
           f"watcher: an exception is logged once and the runner carries on ({rq.state()['last_error']} {wctl2._cw_logged})")
        ok(Control(wres, False)._cmd_watch() is None, "watcher: with no queue (a manual launch has no limit) it does nothing")
    finally:
        if rq is not None:
            rq.close()
        for s in servers:
            s.shutdown(); s.server_close()
        for c in (ctl, ro):
            c.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_fork(ok):
    """POST /api/control/fork: gating, checks, the prompt file under <results>/forks/, the argv, the queue; the fork flags in validate."""
    import tempfile, urllib.request, urllib.error, shutil
    tmp = tempfile.mkdtemp(prefix="dash-fork-")
    child = os.path.join(tmp, "qchild.py")
    open(child, "w").write(QUEUE_CHILD)
    cfgp = os.path.join(tmp, "models.json")
    json.dump({"models": {"okm": {"ctx": [4096], "path": "okm"}, "other": {"ctx": [4096], "path": "o"},
                          "pub": {"ctx": [4096], "endpoint": "https://api.example.com/v1", "api_model": "big-1"}}}, open(cfgp, "w"))
    qpath = os.path.join(tmp, "q", "run-queue.json")
    os.makedirs(os.path.dirname(qpath))
    res = os.path.join(tmp, "res")
    live, forks = os.path.join(res, "live"), os.path.join(res, "forks")
    os.makedirs(live)
    now = time.time()
    for name, model, ended, mod in (("act", "okm", False, "hard"), ("done", "okm", True, "hard"), ("gone", "nomodel", False, "hard"),
                                    ("rem", "pub", True, "hard"), ("rscan", "pub", True, "scan"), ("nomod", "okm", True, None),
                                    ("rcap", "okm", True, "cap")):
        evs = [{"ev": "run_start", "t": now - 5, "model": model, "ctx": 4096}, {"ev": "module_start", "t": now - 4, "module": mod or "hard"},
               {"ev": "request", "t": now - 3, "id": 0, "module": mod}, {"ev": "request", "t": now - 2, "id": 3, "module": mod}] + ([{"ev": "run_end", "t": now - 1, "status": "ok"}] if ended else [])
        with open(os.path.join(live, name + ".jsonl"), "w") as f:
            f.write("".join(json.dumps(e) + "\n" for e in evs))
    ctl, ro = Control(res, True, cfgp, queue_path=qpath), Control(res, False, cfgp)
    ctl.build_cmd = lambda args: [sys.executable, child, *args]
    ctl.port_busy = ro.port_busy = lambda port=BENCH_PORT: False
    ctl._real_pre = lambda it: []
    ctl.queue.pause()                       # the queue never starts what this test adds
    spawned, orig = [], ctl._spawn
    ctl._spawn = lambda cmd, text, kind: spawned.append(cmd) or orig(cmd, text, kind)
    servers = [make_server(res, 0, ctl=ctl), make_server(res, 0, ctl=ro), make_server(res, 0, ctl=ctl, lan=True, _bind="127.0.0.1")]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    b, bro, bl = (f"http://127.0.0.1:{s.server_address[1]}" for s in servers)
    F = "/api/control/fork"

    def req(base, path, body=None, token=None):
        h = {"Content-Type": "application/json", **({"X-Bench-Token": token} if token else {})}
        data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        for attempt in range(4):
            try:
                with urllib.request.urlopen(urllib.request.Request(base + path, data=data, headers=h, method="GET" if data is None else "POST"), timeout=30) as resp:
                    return resp.status, json.loads(resp.read() or b"null")
            except urllib.error.HTTPError as e:
                try:
                    return e.code, json.loads(e.read() or b"null")
                except ValueError:
                    return e.code, None
            except (ConnectionError, TimeoutError, urllib.error.URLError):
                if attempt == 3:
                    raise
                time.sleep(0.3)

    def fk(**kw):
        return req(b, F, dict({"recording": "act", "rid": 3, "system": "edited"}, **kw), ctl.token)

    def tree():
        return sorted(os.path.relpath(os.path.join(r, n), res) for r, ds, fs in os.walk(res) for n in ds + fs)

    def wait(cond, secs=20):
        t0 = time.time()
        while time.time() - t0 < secs:
            if cond():
                return True
            time.sleep(0.1)
        return False

    try:
        before = tree()
        g = (req(b, F, b"")[0], req(b, F, b"", "wrong")[0], req(bro, F, b"", ro.token)[0])
        ok(g == (403, 403, 403), f"fork: without a token, with a wrong token, or without --control -> 403 {g}")
        ok(req(b, F)[0] in (404, 405), "fork: via GET is refused")
        servers[2]._test_client = "192.168.0.50"
        c = req(bl, F, b"", ctl.token)[0]
        servers[2]._test_client = None
        ok(c == 403, f"fork: from a locked LAN client -> 403 ({c})")
        for fid in ("..", "a/b", "x.jsonl", "a\x00b", "a" * 300, "nope", 5, None, "act\n", "../live/act", "CON", "nul.txt", "Com1"):
            c, r = fk(recording=fid)
            ok(c == 404 and r == {"error": "no such recording"}, f"fork: recording {fid!r:.20} -> 404 ({c} {r})")
        for rid in (1, 99, 2 ** 40):
            c, r = fk(rid=rid)
            ok(c == 400 and r == {"error": "no such request in this recording"}, f"fork: rid {rid} not in the recording -> 400 ({c} {r})")
        for rid in (-1, "3", True, 3.0, None):
            c, r = fk(rid=rid)
            ok(c == 400 and "rid" in r["error"], f"fork: rid {rid!r} -> 400 ({c} {r})")
        for st in ("", "x" * 20001, "a\x00b", 5, None):
            c, r = fk(system=st)
            ok(c == 400 and "system" in r["error"], f"fork: system {st!r:.20} -> 400 ({c} {r})")
        c, r = fk(recording="gone", rid=0)
        ok(c == 400 and "nomodel" in r["error"], f"fork: a model missing from the config -> 400 naming it ({c} {r})")
        c, r = fk(extra=1)
        ok(c == 400 and "unknown field" in r["error"], f"fork: an extra body field -> 400 ({c} {r})")
        ok(tree() == before and not os.path.exists(forks) and not spawned, "fork: the refused requests created no file anywhere and started nothing")
        # a good fork: one prompt file with the exact text, the child started with exactly the fork argv (plus the fixed additions)
        text = "You are X.\nLine two é\r\nend  "
        c, r = fk(system=text)
        files = sorted(os.listdir(forks)) if os.path.isdir(forks) else []
        ok(c == 200 and len(files) == 1 and r.get("fork_file") == files[0] and re.fullmatch(r"\d{8}-\d{6}-[0-9a-f]{4}\.txt", files[0]),
           f"fork: 200 and exactly one file under <results>/forks/ ({c} {r} {files})")
        ff = os.path.join(ctl.results, "forks", files[0] if files else "x.txt")
        try:
            got = open(ff, encoding="utf-8", newline="").read()
        except OSError:
            got = None
        ok(got == text, f"fork: the file holds the exact text ({got!r})")
        want = ["--fork-from", "act", "--fork-rid", "3", "--fork-system-file", ff, "--models", "okm", "--ctx", "4096"]
        fixed = ["--viz", "on", "--color", "never", "--no-keys", "--rerun", "always", "--config", cfgp]
        ok(r.get("argv") == want + fixed and spawned == [[sys.executable, child, *want, *fixed]] and isinstance(r.get("id"), str),
           f"fork: the child is started with exactly the fork argv ({r.get('argv')} {spawned})")
        ok(wait(lambda: not ctl.active()), "fork: the child finished")
        # a hosted endpoint: refused with the consent notice until this one fork carries allow_remote true
        for bad in (False, 1, "true", None):
            c, r = fk(allow_remote=bad)
            ok(c == 400 and "allow_remote" in r["error"] and sorted(os.listdir(forks)) == files, f"fork: allow_remote {bad!r} -> 400, no file ({c} {r})")
        c, r = fk(recording="rem")
        ok(c == 400 and "Tick the confirmation" in r["error"] and "api.example.com" in r["error"] and sorted(os.listdir(forks)) == files and len(spawned) == 1,
           f"fork: a hosted-endpoint recording without consent -> 400 with the notice, no file, nothing started ({c} {r})")
        rh = r.get("remote_host") if isinstance(r, dict) else None
        ok(c == 400 and set(r) == {"error", "remote_host"} and rh == "api.example.com" and not any(x in rh for x in "/:@?#"),
           f"fork: the consent refusal carries remote_host, the endpoint's host name only ({c} {r})")
        c, r = fk(allow_remote=True)
        ok(c == 400 and "--allow-remote" in r["error"] and "remote_host" not in r and sorted(os.listdir(forks)) == files and len(spawned) == 1,
           f"fork: allow_remote on a local model -> 400, no file ({c} {r})")
        c, r = fk(recording="rem", allow_remote=True)
        ok(c == 200 and r.get("argv", [])[:11] == ["--fork-from", "rem", "--fork-rid", "3", "--fork-system-file", os.path.join(forks, r.get("fork_file", "?")),
                                                    "--models", "pub", "--ctx", "4096", "--allow-remote"] and len(spawned) == 2,
           f"fork: a hosted-endpoint recording with consent starts with --allow-remote ({c} {r})")
        ctl.stop()                                  # the test child idles for a model it does not know
        ok(wait(lambda: not ctl.active()), "fork: the hosted-endpoint child was stopped")
        os.remove(os.path.join(forks, r["fork_file"])) if c == 200 else None
        del spawned[1:]
        # remote_host: the host the user consented to must be the model's endpoint host now; absent = as before
        for bad in (5, "", None, ["api.example.com"], "x" * 256):
            c, r = fk(recording="rem", allow_remote=True, remote_host=bad)
            ok(c == 400 and "remote_host" in r["error"] and sorted(os.listdir(forks)) == files and len(spawned) == 1,
               f"fork: remote_host {bad!r:.20} -> 400, no file, nothing started ({c} {r})")
        c, r = fk(recording="rem", allow_remote=True, remote_host="api.other.example")
        ok(c == 400 and "api.example.com" in r["error"] and "another host" in r["error"] and sorted(os.listdir(forks)) == files and len(spawned) == 1,
           f"fork: remote_host of another host -> 400 naming the current host, no file ({c} {r})")
        c, r = fk(recording="rem", remote_host="api.example.com")
        ok(c == 400 and "Tick the confirmation" in r["error"] and sorted(os.listdir(forks)) == files and len(spawned) == 1,
           f"fork: remote_host without allow_remote is no consent ({c} {r})")
        c, r = fk(allow_remote=True, remote_host="api.example.com")
        ok(c == 400 and "another host" in r["error"] and "no hosted endpoint" in r["error"] and sorted(os.listdir(forks)) == files and len(spawned) == 1,
           f"fork: remote_host for a local model -> 400 ({c} {r})")
        c, r = fk(recording="rem", allow_remote=True, remote_host="api.example.com")
        ok(c == 200 and "--allow-remote" in r.get("argv", []) and len(spawned) == 2,
           f"fork: remote_host matching the endpoint host with consent -> started ({c} {r})")
        ctl.stop()
        ok(wait(lambda: not ctl.active()), "fork: the remote_host child was stopped")
        os.remove(os.path.join(forks, r["fork_file"])) if c == 200 else None
        del spawned[1:]
        # a fork is checked against the module of the forked request, not the default tests: a hosted fork of a scan request
        # takes the scan port rule, and the consent notice names that test
        fa = lambda rec, *extra: ["--fork-from", rec, "--fork-rid", "3", "--fork-system-file", ff, "--models", "pub", "--ctx", "4096", *extra]
        msgs = {}
        for rec in ("rscan", "rem"):
            try:
                ctl.validate(fa(rec))
                msgs[rec] = "accepted"
            except ValueError as e:
                msgs[rec] = str(e)
        ok("selected tests (scan)" in msgs["rscan"] and "selected tests (hard)" in msgs["rem"],
           f"validate: a hosted fork's consent notice names the forked request's test ({msgs})")
        ns = ctl.validate(fa("rscan", "--allow-remote"))
        ok(ns.modules == ["scan"] and ns.remote_only, f"validate: a fork of a scan request is a scan run ({ns.modules})")
        busy_scan = lambda port=BENCH_PORT: port == SCAN_PORT
        ctl.port_busy = busy_scan
        try:
            perr = ctl._port_error(ns)
            perr_hard = ctl._port_error(ctl.validate(fa("rem", "--allow-remote")))
            c, r = fk(recording="rscan", allow_remote=True)
        finally:
            ctl.port_busy = lambda port=BENCH_PORT: False
        ok(perr and str(SCAN_PORT) in perr and perr_hard is None, f"validate: the scan port rule applies to a hosted scan fork only ({perr} / {perr_hard})")
        ok(c == 409 and str(SCAN_PORT) in r["error"] and sorted(os.listdir(forks)) == files and len(spawned) == 1,
           f"fork: a hosted scan fork with port {SCAN_PORT} busy -> 409, no prompt file left ({c} {r})")
        # the replayed messages name the parent's ports: its fork runs on the same block, queued or launched by hand
        with open(os.path.join(live, "rscan.jsonl"), encoding="utf-8") as f:
            lines = [json.loads(x) for x in f if x.strip()]
        import bench_fit, runqueue
        from engine import scan_block
        lines[0].update(scan_block.fields(scan_block.apply({}, 2)))        # as the engine writes it
        with open(os.path.join(live, "rscan2.jsonl"), "w", encoding="utf-8") as f:
            f.writelines(json.dumps(x) + "\n" for x in lines)
        real_spawn, ctl._spawn = ctl._spawn, lambda *x: "no-child"
        try:
            finals = [ctl.launch(fa(x, "--allow-remote"))[1].get("argv") or [] for x in ("rscan", "rscan2")]
        finally:
            ctl._spawn = real_spawn
        fb = [ctl.queue._fixed_block(fa(x, "--allow-remote")) for x in ("rscan", "rscan2", "rem")]
        ok(fb == [0, 2, None] and "--scan-block" not in finals[0] and finals[1][-2:] == ["--scan-block", "2"],
           f"fork: a scan fork takes its parent's block of ports ({fb} {finals})")
        got = [bench_fit.build_parser().parse_args(x).scan_block for x in finals]
        odd = [n for n in range(runqueue.SCAN_BLOCKS) if set(runqueue.scan_ports(n)) != scan_block._all(scan_block.ports_of({}, n))]
        ok(got == [0, 2] and not odd and runqueue.SCAN_BLOCKS == scan_block.MAX_BLOCK + 1,
           f"scan blocks: the queue and the engine mean the same ports, and the engine takes the queue's option ({got} {odd})")
        ctl._real_pre = lambda it: ["real checks"]
        try:
            pre = (ctl._queue_pre({"id": "s", "args": fa("rscan", "--allow-remote")}), ctl._queue_pre({"id": "h", "args": fa("rem", "--allow-remote")}))
        finally:
            ctl._real_pre = lambda it: []
        ok(pre == (["real checks"], []), f"queue: a hosted scan fork gets the port and server conditions, a hosted hard fork none ({pre})")
        for args, frag in ((fa("rem", "--allow-remote", "--allow-remote"), "only one --models"), (fa("rem", "--allow-remote=x"), "--allow-remote"),
                           (fa("rem", "--allow-remote=1"), "--allow-remote"), (fa("nomod"), "cannot be forked"),
                           (fa("rem")[:3] + ["99"] + fa("rem")[4:] + ["--allow-remote"], "not a chat request"),
                           (["--fork-from", "nope"] + fa("rem")[2:] + ["--allow-remote"], "no recording"),
                           (fa("rcap", "--allow-remote"), "which cannot be forked"),
                           *((["--fork-from", dev] + fa("rem")[2:] + ["--allow-remote"], "must be a live recording id") for dev in ("CON", "nul.txt", "Com1", "lpt9"))):
            try:
                ctl.validate(args)
                err = "accepted"
            except ValueError as e:
                err = str(e)
            ok(frag in err, f"validate: fork args {args[:2] + args[-3:]} refused ({frag}): {err[:120]}")
        # _fork_module plays what the fork player plays (a cap request is refused), reads no symlink, and its cache follows the file
        def fm(fid, rid=3):
            try:
                return ctl._fork_module(fid, rid)
            except ValueError as e:
                return "refused: " + str(e)
        import forkplay
        ok("cap" not in forkplay.CONTINUE_MODULES + forkplay.SINGLE and "which cannot be forked" in fm("rcap") and fm("done") == "hard",
           f"fork: a cap request is refused as the fork player does ({fm('rcap')} / {fm('done')})")
        lnk = os.path.join(live, "lnk.jsonl")
        try:
            os.symlink(os.path.join(live, "done.jsonl"), lnk)
        except (OSError, NotImplementedError) as e:
            print(f"  (note: symlink check skipped: the OS refused to create a symlink: {e})")
        else:
            try:
                ok("no recording 'lnk'" in fm("lnk") and "lnk" not in Results(res).live_files(),
                   f"fork: a symlinked recording is refused, as live_files excludes it ({fm('lnk')})")
            finally:
                os.remove(lnk)
        cpath = os.path.join(live, "cachey.jsonl")
        with open(cpath, "w") as f:
            f.write(json.dumps({"ev": "request", "t": now, "id": 3, "module": "hard"}) + "\n")
        first = fm("cachey")
        with open(cpath, "w") as f:
            f.write(json.dumps({"ev": "request", "t": now, "id": 3, "module": "cap", "pad": "x" * 10}) + "\n")
        ok(first == "hard" and "which cannot be forked" in fm("cachey"), f"fork: the module cache follows a rewritten recording ({first} / {fm('cachey')})")
        os.remove(cpath)
        # a queued hosted fork: refused without consent (its prompt file removed), queued with it; a duplicate never copies it
        ctl.queue_blocks = lambda: True
        try:
            n0 = len(ctl.queue.state()["items"])
            c, r = fk(recording="rem", system="queued hosted")
            ok(c == 400 and "Tick the confirmation" in r["error"] and r.get("remote_host") == "api.example.com"
               and sorted(os.listdir(forks)) == files and len(ctl.queue.state()["items"]) == n0,
               f"fork: a queued hosted fork without consent -> 400, prompt file removed, nothing queued ({c} {r})")
            c, r = fk(recording="rem", system="queued hosted", allow_remote=True)
            items = ctl.queue.state()["items"]
            ok(c == 200 and r.get("queued") is True and items[0]["id"] == r.get("id") and items[0]["args"][-1] == "--allow-remote"
               and os.path.isfile(os.path.join(forks, r.get("fork_file", "?"))) and len(spawned) == 1,
               f"fork: a queued hosted fork with consent is queued with --allow-remote ({c} {r} {items[:1]})")
            qid = r.get("id")
        finally:
            del ctl.queue_blocks
        c, r = req(b, "/api/control/queue/duplicate", {"id": qid}, ctl.token)
        items = ctl.queue.state()["items"]
        ok(c == 400 and "Launch page" in r["error"] and "Tick the confirmation" in r["error"]
           and [x["id"] for x in items if "--allow-remote" in x["args"]] == [qid] and len(items) == n0 + 1,
           f"queue: duplicating a hosted item is refused and never copies the consent ({c} {r})")
        c, r = req(b, "/api/control/queue/remove", {"id": qid}, ctl.token)
        ok(c == 200 and sorted(os.listdir(forks)) == files, f"fork: removing the queued hosted fork removes its prompt file ({c} {os.listdir(forks)})")
        # a 409 from the launch path removes the prompt file again
        ctl.active = lambda: True
        c, r = fk(system="busy")
        del ctl.active
        ok(c == 409 and sorted(os.listdir(forks)) == files and len(spawned) == 1, f"fork: a 409 from the launch path leaves no prompt file ({c} {r} {os.listdir(forks)})")
        # a lone surrogate cannot be written as UTF-8: 400 and no file at all (no temp file left behind)
        c, r = fk(system="\ud800")
        ok(c == 400 and "system must be valid text" in r["error"] and sorted(os.listdir(forks)) == files and len(spawned) == 1,
           f"fork: a lone surrogate -> 400, no file left ({c} {r} {os.listdir(forks)})")
        # two forks in the same second with the same id: the second never overwrites the first's file, it picks a new id
        import secrets
        stamps = [time.strftime("%Y%m%d-%H%M%S", time.localtime(now_ + d)) for now_ in (time.time(),) for d in range(-1, 4)]
        theirs = [os.path.join(forks, f"{s}-abcd.txt") for s in stamps]
        for p in theirs:
            open(p, "w").write("other")
        calls, real_hex, real_exists = [], secrets.token_hex, os.path.exists
        secrets.token_hex = lambda n=None: calls.append(n) or ("abcd" if len(calls) == 1 else "ef01")
        os.path.exists = lambda p: False if str(p).endswith("-abcd.txt") else real_exists(p)    # the other writer creates it after any check
        ctl.active = lambda: True
        try:
            c, r = fk(system="mine")
        finally:
            secrets.token_hex, os.path.exists = real_hex, real_exists
            del ctl.active
        intact = [open(p).read() if os.path.isfile(p) else None for p in theirs]
        ok(c == 409 and intact == ["other"] * len(theirs) and len(calls) == 2, f"fork: a name collision never overwrites the other file and picks a new id ({c} {intact} {calls})")
        for p in theirs:
            if os.path.isfile(p):
                os.remove(p)
        # while the queue holds the slot or has waiting items: the fork goes to the FRONT of the queue and nothing starts
        first = ctl.queue.add({"args": ["--models", "okm"], "note": "first"})["added"]
        ctl.queue_blocks = lambda: True
        c, r = fk(recording="done", rid=0, system="queued text")
        del ctl.queue_blocks
        items = ctl.queue.state()["items"]
        nf = sorted(set(os.listdir(forks)) - set(files))
        wq = ["--fork-from", "done", "--fork-rid", "0", "--fork-system-file", os.path.join(ctl.results, "forks", nf[0] if nf else "x.txt"), "--models", "okm", "--ctx", "4096"]
        ok(c == 200 and r.get("queued") is True and len(nf) == 1 and r.get("fork_file") == nf[0] and items[0]["id"] == r.get("id") and items[1]["id"] == first
           and items[0]["args"] == wq and items[0].get("note") == "fork of done at request 0" and items[0].get("added_by") == "user" and len(spawned) == 1,
           f"fork: with the queue busy the fork is queued first and nothing starts ({c} {r} {items[:2]})")
        # removing the queued fork removes its prompt file; the launched fork's file stays (it records what was run)
        c2, r2 = req(b, "/api/control/queue/remove", {"id": r.get("id")}, ctl.token)
        ok(c2 == 200 and sorted(os.listdir(forks)) == files and not any(x["id"] == r.get("id") for x in ctl.queue.state()["items"]),
           f"fork: removing the queued fork deletes its prompt file, the launched fork's file stays ({c2} {r2} {os.listdir(forks)})")
        # validate: the fork flags are checked wherever args come from (a queue item, a hand-written launch)
        ok(ctl.validate(want) is not None, "validate: the fork argv is accepted")
        outside = os.path.join(tmp, "outside.txt")
        for p in (outside, os.path.join(res, "up.txt"), os.path.join(forks, "p.md")):
            open(p, "w").write("x")
        link = os.path.join(forks, "link.txt")
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError):
            link = None
        rep = lambda i, v: want[:i] + [v] + want[i + 1:]
        cases = [(want[2:], "go together"), (want[:2] + want[4:], "go together"), (want[:4] + want[6:], "go together"),
                 (rep(5, outside), "directly inside"), (rep(5, os.path.join(forks, "..", "up.txt")), "directly inside"),
                 (rep(5, os.path.join(forks, "p.md")), "directly inside"), (rep(5, os.path.join(forks, "nope.txt")), "directly inside"),
                 (want + ["--tests", "hard"], "only one --models and one --ctx"), (want + ["--temp", "0.5"], "only one --models and one --ctx"),
                 (rep(7, "okm,other"), "one model"), (want + ["--models", "other"], "only one --models and one --ctx"),
                 (want[:6] + ["--ctx", "4096"], "one model"), (rep(3, "+3"), "digits"), (rep(1, "../act"), "live recording id"),
                 (want + want[:2], "go together")]
        if link:
            cases.append((rep(5, link), "directly inside"))
        open(os.path.join(forks, "host"), "w").write("x")
        try:
            open(os.path.join(forks, "host:s.txt"), "w").write("x")       # an NTFS alternate data stream on Windows
        except OSError:
            pass
        cases.append((rep(5, os.path.join(forks, "host:s.txt")), "directly inside"))
        try:
            cases.append((rep(5, os.path.relpath(ff)), "directly inside"))  # a relative path to a real fork file
        except ValueError:
            pass
        for args, frag in cases:
            try:
                ctl.validate(args)
                err = "accepted"
            except ValueError as e:
                err = str(e)
            ok(frag in err, f"validate: fork args refused ({frag}): {args[-4:]} -> {err[:120]}")
        if not link:
            ok(True, "validate: a symlink could not be made on this platform (skipped)")
        c, r = req(b, "/api/control/launch", {"args": rep(5, outside)}, ctl.token)
        ok(c == 400 and "directly inside" in r["error"] and len(spawned) == 1, f"fork: a hand-written launch with an outside prompt file -> 400 ({c} {r})")
    finally:
        wait(lambda: not ctl.active())
        for s in servers:
            s.shutdown(); s.server_close()
        for c in (ctl, ro):
            c.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_modules(ok):
    """GET /api/modules and POST /api/control/modules/<op>: a pending upload, no import, built-in names refused."""
    import tempfile, urllib.request, urllib.error, shutil
    tmp = tempfile.mkdtemp(prefix="dash-modules-")
    res, mdir = os.path.join(tmp, "res"), os.path.join(tmp, "mods")
    os.makedirs(res)
    ok(Control.modules_path == os.path.join(HERE, "uploaded_modules"), "modules: the store is <repo>/uploaded_modules")
    ok(modules_store.WIN_RESERVED_RE.pattern == WIN_RESERVED_RE.pattern, "modules: the store uses the same device-name rule")
    ctl, ro = Control(res, True), Control(res, False)
    ctl.modules = ro.modules = modules_store.ModuleStore(mdir)
    s1, s2 = make_server(res, 0, ctl=ctl), make_server(res, 0, ctl=ro)
    for s in (s1, s2):
        threading.Thread(target=s.serve_forever, daemon=True).start()

    def req(srv, path, body=None, token=True):
        h = {"Content-Type": "application/json"} if body is not None else {}
        if token and body is not None:
            h["X-Bench-Token"] = srv.ctl.token if token is True else token
        data = None if body is None else json.dumps(body).encode()
        try:
            r = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}" + path, data=data, headers=h)
            with urllib.request.urlopen(r, timeout=30) as resp:
                return resp.status, json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            try:
                return e.code, json.loads(raw)
            except Exception:
                return e.code, {"error": raw[:200]}

    try:
        ok(req(s1, "/api/modules")[0] == 200 and req(s1, "/api/modules")[1]["count"] == 0, "modules: GET lists nothing")
        ok(req(s2, "/api/modules")[0] == 200, "modules: reading needs no --control")
        c, r = req(s2, MODULES_POST + "save", {"name": "demo", "source": "VALUE = 1\n"})
        ok(c == 403, f"modules: save without --control -> 403 ({c})")
        c, r = req(s1, MODULES_POST + "save", {"name": "demo", "source": "VALUE = 1\n"}, token=False)
        ok(c == 403, f"modules: save without the token -> 403 ({c})")
        s1._test_client = "192.168.0.50"
        c, r = req(s1, MODULES_POST + "save", {"name": "lan_demo", "source": "VALUE = 1\n"})
        ok(c == 403 and r.get("error") == CFG_LOCAL, f"modules: LAN client -> 403 CFG_LOCAL ({c} {r})")
        c, r = req(s1, MODULES_POST + "delete", {"name": "demo"})
        ok(c == 403 and r.get("error") == CFG_LOCAL, f"modules: LAN delete -> 403 CFG_LOCAL ({c} {r})")
        s1._test_client = None
        c, r = req(s1, MODULES_POST + "save", {"name": "demo", "source": "VALUE = 1\n"})
        ok(c == 200 and r["status"] == "pending" and r["registered"] is False and "demo" not in sys.modules, f"modules: save is pending ({c} {r})")
        c, r = req(s1, "/api/modules/demo")
        ok(c == 200 and r["source"] == "VALUE = 1\n" and r["status"] == "pending", f"modules: GET one ({c})")
        c, r = req(s1, MODULES_POST + "save", {"name": "sast", "source": "VALUE = 1\n"})
        ok(c == 409 and "built-in" in r.get("error", ""), f"modules: a built-in name is refused ({c} {r})")
        c, r = req(s1, MODULES_POST + "save", {"name": "../x", "source": "VALUE = 1\n"})
        ok(c == 400, f"modules: a path is refused ({c} {r})")
        c, r = req(s1, MODULES_POST + "delete", {"name": "demo"})
        ok(c == 200 and r["deleted"] is True and req(s1, "/api/modules")[1]["count"] == 0, f"modules: delete ({c} {r})")
    finally:
        for s in (s1, s2):
            s.shutdown(); s.server_close()
        for c in (ctl, ro):
            c.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_tap(ok):
    """GET /api/tap and /api/tap/<id> (docs/contracts/prompttap-log.md, Routes): both folders, paging, the id checks, the same gating as /api/kb/<id>; the page is listed and served."""
    global TAPS_DIR, TAP_MAX_BYTES, TAP_SETTINGS, TAP_DIR_TTL
    import io, shutil, tempfile, urllib.request, urllib.error
    tmp = tempfile.mkdtemp(prefix="dash-tap-")
    res, taps, keep = os.path.join(tmp, "res"), os.path.join(tmp, "taps"), (TAPS_DIR, TAP_MAX_BYTES, TAP_SETTINGS, TAP_DIR_TTL)
    gwdir, spath = os.path.join(tmp, "gw"), os.path.join(tmp, "settings.json")
    os.makedirs(os.path.join(res, "live")); os.makedirs(taps); os.makedirs(gwdir)
    tid, old, gid = "20260102-000000_invented", "20260101-000000_old", "gw-2026-01-03"
    def rec(sid, status="ok", conv="c1", **attrs):
        return {"v": 1, "span_id": sid, "status": status, "attributes": dict({"gen_ai.conversation.id": conv, "lab.messages.base": 0}, **attrs)}
    def write(path, lines, mode="w"):
        with open(path, mode, encoding="utf-8", newline="") as f:
            f.write("".join(x if isinstance(x, str) else json.dumps(x, ensure_ascii=False) + "\n" for x in lines))
    def setting(v):
        write(spath, [json.dumps({"prompt_stream_dir": v, "other": 1})])
    ev = []
    for i in range(1, 301):
        ev += [rec(f"s{i}", "started", f"c{i % 2}", **{"lab.tap.name": "invented"}), rec(f"s{i}", conv=f"c{i % 2}", **{"lab.tap.name": "invented"})]
    ev[0]["attributes"].update({"lab.system.hash": "ab" * 8, "gen_ai.system_instructions": []})     # for the blob route
    path = os.path.join(taps, tid + ".jsonl")
    write(path, ev + ['{"v":1,"span_id":"half"'])
    write(os.path.join(taps, old + ".jsonl"), ['{"ev": "tap_start", "t": 1}\n{"ev": "request", "id": 1}\n'])
    write(os.path.join(gwdir, "2026-01-03.jsonl"), [rec("g1", text="a\u2028b"), "not json\n", "[1]\n", rec("g2", "started", "c2")])
    for name in ("notes.jsonl", "2026-01-03.jsonl.bak", "2026-1-3.jsonl"):
        write(os.path.join(gwdir, name), [rec("x")])
    for p in (os.path.join(tmp, "outside.jsonl"), os.path.join(tmp, "2026-01-09.jsonl")):
        write(p, [rec("out")])
    write(os.path.join(res, "live", tid + ".jsonl"), ["{}\n"])
    TAP_SETTINGS, TAP_DIR_TTL = spath, 0
    apath = os.path.join(tmp, "auth.json")
    save_auth("tap test password", apath)
    s1 = make_server(res, 0, ctl=Control(res, False))
    s2 = make_server(res, 0, ctl=Control(res, True), lan=True, _bind="127.0.0.1", auth=Auth(apath, sleep=lambda s: None, log=lambda s: None))
    for s in (s1, s2):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    def get(srv, path, host=None, method=None):
        r = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}" + path, headers={"Host": host} if host else {}, method=method)
        try:
            with urllib.request.urlopen(r, timeout=30) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
    try:
        lst = lambda: json.loads(get(s1, "/api/tap")[1])
        api = lambda q: json.loads(get(s1, "/api/tap/" + q)[1])
        TAPS_DIR = os.path.join(tmp, "none")
        ok(lst()["files"] == [] and "problem" not in lst(), "tap: no taps folder and no settings file is an empty list")
        TAPS_DIR = taps
        shown = []
        for v in ("", "relative\\dir", os.path.join(tmp, "absent"), path, 5):
            setting(v)
            d = lst()
            shown.append(([x["id"] for x in d["files"]], d.get("problem")))
        ok(all(x == ([tid, old], None) for x in shown), f"tap: a gateway folder that is absent, empty, not absolute or not a directory is not shown ({shown})")
        setting(gwdir)
        d = lst()
        rows = {x["id"]: x for x in d["files"]}
        want = {tid: ("prompttap", "invented", 300, 2, 0, False), gid: ("gateway", "2026-01-03", 2, 2, 1, False), old: ("prompttap", old, 0, 0, 0, True)}
        ok(sorted(d) == ["files", "now"] and [x["id"] for x in d["files"]] == [gid, tid, old] and {k: tuple(x[n] for n in ("source", "name", "calls", "agents", "running", "old")) for k, x in rows.items()} == want
           and rows[tid]["size"] == os.path.getsize(path) and isinstance(rows[tid]["mtime"], float), f"tap: both folders are listed with their counts; other gateway names are ignored ({d})")
        real = os.scandir
        def fail(p):
            if p == gwdir:
                raise PermissionError(13, "Permission denied")
            return real(p)
        os.scandir = fail
        try:
            d = lst()
        finally:
            os.scandir = real
        ok([x["id"] for x in d["files"]] == [tid, old] and "Permission denied" in d.get("problem", "") and tmp not in d["problem"], f"tap: a listing error gives a problem and no gateway files ({d.get('problem')})")
        d = api(gid)
        ok([r["span_id"] for r in d["records"]] == ["g1", "g2"] and d["bad"] == 2 and d["next"] == 4 and not d["more"] and d["records"][0]["attributes"]["text"] == "a\u2028b", f"tap: invalid middle lines are skipped and counted; lines split on newline only ({d})")
        ok(api(old) == {"old": True} and api(old + "?tail=500") == {"old": True}, "tap: a log of the retired format gives only old")
        pages, got, after = [], [], 0
        for _ in range(3):
            d = api(f"{tid}?after={after}")
            pages.append((len(d["records"]), d["next"], d["more"], d["bad"]))
            got += d["records"]
            after = d["next"]
        ok(pages == [(500, 500, True, 0), (100, 600, False, 0), (0, 600, False, 0)] and got == ev and [r["status"] for r in got[:2]] == ["started", "ok"], f"tap: after pages through every complete line once, start and end lines both sent ({pages})")
        write(path, ["}\n"], "a")
        d = api(f"{tid}?after=600")
        ok([r["span_id"] for r in d["records"]] == ["half"] and d["next"] == 601, f"tap: a half-written last line waits for its end ({d})")
        TAP_MAX_BYTES = 300
        d = api(f"{tid}?after=2")
        TAP_MAX_BYTES = 1
        e = api(f"{tid}?after=2")
        TAP_MAX_BYTES = keep[1]
        ok(1 < d["next"] - 2 < 10 and d["more"] and e["next"] == 3, f"tap: a page is limited in bytes and has at least one record ({d['next']}, {e['next']})")
        direct = Results(res)
        ok(direct.tap_events(tid, 0) and direct.tap_events(gid, 0) and not any(direct.tap_events(p, 0) for p in ("../outside", "..\\outside", os.path.join(tmp, "outside"), "gw-2026-01-09", "gw-..", "../res/live/" + tid)), "tap: an id is looked up in the folder's listing, never joined into a path")
        bad = ["nope", "..%2Foutside", "..%2F2026-01-09", "..%5Coutside", "%2e%2e", ".hidden", "CON", "C%3A%5Cx", "%5C%5Chost%5Cshare", "gw-2026-01-09", "gw-2026-01-03%2F..", "2026-01-03", "gw-2026-01-03.jsonl",
               tid + ".jsonl", tid + "%00", tid + "%0A", "a" * 300, "", tid + "/x", tid + "?after=x", tid + "?tail=x", tid + "?tail=1.5", tid + "?tail=" + "9" * 5000]
        got = {p: get(s1, "/api/tap/" + p) for p in bad}
        ok(all(v[0] == 404 for v in got.values()) and not any(os.path.basename(tmp).encode() in v[1] for v in got.values()), f"tap: an unknown, malformed or path-like id is 404 and shows no path ({ {p: v[0] for p, v in got.items()} })")
        same = []
        for client, host, method in ((None, None, None), ("192.168.0.50", None, None), ("8.8.8.8", None, None), (None, "evil.example", None), ("192.168.0.50", "evil.example", None), (None, None, "POST")):
            for s in (s1, s2):
                s._test_client = client
                same.append((get(s, "/api/tap", host, method)[0], get(s, "/api/tap/" + tid, host, method)[0], get(s, "/api/kb/" + tid, host, method)[0],
                             get(s, "/api/tap/" + tid + "/blob/" + "ab" * 8, host, method)[0]))
                s._test_client = None
        ok(all(a == b == c == e for a, b, c, e in same) and {200, 403, 405} <= {x[0] for x in same}, f"tap: refused exactly where /api/kb/<id> is, by address, Host and method ({same})")
        html, (c, js) = get(s1, "/")[1].decode(), get(s1, "/pages/tap.js")
        js = js.decode()
        ok(c == 200 and 0 < html.find('src="/pages/kb_scope.js"') < html.find('src="/pages/tap.js"'), "tap: the page script is served and loaded after the Knowledge base")
        m = re.search(r"B\.register\(\{ id: 'tap', order: ([\d.]+), group: 'OBSERVE'", js)
        near = {n: float(re.search(r"B\.register\(\{ id: '" + n + r"', order: ([\d.]+)", get(s1, f"/pages/{n}.js")[1].decode()).group(1)) for n in ("kb", "inspect")}
        ok(m and near["kb"] < float(m.group(1)) < near["inspect"] and "label: 'Prompt stream'" in js, f"tap: the navigation lists the page after the Knowledge base ({near})")
        ok(c == 200 and not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|/api/control", js), "tap: the page writes no HTML and calls no control route")
        h1, h2 = "ab" * 8, "cd" * 8
        sysv, toolv = [{"type": "text", "content": "early"}], [{"type": "function", "name": "ls"}]
        big = "20260104-000000_big"
        bev = [rec("s0", conv="a", **{"lab.system.hash": h1, "lab.tools.hash": h2, "gen_ai.system_instructions": sysv, "gen_ai.tool.definitions": toolv}), rec("z", conv="gone")]
        for i in range(1, 1201):
            if i == 701:
                start = len(bev)
            bev.append(rec(f"b{i}", conv="a", **{"lab.system.hash": h1, "lab.tools.hash": h2}))
        bpath = os.path.join(taps, big + ".jsonl")
        write(bpath, bev)
        d = api(f"{big}?tail=500")
        got, skipped, pages = list(d["records"]), d.get("skipped"), 1
        while d["more"] and pages < 20:
            d = api(f"{big}?after={d['next']}")
            got += d["records"]; pages += 1
        ok(got == bev[start:] and skipped == 702, f"tap: tail starts at the k-th last call and counts the calls before it ({len(got)}, skipped {skipped})")
        a, b = api(f"{big}/blob/{h1}"), api(f"{big}/blob/{h2}")
        ok(a == {"hash": h1, "kind": "system", "value": sysv} and b == {"hash": h2, "kind": "tools", "value": toolv}, f"tap: the blob route returns definitions from before the tail by their hash ({a}, {b})")
        d = api(f"{tid}?tail=500")
        ok(d.get("skipped") == 0 and d["records"][:2] == ev[:2] and len(d["records"]) == 500, f"tap: a tail longer than the log is the whole log ({d.get('skipped')})")
        missing = [get(s1, p)[0] for p in (f"/api/tap/{big}/blob/{'f' * 16}", f"/api/tap/nope/blob/{h1}", f"/api/tap/..%2Foutside/blob/{h1}")]
        ok(missing == [404] * 3, f"tap: an unknown hash or log gives 404 from the blob route ({missing})")
        direct = Results(res)
        direct.tap_events(big, 0)
        direct.tap_list()
        opened = []
        globals()["open"] = lambda p, *a, **k: (opened.append(p), io.open(p, *a, **k))[1]
        try:
            direct.tap_list()
        finally:
            del globals()["open"]
        ok(not [p for p in opened if p.endswith(".jsonl")], f"tap: listing again opens no log that did not change ({opened})")
        ok(len(direct._taps[os.path.join(taps, old + ".jsonl")]["at"]) == 2, "tap: a log of the retired format is not read past its first record")
        os.remove(bpath)
        direct.tap_list()
        ok(not any(big in p for p in direct._taps), "tap: a deleted log's index entry is dropped")
        swap = os.path.join(taps, "20260105-000000_swap.jsonl")
        one = '{"span_id": "1"}\n{"span_id": "2"}\n'
        two = '{"span_id": "3", "pad": "' + "x" * (len(one) - 28) + '"}\n'
        write(swap, [one]); write(swap + ".new", [two])
        direct.tap_events("20260105-000000_swap", 0)
        sizes = (os.path.getsize(swap), os.path.getsize(swap + ".new"))
        os.replace(swap + ".new", swap)
        got = direct.tap_events("20260105-000000_swap", 0)
        n = next(x for x in direct.tap_list()["files"] if x["id"].endswith("_swap"))["calls"]
        os.remove(swap)
        ok(sizes[0] == sizes[1] and got["records"] == [json.loads(two)] and got["next"] == 1 and n == 1, f"tap: a different file of the same size is re-indexed ({sizes}, {got['next']}, {n})")
        saver = Control(res, True); saver.settings_path = spath
        code = saver.settings_save({"etag": saver.settings_view(True)["etag"], "values": {}})[0]
        with open(spath, encoding="utf-8") as f:
            kept = json.load(f).get("prompt_stream_dir")
        ok(code == 200 and kept == gwdir, f"tap: a settings save keeps prompt_stream_dir ({code}, {kept})")
    finally:
        TAPS_DIR, TAP_MAX_BYTES, TAP_SETTINGS, TAP_DIR_TTL = keep
        for s in (s1, s2):
            s.shutdown(); s.server_close()
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_runnames(ok):
    """run_name (runnames.py) on /api/runs and /api/live: finished and running joins, the override file, a locked remote device."""
    import tempfile, shutil, urllib.request
    tmp = tempfile.mkdtemp(prefix="dash-runnames-")
    res = os.path.join(tmp, "res"); live = os.path.join(res, "live"); os.makedirs(live)
    now = time.time()
    at = lambda ago: time.strftime("%Y%m%d-%H%M%S", time.localtime(now - ago))      # a stamp is the local second its call reserved it
    done, ra, rb, rc, rd, re_ = "20260101-000001", at(58), at(48), at(45), at(300), at(200)
    start = lambda cid, model, text, t: {"ev": "call_start", "id": cid, "t": t, "argv": ["--models", model, "--tests", "gen"], "text": text}
    with open(os.path.join(res, "calls.jsonl"), "w") as f:
        f.write("".join(json.dumps(e) + "\n" for e in (start("c1", "lane-a", "Done <b>one</b>\x07", now - 90), {"ev": "call_end", "id": "c1", "t": now - 80, "stamps": [done]},
                                                       start("c2", "lane-a", "Running A", now - 60), start("c3", "lane-b", "Running B", now - 50),
                                                       start("c4", "lane-d", "First D", now - 302), start("c5", "lane-d", "Later D", now - 100),
                                                       start("c6", "lane-e", "First E", now - 204), start("c7", "lane-e", "Second E", now - 202))))
    with open(os.path.join(res, done + ".json"), "w") as f:
        json.dump({"meta": {}, "rows": [{"model": "lane-a", "ctx": 4096}]}, f)
    for stamp, model in ((ra, "lane-a"), (rb, "lane-b"), (rc, "lane-c"), (rd, "lane-d"), (re_, "lane-e")):
        with open(os.path.join(live, f"{stamp}_{model}_4096.jsonl"), "w") as f:
            f.write(json.dumps({"ev": "run_start", "t": now - 40, "stamp": stamp, "model": model}) + "\n")
    srv = make_server(res, 0, ctl=Control(res, False), lan=True, _bind="127.0.0.1")
    over = srv.results.run_names.override = os.path.join(tmp, ".run-names.json")
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def names():
        out = []
        for path, key in (("/api/runs", "rows"), ("/api/live", "files")):
            with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}{path}", timeout=30) as r:
                out.append({x["id"][:15]: x.get("run_name") for x in json.loads(r.read())[key]})
        return out
    try:
        runs, files = names()
        ok(runs == {done: "Done <b>one</b>"}, f"run names: a finished run is named by its call's text, as plain text without control characters ({runs})")
        ok((files.pop(rd), files.pop(re_)) == ("First D", None), "run names: a recording begun after a later call for its model keeps its own call's name; two calls seconds apart give none")
        ok(files == {ra: "Running A", rb: "Running B", rc: None}, f"run names: two running lanes each get their own name, a run with no matching call none ({files})")
        with open(over, "w") as f:
            json.dump({done: "Override", ra: "Override A"}, f)
        runs, files = names()
        ok(runs == {done: "Override"} and files[ra] == "Override A" and files[rb] == "Running B", f"run names: .run-names.json wins over the note ({runs} {files})")
        with open(over, "w") as f:
            f.write("{broken")
        runs, files = names()
        ok(runs == {done: "Done <b>one</b>"} and files[ra] == "Running A", f"run names: a broken override file is ignored ({runs} {files})")
        with open(over, "w") as f:
            json.dump({done: "Override 2"}, f)
        def refuse(*_a, **_k):
            raise PermissionError("in use")
        runnames.open = refuse          # another program holds the file for a moment
        try:
            held = srv.results.run_names.names().get(done)
        finally:
            del runnames.open
        ok((held, srv.results.run_names.names().get(done)) == ("Done <b>one</b>", "Override 2"), "run names: a file that could not be opened keeps the last names and is read again")
        srv._test_client = "192.168.0.50"
        runs, files = names()
        ok(list(runs) == [done] and len(files) == 5 and not any([*runs.values(), *files.values()]), f"run names: a locked remote device gets none from /api/runs or /api/live ({runs} {files})")
        # /api/calls: this machine and a signed-in device get the full records, a locked device only that a call exists and its state
        with open(os.path.join(res, "calls.jsonl"), "a") as f:
            f.write(json.dumps({"ev": "call_end", "id": "c2", "t": now - 5, "seconds": 55.0, "status": "error", "exit_code": 1, "stamps": [ra], "error": "secret detail"}) + "\n")
        apath = os.path.join(tmp, "auth.json")
        save_auth("calls test password", apath)
        au = Auth(apath, sleep=lambda s: None, log=lambda s: None)
        lan2 = make_server(res, 0, ctl=Control(res, True), lan=True, _bind="127.0.0.1", auth=au)
        threading.Thread(target=lan2.serve_forever, daemon=True).start()
        try:
            def calls(client, cookie=None):
                lan2._test_client = client
                rq = urllib.request.Request(f"http://127.0.0.1:{lan2.server_address[1]}/api/calls", headers={"Cookie": cookie} if cookie else {})
                with urllib.request.urlopen(rq, timeout=30) as r:
                    return json.loads(r.read())["calls"]
            full = lan2.ctl.calls()
            ok(len(full) == 7 and calls(None) == full, "calls: this machine gets the full records")
            good, _msg, sid = au.login("192.168.0.50", "calls test password")
            ok(good and calls("192.168.0.50", f"{COOKIE}={sid}") == full, "calls: a signed-in remote device gets the full records")
            lk = calls("192.168.0.50")
            ok([c["id"] for c in lk] == [c["id"] for c in full] and all(set(c) == {"id", "start", "end", "status", "active"} and set(c["start"]) == {"t"} for c in lk)
               and next(c for c in lk if c["id"] == "c2") == {"id": "c2", "start": {"t": now - 60}, "end": {"t": now - 5, "seconds": 55.0, "stamps": [ra]}, "status": "error", "active": False},
               f"calls: a locked remote device gets id, times, run ids, status and active only ({lk[:1]})")
            def output(client, cookie=None):
                lan2._test_client = client
                rq = urllib.request.Request(f"http://127.0.0.1:{lan2.server_address[1]}/api/call/c2/output?from=0", headers={"Cookie": cookie} if cookie else {})
                try:
                    with urllib.request.urlopen(rq, timeout=30) as r:
                        return r.status, r.read().decode()
                except urllib.error.HTTPError as e:
                    return e.code, e.read().decode()
            outs = os.path.join(res, "calls")
            os.makedirs(outs, exist_ok=True)
            with open(os.path.join(outs, "c2.log"), "w") as f:
                f.write("console secret line\n")
            mine, signed, locked = output(None), output("192.168.0.50", f"{COOKIE}={sid}"), output("192.168.0.50")
            ok(mine[0] == signed[0] == 200 and "console secret line" in mine[1] and mine == signed, f"calls: this machine and a signed-in device read a call's console ({mine[0]} {signed[0]})")
            ok(locked[0] == 403 and "console secret line" not in locked[1] and "login" in locked[1].lower(), f"calls: a locked remote device cannot read a call's console ({locked})")
            told = json.dumps(lk)
            ok(not any(x in told for c in full for x in (c["start"]["text"], *c["start"]["argv"])) and "secret detail" not in told, "calls: a locked remote device gets no note and no argument of any call")
        finally:
            lan2.shutdown(); lan2.server_close()
    finally:
        srv.shutdown(); srv.server_close()
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_kb(ok):
    """GET /api/kb/<id>: the contract's keys, the id checks, the same gating as /api/live/<id>, the cache; the page is listed and served."""
    import shutil, tempfile, urllib.request, urllib.error
    tmp = tempfile.mkdtemp(prefix="dash-kb-")
    res = os.path.join(tmp, "res")
    live = os.path.join(res, "live")
    os.makedirs(live)
    fid, lid = "20260101-000000_invented_4096", "20260102-000000_running_4096"
    ev = [{"t": 1, "ev": "run_start", "stamp": "20260101-000000", "model": "invented", "ctx": 4096, "tests": ["hard"], "settings": {"suite": "agentic", "suite_v": "9", "submit": True}},
          {"t": 2, "ev": "module_start", "module": "hard", "total": 40},
          {"t": 3, "ev": "request", "id": 1, "module": "hard", "label": "hard turn 1", "tools": ["read_log", "record_case_facts"]},
          {"t": 4, "ev": "response", "id": 1, "content": "", "tool_calls": [{"name": "read_log", "arguments": "{}"}]},
          {"t": 5, "ev": "tool_result", "id": 1, "name": "read_log", "arguments": {}, "result": "x", "flags": ["F01"]}]
    lines = lambda evs: "".join(json.dumps(e) + "\n" for e in evs)
    def put(name, text, mode="w"):
        with open(os.path.join(live, name), mode, encoding="utf-8") as f:
            f.write(text)
    put(fid + ".jsonl", lines(ev + [{"t": 6, "ev": "run_end", "status": "ok"}]))
    put(lid + ".jsonl", lines(ev))
    put(fid + ".cmd.jsonl", lines([{"cmd": "x"}]))
    with open(os.path.join(res, "outside.jsonl"), "w", encoding="utf-8") as f:
        f.write(lines(ev))
    apath = os.path.join(tmp, "auth.json")
    save_auth("kb test password", apath)
    s1 = make_server(res, 0, ctl=Control(res, False))
    s2 = make_server(res, 0, ctl=Control(res, True), lan=True, _bind="127.0.0.1", auth=Auth(apath, sleep=lambda s: None, log=lambda s: None))
    for s in (s1, s2):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    def get(srv, path, host=None, method=None):
        r = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}" + path, headers={"Host": host} if host else {}, method=method)
        try:
            with urllib.request.urlopen(r, timeout=30) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
    try:
        c, b = get(s1, "/api/kb/" + fid)
        d = json.loads(b)
        ok(c == 200 and sorted(d) == ["extra", "feed", "run", "tests", "v"] and d["run"]["model"] == "invented" and d["run"]["status"] == "ok"
           and [t["id"] for t in d["tests"]] == ["hard"] and d["tests"][0]["counts"]["seen"] == 1, f"kb: the route returns the contract's data ({c} {str(d)[:160]})")
        bad = ["nope", "..%2F..%2Foutside", "..%2Foutside", "..%5Coutside", "%2e%2e", ".hidden", "CON", fid + ".jsonl", fid + ".cmd", fid + "%00", "a" * 300, "", fid + "/x"]
        got = {p: get(s1, "/api/kb/" + p) for p in bad}
        ok(all(v[0] == 404 for v in got.values()) and not any(tmp.encode() in v[1] or os.path.basename(tmp).encode() in v[1] for v in got.values()),
           f"kb: an unknown, malformed or path-like id is 404 and shows no path ({ {p: v[0] for p, v in got.items()} })")
        same = []
        for client, host, method in ((None, None, None), ("192.168.0.50", None, None), ("8.8.8.8", None, None), (None, "evil.example", None), ("192.168.0.50", "evil.example", None), (None, None, "POST")):
            for s in (s1, s2):
                s._test_client = client
                same.append((get(s, "/api/kb/" + fid, host, method)[0], get(s, "/api/live/" + fid, host, method)[0]))
                s._test_client = None
        ok(all(a == b for a, b in same) and {200, 403, 405} <= {a for a, _b in same}, f"kb: refused exactly where /api/live/<id> is, by address, Host and method ({same})")
        one = fid + "/item/hard/F01"
        c, b = get(s1, "/api/kb/" + one)
        d = json.loads(b)
        ok(c == 200 and d["item"]["id"] == "F01" and d["item"]["test"] == "hard" and d["definition"]["name"] and d["evidence"]["name"] == "read_log" and d["code"]["lines"],
           f"kb item: the route returns one item's detail ({c} {str(d)[:160]})")
        bad = [fid + "/item/nope/F01", fid + "/item/hard/nope", fid + "/item/scan/F01", fid + "/item/hard/..", fid + "/item/hard/..%2F..%2Foutside",
               fid + "/item/hard%2F..%2Fhard/F01", "..%2Foutside/item/hard/F01", "nope/item/hard/F01", one + "/x", fid + "/item/hard"]
        got = {p: get(s1, "/api/kb/" + p) for p in bad}
        ok(all(v[0] == 404 for v in got.values()) and not any(os.path.basename(tmp).encode() in v[1] for v in got.values()),
           f"kb item: an unknown or path-like test or item is 404 ({ {p: v[0] for p, v in got.items()} })")
        same = []
        for client, host, method in ((None, None, None), ("192.168.0.50", None, None), ("8.8.8.8", None, None), (None, "evil.example", None), ("192.168.0.50", "evil.example", None), (None, None, "POST")):
            for s in (s1, s2):
                s._test_client = client
                same.append((get(s, "/api/kb/" + one, host, method)[0], get(s, "/api/kb/" + fid, host, method)[0]))
                s._test_client = None
        ok(all(a == b for a, b in same) and {200, 403, 405} <= {a for a, _b in same}, f"kb item: refused exactly where /api/kb/<id> is ({same})")
        odd = "20260104-000000_odd_4096"
        put(odd + ".jsonl", lines(ev[:3] + [{"t": 4, "ev": "response", "id": 1, "content": "", "tool_calls": [{"name": "record_case_facts", "arguments": '{"c2_ip": NaN, "initial_vector": "a\\ud800b"}'}]}]))
        try:
            c, b = get(s1, "/api/kb/" + odd)
        except OSError as e:        # the handler died before it answered
            c, b = 0, str(e).encode()
        ok(c == 200 and b'"c2_ip"' in b and b"NaN," not in b and b": NaN" not in b, f"kb: NaN and half a surrogate pair in model output still give valid JSON ({c} {b[:80]})")
        os.remove(os.path.join(live, odd + ".jsonl"))
        r = Results(res)
        a = r.kb(fid)
        ok(a is r.kb(fid), "kb: an unchanged file gives the same object")
        put(fid + ".jsonl", lines([{"t": 9, "ev": "note"}]), "a")
        b = r.kb(fid)
        ok(b is not a and b is r.kb(fid), "kb: a file that grew is read again")
        with open(os.path.join(res, "20260101-000000.json"), "w", encoding="utf-8") as f:
            json.dump({"meta": {}, "rows": [{"time": "2026-01-01T00:00:00", "model": "invented", "ctx": 4096, "error": "", "live_file": f"live/{fid}.jsonl"}]}, f)
        ok(r.kb(fid) is not b, "kb: the run's result row arriving is a change")
        a = r.kb(lid)
        put(lid + ".jsonl", lines([{"t": 7, "ev": "note"}]), "a")
        b = r.kb(lid)
        path = r.live_files()[lid]
        r._kb[path] = (r._kb[path][0], r._kb[path][1] - KB_LIVE_S, r._kb[path][2])       # as if the last computation were KB_LIVE_S older
        ok(a is b and r.kb(lid) is not a, "kb: a live run that grew is computed again only after KB_LIVE_S")
        for k in range(KB_KEEP + 3):
            put(f"20260103-00000{k % 10}_m{k}_1.jsonl", lines(ev))
        for k in r.live_files():
            r.kb(k)
        ok(len(r._kb) == KB_KEEP, f"kb: at most KB_KEEP runs are kept ({len(r._kb)})")
        import kbview
        real, held, entered, got = kbview.timeline, threading.Event(), threading.Event(), {}
        def slow(p, row):
            if os.path.basename(p) == lid + ".jsonl":
                entered.set(); held.wait(20)
            return real(p, row)
        def read(key, run):
            t = threading.Thread(target=lambda: got.__setitem__(key, r.kb(run)), daemon=True)
            t.start()
            return t
        r._kb.clear()
        kbview.timeline = slow
        try:
            first = read("first", lid)
            entered.wait(10)
            other = read("other", fid)
            other.join(5)
            ok(entered.is_set() and got.get("other") is not None, "kb: one run being computed does not block another run")
            second = read("second", lid)
            second.join(0.5)
            waited = second.is_alive()
            held.set()
            for t in (first, second, other):
                t.join(20)
            ok(waited and got.get("first") is not None and got.get("first") is got.get("second"), "kb: a second reader of the same run waits and gets the same object")
        finally:
            held.set()
            kbview.timeline = real
        html = get(s1, "/")[1].decode()
        at = [html.find(f'src="/pages/{n}.js"') for n in ("kb", "kb_lanes", "kb_scope")]
        ok(0 < at[0] < at[1] < at[2] and all(get(s1, f"/pages/{n}.js")[0] == 200 for n in ("kb", "kb_lanes", "kb_scope")), f"kb: the shell and both views are served, the shell first ({at})")
        src = {n: get(s1, f"/pages/{n}.js")[1].decode() for n in ("kb", "kb_lanes", "kb_scope", "live", "inspect")}
        order = {n: float(re.search(r"B\.register\(\{ id: '" + n + r"', order: ([\d.]+), group: 'OBSERVE'", src[n]).group(1)) for n in ("live", "kb", "inspect")}
        ok(order["live"] < order["kb"] < order["inspect"] and "label: 'Knowledge base'" in src["kb"], f"kb: the navigation lists the page second in OBSERVE ({order})")
        ok(all(f"view('{n[3:]}'" in src[n] and not re.search(r"fetch\(|getJSON|localStorage|innerHTML", src[n]) for n in ("kb_lanes", "kb_scope")), "kb: both views register and neither fetches nor stores")
    finally:
        for s in (s1, s2):
            s.shutdown(); s.server_close()
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_prompts(ok):
    """GET /api/prompts[/<name>] and POST /api/control/prompts/<op>: gating (as /api/live and /api/control/fork), bodies, refusals,
    and that a read never leaves the store.  The store's own checks are in prompts_store.py --selftest."""
    import tempfile, urllib.request, urllib.error, shutil
    tmp = tempfile.mkdtemp(prefix="dash-prompts-")
    res, pdir = os.path.join(tmp, "res"), os.path.join(tmp, "prompts")
    os.makedirs(res)
    open(os.path.join(tmp, "secret.json"), "w").write('{"secret": "outside the store"}')
    ok(prompts_store.WIN_RESERVED_RE.pattern == WIN_RESERVED_RE.pattern and prompts_store.WIN_RESERVED_RE.flags == WIN_RESERVED_RE.flags
       and prompts_store.LIVE_ID_RE.pattern == LIVE_ID_RE.pattern, "prompts: the store uses the same device-name and recording-id rules")
    ok(Control.prompts_path == os.path.join(HERE, "prompts") and Control(res).prompts.text_max == FORK_MAX_SYSTEM == 20000
       and Control(res).prompts.folder == os.path.join(HERE, "prompts"), "prompts: the store is <repo>/prompts and its text limit is the fork editor's")
    ctl, ro = Control(res, True), Control(res, False)
    for c in (ctl, ro):
        c.prompts = prompts_store.PromptStore(pdir, text_max=FORK_MAX_SYSTEM)
        c.build_cmd = c.build_tune_cmd = lambda args: (_ for _ in ()).throw(RuntimeError("the prompts self-test must never spawn"))
    apath = os.path.join(tmp, "auth.json")
    save_auth("prompts test password", apath)
    au = Auth(apath, sleep=lambda s: None, log=lambda s: None)
    s1, s2, s3 = make_server(res, 0, ctl=ctl), make_server(res, 0, ctl=ro), make_server(res, 0, ctl=ctl, lan=True, _bind="127.0.0.1", auth=au)
    for s in (s1, s2, s3):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    P = PROMPTS_POST

    def req(srv, path, body=None, token=True, cookie=None, headers=None, method=None):
        h = {"Content-Type": "application/json"} if body is not None else {}
        if token and body is not None:
            h["X-Bench-Token"] = srv.ctl.token if token is True else token
        if cookie:
            h["Cookie"] = cookie
        h.update(headers or {})
        data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        for attempt in range(4):
            try:
                r = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}" + path, data=data, headers=h, method=method)
                with urllib.request.urlopen(r, timeout=30) as resp:
                    raw = resp.read()
                    return resp.status, (json.loads(raw) if raw else None)
            except urllib.error.HTTPError as e:
                try:
                    return e.code, json.loads(e.read() or b"null")
                except ValueError:
                    return e.code, None
            except (ConnectionError, TimeoutError, urllib.error.URLError):
                if attempt == 3:
                    raise
                time.sleep(0.3)

    try:
        # gating of the control routes: the same chain as /api/control/fork
        good = {"save": {"name": "G", "text": "t"}, "rename": {"name": "G", "new_name": "H"}, "duplicate": {"name": "G", "new_name": "H"}, "delete": {"name": "G"}}
        for op, body in good.items():
            g = (req(s1, P + op, body, token=False)[0], req(s1, P + op, body, token="wrong")[0], req(s2, P + op, body)[0],
                 req(s1, P + op, body, headers={"Content-Type": "text/plain"})[0], req(s1, P + op, body, headers={"Origin": "http://evil.example"})[0],
                 req(s1, P + op, body, headers={"Host": "evil.example"})[0])
            ok(g == (403,) * 6, f"prompts {op}: no token, wrong token, no --control, wrong content type, foreign Origin, bad Host -> 403 {g}")
            ok(req(s1, P + op)[0] in (404, 405), f"prompts {op}: via GET is refused")
            s3._test_client = "192.168.0.50"
            c, r = req(s3, P + op, body)
            s3._test_client = None
            ok(c == 403 and r["error"] == LOGIN_REASON, f"prompts {op}: a locked LAN device -> 403 login required ({c} {r})")
        ok(req(s1, P + "nuke", {"name": "G"})[0] == 405 and req(s1, P, {"name": "G"})[0] == 405, "prompts: an unknown operation is not a route")
        ok(not os.path.exists(pdir), "prompts: the refused requests did not even create the folder")
        # saves and reads
        src = {"recording": "20261201-150237_m_4096", "rid": 3, "module": "hard", "attempt": 1, "model": "okm"}
        c1, r1 = req(s1, P + "save", {"name": "First prompt", "text": "You are X.\r\nLine é", "note": "from the fork editor", "source": src})
        c2, r2 = req(s1, P + "save", {"name": "First prompt", "text": "v2", "saved_by": "agent"})
        ok(c1 == 200 and r1 == {"name": "First prompt", "version": 1, "created": True, "versions": 1} and c2 == 200 and r2["version"] == 2 and r2["created"] is False,
           f"prompts: save creates, then adds a version ({c1} {r1} {c2} {r2})")
        c, r = req(s1, "/api/prompts")
        ok(c == 200 and r["count"] == 1 and r["prompts"][0]["name"] == "First prompt" and r["prompts"][0]["versions"] == 2 and r["limits"]["text_max"] == FORK_MAX_SYSTEM,
           f"prompts: GET /api/prompts lists it ({c} {r})")
        c, r = req(s1, "/api/prompts/First%20prompt")
        ok(c == 200 and [v["n"] for v in r["versions"]] == [1, 2] and r["versions"][0]["text"] == "You are X.\r\nLine é" and r["versions"][0]["source"] == src
           and r["versions"][1]["saved_by"] == "agent" and r["versions"][0]["note"] == "from the fork editor", f"prompts: GET one prompt gives every version ({c})")
        c, r = req(s1, "/api/prompts/First%20prompt?version=2")
        ok(c == 200 and r == {"name": "First prompt", "version": dict(r.get("version") or {}, n=2, text="v2")}, f"prompts: GET one version ({c} {r})")
        ok(req(s1, "/api/prompts/First%20prompt", method="HEAD")[0] == 200, "prompts: HEAD works")
        for q, want in (("?version=0", 400), ("?version=abc", 400), ("?version=1.0", 400), ("?version=-1", 400), ("?version=9", 404)):
            ok(req(s1, "/api/prompts/First%20prompt" + q)[0] == want, f"prompts: GET {q} -> {want}")
        ok(req(s1, "/api/prompts/Nope")[0] == 404 and req(s1, "/api/prompts/first%20prompt")[0] == 404, "prompts: a missing (or different-case) name -> 404")
        big = "\u2603" * FORK_MAX_SYSTEM            # 120 KB as escaped JSON: over the 64 KB other routes take
        c, r = req(s1, P + "save", {"name": "Big", "text": big})
        ok(c == 200 and req(s1, "/api/prompts/Big?version=1")[1]["version"]["text"] == big, f"prompts: a {FORK_MAX_SYSTEM}-character prompt saves whatever its characters ({c} {r})")
        def declared(path, n):          # only the headers, declaring an n-byte body: the server answers without reading it
            import http.client
            hc = http.client.HTTPConnection("127.0.0.1", s1.server_address[1], timeout=30)
            try:
                hc.putrequest("POST", path)
                for k, v in (("Content-Type", "application/json"), ("X-Bench-Token", ctl.token), ("Content-Length", str(n))):
                    hc.putheader(k, v)
                hc.endheaders()
                resp = hc.getresponse()
                return resp.status, json.loads(resp.read() or b"null")
            finally:
                hc.close()
        c, r = declared(P + "save", PROMPTS_BODY_MAX + 1)
        ok(c == 400 and "256 KB" in r["error"], f"prompts: a save body over 256 KB -> 400 ({c} {r})")
        c, r = declared(P + "rename", 65537)
        ok(c == 400 and "64 KB" in r["error"], f"prompts: other operations keep the 64 KB body limit ({c} {r})")
        # refusals of bodies: unknown fields, types, lengths
        for op, body, frag in (("save", {"name": "A", "text": "t", "extra": 1}, "unknown field"), ("save", {"name": "A", "text": "t", "path": "C:/x"}, "unknown field"),
                               ("save", {"name": "A", "text": 5}, "text"), ("save", {"name": "A"}, "text"), ("save", {"name": 5, "text": "t"}, "name"),
                               ("save", {"name": "A", "text": "x" * (FORK_MAX_SYSTEM + 1)}, "text"), ("save", {"name": "x" * 61, "text": "t"}, "name"),
                               ("save", {"name": "A", "text": "t", "note": "n" * 201}, "note"), ("save", {"name": "A", "text": "t", "note": 5}, "note"),
                               ("save", {"name": "A", "text": "t", "source": {"rid": "3"}}, "source.rid"), ("save", {"name": "A", "text": "t", "source": {"rid": True}}, "source.rid"),
                               ("save", {"name": "A", "text": "t", "source": {"recording": "../x"}}, "source.recording"),
                               ("save", {"name": "A", "text": "t", "source": {"model": "m" * 121}}, "source.model"), ("save", {"name": "A", "text": "t", "source": "x"}, "source"),
                               ("save", {"name": "A", "text": "t", "saved_by": "root"}, "saved_by"), ("save", {"name": "../A", "text": "t"}, "name"),
                               ("save", {"name": "CON", "text": "t"}, "device"), ("save", {"name": "a\\b", "text": "t"}, "name"),
                               ("rename", {"name": "Big", "new_name": 5}, "new_name"), ("rename", {"name": "Big"}, "new_name"),
                               ("rename", {"name": "Big", "new_name": "C", "x": 1}, "unknown field"), ("duplicate", {"name": "Big", "new_name": "C", "version": "1"}, "version"),
                               ("duplicate", {"name": "Big", "new_name": "C", "version": True}, "version"), ("delete", {"name": "Big", "version": 1.0}, "version"),
                               ("delete", {"name": "Big", "version": 0}, "version"), ("delete", {"name": "Big", "all": True}, "unknown field")):
            c, r = req(s1, P + op, body)
            ok(c == 400 and frag in (r or {}).get("error", ""), f"prompts {op}: {json.dumps(body)[:60]} -> 400 naming {frag} ({c} {r})")
        ok(req(s1, P + "save", b"[1]")[0] == 400 and req(s1, P + "save", b"not json")[0] == 400, "prompts: a body that is not a JSON object -> 400")
        c, r = req(s1, P + "delete", {"name": "Big", "version": None})
        ok(c == 400 and "must not be null" in r["error"] and req(s1, "/api/prompts/Big")[0] == 200, f"prompts: version null on delete -> 400, the prompt stays ({c} {r})")
        for body in ({"name": "Big", "text": "t", "note": None}, {"name": "Big", "text": "t", "source": None}, {"name": "Big", "text": "t", "saved_by": None}):
            c, r = req(s1, P + "save", body)
            ok(c == 400 and "must not be null" in r["error"], f"prompts: {json.dumps(body)} -> 400 ({c} {r})")
        c, r = req(s1, P + "nuke", {"name": "G"})
        ok(c == 405 and r == {"error": "read-only"}, f"prompts: an unknown operation -> 405 read-only, like other unknown control paths ({c} {r})")
        good_store, ctl.prompts = ctl.prompts, prompts_store.PromptStore(os.path.join(tmp, "secret.json"))     # a file as the folder: every access fails
        try:
            c1, r1 = req(s1, "/api/prompts")
            c2, r2 = req(s1, P + "save", {"name": "Disk", "text": "t"})
        finally:
            ctl.prompts = good_store
        ok(c1 == 500 and r1 == {"error": PROMPTS_DISK_READ} and c2 == 500 and r2 == {"error": PROMPTS_DISK_WRITE} and os.path.basename(tmp) not in r1["error"] + r2["error"],
           f"prompts: a disk error is a 500 with a fixed sentence, no path ({c1} {r1} {c2} {r2})")
        ok(req(s1, P + "save", {"name": "first PROMPT", "text": "t"})[0] == 409 and req(s1, P + "rename", {"name": "Big", "new_name": "FIRST prompt"})[0] == 409
           and req(s1, P + "delete", {"name": "Nope"})[0] == 404 and req(s1, P + "duplicate", {"name": "Big", "new_name": "C", "version": 5})[0] == 404,
           "prompts: a case-colliding name -> 409; a missing prompt or version -> 404")
        # rename, duplicate, delete
        c, r = req(s1, P + "rename", {"name": "Big", "new_name": "Huge"})
        ok(c == 200 and r == {"name": "Huge", "from": "Big"} and req(s1, "/api/prompts/Big")[0] == 404 and req(s1, "/api/prompts/Huge")[0] == 200, f"prompts: rename ({c} {r})")
        c, r = req(s1, P + "duplicate", {"name": "First prompt", "new_name": "Second", "version": 1})
        ok(c == 200 and r["versions"] == 1 and req(s1, "/api/prompts/Second?version=1")[1]["version"]["text"] == "You are X.\r\nLine é", f"prompts: duplicate one version ({c} {r})")
        c, r = req(s1, P + "delete", {"name": "First prompt", "version": 1})
        ok(c == 200 and r["versions_left"] == 1 and os.path.isfile(os.path.join(pdir, ".trash", r["trash"])), f"prompts: delete one version goes to the trash ({c} {r})")
        c, r = req(s1, P + "delete", {"name": "Huge"})
        ok(c == 200 and r["versions_left"] == 0 and os.path.isfile(os.path.join(pdir, ".trash", r["trash"])) and req(s1, "/api/prompts/Huge")[0] == 404,
           f"prompts: delete a whole prompt goes to the trash ({c} {r})")
        ok(sorted(p["name"] for p in req(s1, "/api/prompts")[1]["prompts"]) == ["First prompt", "Second"], "prompts: the list follows the changes")
        # remote devices: reading is gated like /api/live (allowed to a private-network device, locked or not); control needs a session
        s3._test_client = "192.168.0.50"
        c, r = req(s3, "/api/prompts/Second")
        ok(c == 200 and r["versions"][0]["text"] == "You are X.\r\nLine é" and req(s3, "/api/prompts")[0] == 200
           and req(s3, "/api/live")[0] == 200, f"prompts: a locked LAN device reads prompts as it reads /api/live ({c})")
        s3._test_client = "8.8.8.8"
        ok(req(s3, "/api/prompts")[0] == 403 and req(s3, "/api/prompts/Second")[0] == 403, "prompts: a public address is refused, as for every route")
        s3._test_client = "192.168.0.50"
        okl, _msg, sid = au.login("192.168.0.50", "prompts test password")
        c, r = req(s3, P + "save", {"name": "Second", "text": "from a phone"}, cookie=f"{COOKIE}={sid}")
        ok(okl and c == 200 and r["version"] == 2, f"prompts: a logged-in LAN device may save ({c} {r})")
        s3._test_client = None
        ok(req(s2, "/api/prompts")[0] == 200 and req(s2, "/api/prompts/Second")[0] == 200, "prompts: reading needs no --control (as /api/live)")
        # a read never leaves the store
        open(os.path.join(pdir, "notes.txt"), "w").write("foreign")
        open(os.path.join(pdir, prompts_store.file_name("Broken")), "w").write("{bad")
        for p in ("/api/prompts/..%2Fsecret.json", "/api/prompts/..", "/api/prompts/%2e%2e", "/api/prompts/..%5Csecret.json", "/api/prompts/secret.json%00",
                  "/api/prompts/C:%5Cx", "/api/prompts/CON", "/api/prompts/nul.txt", "/api/prompts/notes.txt", "/api/prompts/.trash", "/api/prompts/.lock",
                  "/api/prompts/" + prompts_store.file_name("Second"), "/api/prompts/Second/..", "/api/prompts/Broken", "/api/prompts/%E9",
                  "/api/prompts/x/../../secret.json", "/api/prompts/", "/api/prompts/Second%20"):
            c, r = req(s1, p)
            ok(c in (400, 404, 409) and "outside the store" not in json.dumps(r) and "foreign" not in json.dumps(r), f"prompts: GET {p} -> {c}, nothing from outside the store")
        c, r = req(s1, "/api/prompts")
        ok(c == 200 and r["skipped"] == [{"file": prompts_store.file_name("Broken"), "name": "broken"}] and sorted(p["name"] for p in r["prompts"]) == ["First prompt", "Second"],
           f"prompts: the list skips an unreadable file and ignores foreign ones ({r.get('skipped')})")
        ok(req(s1, P + "save", {"name": "Broken", "text": "t"})[0] == 409 and open(os.path.join(pdir, prompts_store.file_name("Broken"))).read() == "{bad",
           "prompts: a save never overwrites an unreadable file")
        ok(sorted(os.listdir(res)) == [] and not ctl.children, "prompts: nothing written under the results folder, nothing spawned")
    finally:
        for s in (s1, s2, s3):
            s.shutdown(); s.server_close()
        for c in (ctl, ro):
            c.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_config_editor(ok):
    """The model-config editor: GET /api/config-editor and POST /api/control/config/*.  Loopback only (a LAN client is
    refused with or without a session), the etag, the entry rules, backups and pruning, the queue and running-call guards,
    and that each write changes exactly what it should.  Temp config, queue and auth file; the running child is a fake."""
    import tempfile, http.client, shutil, types, hashlib
    tmp = tempfile.mkdtemp(prefix="dash-cfged-")
    MARK, KEYVAR = "cfged-KEY-VALUE-5e1f9c", "LLMB_CFGED_TEST_KEY"
    old_key = os.environ.get(KEYVAR)
    os.environ[KEYVAR] = MARK
    gguf = os.path.join(tmp, "m.gguf")
    with open(gguf, "wb") as f:
        f.write(b"GGUF")
    cfgp, bdir = os.path.join(tmp, "models.json"), os.path.join(tmp, "models.backups")
    first = {"llama_server": "bin/llama-server", "base_args": ["--jinja", "-fa", "on"], "load_timeout_s": 300, "prefill_fractions": [0.5, 0.9],
             "scan": {"target": "x", "n": 2},
             "models": {"loc": {"path": gguf, "ctx": [4096, 8192], "args": ["-ngl", "99"], "sampling": {"temperature": 0.6}},
                        "gone": {"ctx": [4096], "path": os.path.join(tmp, "missing.gguf"), "args": []},
                        "hosted": {"ctx": [8192], "endpoint": "https://api.example.com/v1", "api_model": "m-h", "api_key_env": KEYVAR},
                        "both": {"ctx": [4096], "path": gguf, "endpoint": "https://x.example/v1", "api_model": "m"}}}
    with open(cfgp, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(first, indent=2) + "\n")
    qpath = os.path.join(tmp, "q", "run-queue.json")
    os.makedirs(os.path.dirname(qpath))
    res, apath, secret = os.path.join(tmp, "res"), os.path.join(tmp, "auth.json"), "correct horse battery"
    save_auth(secret, apath)
    au = Auth(apath, log=lambda s: None)
    ctl, ro = Control(res, True, cfgp, queue_path=qpath), Control(res, False, cfgp)
    for c in (ctl, ro):
        c.port_busy = lambda port=BENCH_PORT: False
        c.build_cmd = c.build_tune_cmd = lambda args: (_ for _ in ()).throw(RuntimeError("the config-editor self-test must never spawn"))
    ctl._real_pre = lambda it: []
    ctl.queue.pause()
    servers = [make_server(res, 0, ctl=ctl), make_server(res, 0, ctl=ro), make_server(res, 0, ctl=ctl, lan=True, _bind="127.0.0.1", auth=au)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    R, W, seen = "/api/config-editor", ["/api/control/config/" + op for op in CFG_OPS], []

    def req(i, path, body=None, token=None, cookie=None):
        port = servers[i].server_address[1]
        h = {"Host": f"192.168.0.111:{port}" if i == 2 else f"127.0.0.1:{port}"}
        if body is not None:
            h["Content-Type"] = "application/json"
        for k, v in (("X-Bench-Token", token), ("Cookie", cookie)):
            if v:
                h[k] = v
        for attempt in range(4):
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                c.request("POST" if body is not None else "GET", path, body=None if body is None else json.dumps(body).encode(), headers=h)
                r = c.getresponse()
                raw = r.read()
                c.close()
                seen.append(raw)
                try:
                    return r.status, json.loads(raw or b"null") or {}
                except ValueError:
                    return r.status, {}
            except (ConnectionError, TimeoutError, http.client.HTTPException):
                if attempt == 3:
                    raise
                time.sleep(0.3)

    def disk():
        with open(cfgp, "rb") as f:
            raw = f.read()
        return raw, json.loads(raw)

    def etag():
        return hashlib.sha256(disk()[0]).hexdigest()

    def bks():
        try:
            return sorted(os.listdir(bdir))
        except OSError:
            return []

    def post(op, **kw):
        return req(0, "/api/control/config/" + op, dict({"etag": etag()}, **kw), ctl.token)

    def same(a, b):                       # key order included
        return json.dumps(a) == json.dumps(b)

    def changed(before, **models):        # only "models" may change
        return same(disk()[1], {**before, "models": models})

    def mod(before, fn):
        ms = dict(before["models"])
        out = fn(ms)
        return out if out is not None else ms

    try:
        c, v = req(0, R)
        mm = {m.get("name"): m for m in v.get("models") or []}
        ok(c == 200 and v.get("file") == "models.json" and v.get("etag") == etag() and v.get("writable") is True and v.get("backups") == []
           and same(v.get("base"), {k: first[k] for k in ("llama_server", "base_args", "load_timeout_s", "prefill_fractions")})
           and list(mm) == ["loc", "gone", "hosted", "both"] and all(same(mm[n].get("entry"), first["models"][n]) for n in mm),
           f"config editor: read route shape, entries exactly as stored ({c} {sorted(v)})")
        ok(mm.get("loc", {}).get("file_exists") is True and mm["loc"].get("file_gb") == 0.0 and mm["loc"].get("problems") == [] and mm["loc"].get("remote") is False
           and mm["loc"].get("key_env_set") is None and mm["loc"].get("used_by") == {"running": False, "waiting": 0, "items": []},
           f"config editor: a local entry with its file ({mm.get('loc')})")
        ok(mm.get("gone", {}).get("file_exists") is False and mm["gone"].get("file_gb") is None and mm["gone"].get("problems") == ["model file not found"],
           f"config editor: a missing model file is a problem, not a failure ({mm.get('gone')})")
        ok(mm.get("hosted", {}).get("remote") is True and mm["hosted"].get("key_env_set") is True and mm["hosted"].get("file_exists") is None
           and mm["hosted"].get("problems") == [], f"config editor: a hosted entry says only that its key variable is set ({mm.get('hosted')})")
        ok(any("not both" in p for p in mm.get("both", {}).get("problems") or []), f"config editor: a bad stored entry is listed with its problem ({mm.get('both')})")
        ok(req(0, "/api/control/info")[1].get("config_editor") is True and req(1, "/api/control/info")[1].get("config_editor") is False,
           "config editor: info offers editing on this machine with control, not without control")
        # ---- a LAN client: refused with or without a session, read and write
        servers[2]._test_client = "192.168.0.50"
        good, _, sid = au.login("192.168.0.50", secret)
        ck = f"{COOKIE}={sid}"
        inf = req(2, "/api/control/info", cookie=ck)[1]
        ok(good and inf.get("control") is True and inf.get("config_editor") is False and req(2, "/api/control/info")[1].get("config_editor") is False,
           "config editor: an unlocked LAN client has control but info does not offer editing")
        raw0, nb0 = disk()[0], len(bks())
        lan = [req(2, R), req(2, R, cookie=ck)] + [req(2, p, {"etag": etag(), "name": "x"}, ctl.token, cookie) for p in W for cookie in (None, ck)]
        ok(all(c == 403 and r.get("error") == CFG_LOCAL for c, r in lan) and disk()[0] == raw0 and len(bks()) == nb0,
           f"config editor: a LAN client gets 403 '{CFG_LOCAL}' on the read route and every write route, session or not ({[c for c, _ in lan]})")
        # ---- the usual control gating
        g = ([req(0, p, {"etag": etag()})[0] for p in W] + [req(0, p, {"etag": etag()}, "wrong")[0] for p in W]
             + [req(1, p, {"etag": etag()}, ro.token)[0] for p in W])
        ok(g == [403] * len(g), f"config editor: without a token, with a wrong token, or without --control -> 403 ({g})")
        ok(all(req(0, p)[0] in (404, 405) for p in W) and req(1, R)[0] == 404, "config editor: GET on a write route is refused; the read route is 404 without --control")
        ok(disk()[0] == raw0 and bks() == [], "config editor: refused requests wrote nothing")
        # ---- create, edit, rename, duplicate, delete
        b0, r0 = disk()[1], disk()[0]
        c, r = post("save-entry", name="new.m-1+x", entry={"path": gguf, "ctx": [2048], "args": ["--temp", "0"], "system_prefix": "Be brief.", "sampling": {}})
        nent = {"path": gguf, "ctx": [2048], "args": ["--temp", "0"], "system_prefix": "Be brief."}
        ok(c == 200 and changed(b0, **b0["models"], **{"new.m-1+x": nent}) and r.get("etag") == etag() and [m["name"] for m in r.get("models") or []][-1:] == ["new.m-1+x"],
           f"config editor: create appends the entry (empty sampling dropped) and changes nothing else ({c} {r.get('error')})")
        bk = bks()
        ok(len(bk) == 1 and open(os.path.join(bdir, bk[0]), "rb").read() == r0 and re.fullmatch(r"models\.json\.[0-9]{8}-[0-9]{6}-[0-9a-f]{4}\.auto\.json", bk[0])
           and [x["name"] for x in r.get("backups") or []] == bk, f"config editor: the write first backed up the file it replaced ({bk})")
        b1 = disk()[1]
        e2 = {"ctx": [4096], "path": gguf, "args": ["-ngl", "0"]}
        c, r = post("save-entry", name="loc", entry=e2)
        ok(c == 200 and changed(b1, **mod(b1, lambda ms: ms.update(loc=e2))) and list(disk()[1]["models"])[0] == "loc" and len(bks()) == 2,
           f"config editor: edit replaces the entry in place ({c} {r.get('error')})")
        b2 = disk()[1]
        c, r = post("save-entry", name="loc2", rename_from="new.m-1+x", entry=nent)
        ok(c == 200 and same(disk()[1], {**b2, "models": {("loc2" if k == "new.m-1+x" else k): v for k, v in b2["models"].items()}}),
           f"config editor: rename keeps the position ({c} {r.get('error')} {list(disk()[1]['models'])})")
        b3 = disk()[1]
        c, r = post("duplicate", name="loc", new_name="loc-copy")
        ok(c == 200 and list(disk()[1]["models"]) == ["loc", "loc-copy", "gone", "hosted", "both", "loc2"]
           and changed(b3, **{k: v for n, e in b3["models"].items() for k, v in ([(n, e), ("loc-copy", e)] if n == "loc" else [(n, e)])}),
           f"config editor: duplicate places the copy right after the original ({c} {r.get('error')})")
        b4 = disk()[1]
        c, r = post("delete-entry", name="loc-copy")
        ok(c == 200 and changed(b4, **{k: v for k, v in b4["models"].items() if k != "loc-copy"}) and len(bks()) == 5,
           f"config editor: delete removes only that entry ({c} {r.get('error')})")
        c, r = post("delete-entry", name="nope")
        ok(c == 404 and r.get("error") == "no model named 'nope'" and len(bks()) == 5, f"config editor: delete of an unknown name -> 404 ({c} {r})")
        # ---- restore
        pre, oldest = disk()[0], bks()[0]
        c, r = post("restore-backup", backup=oldest)
        ok(c == 200 and same(disk()[1], first) and len(bks()) == 6 and open(os.path.join(bdir, bks()[-1]), "rb").read() == pre,
           f"config editor: restore brings the backup back and first backs up the current file ({c} {r.get('error')})")
        # ---- etag and the entry rules: refused, nothing written
        raw1, nb = disk()[0], len(bks())
        V = {"ctx": [4096], "path": gguf}
        c, r = req(0, W[0], {"etag": "0" * 64, "name": "v1", "entry": V}, ctl.token)
        ok(c == 409 and r.get("error") == "the configuration file changed since you loaded it" and r.get("etag") == etag() and disk()[0] == raw1 and len(bks()) == nb,
           f"config editor: a stale etag -> 409 with the current etag, nothing written ({c} {r})")
        for what, op, kw, frag in (
                ("unknown entry key", "save-entry", dict(name="v1", entry={**V, "foo": 1}), "unknown entry key: foo"),
                ("both path and endpoint", "save-entry", dict(name="v1", entry={**V, "endpoint": "https://a.example/v1", "api_model": "m"}), "not both"),
                ("ctx below 512", "save-entry", dict(name="v1", entry={**V, "ctx": [100]}), "ctx must be"),
                ("ctx repeated", "save-entry", dict(name="v1", entry={**V, "ctx": [4096, 4096]}), "ctx must be"),
                ("arg with a newline", "save-entry", dict(name="v1", entry={**V, "args": ["-ngl\n99"]}), "args must be"),
                ("sampling out of range", "save-entry", dict(name="v1", entry={**V, "sampling": {"temperature": 99}}), "temperature"),
                *((f"final_reask {fr!r}", "save-entry", dict(name="v1", entry={**V, "final_reask": fr}), "final_reask must be an integer from 0 to 2")
                  for fr in (3, -1, True, "1", 1.5)),
                *((f"reasoning_budget_pin {pv!r}", "save-entry", dict(name="v1", entry={**V, "reasoning_budget_pin": pv}), 'reasoning_budget_pin" must be true or false')   # the harness's config check answers first
                  for pv in (1, 0, "true", 1.5, [True])),
                *((f"parallel_tool_calls {pv!r}", "save-entry", dict(name="v1", entry={**V, "parallel_tool_calls": pv}), "parallel_tool_calls must be true or false")
                  for pv in (1, 0, "true", [True])),
                *((f"effort {pv!r}", "save-entry", dict(name="v1", entry={**V, "effort": pv}), "effort must be") for pv in (1, "Low", "")),
                ("bad api_key_env", "save-entry", dict(name="v1", entry={"ctx": [4096], "endpoint": "https://a.example/v1", "api_model": "m", "api_key_env": "1BAD"}), "api_key_env must be"),
                ("bad name", "save-entry", dict(name="-bad", entry=V), "a model name is"),
                ("name with a slash", "save-entry", dict(name="a/b", entry=V), "a model name is"),
                ("rename onto an existing name", "save-entry", dict(name="gone", rename_from="loc", entry=V), "already exists"),
                ("duplicate onto an existing name", "duplicate", dict(name="loc", new_name="gone"), "already exists"),
                ("unknown body field", "save-entry", dict(name="v1", entry=V, extra=1), "unknown field: extra"),
                ("force not a bool", "delete-entry", dict(name="gone", force="yes"), "force must be")):
            c, r = post(op, **kw)
            ok(c == 400 and frag in (r.get("error") or "") and disk()[0] == raw1 and len(bks()) == nb, f"config editor: {what} -> 400 ({c} {r.get('error')})")
        for bad in ("..", "../models.json", os.path.join(bdir, bks()[-1]), "x.json", "models.json.20260101-000000-zzzz.json", bks()[-1] + "/..", "models.json"):
            c, r = post("restore-backup", backup=bad)
            ok(c == 400 and "backup must be" in (r.get("error") or "") and disk()[0] == raw1 and len(bks()) == nb, f"config editor: restore of {bad[-40:]!r} -> 400 ({c} {r.get('error')})")
        c, r = post("restore-backup", backup="models.json.20200101-000000-0000.auto.json")
        ok(c == 404 and r.get("error") == "no such backup" and disk()[0] == raw1, f"config editor: restore of an unknown backup -> 404 ({c} {r})")
        # ---- endpoint credentials, mmproj, line breaks and network paths in path / mmproj
        PW, ar = "cfged-PW-77a3c1", "٢٠٠٠٠١٠١-" + "٠" * 6
        H = {"ctx": [4096], "api_model": "m", "api_key_env": KEYVAR}
        for what, kw, want in (
                ("endpoint with a password", dict(name="v1", entry={**H, "endpoint": f"https://user:{PW}@api.example.com/v1"}), CFG_CRED),
                ("endpoint with a user name", dict(name="v1", entry={**H, "endpoint": f"https://{PW}@api.example.com/v1"}), CFG_CRED),
                ("non-http endpoint with a password", dict(name="v1", entry={**H, "endpoint": f"ftp://u:{PW}@api.example.com/v1"}), CFG_CRED),
                ("endpoint still masked", dict(name="v1", entry={**H, "endpoint": "https://***@api.example.com/v1"}), CFG_CRED),
                ("UNC path", dict(name="v1", entry={**V, "path": "\\\\nohost.invalid\\share\\m.gguf"}), CFG_NET),
                ("// path", dict(name="v1", entry={**V, "path": "//nohost.invalid/share/m.gguf"}), CFG_NET),
                ("UNC mmproj", dict(name="v1", entry={**V, "mmproj": "\\\\nohost.invalid\\share\\p.gguf"}), CFG_NET),
                ("path with a newline", dict(name="v1", entry={**V, "path": gguf + "\n"}), "path must be a string of 1 to 500 characters without NUL or line breaks"),
                ("mmproj with a line break", dict(name="v1", entry={**V, "mmproj": "p\r.gguf"}), "mmproj must be a string of 1 to 500 characters without NUL or line breaks")):
            c, r = post("save-entry", **kw)
            ok(c == 400 and r.get("error") == want and disk()[0] == raw1 and len(bks()) == nb, f"config editor: {what} -> 400 ({c} {r.get('error')})")
        mmp = os.path.join(tmp, "p.gguf")
        with open(mmp, "wb") as f:
            f.write(b"GGUF")
        c, r = post("save-entry", name="mm", entry={**V, "mmproj": mmp})
        c2, r2 = post("save-entry", name="mm2", entry={**V, "mmproj": os.path.join(tmp, "nomm.gguf")})
        mm = {m["name"]: m for m in r2.get("models") or []}
        ok(c == 200 and c2 == 200 and disk()[1]["models"].get("mm") == {**V, "mmproj": mmp} and mm.get("mm", {}).get("problems") == []
           and mm.get("mm2", {}).get("problems") == ["mmproj file not found"], f"config editor: mmproj is saved; a missing mmproj file is a problem, not a refusal ({c} {c2} {mm.get('mm2')})")
        pins = [post("save-entry", name=f"pin{pv}", entry={**V, "reasoning_budget_pin": pv}) for pv in (True, False)]
        ok([c for c, _ in pins] == [200] * 2 and disk()[1]["models"].get("pinTrue") == {**V, "reasoning_budget_pin": True}
           and disk()[1]["models"].get("pinFalse") == {**V, "reasoning_budget_pin": False}, f"config editor: reasoning_budget_pin true and false are saved as given ({[(c, r.get('error')) for c, r in pins]})")
        ptcs = [post("save-entry", name=f"ptc{pv}", entry={**V, "parallel_tool_calls": pv}) for pv in (True, False)]
        ok([c for c, _ in ptcs] == [200] * 2 and disk()[1]["models"].get("ptcTrue") == {**V, "parallel_tool_calls": True}
           and disk()[1]["models"].get("ptcFalse") == {**V, "parallel_tool_calls": False}, f"config editor: parallel_tool_calls true and false are saved as given (#93) ({[(c, r.get('error')) for c, r in ptcs]})")
        c, r = post("save-entry", name="eff", entry={**V, "effort": "low"})
        ok(c == 200 and disk()[1]["models"].get("eff") == {**V, "effort": "low"}, f"config editor: effort is saved as given (#197) ({c} {r.get('error')})")
        frs = [post("save-entry", name=f"fr{fr}", entry={**V, "final_reask": fr}) for fr in (0, 1, 2)]
        mm = {m["name"]: m for m in frs[-1][1].get("models") or []}
        ok([c for c, _ in frs] == [200] * 3 and all(disk()[1]["models"].get(f"fr{fr}") == {**V, "final_reask": fr} and mm.get(f"fr{fr}", {}).get("problems") == []
                                                   for fr in (0, 1, 2)), f"config editor: final_reask 0, 1 and 2 are saved as given ({[(c, r.get('error')) for c, r in frs]})")
        rawc = disk()[0]
        sc = json.loads(rawc)
        sc["models"]["cred"] = {"ctx": [4096], "endpoint": f"https://user:{PW}@api.example.com/v1", "api_model": "m"}
        sc["models"]["unc"] = {"ctx": [4096], "path": "\\\\nohost.invalid\\share\\m.gguf", "mmproj": "//nohost.invalid/share/p.gguf"}
        with open(cfgp, "w", encoding="utf-8") as f:
            json.dump(sc, f)
        touched, real_isfile, real_getsize = [], os.path.isfile, os.path.getsize
        os.path.isfile = lambda p: (touched.append(p), real_isfile(p))[1]
        os.path.getsize = lambda p: (touched.append(p), real_getsize(p))[1]
        try:
            c, v = req(0, R)
        finally:
            os.path.isfile, os.path.getsize = real_isfile, real_getsize
        mm = {m["name"]: m for m in v.get("models") or []}
        ok(c == 200 and mm.get("cred", {}).get("entry", {}).get("endpoint") == "https://***@api.example.com/v1"
           and "endpoint contains credentials: remove them" in (mm["cred"].get("problems") or []), f"config editor: a stored endpoint's user name and password are masked ({mm.get('cred')})")
        ok(mm.get("unc", {}).get("file_exists") is None and "network path: not checked" in (mm["unc"].get("problems") or [])
           and touched and not any(_cfg_unc(str(p)) for p in touched), f"config editor: a stored network path is never opened ({mm.get('unc')})")
        with open(cfgp, "wb") as f:
            f.write(rawc)
        # ---- the queue and the running call
        c, r = post("save-entry", name="qm", entry=V)
        ctl.queue.add({"args": ["--models", "qm"]})
        iid = ctl.queue.state()["items"][-1]["id"]
        u = {m["name"]: m["used_by"] for m in req(0, R)[1].get("models") or []}
        ok(c == 200 and u.get("qm") == {"running": False, "waiting": 1, "items": [iid]} and u.get("loc") == {"running": False, "waiting": 0, "items": []},
           f"config editor: used_by names the waiting queue item ({u.get('qm')})")
        raw2, nb = disk()[0], len(bks())
        c1, r1 = post("save-entry", name="qm2", rename_from="qm", entry=V)
        c2, r2 = post("delete-entry", name="qm")
        ok(c1 == 409 and r1.get("items") == [iid] and c2 == 409 and r2.get("items") == [iid] and str(iid) in r2.get("error", "") and "force" in r2.get("error", "")
           and disk()[0] == raw2 and len(bks()) == nb, f"config editor: rename / delete of an entry a waiting item names -> 409 ({c1} {r1} {c2})")
        c3, r3 = post("save-entry", name="qm2", rename_from="qm", entry=V, force=True)
        c, r = post("delete-entry", name="qm", force=True)
        ok(c3 == 400 and c == 200 and "qm" not in disk()[1]["models"], f"config editor: rename has no force; delete with force is accepted ({c3} {c} {r.get('error')})")
        ctl.children["x"] = Child(types.SimpleNamespace(poll=lambda: None, args=[sys.executable, "bench_fit.py", "--models", "loc,gone", "--ctx", "4096"]), "x", "bench")
        b5 = disk()[1]
        e3 = {"ctx": [8192], "path": gguf}
        c, r = post("save-entry", name="loc", entry=e3)
        u = {m["name"]: m["used_by"]["running"] for m in r.get("models") or []}
        ok(c == 200 and changed(b5, **mod(b5, lambda ms: ms.update(loc=e3))) and u.get("loc") is True and u.get("gone") is True and u.get("hosted") is False,
           f"config editor: a save while a call runs succeeds and used_by marks its models ({c} {r.get('error')} {u})")
        c, r = post("delete-entry", name="gone")
        ok(c == 409 and "the running call" in r.get("error", "") and r.get("running") is True, f"config editor: delete of a model the running call names -> 409 ({c} {r})")
        ctl.children["x"] = Child(types.SimpleNamespace(poll=lambda: None, args=[sys.executable, "tune.py", "--model", "hosted"]), "x", "tune")
        u = {m["name"]: m["used_by"]["running"] for m in req(0, R)[1].get("models") or []}
        ok(u and all(u.values()), f"config editor: a running call without --models counts as naming every model ({u})")
        ctl.children.clear()
        # ---- pruning: the newest 50 are kept; files this code did not write are never listed, restored or deleted
        foreign = ["models.json.20000101-000000-0000.json", f"models.json.{ar}-0000.json", f"models.json.{ar}-0000.auto.json"]
        for fn in foreign:
            with open(os.path.join(bdir, fn), "wb") as f:
                f.write(b'{"models": {}}')

        def own():
            return [b for b in bks() if b not in foreign]
        n = len(own())
        oldest = own()[0]
        for i in range(50 - n):
            post("save-entry", name="loc", entry={"ctx": [4096 + 512 * (i % 2)], "path": gguf})
        full = own()
        c, r = post("save-entry", name="loc", entry={"ctx": [16384], "path": gguf})
        ok(len(full) == 50 and oldest in full and c == 200 and len(own()) == 50 and oldest not in own() and full[1] in own(),
           f"config editor: the 51st backup prunes the oldest ({len(full)} {len(own())})")
        ok(len(r.get("backups") or []) == CFG_BACKUPS_LIST and r["backups"][0]["name"] == own()[-1] and isinstance(r["backups"][0]["t"], float)
           and abs(r["backups"][0]["t"] - time.time()) < 600, "config editor: the response lists the newest 30 backups, newest first, stamped in UTC")
        lst = [x["name"] for x in r.get("backups") or []]
        rs = [post("restore-backup", backup=fn) for fn in foreign]
        ok(all(os.path.isfile(os.path.join(bdir, fn)) for fn in foreign) and not set(foreign) & set(lst)
           and all(c == 400 and "backup must be" in (x.get("error") or "") for c, x in rs),
           f"config editor: a user's file in the old name form and names with non-ASCII digits are never listed, restored or deleted ({[c for c, _ in rs]})")
        # ---- a config that cannot be read safely: clean errors on every route, nothing written
        rawk, nb = disk()[0], len(bks())
        for what, blob in (("100000 nested [", b"[" * 100000), ("larger than 5 MB", b'{"models": {}}' + b" " * 6_000_000)):
            with open(cfgp, "wb") as f:
                f.write(blob)
            et = hashlib.sha256(blob).hexdigest()
            g = req(0, R)
            ps = [req(0, W[0], {"etag": et, "name": "v1", "entry": V}, ctl.token), req(0, W[1], {"etag": et, "name": "loc", "new_name": "zz"}, ctl.token),
                  req(0, W[2], {"etag": et, "name": "loc"}, ctl.token), req(0, W[3], {"etag": et, "backup": own()[-1]}, ctl.token)]
            ok(g[0] == 500 and "models config not readable" in (g[1].get("error") or "") and len(bks()) == nb
               and all(c == 400 and "models config not readable" in (x.get("error") or "") for c, x in ps),
               f"config editor: a config file {what}: GET -> 500, every write -> 400, nothing written ({g[0]} {[c for c, _ in ps]})")
        with open(cfgp, "wb") as f:
            f.write(rawk)
        ok(seen and not any(MARK.encode() in raw or PW.encode() in raw for raw in seen), f"config editor: no API key value or endpoint password in any of {len(seen)} responses")
    finally:
        ctl.children.clear()
        for s in servers:
            s.shutdown(); s.server_close()
        for c in (ctl, ro):
            c.shutdown()
        if old_key is None:
            os.environ.pop(KEYVAR, None)
        else:
            os.environ[KEYVAR] = old_key
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_settings(ok):
    """Global settings: GET /api/settings and POST /api/control/settings/save.  Defaults without a file, exact writes, the
    etag, strict types, unknown stored keys kept, broken files repaired by a save, the gating (a LAN client may read with a
    session but never save), and a failed replace leaving the old file.  Temp settings file and auth file; never the real one."""
    import tempfile, http.client, shutil, hashlib
    tmp = tempfile.mkdtemp(prefix="dash-settings-")
    sp, res, apath, secret = os.path.join(tmp, "settings.json"), os.path.join(tmp, "res"), os.path.join(tmp, "auth.json"), "correct horse battery"
    save_auth(secret, apath)
    au = Auth(apath, log=lambda s: None)
    ctl, ro = Control(res, True), Control(res, False)
    for c in (ctl, ro):
        c.settings_path = sp
    servers = [make_server(res, 0, ctl=ctl), make_server(res, 0, ctl=ro), make_server(res, 0, ctl=ctl, lan=True, _bind="127.0.0.1", auth=au)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    R, W = "/api/settings", SETTINGS_SAVE
    DEF = {row["key"]: row["default"] for row in SETTINGS_SCHEMA}

    def req(i, path, body=None, token=None, cookie=None):
        port = servers[i].server_address[1]
        h = {"Host": f"192.168.0.111:{port}" if i == 2 else f"127.0.0.1:{port}"}
        if body is not None:
            h["Content-Type"] = "application/json"
        for k, v in (("X-Bench-Token", token), ("Cookie", cookie)):
            if v:
                h[k] = v
        for attempt in range(4):
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                c.request("POST" if body is not None else "GET", path, body=None if body is None else json.dumps(body).encode(), headers=h)
                r = c.getresponse()
                raw = r.read()
                c.close()
                try:
                    return r.status, json.loads(raw or b"null") or {}
                except ValueError:
                    return r.status, {}
            except (ConnectionError, TimeoutError, http.client.HTTPException):
                if attempt == 3:
                    raise
                time.sleep(0.3)

    def disk():
        try:
            with open(sp, "rb") as f:
                return f.read()
        except FileNotFoundError:
            return None

    def put(raw):
        with open(sp, "wb") as f:
            f.write(raw)

    def etag():
        raw = disk()
        return "" if raw is None else hashlib.sha256(raw).hexdigest()

    def save(values, tag=None, **kw):
        return req(0, W, {"etag": etag() if tag is None else tag, "values": values, **kw}, ctl.token)

    def expect(obj):
        return (json.dumps(obj, indent=2) + "\n").encode("utf-8")

    def leftovers():
        return sorted(n for n in os.listdir(tmp) if n.startswith("settings.json.tmp"))

    try:
        ok(Control.settings_path == os.path.join(HERE, "settings.json") and ctl.settings_path == sp, "settings: the fixed path is HERE/settings.json; the test uses a temp file")
        ok(all(_non_metric(k) for k in ("continue", "continuations", "hard_continuations", "scan_continuations")) and not _non_metric("hard_score"),
           "settings: continue, continuations and <module>_continuations are never score metrics")
        ok(all(_non_metric(k) for k in ("empty_retries", "hard_empty_retries", "scan_empty_retries", "juiceshop_empty_retries")),
           "settings: empty_retries and <module>_empty_retries are never score metrics")
        ok(_non_metric("parallel_tool_calls") and _non_metric("tmpl_parallel_tools"),
           "settings: the entry's parallel_tool_calls and the template's tmpl_parallel_tools (#93) are never score metrics")
        ok(_non_metric("effort") and _non_metric("server_effort_levels"), "settings: effort and server_effort_levels (#197) are never score metrics")
        ok(_non_metric("hard_reasoning_trimmed") and _non_metric("scan_ctx_full_retries"), "settings: <module>_reasoning_trimmed and <module>_ctx_full_retries are never score metrics (#186)")
        ok(all(os.path.isfile(os.path.join(HERE, n)) for n in DEFS_FILES) and {"engine/core.py", "engine/fingerprints.py"} <= set(DEFS_FILES),
           f"defs: every DEFS_FILES entry exists on disk, engine/core.py and engine/fingerprints.py among them ({[n for n in DEFS_FILES if not os.path.isfile(os.path.join(HERE, n))]})")
        # ---- no file: defaults
        c, v = req(0, R)
        ok(c == 200 and v.get("exists") is False and v.get("etag") == "" and v.get("values") == DEF and v.get("stored") == {} and v.get("unknown") == []
           and v.get("problems") == [] and v.get("writable") is True and v.get("path") == "settings.json" and v.get("schema") == [dict(r) for r in SETTINGS_SCHEMA],
           f"settings: GET without a file gives the defaults, exists false, etag '' ({c} {v})")
        ok([r["key"] for r in v.get("schema") or []] == ["continue", "continue_max", "empty_retries", "empty_retry_reseed", "reasoning_budget_global", "reasoning_budget"] and v["schema"][1].get("min") == 0 and v["schema"][1].get("max") == 12
           and v["schema"][0].get("default") is True and v["schema"][1].get("default") == 6, "settings: the schema rows as defined")
        ok(v["schema"][2].get("type") == "int" and v["schema"][2].get("default") == 2 and v["schema"][2].get("min") == 0 and v["schema"][2].get("max") == 5
           and v["values"].get("empty_retries") == 2 and v["schema"][2].get("label") and v["schema"][2].get("help"),
           "settings: the empty_retries row is an int 0..5, default 2, with a label and help")
        ok(v["schema"][3].get("type") == "bool" and v["schema"][3].get("default") is False and v["values"].get("empty_retry_reseed") is False
           and v["schema"][3].get("label") and v["schema"][3].get("help"), "settings: the empty_retry_reseed row is a bool, default off, with a label and help")
        ok(v["values"].get("reasoning_budget_global") is True and v["values"].get("reasoning_budget") == 8192 and v["schema"][5].get("min") == -1 and v["schema"][5].get("max") == 32768,
           "settings: the thinking budget rows default to on and 8192, range -1..32768")
        # ---- the first save creates the file exactly
        c, v = save({"continue": False})
        ok(c == 200 and disk() == expect({"continue": False}) and v.get("etag") == etag() and v.get("exists") is True
           and v.get("values") == {**DEF, "continue": False, "continue_max": 6} and v.get("stored") == {"continue": False} and leftovers() == [],
           f"settings: a save writes exactly the expected JSON and answers like the GET ({c} {v})")
        c, v = save({"continue_max": 6})
        ok(c == 200 and disk() == expect({"continue": False, "continue_max": 6}), "settings: a key not sent keeps its value; a default value is still written")
        # ---- stale etag
        raw0 = disk()
        c, v = save({"continue": True}, tag="")
        c2, v2 = save({"continue": True}, tag="0" * 64)
        ok(c == 409 and c2 == 409 and v.get("etag") == etag() and v2.get("etag") == etag() and disk() == raw0,
           f"settings: a stale etag (or '' when the file exists) is 409 with the new etag and writes nothing ({c} {c2})")
        # ---- bad bodies: 400, nothing written
        bad = [({"continue": 1}, "continue must be true or false"), ({"continue": "true"}, "continue must be"), ({"continue": None}, "continue must be"),
               ({"continue": 0.0}, "continue must be"), ({"continue_max": True}, "continue_max must be"), ({"continue_max": 6.0}, "continue_max must be"),
               ({"continue_max": "6"}, "continue_max must be"), ({"continue_max": 13}, "from 0 to 12"), ({"continue_max": -1}, "from 0 to 12"),
               ({"continue_max": [6]}, "continue_max must be"), ({"nope": 1}, "unknown setting: nope"), ({"path": "x.json"}, "unknown setting: path")]
        got = [save(vals) for vals, _ in bad]
        ok(all(c == 400 and want in (r.get("error") or "") for (c, r), (_, want) in zip(got, bad)) and disk() == raw0,
           f"settings: each bad type, range or unknown key is 400 naming it, nothing written ({[(c, r.get('error')) for c, r in got]})")
        got = [req(0, W, b, ctl.token) for b in ({"etag": etag(), "values": {}, "path": "x"}, {"etag": etag(), "values": []}, {"etag": None, "values": {}},
                                                  {"values": {"continue": True}})]
        ok([c for c, _ in got] == [400] * 4 and "unknown field: path" in (got[0][1].get("error") or "") and disk() == raw0,
           f"settings: an extra body field, values not an object, or a missing etag is 400 ({[(c, r.get('error')) for c, r in got]})")
        # ---- the thinking budget: -1, 0, 8192 and 32768 save; -2, 32769, a bool and a float are refused
        good = [save({"reasoning_budget": n}) for n in (-1, 0, 8192, 32768)]
        ok(all(c == 200 and r.get("values", {}).get("reasoning_budget") == n for (c, r), n in zip(good, (-1, 0, 8192, 32768))),
           f"settings: reasoning_budget -1, 0, 8192 and 32768 are saved ({[(c, r.get('error')) for c, r in good]})")
        raw1 = disk()
        got = [save({"reasoning_budget": n}) for n in (-2, 32769, True, 1.5)] + [save({"reasoning_budget_global": 1})]
        ok(all(c == 400 for c, _ in got) and "from -1 to 32768" in (got[0][1].get("error") or "") and disk() == raw1,
           f"settings: reasoning_budget -2, 32769, a bool or a float, and a non-bool global are 400, nothing written ({[(c, r.get('error')) for c, r in got]})")
        # ---- empty_retries: 0 and 5 save; -1, 6, a bool, a float and a string are refused
        good = [save({"empty_retries": n}) + (json.loads(disk()).get("empty_retries"),) for n in (0, 5)]
        ok(all(c == 200 and r.get("values", {}).get("empty_retries") == n and d == n for (c, r, d), n in zip(good, (0, 5))),
           f"settings: empty_retries 0 and 5 are saved ({[(c, r.get('error'), d) for c, r, d in good]})")
        raw2 = disk()
        got = [save({"empty_retries": n}) for n in (-1, 6, True, 2.0, "2")]
        ok(all(c == 400 and "empty_retries must be" in (r.get("error") or "") for c, r in got) and "from 0 to 5" in (got[0][1].get("error") or "") and disk() == raw2,
           f"settings: empty_retries -1, 6, a bool, a float or a string is 400, nothing written ({[(c, r.get('error')) for c, r in got]})")
        # ---- empty_retry_reseed: true and false save; 1, "true" and null are refused
        good = [save({"empty_retry_reseed": b}) + (json.loads(disk()).get("empty_retry_reseed"),) for b in (True, False)]
        ok(all(c == 200 and r.get("values", {}).get("empty_retry_reseed") is b and d is b for (c, r, d), b in zip(good, (True, False))),
           f"settings: empty_retry_reseed true and false are saved ({[(c, r.get('error'), d) for c, r, d in good]})")
        raw3 = disk()
        got = [save({"empty_retry_reseed": x}) for x in (1, "true", None)]
        ok(all(c == 400 and "empty_retry_reseed must be" in (r.get("error") or "") for c, r in got) and disk() == raw3,
           f"settings: empty_retry_reseed 1, a string or null is 400, nothing written ({[(c, r.get('error')) for c, r in got]})")
        put(raw0)
        # ---- unknown and invalid stored keys
        put(json.dumps({"future": {"a": [1, 2.5, None]}, "continue": "yes", "x": "é", "continue_max": 99}).encode("utf-8"))
        c, v = req(0, R)
        ok(c == 200 and v.get("values") == DEF and v.get("stored") == {"continue": "yes", "continue_max": 99} and v.get("unknown") == ["future", "x"]
           and len(v.get("problems") or []) == 2 and "continue_max" in v["problems"][1] and v.get("etag") == etag(),
           f"settings: invalid stored values are reported and use their defaults; unknown keys are listed ({v.get('problems')} {v.get('unknown')})")
        c, v = save({"continue_max": 0})
        ok(c == 200 and disk() == expect({"future": {"a": [1, 2.5, None]}, "continue": "yes", "x": "é", "continue_max": 0})
           and v.get("values") == {**DEF, "continue": True, "continue_max": 0} and len(v.get("problems") or []) == 1,
           f"settings: unknown stored keys (and a stored value not sent) survive a save ({c} {disk()!r})")
        # ---- a corrupt file, a JSON array, an oversize file: defaults + a problem, repaired by a save with their etag
        for what, raw in (("corrupt", b'{"continue": false,'), ("JSON array", b"[1, 2]"), ("oversize", b'{"continue": false, "pad": "' + b"x" * 70000 + b'"}'),
                          ("not UTF-8", b'{"continue": "\xff"}')):
            put(raw)
            c, v = req(0, R)
            ok(c == 200 and v.get("values") == DEF and v.get("stored") == {} and v.get("unknown") == [] and len(v.get("problems") or []) == 1
               and v.get("exists") is True and v.get("etag") == hashlib.sha256(raw).hexdigest(),
               f"settings: a {what} file gives the defaults and one problem, never a 500 ({c} {v.get('problems')})")
            c1, _ = save({"continue": False}, tag="")
            c2, v2 = save({"continue": False})
            ok(c1 == 409 and c2 == 200 and disk() == expect({"continue": False}) and v2.get("problems") == [],
               f"settings: a {what} file is replaced by a save with its own etag ({c1} {c2})")
        # ---- an unreadable path (a folder): problem on read, 500 on save, nothing changed
        os.remove(sp)
        os.mkdir(sp)
        c, v = req(0, R)
        c2, v2 = save({"continue": True}, tag="")
        ok(c == 200 and v.get("values") == DEF and len(v.get("problems") or []) == 1 and c2 == 500 and os.path.isdir(sp) and leftovers() == [],
           f"settings: an unreadable file gives the defaults and a problem; a save is a 500 that changes nothing ({c} {c2} {v2.get('error')})")
        os.rmdir(sp)
        # ---- the file appearing or disappearing since the page loaded
        put(expect({"continue": False}))
        tag = etag()
        os.remove(sp)
        c, v = save({"continue": True}, tag=tag)
        ok(c == 409 and v.get("etag") == "" and disk() is None, f"settings: a file deleted since loading is 409 with etag '' ({c})")
        put(expect({"continue": False}))
        raw0 = disk()
        c, v = save({"continue": True}, tag="")
        ok(c == 409 and v.get("etag") == etag() and disk() == raw0, f"settings: a file created since loading is 409 ({c})")
        # ---- a failing replace leaves the old file
        real = os.replace

        def failing(src, dst, *a, **kw):
            if os.path.abspath(dst) == os.path.abspath(sp):
                raise OSError("simulated replace failure")
            return real(src, dst, *a, **kw)
        os.replace = failing
        try:
            c, v = save({"continue": True})
        finally:
            os.replace = real
        ok(c == 500 and "simulated replace failure" in (v.get("error") or "") and disk() == raw0 and leftovers() == [],
           f"settings: a failing replace is a 500 and leaves the old file, no temp file ({c} {v.get('error')})")
        # ---- racing saves with one etag: exactly one wins (the lock covers read, check and write)
        tag, outs = etag(), []
        ths = [threading.Thread(target=lambda k=k: outs.append(save({"continue_max": k}, tag=tag)[0])) for k in range(1, 7)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        ok(sorted(outs) == [200] + [409] * 5, f"settings: six saves racing on one etag: one 200, five 409 ({sorted(outs)})")
        # ---- a result over 64 KB is a 400 and writes nothing
        big = json.dumps({"pad": "x" * 65510}, separators=(",", ":")).encode()
        put(big)
        c, v = save({"continue": False})
        ok(len(big) <= SETTINGS_MAX_BYTES and c == 400 and "64 KB" in (v.get("error") or "") and disk() == big and leftovers() == [],
           f"settings: a save whose result is over 64 KB is a 400 and writes nothing ({c} {v.get('error')})")
        put(raw0)
        # ---- gating: token, --control, LAN
        g = [req(0, W, {"etag": etag(), "values": {"continue": True}})[0], req(0, W, {"etag": etag(), "values": {"continue": True}}, "wrong")[0],
             req(1, W, {"etag": etag(), "values": {"continue": True}}, ro.token)[0]]
        ok(g == [403, 403, 403] and req(1, R)[0] == 404 and req(0, W)[0] in (404, 405) and disk() == raw0,
           f"settings: no token, a wrong token, or no --control -> 403; GET is 404 without --control; nothing written ({g})")
        servers[2]._test_client = "192.168.0.50"
        good, _, sid = au.login("192.168.0.50", secret)
        ck = f"{COOKIE}={sid}"
        c0, v0 = req(2, R)
        c1, v1 = req(2, R, cookie=ck)
        ok(good and c0 == 403 and v0.get("error") == LOGIN_REASON and c1 == 200 and v1.get("writable") is False and v1.get("values") == {**DEF, "continue": False, "continue_max": 6},
           f"settings: a locked LAN client cannot read; an unlocked one reads with writable false ({c0} {c1})")
        lan = [req(2, W, {"etag": etag(), "values": {"continue": True}}, ctl.token, cookie) for cookie in (None, ck)]
        ok(all(c == 403 and r.get("error") == CFG_LOCAL for c, r in lan) and disk() == raw0,
           f"settings: a LAN client cannot save, session or not ({[(c, r.get('error')) for c, r in lan]})")
    finally:
        for s in servers:
            s.shutdown(); s.server_close()
        for c in (ctl, ro):
            c.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_agent_monitor(ok):
    """The agent monitor beside the dashboard: its settings block, its info route and the one line in the policy (free ports, temp folders)."""
    import contextlib, io, shutil, socket, tempfile, urllib.error, urllib.request
    from unittest import mock
    tmp = tempfile.mkdtemp(prefix="dash-monitor-")
    stream = os.path.join(tmp, "stream")
    os.makedirs(stream)
    plain, name = "default-src 'self'", "Content-Security-Policy"
    off = {"enabled": False, "running": False, "url": None}

    def get(url):
        for attempt in range(4):
            try:
                with urllib.request.urlopen(url, timeout=10) as r:
                    return r.headers, r.read()
            except urllib.error.HTTPError:
                raise
            except OSError:
                if attempt == 3:
                    raise
                time.sleep(0.3)

    @contextlib.contextmanager
    def site(settings, lan=False, **patch):
        """(server, its address, what the start printed) with this settings.json, the monitor's start finished."""
        ctl = Control(tmp)
        ctl.settings_path = os.path.join(tmp, "settings.json")
        with open(ctl.settings_path, "w", encoding="utf-8") as f:
            json.dump(settings, f)
        srv, out = make_server(tmp, 0, ctl=ctl, lan=lan, _bind="127.0.0.1" if lan else None), io.StringIO()
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with contextlib.redirect_stdout(out), mock.patch.dict(sys.modules, patch):
                t = start_agent_monitor(srv)
                if t:
                    t.join(30)
            yield srv, f"http://127.0.0.1:{srv.server_address[1]}", out.getvalue()
        finally:
            srv.agent_monitor.close()
            srv.shutdown(); srv.server_close()

    def info(base):
        return json.loads(get(base + "/api/monitor/info")[1])
    try:
        for what, settings in (("absent", {}), ("disabled", {"agent_monitor": {"enabled": False, "prompt_stream_dir": stream}}),
                               ("not an object", {"agent_monitor": True}), ("enabled with a word", {"agent_monitor": {"enabled": "yes"}})):
            with mock.patch.object(AgentMonitor, "_start") as started, site(settings) as (srv, base, out):
                ok(info(base) == off and get(base + "/")[0][name] == plain and not started.called and not out,
                   f"agent monitor: block {what}: nothing is started, the policy is unchanged")
        with site({"agent_monitor": {"enabled": True, "prompt_stream_dir": stream}}, lan=True) as (srv, base, out):
            port = srv.agent_monitor.port
            url = f"http://127.0.0.1:{port}"
            ok(port and info(base) == {"enabled": True, "running": True, "url": url + "/"} and not out, "agent monitor: enabled: this PC gets its address")
            ok(all(get(base + p)[0].get_all(name) == [f"{plain}; frame-src {url}"] for p in ("/", "/api/monitor/info")), "agent monitor: running: the policy gains its frame-src")
            ok(all(get(base + "/")[0][k] == v for k, v in SEC_HEADERS.items() if k != name), "agent monitor: running: the other security headers are unchanged")
            h, body = get(url + "/")
            ok(b"<html" in body and h[name] == f"{plain}; frame-ancestors {base} {base.replace('127.0.0.1', 'localhost')}",
               "agent monitor: its page answers and only the dashboard, as 127.0.0.1 or localhost, may frame it")
            got = json.loads(get(url + "/api/info")[1])
            ok(got["settings_present"]["prompt_stream_dir"] is True and "enabled" not in got["settings"], "agent monitor: its own settings are passed on")
            for client in ("192.168.0.50", "127.0.0.2", "::ffff:127.0.0.1"):
                srv._test_client = client
                h, body = get(base + "/api/monitor/info")
                ok(json.loads(body) == {"enabled": True, "running": True, "url": None} and str(port) not in str(h[name]) and h[name] == plain,
                   f"agent monitor: client {client} gets its address neither in the answer nor in the policy")
            srv._test_client = "::1"
            ok(info(base)["url"] == url + "/", "agent monitor: client ::1 gets its address")
            srv._test_client = None
            srv.agent_monitor.close()
            with socket.socket() as s:
                s.settimeout(3)
                shut = s.connect_ex(("127.0.0.1", port)) != 0
            ok(shut and not any(t.name == "agent-monitor" for t in threading.enumerate()), "agent monitor: closing ends its thread and frees its port")
            ok(info(base) == {**off, "enabled": True} and get(base + "/")[0][name] == plain, "agent monitor: closed: not running, the policy is as before")
        failed = {**off, "enabled": True}
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            for what, block, patch in (("port taken", {"port": busy.getsockname()[1]}, {}), ("folder missing", {"prompt_stream_dir": os.path.join(tmp, "gone")}, {}),
                                       ("wrong setting", {"max_calls": 0}, {}), ("import error", {}, {"agent_monitor": None})):
                with site({"agent_monitor": {"enabled": True, **block}}, **patch) as (srv, base, out):
                    ok(out.startswith("agent monitor: not started (") and out.count("\n") == 1 and tmp not in out and info(base) == failed and get(base + "/")[0][name] == plain,
                       f"agent monitor: {what}: one log line and the dashboard goes on ({out.strip()})")
        late = AgentMonitor()
        late.close()
        late.start({"enabled": True}, "http://127.0.0.1:1").join(30)
        ok(late.port is None and not any(t.name == "agent-monitor" for t in threading.enumerate()), "agent monitor: a start that ends after the shutdown is closed again")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_lan(ok, tmp):
    """--lan: address and Host predicates, read-only remote devices.  The test server runs the --lan request checks on a
    loopback socket (nothing is exposed, no firewall prompt); a remote device is simulated through server._test_client."""
    import urllib.request, urllib.error
    for a, want in (("127.0.0.1", True), ("::1", True), ("10.1.2.3", True), ("172.16.0.1", True), ("172.31.255.255", True), ("192.168.0.111", True), ("169.254.7.7", True),
                    ("::ffff:192.168.0.5", True), ("172.32.0.1", False), ("172.15.255.255", False), ("192.169.0.1", False), ("8.8.8.8", False), ("100.64.0.1", False),
                    ("fe80::1", False), ("2001:db8::1", False), ("::ffff:8.8.8.8", False), ("", False), ("evil.example", False), ("192.168.0.1.evil.example", False)):
        ok(is_private_addr(a) is want, f"lan: client address {a!r} {'accepted' if want else 'rejected'}")
    ok(is_loopback_addr("127.0.0.1") and is_loopback_addr("::1") and is_loopback_addr("::ffff:127.0.0.1") and not is_loopback_addr("192.168.0.5") and not is_loopback_addr("x"), "lan: loopback predicate")
    for hd, lan, want in (("127.0.0.1:8765", False, True), ("localhost", False, True), ("[::1]:8765", False, True), ("192.168.0.111:8765", False, False), ("mybox", False, False),
                          ("192.168.0.111:8765", True, True), ("10.0.0.7", True, True), ("172.20.1.1:80", True, True), ("169.254.1.1:8765", True, True), ("8.8.8.8:8765", True, False),
                          ("172.32.0.1", True, False), ("MyBox:8765", True, True), ("mybox.local:8765", True, True), ("mybox.evil.example", True, False), ("evil.example", True, False),
                          ("192.168.0.111.evil.example:8765", True, False), ("999.1.1.1", True, False), ("", True, False), ("127.0.0.1:8765", True, True)):
        ok(host_allowed(hd, lan, hostname="MYBOX") is want, f"lan: Host {hd!r} with lan={lan} {'accepted' if want else 'rejected'}")
    ok(bind_address("127.0.0.1", False) == "127.0.0.1" and bind_address("127.0.0.1", True) == "0.0.0.0", "lan: binds 0.0.0.0 only with --lan")
    try:
        bind_address("0.0.0.0", False); ok(False, "without --lan a non-loopback bind is refused")
    except ValueError:
        ok(True, "without --lan a non-loopback bind is still refused")
    cfgp = os.path.join(tmp, "lan-models.json")
    json.dump({"models": {"good": {"ctx": [4096], "path": "y"}}}, open(cfgp, "w"))
    ctl = Control(os.path.join(tmp, "lan-res"), True, cfgp)
    ctl.port_busy = lambda port=BENCH_PORT: False
    ctl.build_cmd = ctl.build_tune_cmd = lambda args: (_ for _ in ()).throw(RuntimeError("the lan self-test must never spawn"))
    lan_srv, plain = make_server(tmp, 0, ctl=ctl, lan=True, _bind="127.0.0.1"), make_server(tmp, 0, ctl=ctl)
    for s in (lan_srv, plain):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    bl, bp = (f"http://127.0.0.1:{s.server_address[1]}" for s in (lan_srv, plain))

    def req(base, path, host=None, body=None, token=None):
        h = {"Content-Type": "application/json"} if body is not None else {}
        if host:
            h["Host"] = host
        if token:
            h["X-Bench-Token"] = token
        for attempt in range(4):
            try:
                r = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode(), headers=h)
                with urllib.request.urlopen(r, timeout=10) as resp:
                    return resp.status, json.loads(resp.read() or b"null") if "json" in resp.headers.get("Content-Type", "") else None
            except urllib.error.HTTPError as e:
                try:
                    return e.code, json.loads(e.read() or b"null")
                except ValueError:
                    return e.code, None
            except (ConnectionError, TimeoutError, urllib.error.URLError):
                if attempt == 3:
                    raise
                time.sleep(0.3)
    try:
        port = lan_srv.server_address[1]
        ok(req(bl, "/api/runs", host=f"192.168.0.111:{port}")[0] == 200 and req(bl, "/", host="10.0.0.7")[0] == 200, "lan: a private-IP Host is accepted")
        import socket
        ok(req(bl, "/api/runs", host=socket.gethostname().upper() + f":{port}")[0] == 200 and req(bl, "/api/runs", host=socket.gethostname() + ".local")[0] == 200, "lan: this machine's host name is accepted (with or without .local)")
        ok(req(bl, "/api/runs", host="8.8.8.8")[0] == 403 and req(bl, "/api/runs", host="evil.example")[0] == 403 and req(bl, "/api/runs", host="192.168.0.111.evil.example")[0] == 403,
           "lan: a public or foreign Host is still 403 (DNS-rebinding protection)")
        c, info = req(bl, "/api/control/info")
        ok(c == 200 and info["control"] is True and info["token"] == ctl.token and "reason" not in info, "lan: the machine itself keeps control and gets the token")
        lan_srv._test_client = "192.168.0.50"
        c, info = req(bl, "/api/control/info", host=f"192.168.0.111:{port}")
        ok(c == 200 and info["token"] == "" and info["control"] is False and "only available on the machine" in info["reason"] and [m["name"] for m in info["models"]] == ["good"]
           and ctl.token not in json.dumps(info), "lan: a remote device gets no token; control reads as off with the reason")
        ok(req(bl, "/api/runs", host=f"192.168.0.111:{port}")[0] == 200 and req(bl, "/pages/live.js", host=f"192.168.0.111:{port}")[0] == 200 and req(bl, "/api/tune", host=f"192.168.0.111:{port}")[0] == 200,
           "lan: a remote device can read pages and results")
        for path, body in (("/api/control/translate", {"text": "hard"}), ("/api/control/launch", {"args": ["--tests", "gen"]}), ("/api/control/stop", {}),
                           ("/api/control/tune", {"model": "good", "ctx": 4096}), ("/api/control/model-profile", {"model": "good", "sampling": {"temperature": 0.5}})):
            c, r = req(bl, path, host=f"192.168.0.111:{port}", body=body, token=ctl.token)
            ok(c == 403 and "only available on the machine" in (r or {}).get("error", ""), f"lan: {path} from a remote device -> 403 even with a valid token")
        ok(not ctl.children and json.load(open(cfgp)) == {"models": {"good": {"ctx": [4096], "path": "y"}}}, "lan: nothing was started or written by the refused remote requests")
        lan_srv._test_client = "8.8.8.8"
        ok(req(bl, "/api/runs")[0] == 403 and req(bl, "/")[0] == 403 and req(bl, "/api/control/info")[0] == 403 and req(bl, "/api/control/translate", body={"text": "x"}, token=ctl.token)[0] == 403,
           "lan: a client outside the private ranges gets 403 for everything")
        lan_srv._test_client = None
        ok(req(bl, "/api/control/translate", body={"text": "hard"}, token=ctl.token)[0] == 200, "lan: control from the machine itself still works")
        ok(req(bp, "/api/runs", host="192.168.0.111")[0] == 403 and req(bp, "/api/runs")[0] == 200 and plain.server_address[0] == "127.0.0.1", "without --lan: a private-IP Host is still 403 and the bind is 127.0.0.1")
        plain._test_client = "192.168.0.50"      # cannot happen on a loopback bind; the guard holds anyway
        ok(req(bp, "/api/control/translate", body={"text": "hard"}, token=ctl.token)[0] == 403 and req(bp, "/api/control/info")[1]["token"] == "", "control is refused for any non-loopback peer, with or without --lan")
    finally:
        for s in (lan_srv, plain):
            s.shutdown(); s.server_close()


def selftest_auth(ok, tmp):
    """Remote login: the stored hash, sessions, the rate limit (injected clock, no sleeping), and control with / without a session.
    Loopback sockets on spare ports; the auth file lives in the temp folder; a remote device is simulated via _test_client."""
    import urllib.request, urllib.error, http.client
    secret, wrong = "correct horse battery", "wrong horse battery!"
    path = os.path.join(tmp, "auth-test.json")
    said = []
    ok(load_auth(path) is None and not Auth(path).available(), "auth: no file -> no password set")
    for bad in ("short", "x" * 9, "", "y" * 1025, None):
        try:
            save_auth(bad, path); ok(False, "auth: a short / over-long password must be refused")
        except ValueError:
            pass
    ok(not os.path.exists(path), "auth: refused passwords write nothing")
    save_auth(secret, path)
    rec = json.load(open(path))
    raw = open(path).read()
    ok(secret not in raw and rec["kdf"] in ("scrypt", "pbkdf2_sha256") and len(rec["salt"]) >= 32 and len(rec["hash"]) == 64 and (rec.get("iterations", 600000) >= 600000),
       f"auth: only a salted {rec['kdf']} hash with its parameters is stored")
    ok(verify_password(secret, rec) and not verify_password(wrong, rec) and not verify_password("", rec) and not verify_password(None, rec) and not verify_password(secret + " ", rec), "auth: verify accepts only the password")
    ok(hash_password(secret)["hash"] != rec["hash"], "auth: a fresh salt per hash")
    for broken in (dict(rec, n=2 ** 30) if rec["kdf"] == "scrypt" else dict(rec, iterations=10), dict(rec, hash="00"), dict(rec, v=2), dict(rec, kdf="md5"), {}, [], dict(rec, salt="zz")):
        ok(not verify_password(secret, broken), f"auth: a damaged record never verifies ({str(broken)[:40]})")
    answers = iter([secret, secret, "a" * 12, "b" * 12, "short", "short"])
    p2, lines = os.path.join(tmp, "auth-cli.json"), []
    ok(set_password_cli(p2, ask=lambda prompt: next(answers), out=lines.append) == 0 and verify_password(secret, load_auth(p2)), "auth: --set-password stores the hash")
    ok(set_password_cli(p2, ask=lambda prompt: next(answers), out=lines.append) == 1 and set_password_cli(p2, ask=lambda prompt: next(answers), out=lines.append) == 1
       and verify_password(secret, load_auth(p2)), "auth: mismatched or short entries change nothing")
    ok(clear_auth(p2) and load_auth(p2) is None and clear_auth(p2) is False, "auth: --clear-password removes the file")
    # ---- sessions and the rate limit, with an injected clock
    now = [1_000_000.0]
    slept = []
    au = Auth(path, clock=lambda: now[0], sleep=slept.append, log=said.append)
    good, msg, sid = au.login("192.168.0.50", secret)
    ok(good and len(sid) >= 40 and au.valid(sid, "192.168.0.50") and not au.valid(sid, "192.168.0.51") and not au.valid("", "192.168.0.50") and not au.valid("x" * 43, "192.168.0.50"),
       "auth: login gives a random session bound to the client address")
    now[0] += SESSION_S - 1
    ok(au.valid(sid, "192.168.0.50"), "auth: session valid just before 12 hours")
    now[0] += 2
    ok(not au.valid(sid, "192.168.0.50") and sid not in au.sessions, "auth: an expired session is refused and dropped")
    res = [au.login("192.168.0.60", wrong) for _ in range(4)]
    ok(all(not r[0] and r[1] == "wrong password" for r in res) and slept == [FAIL_DELAY_S] * 4, "auth: wrong password refused, with the fixed delay each time")
    ok(au.login("192.168.0.61", secret)[0], "auth: another device is not affected by those failures")
    r5 = au.login("192.168.0.60", wrong)
    ok(not r5[0] and "locked out for 5 min" in r5[1], f"auth: the fifth failure locks the device out for 5 minutes ({r5[1]})")
    r = au.login("192.168.0.60", secret)
    ok(not r[0] and "too many failed attempts" in r[1] and r[2] is None, "auth: during the lockout even the right password is refused")
    now[0] += LOCK_BASE_S - 1
    ok(not au.login("192.168.0.60", secret)[0], "auth: still locked one second before the window ends")
    now[0] += 2
    r6 = au.login("192.168.0.60", wrong)
    ok(not r6[0] and "locked out for 10 min" in r6[1], f"auth: a further failure doubles the lockout ({r6[1]})")
    now[0] += 601
    for want in (20, 40, 60, 60):
        r = au.login("192.168.0.60", wrong)
        ok(f"locked out for {want} min" in r[1], f"auth: lockout doubles up to one hour ({r[1]})")
        now[0] += want * 60 + 1
    r = au.login("192.168.0.60", secret)
    ok(r[0] and "192.168.0.60" not in au.fails, "auth: after the window the right password works and clears the count")
    ok(au.logout(r[2]) and not au.valid(r[2], "192.168.0.60") and au.logout(r[2]) is False, "auth: logout drops the session")
    os.rename(path, path + ".off")
    ok(au.login("192.168.0.70", secret) == (False, "no dashboard password is set", None) and not au.available(), "auth: without a password file nobody can log in")
    os.rename(path + ".off", path)
    # ---- over HTTP
    cfgp = os.path.join(tmp, "auth-models.json")
    json.dump({"models": {"good": {"ctx": [4096], "path": "y"},
                          "hosted": {"ctx": [4096], "endpoint": "https://api.example.com/v1", "api_model": "m-h", "api_key_env": "LLMB_AUTH_RKEY"}}}, open(cfgp, "w"))
    ctl, ro = Control(os.path.join(tmp, "auth-res"), True, cfgp), Control(os.path.join(tmp, "auth-res"), False, cfgp)
    for c in (ctl, ro):
        c.port_busy = lambda port=BENCH_PORT: False
        c.build_cmd = c.build_tune_cmd = lambda args: (_ for _ in ()).throw(RuntimeError("the auth self-test must never spawn"))
    au = Auth(path, clock=lambda: now[0], sleep=slept.append, log=said.append)
    servers = {"lan": make_server(tmp, 0, ctl=ctl, lan=True, _bind="127.0.0.1", auth=au), "plain": make_server(tmp, 0, ctl=ctl),
               "noctl": make_server(tmp, 0, ctl=ro, lan=True, _bind="127.0.0.1", auth=au),
               "nopw": make_server(tmp, 0, ctl=ctl, lan=True, _bind="127.0.0.1", auth=Auth(os.path.join(tmp, "absent-auth.json"), log=said.append))}
    for s in servers.values():
        threading.Thread(target=s.serve_forever, daemon=True).start()

    def req(name, path, body=None, token=None, cookie=None, origin=None, host=None):
        port = servers[name].server_address[1]
        h = {"Host": host or f"192.168.0.111:{port}"}
        if body is not None:
            h["Content-Type"] = "application/json"
        for k, v in (("X-Bench-Token", token), ("Cookie", cookie), ("Origin", origin)):
            if v:
                h[k] = v
        for attempt in range(4):
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                c.request("POST" if body is not None else "GET", path, body=None if body is None else json.dumps(body).encode(), headers=h)
                r = c.getresponse()
                raw = r.read()
                c.close()
                try:
                    return r.status, json.loads(raw or b"null"), r.getheader("Set-Cookie") or ""
                except ValueError:
                    return r.status, None, r.getheader("Set-Cookie") or ""
            except (ConnectionError, TimeoutError, http.client.HTTPException):
                if attempt == 3:
                    raise
                time.sleep(0.3)
    try:
        for s in servers.values():
            s._test_client = "192.168.0.50"
        port = servers["lan"].server_address[1]
        c, info, _ = req("lan", "/api/control/info")
        ok(c == 200 and info["token"] == "" and info["control"] is False and info["login_available"] is True and info["reason"].startswith("login required"), "login: a remote device without a session sees control off, login available")
        hm = {m["name"]: m for m in info["models"]}
        ok(hm["hosted"].get("remote") is True and "needs_consent" in hm["hosted"]
           and not any(k in m for m in info["models"] for k in ("endpoint_host", "api_model", "key_env", "key_set", "remote_error")),
           f"login: a locked remote device sees no endpoint host, api model or key fields ({hm.get('hosted')})")
        ok(req("nopw", "/api/control/info")[1]["login_available"] is False and "only available on the machine" in req("nopw", "/api/control/info")[1]["reason"]
           and req("noctl", "/api/control/info")[1]["login_available"] is False, "login: no password file, or no --control -> login not available, read-only as before")
        ok(req("nopw", "/api/login", {"password": secret})[0] == 403 and req("noctl", "/api/login", {"password": secret})[0] == 403, "login: refused when remote control is not available")
        ok(req("plain", "/api/login", {"password": secret}, host="127.0.0.1")[0] == 404 and req("plain", "/api/logout", {}, host="127.0.0.1")[0] == 404, "login: without --lan /api/login does not exist (404)")
        T = "/api/control/translate"
        c, r, _ = req("lan", T, {"text": "hard"}, token=ctl.token)
        ok(c == 403 and r["error"].startswith("login required"), "login: a control POST without a session cookie is refused, even with the token")
        ok(req("lan", "/api/login", {"password": wrong})[0] == 403 and req("lan", "/api/login", {"password": 12345})[0] == 403 and req("lan", "/api/login", {})[0] == 403
           and req("lan", "/api/login", {"password": secret}, origin="http://evil.example")[0] == 403 and req("lan", "/api/login", {"password": secret}, host="evil.example")[0] == 403, "login: wrong password, non-string, missing, foreign Origin, foreign Host -> 403")
        au.fails.clear()
        c, r, setc = req("lan", "/api/login", {"password": secret}, origin=f"http://192.168.0.111:{port}")
        sid = setc.split(";")[0].split("=", 1)[1] if "=" in setc else ""
        attrs = [x.strip() for x in setc.split(";")[1:]]
        ok(c == 200 and r == {"ok": True, "hours": 12} and setc.startswith(COOKIE + "=") and len(sid) >= 40 and sorted(attrs) == sorted(["HttpOnly", "SameSite=Strict", "Path=/", f"Max-Age={SESSION_S}"]),
           f"login: success sets an HttpOnly, SameSite=Strict, Path=/, 12 hour session cookie ({attrs})")
        ck = f"{COOKIE}={sid}"
        c, info, _ = req("lan", "/api/control/info", cookie=ck)
        ok(c == 200 and info["token"] == ctl.token and info["control"] is True and info.get("remote_session") is True, "login: with the session, info gives the token and control")
        hm = {m["name"]: m for m in info["models"]}["hosted"]
        ok(hm.get("endpoint_host") == "api.example.com" and hm.get("api_model") == "m-h" and hm.get("key_env") == "LLMB_AUTH_RKEY" and "key_set" in hm,
           f"login: with the session, info has the remote fields ({hm})")
        c, r, _ = req("lan", T, {"text": "run hard on good"}, token=ctl.token, cookie=ck, origin=f"http://192.168.0.111:{port}")
        ok(c == 200 and "--tests" in r["args"], "login: a control POST with session + token succeeds")
        c, r, _ = req("lan", "/api/control/model-profile", {"model": "good", "sampling": {"temperature": 0.5}}, token=ctl.token, cookie=ck)
        ok(c == 200 and json.load(open(cfgp))["models"]["good"]["sampling"] == {"temperature": 0.5}, "login: a logged-in remote device can use the profile editor")
        ok(req("lan", T, {"text": "hard"}, cookie=ck)[0] == 403 and req("lan", T, {"text": "hard"}, token="wrong", cookie=ck)[0] == 403
           and req("lan", T, {"text": "hard"}, token=ctl.token, cookie=ck, origin="http://evil.example")[0] == 403
           and req("lan", T, {"text": "hard"}, token=ctl.token, cookie=ck, host="evil.example")[0] == 403, "login: the session does not replace the token, Origin and Host checks")
        ok(req("lan", T, {"text": "hard"}, token=ctl.token, cookie=f"{COOKIE}={'A' * 43}")[0] == 403 and req("lan", T, {"text": "hard"}, token=ctl.token, cookie="other=1")[0] == 403, "login: an unknown session id is refused")
        servers["lan"]._test_client = "192.168.0.99"
        ok(req("lan", T, {"text": "hard"}, token=ctl.token, cookie=ck)[0] == 403, "login: a session cookie replayed from another address is refused")
        servers["lan"]._test_client = "8.8.8.8"
        ok(req("lan", "/api/login", {"password": secret})[0] == 403 and req("lan", T, {"text": "hard"}, token=ctl.token, cookie=ck)[0] == 403, "login: a client outside the private ranges is refused whatever it sends")
        servers["lan"]._test_client = "192.168.0.50"
        ok(req("noctl", T, {"text": "hard"}, token=ro.token, cookie=ck)[0] == 403, "login: a session is worthless on a dashboard without --control")
        now[0] += SESSION_S + 1
        ok(req("lan", T, {"text": "hard"}, token=ctl.token, cookie=ck)[0] == 403 and req("lan", "/api/control/info", cookie=ck)[1]["control"] is False, "login: an expired session is refused")
        _, _, setc = req("lan", "/api/login", {"password": secret})
        ck = setc.split(";")[0]
        c, r, gone = req("lan", "/api/logout", {}, cookie=ck)
        ok(c == 200 and "Max-Age=0" in gone and req("lan", T, {"text": "hard"}, token=ctl.token, cookie=ck)[0] == 403, "login: logout ends the session and clears the cookie")
        for i in range(5):
            c, r, _ = req("lan", "/api/login", {"password": wrong})
        ok(c == 403 and "locked out for 5 min" in r["error"] and "too many failed attempts" in req("lan", "/api/login", {"password": secret})[1]["error"], "login: five failures over HTTP lock the device out; the message reaches the client")
        now[0] += LOCK_BASE_S + 1
        ok(req("lan", "/api/login", {"password": secret})[0] == 200, "login: released after the window")
        servers["lan"]._test_client = None
        c, info, _ = req("lan", "/api/control/info", host="127.0.0.1")
        ok(info["token"] == ctl.token and info["control"] is True and "login_available" not in info and req("lan", T, {"text": "hard"}, token=ctl.token, host="127.0.0.1")[0] == 200
           and req("lan", "/api/login", {"password": secret}, host="127.0.0.1")[0] == 400, "login: the machine itself needs no password and control works as before")
        everything = "\n".join(map(str, said)) + "\n".join(lines)
        ok(secret not in everything and wrong not in everything and any("login ok from 192.168.0.50" in s for s in said) and any("login FAILED from 192.168.0.50" in s for s in said)
           and all(re.fullmatch(r"\[auth\] \d{4}-\d\d-\d\d \d\d:\d\d:\d\d login (ok|FAILED) from [\d.]+( \(failure \d+\))?", s) for s in said),
           f"login: the log has address and time only, never a password ({len(said)} lines)")
        ok(not ctl.children, "login: nothing was spawned")
    finally:
        for s in servers.values():
            s.shutdown(); s.server_close()


def selftest_trash(ok, tmp0):
    """Delete (= move to trash) and restore, in a temp results folder only."""
    import tempfile, urllib.request, urllib.error, shutil, hashlib
    tmp = tempfile.mkdtemp(prefix="dash-trash-")
    try:
        def row(t, model, ctx, **kw):
            return dict({"time": t, "model": model, "ctx": ctx, "repeat": 1, "seed": 42, "temperature": 0.0, "tests": "gen,tools", "error": "",
                         "module_status": {"gen": "ok", "tools": "ok"}, "gen_tps": 20.5, "tools_ok": 9, "tools_total": 10,
                         "prefill": [{"frac": 0.25, "pp_tps": 900.0, "recall": True}], "tool_fails": [{"prompt": "x", "why": "ünïcode ✓"}]}, **kw)
        def put(name, text):
            os.makedirs(os.path.dirname(os.path.join(tmp, name)), exist_ok=True)
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
                f.write(text)
        import bench_fit
        multi = [row("2026-01-01T10:00:00", "m1", 4096, live_file="live/20260101-100000_m1_4096.jsonl"),
                 row("2026-01-01T10:05:00", "m1", 4096, repeat=2, live_file="live/20260101-100000_m1_4096_r2.jsonl", error="cancelled"),
                 row("2026-01-01T10:10:00", "m2", 8192, live_file="live/20260101-100000_m2_8192.jsonl", error="port 8090 already in use", module_status={"gen": "error: not run"})]
        put("20260101-100000.json", json.dumps({"meta": {"stamp": "20260101-100000", "tests": ["gen", "tools"]}, "rows": multi}, indent=2))
        put("20260101-100000.md", bench_fit.report_md(multi, [0.25]) + "\n")
        put("20260102-100000.json", json.dumps({"meta": {"stamp": "20260102-100000"}, "rows": [row("2026-01-02T10:00:00", "m3", 4096, live_file="live/20260102-100000_m3_4096.jsonl")]}, indent=2))
        put("20260102-100000.md", "| single |\n")
        ended = json.dumps({"t": 1, "ev": "run_start", "v": 1}) + "\n" + json.dumps({"t": 2, "ev": "run_end", "status": "ok"}) + "\n"
        for n in ("20260101-100000_m1_4096", "20260101-100000_m1_4096_r2", "20260101-100000_m2_8192", "20260102-100000_m3_4096"):
            put(f"live/{n}.jsonl", ended + n + "\n")
        for n in ("20260101-100000_m1_4096.log", "20260101-100000_m1_4096_sast.json", "20260101-100000_m2_8192.log", "20260102-100000_m3_4096.log",
                  "20260102-100000_m3_4096_hard.json", "20260102-100000_m3_4096_hard.txt"):
            put(n, "{}" if n.endswith(".json") else "content of " + n)
        put("history.csv", "time,model\n2026-01-01T10:00:00,m1\n")
        put("calls.jsonl", "")
        put("20260103-100000.json", json.dumps({"meta": {}, "rows": [row("2026-01-03T10:00:00", "live-model", 4096, live_file="live/20260103-100000_live-model_4096.jsonl")]}, indent=2))
        put("live/20260103-100000_live-model_4096.jsonl", json.dumps({"t": time.time() - 30, "ev": "run_start", "v": 1}) + "\n")       # no run_end: still running

        def tree():
            out = {}
            for root, dirs, files in os.walk(tmp):
                if os.path.relpath(root, tmp).split(os.sep)[0] in ("trash", "calls"):
                    continue
                for f in files:
                    p = os.path.join(root, f)
                    out[os.path.relpath(p, tmp).replace(os.sep, "/")] = hashlib.sha256(open(p, "rb").read()).hexdigest()
            return out
        t0 = tree()
        cfgp = os.path.join(tmp0, "trash-models.json")
        json.dump({"models": {"good": {"ctx": [4096], "path": "y"}}}, open(cfgp, "w"))
        ctl, ro = Control(tmp, True, cfgp), Control(tmp, False, cfgp)
        for c in (ctl, ro):
            c.port_busy = lambda port=BENCH_PORT: False
            c.build_cmd = c.build_tune_cmd = lambda args: (_ for _ in ()).throw(RuntimeError("the trash self-test must never spawn"))
        apath = os.path.join(tmp0, "trash-auth.json")
        save_auth("trash test password", apath)
        au = Auth(apath, sleep=lambda s: None, log=lambda s: None)
        s1, s2, s3 = make_server(tmp, 0, ctl=ctl), make_server(tmp, 0, ctl=ro), make_server(tmp, 0, ctl=ctl, lan=True, _bind="127.0.0.1", auth=au)
        for s in (s1, s2, s3):
            threading.Thread(target=s.serve_forever, daemon=True).start()

        def req(srv, path, body=None, token=True, cookie=None):
            h = {"Content-Type": "application/json"} if body is not None else {}
            if token and body is not None:
                h["X-Bench-Token"] = srv.ctl.token
            if cookie:
                h["Cookie"] = cookie
            for attempt in range(4):
                try:
                    r = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}" + path, data=None if body is None else json.dumps(body).encode(), headers=h)
                    with urllib.request.urlopen(r, timeout=10) as resp:
                        return resp.status, json.loads(resp.read() or b"null")
                except urllib.error.HTTPError as e:
                    try:
                        return e.code, json.loads(e.read() or b"null")
                    except ValueError:
                        return e.code, None
                except (ConnectionError, TimeoutError, urllib.error.URLError):
                    if attempt == 3:
                        raise
                    time.sleep(0.3)
        ids = lambda: sorted(r["id"] for r in req(s1, "/api/runs")[1]["rows"])
        DEL, RES = "/api/control/delete-runs", "/api/control/restore-runs"
        ok(ids() == ["20260101-100000-0", "20260101-100000-1", "20260101-100000-2", "20260102-100000-0", "20260103-100000-0"] and req(s1, "/api/trash")[1]["trash"] == [], "trash: five runs listed, trash empty")
        # protections and validation: nothing may move
        ok(req(s2, DEL, {"ids": ["20260102-100000-0"]})[0] == 403 and req(s2, RES, {"trash_ids": ["x"]})[0] == 403, "trash: 403 without --control")
        ok(req(s1, DEL, {"ids": ["20260102-100000-0"]}, token=False)[0] == 403, "trash: 403 without the token")
        s3._test_client = "192.168.0.50"
        c, r = req(s3, DEL, {"ids": ["20260102-100000-0"]})
        ok(c == 403 and "login required" in r["error"], "trash: a remote client without a session is refused")
        s3._test_client = None
        for body, frag in (({"ids": []}, "ids"), ({"ids": "20260102-100000-0"}, "ids"), ({}, "ids"), ({"ids": [5]}, "ids"), ({"ids": ["20260102-100000-0"] * 201}, "200"),
                           ({"ids": ["20260102-100000-0"], "path": "C:/"}, "unknown field")):
            c, r = req(s1, DEL, body)
            ok(c == 400 and frag in json.dumps(r), f"trash: delete {str(body)[:50]} -> 400")
        for bad in ("../20260102-100000-0", "..\\..\\x", "20260102-100000", "C:/Windows/win.ini", "20260102-100000-0/../../x", "20260102-100000-9", "29990101-000000-0", "live/20260102-100000_m3_4096"):
            c, r = req(s1, DEL, {"ids": [bad]})
            ok(c == 200 and r["removed"] == [] and r["refused"][0]["reason"] == "unknown run id", f"trash: {bad!r} is not a known run id; nothing happens")
        c, r = req(s1, DEL, {"ids": ["20260103-100000-0"]})
        ok(c == 200 and r["removed"] == [] and "still running" in r["refused"][0]["reason"], "trash: an active run (live recording without run_end) is refused with a clear message")
        nowstamp = time.strftime("%Y%m%d-%H%M%S")
        put(nowstamp + ".json", json.dumps({"meta": {}, "rows": [row("2026-11-30T00:00:00", "fresh", 4096)]}, indent=2))
        with open(os.path.join(tmp, "calls.jsonl"), "w") as f:
            f.write(json.dumps({"ev": "call_start", "id": "opencall", "t": time.time() - 2, "argv": []}) + "\n")
        c, r = req(s1, DEL, {"ids": [nowstamp + "-0"]})
        ok(c == 200 and r["removed"] == [] and "still running" in r["refused"][0]["reason"], "trash: a result file written since an unfinished call started is refused (the call may rewrite it)")
        with open(os.path.join(tmp, "calls.jsonl"), "a") as f:
            f.write(json.dumps({"ev": "call_end", "id": "opencall", "t": time.time(), "status": "ok"}) + "\n")
        c, r = req(s1, DEL, {"ids": [nowstamp + "-0"]})
        ok(c == 200 and r["removed"] == [nowstamp + "-0"], "trash: once the call has ended the same run can be deleted")
        import shutil as _sh
        _sh.rmtree(os.path.join(tmp, "trash")); open(os.path.join(tmp, "calls.jsonl"), "w").close()
        ok({k: v for k, v in tree().items() if k != "calls.jsonl"} == {k: v for k, v in t0.items() if k != "calls.jsonl"}, "trash: refused requests moved nothing")
        oc = Results(tmp).owned_stamps([time.mktime(time.strptime("20260102-095959", "%Y%m%d-%H%M%S"))])
        ok("20260102-100000" in oc and "20260103-100000" in oc and "20260101-100000" not in oc, f"trash: stamps at or after an unfinished call's start count as owned by it ({sorted(oc)})")
        # multi-row file: one row goes, the others keep their bytes; shared files stay while a sibling repeat remains
        raw0 = open(os.path.join(tmp, "20260101-100000.json"), encoding="utf-8").read()
        c, r = req(s1, DEL, {"ids": ["20260101-100000-1"]})
        raw1 = open(os.path.join(tmp, "20260101-100000.json"), encoding="utf-8").read()
        want1 = json.dumps({"meta": {"stamp": "20260101-100000", "tests": ["gen", "tools"]}, "rows": [multi[0], multi[2]]}, indent=2)
        ok(c == 200 and r["removed"] == ["20260101-100000-1"] and r["renumbered"] == {"20260101-100000-2": "20260101-100000-1"} and raw1 == want1 and len(r["trash_ids"]) == 1,
           f"trash: a row leaves a multi-row file; the others survive byte for byte and the id shift is reported ({r.get('renumbered')})")
        tid1 = r["trash_ids"][0]
        man = json.load(open(os.path.join(tmp, "trash", tid1, "manifest.json"), encoding="utf-8"))
        ok(man["row"] == multi[1] and man["index"] == 1 and man["moved"] == ["live/20260101-100000_m1_4096_r2.jsonl"] and man["meta"]["stamp"] == "20260101-100000" and man["rows_before"] == 3
           and os.path.isfile(os.path.join(tmp, "trash", tid1, "live", "20260101-100000_m1_4096_r2.jsonl")) and not os.path.exists(os.path.join(tmp, "live", "20260101-100000_m1_4096_r2.jsonl"))
           and os.path.isfile(os.path.join(tmp, "20260101-100000_m1_4096.log")), "trash: manifest holds the row; its live recording moved; the log shared with the other repeat stays")
        md = open(os.path.join(tmp, "20260101-100000.md"), encoding="utf-8").read()
        ok(md == bench_fit.report_md([multi[0], multi[2]], [0.25]) + "\n" and "cancelled" not in md, "trash: the .md table is rebuilt without the removed run")
        ok(ids() == ["20260101-100000-0", "20260101-100000-1", "20260102-100000-0", "20260103-100000-0"] and [t["id"] for t in req(s1, "/api/trash")[1]["trash"]] == ["20260101-100000-1"]
           and req(s1, "/api/trash")[1]["trash"][0]["model"] == "m1", "trash: gone from the run list, present in GET /api/trash")
        ok(open(os.path.join(tmp, "history.csv")).read() == "time,model\n2026-01-01T10:00:00,m1\n", "trash: history.csv is left alone (no page reads it)")
        # single-row file and the rest of the multi-row file: files move with their last row
        c, r = req(s1, DEL, {"ids": ["20260102-100000-0", "20260101-100000-0", "20260101-100000-1"]})
        left = sorted(n for n in os.listdir(tmp) if n not in ("trash", "live", "calls", "calls.jsonl", "history.csv"))
        ok(c == 200 and sorted(r["removed"]) == ["20260101-100000-0", "20260101-100000-1", "20260102-100000-0"] and r["refused"] == [] and left == ["20260103-100000.json"]
           and os.listdir(os.path.join(tmp, "live")) == ["20260103-100000_live-model_4096.jsonl"], f"trash: single-row file and last rows: json, md, logs, detail and live files all moved ({left})")
        tl = req(s1, "/api/trash")[1]["trash"]
        ok(len(tl) == 4 and ids() == ["20260103-100000-0"] and all(req(s1, f"/api/run/{i}")[0] == 404 for i in ("20260102-100000-0", "20260101-100000-0")), "trash: trashed runs are in no listing and have no detail page")
        m3 = next(t for t in tl if t["model"] == "m3")
        man = json.load(open(os.path.join(tmp, "trash", m3["trash_id"], "manifest.json"), encoding="utf-8"))
        ok(sorted(man["moved"]) == ["20260102-100000_m3_4096.log", "20260102-100000_m3_4096_hard.json", "20260102-100000_m3_4096_hard.txt", "live/20260102-100000_m3_4096.jsonl"], f"trash: everything that belonged to the run is in its manifest ({man['moved']})")
        # restore
        for bad in ("nope", "../x", "20260101-100000-0", tl[0]["trash_id"] + "/../..", "..\\..\\x"):
            c, r = req(s1, RES, {"trash_ids": [bad]})
            ok(c == 200 and r["restored"] == [] and r["refused"][0]["reason"] == "unknown trash id", f"trash: restore {bad!r} -> unknown trash id")
        ok(req(s1, RES, {"trash_ids": []})[0] == 400 and req(s1, RES, {"trash_ids": ["x"] * 201})[0] == 400 and req(s1, RES, {"ids": ["x"]})[0] == 400, "trash: restore validates its body")
        c, r = req(s1, RES, {"trash_ids": [m3["trash_id"]]})
        ok(c == 200 and r["restored"] == [{"trash_id": m3["trash_id"], "id": "20260102-100000-0"}] and not os.path.exists(os.path.join(tmp, "trash", m3["trash_id"])), "trash: a single-row run is restored and its trash folder is gone")
        c, r = req(s1, RES, {"trash_ids": [t["trash_id"] for t in tl if t["model"] != "m3"]})
        t1 = tree()
        ok(c == 200 and len(r["restored"]) == 3 and r["refused"] == [] and {k: v for k, v in t1.items() if k != "calls.jsonl"} == {k: v for k, v in t0.items() if k != "calls.jsonl"},
           f"trash: restoring everything puts every file back identically ({sorted(set(t1) ^ set(t0)) or 'same files'}; {[k for k in t0 if t1.get(k) != t0[k]] or 'same bytes'})")
        ok(open(os.path.join(tmp, "20260101-100000.json"), encoding="utf-8").read() == raw0 and ids() == sorted(["20260101-100000-0", "20260101-100000-1", "20260101-100000-2", "20260102-100000-0", "20260103-100000-0"])
           and req(s1, "/api/trash")[1]["trash"] == [] and os.listdir(os.path.join(tmp, "trash")) == [], "trash: ids and the multi-row file are as before; the trash is empty")
        # out-of-order restore still returns rows to their places
        r = req(s1, DEL, {"ids": ["20260101-100000-0"]})[1]; a = r["trash_ids"][0]
        time.sleep(1.1)
        r = req(s1, DEL, {"ids": ["20260101-100000-0"]})[1]; b = r["trash_ids"][0]          # the former row 1
        req(s1, RES, {"trash_ids": [a]}); req(s1, RES, {"trash_ids": [b]})
        ok(open(os.path.join(tmp, "20260101-100000.json"), encoding="utf-8").read() == raw0, "trash: rows restored in another order still land in their original positions")
        # a remote device with a session may delete
        s3._test_client = "192.168.0.50"
        good, _msg, sid = au.login("192.168.0.50", "trash test password")
        c, r = req(s3, DEL, {"ids": ["20260102-100000-0"]}, cookie=f"{COOKIE}={sid}")
        ok(good and c == 200 and r["removed"] == ["20260102-100000-0"], "trash: a logged-in remote device may delete")
        s3._test_client = None
        req(s1, RES, {"trash_ids": r["trash_ids"]})
        ok(not [n for n in os.listdir(tmp) if n.endswith(".trash-tmp")] and not ctl.children, "trash: no temp file left, nothing spawned")
    finally:
        for s in (s1, s2, s3):
            s.shutdown(); s.server_close()
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_cache(ok, tmp0):
    """Derived-result caches: identical bytes on a repeat call, and the answer follows every change to the results folder."""
    import tempfile, urllib.request, urllib.error, shutil
    tmp = tempfile.mkdtemp(prefix="dash-cache-")
    try:
        def row(t, model, ctx, **kw):
            return dict({"time": t, "model": model, "ctx": ctx, "repeat": 1, "seed": 42, "temperature": 0.0, "tests": "gen,tools", "error": "",
                         "module_status": {"gen": "ok", "tools": "ok"}, "gen_tps": 20.5, "tools_ok": 9, "tools_total": 10}, **kw)
        def put(name, rows):
            with open(os.path.join(tmp, name + ".json"), "w", encoding="utf-8") as f:
                json.dump({"meta": {"stamp": name}, "rows": rows}, f, indent=2)
        put("20260101-100000", [row("2026-01-01T10:00:00", "m1", 4096)])
        put("20260102-100000", [row("2026-01-02T10:00:00", "m2", 4096)])
        mp = os.path.join(tmp0, "cache-models.json")
        json.dump({"models": {"good": {"ctx": [4096], "path": "y"}}}, open(mp, "w"))
        ctl = Control(tmp, True, mp)
        ctl.port_busy = lambda port=BENCH_PORT: False
        ctl.build_cmd = ctl.build_tune_cmd = lambda args: (_ for _ in ()).throw(RuntimeError("the cache self-test must never spawn"))
        srv = make_server(tmp, 0, ctl=ctl)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        def raw(path, body=None):
            h = {"Content-Type": "application/json", "X-Bench-Token": ctl.token} if body is not None else {}
            for attempt in range(4):
                try:
                    r = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}" + path, data=None if body is None else json.dumps(body).encode(), headers=h)
                    with urllib.request.urlopen(r, timeout=10) as resp:
                        return resp.status, resp.read()
                except urllib.error.HTTPError as e:
                    return e.code, e.read()
                except (ConnectionError, TimeoutError, urllib.error.URLError):
                    if attempt == 3:
                        raise
                    time.sleep(0.3)
        routes = ["/api/runs", "/api/configs", "/api/ranks", "/api/leaderboard?by=total", "/api/leaderboard?by=m:tools", "/api/leaderboard?by=m:tools&unit=run"]
        runs = lambda: len(json.loads(raw("/api/runs")[1])["rows"])
        first = {r: raw(r) for r in routes}
        ok(all(c == 200 for c, _b in first.values()) and all(raw(r) == first[r] for r in routes), "cache: every cached route returns identical bytes on a repeat call")
        ok(len(json.loads(raw("/api/configs")[1])["configs"]) == 2 and runs() == 2, "cache: two runs listed")
        ok(raw("/api/configs?models=m1") != raw("/api/configs") and len(json.loads(raw("/api/configs?models=m1")[1])["configs"]) == 1, "cache: the query string is part of the key")
        time.sleep(0.05)
        put("20260103-100000", [row("2026-01-03T10:00:00", "m3", 4096)])
        ok(runs() == 3 and len(json.loads(raw("/api/configs")[1])["configs"]) == 3 and raw("/api/ranks") != first["/api/ranks"]
           and raw("/api/leaderboard?by=total") != first["/api/leaderboard?by=total"], "cache: a result file added changes every derived answer")
        a = raw("/api/configs")
        ok(raw("/api/configs") == a, "cache: repeat call after the change is again identical")
        put("20260103-100000", [row("2026-01-03T10:00:00", "m3", 4096, gen_tps=99.0, tools_ok=10)])
        ok(raw("/api/configs") != a and b"99" in raw("/api/runs")[1], "cache: a result file changed in place changes the answer")
        ok(raw("/api/leaderboard?by=nope")[0] == 400 and raw("/api/leaderboard?by=nope")[0] == 400, "cache: an error answer is never served from the cache as success")
        before = raw("/api/runs")
        c, r = raw("/api/control/delete-runs", {"ids": ["20260101-100000-0"]})
        d = json.loads(r)
        ok(c == 200 and d["removed"] and runs() == 2 and raw("/api/runs") != before and len(json.loads(raw("/api/configs")[1])["configs"]) == 2, "cache: a deleted run leaves every derived answer")
        c, r = raw("/api/control/restore-runs", {"trash_ids": d["trash_ids"]})
        ok(c == 200 and runs() == 3 and len(json.loads(raw("/api/configs")[1])["configs"]) == 3, "cache: a restored run is back in every derived answer")
        # recordings: only those a result row names are read by a cached route, so a growing unreferenced one changes nothing
        os.makedirs(os.path.join(tmp, "live"), exist_ok=True)
        lp = lambda n: os.path.join(tmp, "live", n + ".jsonl")
        def append(n, ev):
            with open(lp(n), "a", encoding="utf-8") as f:
                f.write(json.dumps(ev) + "\n")
        append("busy1", {"ev": "run_start", "t": 0})
        put("20260104-100000", [row("2026-01-04T10:00:00", "m4", 4096, live_file="live/ref1.jsonl")])
        time.sleep(0.05)
        warm = {r: raw(r) for r in routes}
        ok(all(c == 200 for c, _b in warm.values()) and all(raw(r) == warm[r] for r in routes), "cache: warm again after adding a run that names a recording")
        for i in range(3):
            append("busy1", {"ev": "request", "id": i, "module": "tools", "label": f"tools {i + 1}"})
        append("busy2", {"ev": "run_start", "t": 0})
        ok(all(raw(r) == warm[r] for r in routes), "cache: appending to a recording no row names, and adding another, change no cached route")
        os.remove(lp("busy2"))
        ok(all(raw(r) == warm[r] for r in routes), "cache: removing a recording no row names changes no cached route")
        ok(json.loads(raw("/api/configs")[1])["recorded"] == 0, "cache: the named recording does not exist yet")
        append("ref1", {"ev": "run_start", "t": 0})
        ok(raw("/api/runs") != warm["/api/runs"] and raw("/api/configs") != warm["/api/configs"] and json.loads(raw("/api/configs")[1])["recorded"] == 1,
           "cache: a recording a row names appearing changes the answers")
        w2 = {r: raw(r) for r in routes}
        append("ref1", {"ev": "request", "id": 1, "module": "tools", "label": "tools 1"})
        append("ref1", {"ev": "response", "id": 1, "gen_tokens": 7, "prompt_tokens": 3, "wall_s": 1.5})
        append("ref1", {"ev": "module_end", "module": "tools", "seconds": 12.5})
        ok(raw("/api/runs") != w2["/api/runs"] and raw("/api/configs") != w2["/api/configs"], "cache: appending to a recording a row names changes the answers that read it")
        w3 = raw("/api/runs")
        os.remove(lp("ref1"))
        ok(raw("/api/runs") != w3 and json.loads(raw("/api/configs")[1])["recorded"] == 0, "cache: a named recording removed changes the answers")
        S = Results(tmp)
        s1 = S.sig()
        ok(len(s1) == 40 and all(ch in "0123456789abcdef" for ch in s1) and S.sig() == s1, "cache: the signature is a stable sha1 hex digest")
        # one compute for two simultaneous cold requests; a failing owner hands over to the waiter
        mm, calls = Memo(4), []
        def work(fail=False):
            body, own = mm.claim("k")
            if body is None:
                try:
                    calls.append(1)
                    time.sleep(0.3)
                    if fail:
                        raise RuntimeError("boom")
                    mm.put("k", b"answer")
                except RuntimeError:
                    pass
                finally:
                    if own:
                        mm.release("k")
        ts = [threading.Thread(target=work) for _ in range(2)]
        [t.start() for t in ts]
        [t.join(10) for t in ts]
        ok(len(calls) == 1 and mm.get("k") == b"answer", "cache: two simultaneous cold requests for one key compute once")
        mm, calls = Memo(4), []
        ts = [threading.Thread(target=work, args=(True,)), threading.Thread(target=work)]
        ts[0].start()
        time.sleep(0.1)
        ts[1].start()
        [t.join(10) for t in ts]
        ok(len(calls) == 2 and mm.get("k") == b"answer" and not mm._busy, "cache: a failing owner does not deadlock the waiter, which computes itself")
        R = Results(tmp)
        sp = os.path.join(tmp0, "scoring-cache.json")
        R.scoring_file = sp
        json.dump({"domains": {"x": {"weight": 1, "modules": {"tools": 1}}}}, open(sp, "w"))
        g0 = R.sig()
        ok(R.sig() == g0, "cache: the signature is stable while nothing changes")
        time.sleep(0.05)
        json.dump({"domains": {"x": {"weight": 1, "modules": {"gen": 1}}}}, open(sp, "w"))
        ok(R.sig() != g0, "cache: a changed scoring.json changes the signature")
        # /api/control/info is never served from a cache: models file and active state show at once
        names = lambda: [m["name"] for m in json.loads(raw("/api/control/info")[1])["models"]]
        ok(names() == ["good"], "cache: info lists the models file")
        json.dump({"models": {"good": {"ctx": [4096], "path": "y"}, "extra": {"ctx": [2048], "path": "z"}}}, open(mp, "w"))
        ok(names() == ["good", "extra"], "cache: info follows a changed models file at once")
        ctl.children["c1"] = Child(type("P", (), {"poll": lambda self: None})(), "c1", "bench")
        ok(json.loads(raw("/api/control/info")[1])["active"] == "c1", "cache: info shows an active call at once")
        ctl.children.clear()
        ok(json.loads(raw("/api/control/info")[1])["active"] is None, "cache: info shows the call ended at once")
        srv.shutdown()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_fill(ok):
    """Request inspector: prompts missing from recordings made by the old recorder, rebuilt only when verified."""
    import tempfile, shutil, urllib.request, urllib.error
    defs = test_defs()
    ok(defs is not None and set(defs["fps"]) == {"gen", "tools", "sast", "sqli", "xss"} and len(defs["tools"]) == 10 and len(defs["code"]["sast"]) == 20
       and test_defs() is defs, "fill: today's test definitions load through a fresh child process and are cached")
    ok({"suites/__init__.py", "suites/selftest_v1.py", "suites/selftest_v1_1.py"} <= {n for n, *_ in _defs[0]},
       "suites: the cached test definitions are refreshed when suites/__init__.py or a pack file changes, appears or goes")
    tmp = tempfile.mkdtemp(prefix="dash-fill-")
    try:
        os.makedirs(os.path.join(tmp, "live"))
        sysm = {"role": "system", "content": "PREFIX\n\n" + defs["code_system"]}
        sast_ids, xss_ids = list(defs["code"]["sast"])[:4], list(defs["code"]["xss"])[:3]
        def recording(name, old, sast_first=None, with_scores=True, ended=True):
            ev, rid = [{"t": 1, "ev": "run_start", "v": 1, "model": "m", "ctx": 4096}], 0
            for mod, ids in (("sast", sast_ids), ("xss", xss_ids)):
                ev.append({"t": 2, "ev": "module_start", "module": mod})
                for k, cid in enumerate(ids):
                    rid += 1
                    user = defs["code"][mod][cid] if not (mod == "sast" and k == 0 and sast_first) else sast_first
                    msgs = [sysm, {"role": "user", "content": user}]
                    ev.append({"t": 3, "ev": "request", "id": rid, "module": mod, "label": f"{mod} {cid}", "n_messages": 2, "new_messages": msgs if (k == 0 or not old) else [], "tools": [], "max_tokens": 4000})
                    ev.append({"t": 4, "ev": "response", "id": rid, "content": '{"findings": []}', "finish_reason": "stop"})
                if with_scores:
                    ev += [{"t": 5, "ev": "score", "module": mod, "label": f"{mod} {cid}", "checks": [{"id": "x", "name": "n", "ok": True}]} for cid in ids]
            ev.append({"t": 6, "ev": "module_start", "module": "tools"})
            for k in range(1, 4):
                rid += 1
                ev.append({"t": 7, "ev": "request", "id": rid, "module": "tools", "label": f"tools {k}", "n_messages": 2,
                           "new_messages": [{"role": "system", "content": "T"}, {"role": "user", "content": defs["tools"][k - 1]}] if (k == 1 or not old) else [], "tools": ["list_hosts"]})
            ev.append({"t": 8, "ev": "module_start", "module": "prefill"})
            for k in (1, 2):
                rid += 1
                ev.append({"t": 9, "ev": "request", "id": rid, "module": "prefill", "label": f"prefill {k}", "n_messages": 2, "new_messages": [{"role": "user", "content": "LOG"}] if (k == 1 or not old) else []})
            ev.append({"t": 10, "ev": "module_start", "module": "agent"})
            rid += 1
            ev.append({"t": 11, "ev": "request", "id": rid, "module": "agent", "label": "agent turn 1", "n_messages": 2, "new_messages": [sysm, {"role": "user", "content": "go"}]})
            rid += 1
            ev.append({"t": 12, "ev": "request", "id": rid, "module": "agent", "label": "agent turn 2", "n_messages": 4, "new_messages": [{"role": "assistant", "content": ""}, {"role": "tool", "content": "x"}]})
            if ended:
                ev.append({"t": 13, "ev": "run_end", "status": "ok"})
            with open(os.path.join(tmp, "live", name + ".jsonl"), "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(e) + "\n" for e in ev))
        def row(stamp, model, fps):
            return {"time": "2026-01-01T10:00:00", "model": model, "ctx": 4096, "error": "", "module_status": {"sast": "ok"}, "module_fps": fps, "live_file": f"live/{stamp}_{model}_4096.jsonl"}
        cur = {m: defs["fps"][m] for m in ("sast", "xss", "tools")}
        recording("20260101-100000_same_4096", old=True)
        recording("20260101-100000_changed_4096", old=True)
        recording("20260102-100000_norow_4096", old=True, with_scores=False, ended=False)
        recording("20260103-100000_fixed_4096", old=False)
        recording("20260104-100000_edited_4096", old=True, sast_first=defs["code"]["sast"][sast_ids[0]] + " (an older wording)")
        json.dump({"meta": {}, "rows": [row("20260101-100000", "same", cur), row("20260101-100000", "changed", dict(cur, sast="000000000000"))]}, open(os.path.join(tmp, "20260101-100000.json"), "w"))
        json.dump({"meta": {}, "rows": [row("20260103-100000", "fixed", cur)]}, open(os.path.join(tmp, "20260103-100000.json"), "w"))
        json.dump({"meta": {}, "rows": [row("20260104-100000", "edited", cur)]}, open(os.path.join(tmp, "20260104-100000.json"), "w"))
        R = Results(tmp)
        f = R.live_fill("20260101-100000_same_4096")
        ok(sorted(map(int, f["prompts"])) == [2, 3, 4, 6, 7, 9, 10] and sorted(map(int, f["missing"])) == [12], f"fill: every unrecorded sast / xss / tools case of an old recording is rebuilt; prefill is not ({sorted(map(int, f['prompts']))})")
        p3 = f["prompts"]["3"]
        ok(p3["messages"][0] == sysm and p3["messages"][1] == {"role": "user", "content": defs["code"]["sast"][sast_ids[2]]} and "reconstructed from the test definition" in p3["note"]
           and "same test version" in p3["note"], "fill: a rebuilt prompt is this case's own file, with the run's recorded system message (prefix included), and is labelled")
        ok(f["prompts"]["6"]["messages"][1]["content"] == defs["code"]["xss"][xss_ids[1]] and f["prompts"]["9"]["messages"] == [{"role": "system", "content": "T"}, {"role": "user", "content": defs["tools"][1]}]
           and f["prompts"]["2"]["messages"][1]["content"] != f["prompts"]["3"]["messages"][1]["content"], "fill: xss and tools cases get their own prompt, never another case's")
        ok("prefill" in f["missing"]["12"] and "recorder bug fixed on " + RECORDER_FIX in f["missing"]["12"] and f["scores"] == {}, "fill: what cannot be rebuilt says so, with the date of the recorder fix")
        f = R.live_fill("20260101-100000_changed_4096")
        ok(sorted(map(int, f["missing"])) == [2, 3, 4, 12] and all("test has changed since this run" in f["missing"][k] for k in ("2", "3", "4")) and sorted(map(int, f["prompts"])) == [6, 7, 9, 10],
           "fill: a module whose fingerprint differs from today's is not rebuilt; the run's other modules are")
        f = R.live_fill("20260104-100000_edited_4096")
        ok(all("does not reproduce this run's first recorded case" in f["missing"][k] for k in ("2", "3", "4")) and "6" in f["prompts"], "fill: if today's definition does not reproduce the recorded first case, nothing of that module is rebuilt")
        f = R.live_fill("20260103-100000_fixed_4096")
        ok(f["prompts"] == {} and f["missing"] == {} and f["scores"] == {}, "fill: a recording made by the fixed recorder needs nothing")
        f = R.live_fill("20260102-100000_norow_4096")
        ok("2" in f["prompts"] and "result row is not written yet" in f["prompts"]["2"]["note"], "fill: a run without a result row yet is rebuilt on the first-case check alone, and says so")
        sc = f["scores"]
        ok(set(sc) == {f"sast {c}" for c in sast_ids} | {f"xss {c}" for c in xss_ids} and all(v["provisional"] and v["checks"] for v in sc.values())
           and any(not all(c["ok"] for c in v["checks"]) for v in sc.values()), f"fill: answered code cases without a score event get a provisional outcome from the test's own scoring ({len(sc)})")
        ok({"--suite", "--guard", "--no-guard"} <= ALLOWED_FLAGS, "suites: the launch allow-list accepts --suite, --guard and --no-guard")
        sfps = dict(cur, sast="aaaaaaaaaaaa", xss="bbbbbbbbbbbb", tools="cccccccccccc")
        sdefs = dict(defs, suites={"agentic:1.1": {"fps": sfps, "code_system": "AGENTIC SYSTEM"}})
        ok(row_defs(sdefs, {"suite": "agentic", "suite_v": "1.1"}) == (sfps, "AGENTIC SYSTEM") and row_defs(sdefs, {})[0] is defs["fps"]
           and row_defs(sdefs, {"suite": "agentic", "suite_v": "9"}) == ({}, None), "suites: a row's fingerprints and system prompt are its suite's; absent = baseline; an unknown suite has none")
        gfps = dict(sfps, sast="dddddddddddd")
        gdefs = dict(defs, suites={"agentic:1.1": {"fps": sfps, "code_system": "A"}, "agentic:1.1|g": {"fps": gfps, "code_system": "AG"}})
        ok(row_defs(gdefs, {"suite": "agentic", "suite_v": "1.1", "guard": True}) == (gfps, "AG") and row_defs(gdefs, {"suite": "agentic", "suite_v": "1.1", "guard": False}) == (sfps, "A"),
           "suites: a row run with the guard on is compared with its suite's guarded fingerprints")
        import subprocess       # the real DEFS_SCRIPT over the self-test packs, after a pack that does not load
        r = subprocess.run([sys.executable, "-c", "import suites\n_av = suites.available\nsuites.available = lambda: [{'suite': 'aaa', 'version': '1'}] + _av(selftest=True)\n" + DEFS_SCRIPT],
                           cwd=HERE, capture_output=True, timeout=90, env=dict(os.environ, PYTHONIOENCODING="utf-8"), stdin=subprocess.DEVNULL)
        ds = json.loads(r.stdout.decode("utf-8")).get("suites", {}) if r.returncode == 0 else {}
        s0, s1 = ds.get("selftest:1", {}), ds.get("selftest:1|g", {})
        ok(s0 and s1 and s0["fps"]["gen"] == s1["fps"]["gen"] and s0["fps"]["sast"] != s1["fps"]["sast"] and "SUITE-GUARD" in s1["code_system"] and "SUITE-GUARD" not in s0["code_system"],
           f"suites: DEFS_SCRIPT computes each pack's fingerprints with the guard off and on; a pack that does not load is skipped alone ({sorted(ds)})")
        recording("20260105-100000_suiteok_4096", old=True)
        recording("20260105-100000_suitebase_4096", old=True)
        srow = lambda m, fp: dict(row("20260105-100000", m, fp), suite="agentic", suite_v="1.1")
        json.dump({"meta": {}, "rows": [srow("suiteok", sfps), srow("suitebase", cur)]}, open(os.path.join(tmp, "20260105-100000.json"), "w"))
        saved = list(_defs)
        try:
            _defs[1] = sdefs        # the cached definitions (same file signature), with a suite entry
            R = Results(tmp)
            f1, f2 = R.live_fill("20260105-100000_suiteok_4096"), R.live_fill("20260105-100000_suitebase_4096")
        finally:
            _defs[:] = saved
        ok(len(f1["prompts"]) == 7 and all("test has changed since this run" in f2["missing"][k] for k in ("2", "3", "4")),
           "suites: an agentic row with its suite's fingerprints is current; with the baseline fingerprints it is not")
        ok(R.live_fill("nope") is None, "fill: unknown recording -> None")
        srv = make_server(tmp, 0)
        srv.ctl.port_busy = lambda port=BENCH_PORT: False
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            def get(path):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}{path}", timeout=20) as r:
                        return r.status, json.loads(r.read())
                except urllib.error.HTTPError as e:
                    return e.code, None
            c, j = get("/api/live/20260101-100000_same_4096/fill")
            ok(c == 200 and len(j["prompts"]) == 7 and j["recorder_fix"] == RECORDER_FIX, "fill: served at /api/live/<id>/fill")
            import suites
            _av, bl = suites.available, {"suite": "baseline", "version": "1", "dev": False}
            fake = {"suite": "agentic", "version": "3a", "dev": True, "base": "agentic:3"}
            bl.update(summary="The tests as shipped: no pack changes the prompts, tools or settings.", settings={})
            try:
                suites.available = lambda: [dict(fake)]
                c, j = get("/api/suites")
                suites.available = lambda: 1 / 0
                c2, j2 = get("/api/suites")
            finally:
                suites.available = _av
            got = (j or {}).get("suites") or []
            ok(c == 200 and len(got) == 2 and got[0] == bl and {k: got[1].get(k) for k in fake} == fake,
               f"suites: GET /api/suites lists baseline first, then the packs ({j})")
            pk = got[-1] if got else {}
            ok(pk.get("summary", "").startswith("Agentic suite v3a: v3 plus the cut-off guard") and "\n" not in pk["summary"] and len(pk["summary"]) <= 600
               and pk.get("settings") == {"cutoff_guard": True}, f"suites: a pack entry carries its docstring as summary and its own SETTINGS ({pk})")
            ok(c2 == 200 and j2 == {"suites": [bl]}, f"suites: GET /api/suites lists baseline alone when the packs cannot be read ({j2})")
            ok(all(get(p)[0] == 404 for p in ("/api/live/nope/fill", "/api/live/..%2f..%2fdashboard.py/fill", "/api/live/20260101-100000_same_4096/fill/x", "/api/live/20260101-100000_same_4096/other")), "fill: unknown ids and traversal are 404")
        finally:
            srv.shutdown(); srv.server_close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def selftest_attempts(ok):
    """Retried and added modules: every reader counts a module's last attempt only, shows the earlier ones, and answers
    exactly as before for recordings without attempts (literals captured from the code before attempts existed)."""
    import tempfile, shutil
    import scores
    defs = test_defs()
    tmp = tempfile.mkdtemp(prefix="dash-attempts-")
    try:
        os.makedirs(os.path.join(tmp, "live"))

        def write(name, evs, mode="wb"):
            with open(os.path.join(tmp, "live", name + ".jsonl"), mode) as f:
                f.write("".join(json.dumps(e) + "\n" for e in evs).encode("utf-8"))
        # an old-style recording: no "attempt", no plan
        ev = [{"t": 100, "ev": "run_start", "v": 1, "model": "old", "ctx": 4096, "tests": ["tools", "hard"]},
              {"t": 101, "ev": "module_start", "module": "tools", "total": 3}]
        for k in (1, 2, 3):
            ev += [{"t": 101 + k, "ev": "request", "id": k, "module": "tools", "label": f"tools {k}", "n_messages": 2, "new_messages": [{"role": "user", "content": f"q{k}"}]},
                   {"t": 101.5 + k, "ev": "response", "id": k, "content": "x", "gen_tokens": 10 * k, "prompt_tokens": 100, "wall_s": 0.5 * k},
                   {"t": 101.6 + k, "ev": "score", "module": "tools", "label": f"tools {k}", "checks": [{"id": "c", "name": "made a tool call", "ok": k != 2}]}]
        ev += [{"t": 106, "ev": "module_end", "module": "tools", "seconds": 4.5}, {"t": 107, "ev": "module_start", "module": "hard"},
               {"t": 108, "ev": "request", "id": 4, "module": "hard", "label": "hard turn 1", "n_messages": 2, "new_messages": [{"role": "user", "content": "go"}]},
               {"t": 109, "ev": "response", "id": 4, "content": "y", "gen_tokens": 7, "prompt_tokens": 50, "wall_s": 1.25},
               {"t": 109.5, "ev": "tool_result", "id": 4, "content": "r"}, {"t": 110, "ev": "module_end", "module": "hard", "seconds": 3},
               {"t": 111, "ev": "run_end", "status": "ok"}]
        write("20260201-090000_old_4096", ev)
        # tools run twice (attempt 2 scores differently), hard once, sast added mid-run and retried (attempt 2 in progress)
        sids = list(defs["code"]["sast"])[:2] if defs else ["s01", "s02"]
        ev, rid = [{"t": 1, "ev": "run_start", "v": 1, "model": "retry", "ctx": 4096, "tests": ["tools", "hard"]}], [0]

        def turn(module, label, att, gen, passed=None):
            rid[0] += 1
            a = {"attempt": att} if att > 1 else {}
            out = [dict({"t": 2, "ev": "request", "id": rid[0], "module": module, "label": label, "n_messages": 2, "new_messages": [{"role": "user", "content": label}]}, **a),
                   dict({"t": 3, "ev": "response", "id": rid[0], "content": '{"findings": []}', "gen_tokens": gen, "prompt_tokens": 10 * gen, "wall_s": 1.0}, **a)]
            if passed is not None:
                out.append(dict({"t": 4, "ev": "score", "module": module, "label": label, "checks": [{"id": "c", "name": "made a tool call", "ok": passed}]}, **a))
            return out
        ev.append({"t": 2, "ev": "module_start", "module": "tools", "total": 3})
        for k in (1, 2, 3):
            ev += turn("tools", f"tools {k}", 1, 10, True)
        ev += [{"t": 5, "ev": "module_end", "module": "tools", "seconds": 5},
               {"t": 5, "ev": "test_retry", "id": "c1", "module": "tools", "attempt": 2, "prev_s": 5},
               {"t": 5, "ev": "plan", "modules": ["tools", "tools", "hard"], "done": 1, "reason": "retry", "id": "c1"},
               {"t": 6, "ev": "module_start", "module": "tools", "total": 3, "attempt": 2}]
        for k in (1, 2, 3):
            ev += turn("tools", f"tools {k}", 2, 20, k != 2)
        ev += [{"t": 7, "ev": "module_end", "module": "tools", "seconds": 7, "attempt": 2}, {"t": 8, "ev": "module_start", "module": "hard"}]
        ev += turn("hard", "hard turn 1", 1, 5)
        ev += [{"t": 9, "ev": "module_end", "module": "hard", "seconds": 3},
               {"t": 9, "ev": "test_added", "id": "c2", "module": "sast"},
               {"t": 9, "ev": "plan", "modules": ["tools", "tools", "hard", "sast"], "done": 3, "reason": "add", "id": "c2"},
               {"t": 10, "ev": "module_start", "module": "sast"}]
        for cid in sids:
            ev += turn("sast", f"sast {cid}", 1, 30)        # answered, never scored: the retry cut the attempt
        ev += [{"t": 11, "ev": "module_end", "module": "sast", "seconds": 4},
               {"t": 11, "ev": "test_retry", "id": "c3", "module": "sast", "attempt": 2, "prev_s": 4},
               {"t": 11, "ev": "problem", "kind": "cmd_refused", "id": "c4", "op": "add", "module": "sast", "reason": "pending"},
               {"t": 11, "ev": "plan", "modules": ["tools", "tools", "hard", "sast", "sast"], "done": 3, "reason": "retry", "id": "c3"},
               {"t": 12, "ev": "module_start", "module": "sast", "attempt": 2}]
        for cid in sids:
            ev += turn("sast", f"sast {cid}", 2, 30)
        write("20260201-100000_retry_4096", ev)
        base = {"ctx": 4096, "error": ""}
        old = dict(base, time="2026-02-01T09:00:00", model="old", tests="tools,hard", module_status={"tools": "ok", "hard": "ok"}, tools_ok=2, tools_total=3,
                   hard_score=5, live_file="live/20260201-090000_old_4096.jsonl")
        edits = [{"t": 5, "op": "retry", "module": "tools", "id": "c1", "by": "user"}, {"t": 9, "op": "add", "module": "sast", "id": "c2", "by": "agent"}]
        rt = dict(base, time="2026-02-01T10:00:00", model="retry", tests="tools,hard", tools_ok=2, tools_total=3, hard_score=4, sast_tp=1, sast_f1=0.5,
                  tools_attempts=2, tools_attempts_log=[{"attempt": 1, "ended": "retry", "tools_ok": 3, "s": 5}], run_edits=edits, run_edited=True,
                  live_file="live/20260201-100000_retry_4096.jsonl")
        rt2 = dict(rt, time="2026-02-01T11:00:00", model="retry2", tests="tools,hard,sast", module_status={"tools": "ok", "hard": "ok", "sast": "ok"})
        rt2.pop("live_file")
        json.dump({"meta": {}, "rows": [old]}, open(os.path.join(tmp, "20260201-090000.json"), "w"))
        json.dump({"meta": {}, "rows": [rt, rt2]}, open(os.path.join(tmp, "20260201-100000.json"), "w"))
        R = Results(tmp)
        rows, index = R.snapshot()
        by = {r["model"]: r for r in rows}
        # ---- the old-style recording answers exactly as before
        ok(by["old"]["modules"] == ["tools", "hard"] and R.run_stats(by["old"]) == {
            'modules': {'tools': {'turns': 3, 'gen_tokens': 60, 'prompt_tokens': 300, 'seconds': 4.5}, 'hard': {'turns': 1, 'gen_tokens': 7, 'prompt_tokens': 50, 'seconds': 3}},
            'cases': {'tools 1': {'turns': 1, 'gen_tokens': 10, 'prompt_tokens': 100, 'seconds': 0.5}, 'tools 2': {'turns': 1, 'gen_tokens': 20, 'prompt_tokens': 100, 'seconds': 1.0},
                      'tools 3': {'turns': 1, 'gen_tokens': 30, 'prompt_tokens': 100, 'seconds': 1.5}, 'hard turn 1': {'turns': 1, 'gen_tokens': 7, 'prompt_tokens': 50, 'seconds': 1.25}},
            'recorded': True}, "attempts: an old-style recording's run_stats is exactly the previous answer")
        c = R._cases_of(by["old"], "tools", index)
        ok([(x["id"], x["outcome"], x["detail"]) for x in c["cases"]] == [('t01', 'pass', ''), ('t02', 'fail', 'failed: made a tool call'), ('t03', 'pass', '')]
           and [(x["id"], x["outcome"]) for x in R.cases_for({by["old"]["id"]}, "tools")[by["old"]["id"]]["cases"]] == [('t01', 'pass'), ('t02', 'fail'), ('t03', 'pass')]
           and [(x["id"], x["pass"], x["fail"], x["n"], x["stats"]["gen_tokens"]) for x in R.config_cases([by["old"]], index, "tools")["cases"]] == [
               ('t01', 1, 0, 1, {'mean': 10.0, 'min': 10, 'max': 10, 'n': 1}), ('t02', 0, 1, 1, {'mean': 20.0, 'min': 20, 'max': 20, 'n': 1}), ('t03', 1, 0, 1, {'mean': 30.0, 'min': 30, 'max': 30, 'n': 1})],
           "attempts: an old-style recording's cases, /api/cases and config cases are exactly the previous answers")
        ll = {x["id"]: x for x in R.live_list()}
        lo = {k: v for k, v in ll["20260201-090000_old_4096"].items() if k not in ("active", "waiting", "run_start", "size")}
        ok(lo == {'id': '20260201-090000_old_4096', 'last_t': 111, 'ended': True, 'end_status': 'ok', 'held': False, 'ending': None, 'force_ending': None}
           and R.live_fill("20260201-090000_old_4096") == {'prompts': {}, 'missing': {}, 'scores': {}, 'recorder_fix': RECORDER_FIX},
           f"attempts: an old-style recording's live list entry and fill are exactly the previous answers ({sorted(lo)})")
        # ---- the retried run: last attempt counted, every attempt shown
        st = R.run_stats(by["retry"])
        ok(st["modules"]["tools"] == {"turns": 3, "gen_tokens": 60, "prompt_tokens": 600, "seconds": 7, "attempts": 2, "all_turns": 6, "all_gen_tokens": 90,
                                      "all_prompt_tokens": 900, "all_seconds": 12}
           and st["modules"]["hard"] == {"turns": 1, "gen_tokens": 5, "prompt_tokens": 50, "seconds": 3}
           and st["modules"]["sast"] == {"turns": 2, "gen_tokens": 60, "prompt_tokens": 600, "attempts": 2, "all_turns": 4, "all_gen_tokens": 120, "all_prompt_tokens": 1200, "all_seconds": 4}
           and st["cases"]["tools 2"] == {"turns": 1, "gen_tokens": 20, "prompt_tokens": 200, "seconds": 1.0}, f"attempts: run_stats counts the last attempt and adds the all_* totals: {st['modules']}")
        # ---- forced-final labels: a forced final is a turn of its module; pieces are their own labels (not folded)
        ff = [{"t": 1, "ev": "run_start", "v": 1, "model": "ffin", "ctx": 4096, "tests": ["hard"]}, {"t": 2, "ev": "module_start", "module": "hard", "total": 2}]
        ff += turn("hard", "hard turn 1", 1, 10) + turn("hard", "hard final", 1, 7) + turn("hard", "hard final continue 1", 1, 3) + turn("hard", "hard final re-ask 1", 1, 2)
        ff += [{"t": 9, "ev": "module_end", "module": "hard", "seconds": 4}]
        write("20260201-120000_ffin_4096", ff)
        json.dump({"meta": {}, "rows": [dict(base, time="2026-02-01T12:00:00", model="ffin", tests="hard", hard_score=1, live_file="live/20260201-120000_ffin_4096.jsonl")]},
                  open(os.path.join(tmp, "20260201-120000.json"), "w"))
        R2 = Results(tmp)
        r2, _ = R2.snapshot()
        sf = R2.run_stats(next(r for r in r2 if r["model"] == "ffin"))
        ok(sf["modules"]["hard"] == {"turns": 4, "gen_tokens": 22, "prompt_tokens": 220, "seconds": 4}
           and sf["cases"]["hard final"] == {"turns": 1, "gen_tokens": 7, "prompt_tokens": 70, "seconds": 1.0}
           and sf["cases"]["hard final continue 1"]["turns"] == 1 and sf["cases"]["hard final re-ask 1"]["turns"] == 1,
           f"forced final: run_stats counts it as a turn of its module, pieces stay separate labels: {sf}")
        c = R._cases_of(by["retry"], "tools", index)["cases"]
        cf = R.cases_for({by["retry"]["id"]}, "tools")[by["retry"]["id"]]["cases"]
        ok([(x["id"], x["outcome"]) for x in c] == [("t01", "pass"), ("t02", "fail"), ("t03", "pass")] and [(x["id"], x["outcome"]) for x in cf] == [("t01", "pass"), ("t02", "fail"), ("t03", "pass")],
           f"attempts: case lists have no duplicates and are attempt 2's: {[(x['id'], x['outcome']) for x in c]}")
        cc = R.config_cases([by["retry"]], index, "tools")["cases"]
        ok([(x["id"], x["pass"], x["fail"], x["n"], x["stats"]["gen_tokens"]["mean"]) for x in cc] == [("t01", 1, 0, 1, 20.0), ("t02", 0, 1, 1, 20.0), ("t03", 1, 0, 1, 20.0)],
           f"attempts: config cases count each case once, with the last attempt's statistics: {[(x['id'], x['n']) for x in cc]}")
        f = R.live_fill("20260201-100000_retry_4096")
        labs = {f"sast {cid}" for cid in sids}
        ok(set(f["scores"]) == labs and set(f.get("scores_by_attempt") or {}) == {"1"} and set(f["scores_by_attempt"]["1"]) == labs
           and all(v["provisional"] for v in f["scores_by_attempt"]["1"].values()), f"attempts: fill keeps the last attempt in scores and earlier ones in scores_by_attempt: {sorted(f.get('scores_by_attempt') or {})}")
        lr = ll["20260201-100000_retry_4096"]
        ok(lr.get("plan") == {"modules": ["tools", "tools", "hard", "sast", "sast"], "done": 3} and lr.get("edits") == 3 and lr.get("current_attempt") == 2,
           f"attempts: live list shows the latest plan, the accepted edits and the attempt in progress: {lr.get('plan')} {lr.get('edits')} {lr.get('current_attempt')}")
        write("20260201-100000_retry_4096", [{"t": 13, "ev": "module_end", "module": "sast", "seconds": 2, "attempt": 2},
                                             {"t": 13, "ev": "plan", "modules": ["tools", "tools", "hard", "sast", "sast"], "done": 5, "reason": "retry", "id": "c3"}], "ab")
        lr = {x["id"]: x for x in R.live_list()}["20260201-100000_retry_4096"]
        ok(lr.get("plan", {}).get("done") == 5 and lr.get("edits") == 3 and "current_attempt" not in lr,
           f"attempts: live list reads only what was appended (edits not counted twice; no attempt in progress after module_end): {lr.get('plan')} {lr.get('edits')}")
        write("20260201-100000_retry_4096", [{"t": 14, "ev": "test_dropped", "id": "c5", "module": "hard"},
                                             {"t": 14, "ev": "test_moved", "id": "c6", "module": "sast", "before": None},
                                             {"t": 14, "ev": "end_after", "id": "c7", "module": "sast", "on": True},
                                             {"t": 14, "ev": "test_dropped", "id": "c7", "module": "tools", "why": "end_after"},
                                             {"t": 14, "ev": "end_after", "id": "c8", "module": "sast", "on": False}], "ab")
        lr = {x["id"]: x for x in R.live_list()}["20260201-100000_retry_4096"]
        ok(lr.get("edits") == 7, f"attempts: live list counts test_dropped (not one with why), test_moved and end_after as edits: {lr.get('edits')}")
        # ---- a run waiting on one long model call stays live (#64)
        _now = time.time()
        _st = {"t": _now - 3000, "ev": "run_start", "v": 1, "model": "w", "ctx": 4096, "tests": ["hard"]}
        def _wl(name, last):
            write(name, [_st, last])
            return {x["id"]: x for x in R.live_list()}[name]
        w = _wl("w_req300", {"t": _now - 300, "ev": "request"})
        ok(w["active"] and w["waiting"], f"live: a request 300 s old is active and waiting: {w['active']} {w.get('waiting')}")
        w = _wl("w_ff300", {"t": _now - 300, "ev": "forced_final"})
        ok(w["active"] and w["waiting"], f"live: a forced_final 300 s old is active and waiting: {w['active']} {w.get('waiting')}")
        w = _wl("w_prob300", {"t": _now - 300, "ev": "problem"})
        ok(w["active"] and w["waiting"], f"live: a problem (HTTP retry) 300 s old is active and waiting: {w['active']} {w.get('waiting')}")
        w = _wl("w_hold300", {"t": _now - 300, "ev": "hold"})
        ok(not w["active"] and not w["waiting"], f"live: a hold 300 s old is not active: {w['active']} {w.get('waiting')}")
        w = _wl("w_big300", {"t": _now - 300, "ev": "request", "pad": "x" * 200000})
        ok(w["active"] and w["waiting"], f"live: a 200 KB last line 300 s old is active and waiting: {w['active']} {w.get('waiting')}")
        w = _wl("w_req2000", {"t": _now - 2000, "ev": "request"})
        ok(not w["active"] and not w["waiting"], f"live: a request 2000 s old is not active: {w['active']} {w.get('waiting')}")
        w = _wl("w_tool300", {"t": _now - 300, "ev": "response", "tool_calls": [{"name": "x"}]})
        ok(w["active"] and w["waiting"], f"live: a response with tool_calls 300 s old is active: {w['active']} {w.get('waiting')}")
        w = _wl("w_resp300", {"t": _now - 300, "ev": "response", "tool_calls": []})
        ok(not w["active"] and not w["waiting"], f"live: a response without tool_calls 300 s old is not active: {w['active']} {w.get('waiting')}")
        w = _wl("w_end", {"t": _now - 10, "ev": "run_end", "status": "ok"})
        ok(not w["active"] and not w["waiting"], f"live: run_end is never active: {w['active']} {w.get('waiting')}")
        # ---- a waiting run whose process died is not live past LIVE_ACTIVE_S (#79)
        import runqueue as _rq
        _pa, _pa_seen = _rq.pid_alive, []
        def _wlp(name, last, alive, pid=None, st=None):
            _rq.pid_alive = lambda pid_, created: (_pa_seen.append((pid_, created)), alive)[1]
            try:
                write(name, [st if st is not None else dict(_st, pid=pid, pid_created=1234567), last])
                return {x["id"]: x for x in R.live_list()}[name]
            finally:
                _rq.pid_alive = _pa
        _pids = lambda: {p_ for p_, _ in _pa_seen}      # live_list checks every live file: each run here has its own pid
        w = _wlp("w_dead300", {"t": _now - 300, "ev": "request"}, False, pid=4242)
        ok(not w["active"] and not w["waiting"] and (4242, 1234567) in _pa_seen,
           f"live: a request 300 s old from a dead process is not active: {w['active']} {w.get('waiting')} {_pa_seen}")
        w = _wlp("w_alive300", {"t": _now - 300, "ev": "request"}, True, pid=4243)
        ok(w["active"] and w["waiting"] and 4243 in _pids(), f"live: a request 300 s old from a live process is active and waiting: {w['active']} {w.get('waiting')}")
        del _pa_seen[:]
        w = _wlp("w_nopid300", {"t": _now - 300, "ev": "request"}, False, st=_st)
        ok(w["active"] and w["waiting"] and _pids() <= {4242, 4243}, f"live: a request 300 s old with no pid in run_start keeps today's rule: {w['active']} {w.get('waiting')} {_pids()}")
        w = _wlp("w_nullpc300", {"t": _now - 300, "ev": "request"}, False, st=dict(_st, pid=4245, pid_created=None))
        ok(w["active"] and w["waiting"] and 4245 not in _pids(), f"live: a null pid_created keeps today's rule: {w['active']} {w.get('waiting')} {_pids()}")
        w = _wlp("w_dead60", {"t": _now - 60, "ev": "request"}, False, pid=4244)
        ok(w["active"] and w["waiting"] and 4244 not in _pids(), f"live: a request 60 s old is active with no pid check: {w['active']} {w.get('waiting')} {_pids()}")
        ok("plan" not in ll["20260201-090000_old_4096"] and "edits" not in ll["20260201-090000_old_4096"] and "current_attempt" not in ll["20260201-090000_old_4096"],
           "attempts: no plan / edits / current_attempt for a recording without them")
        # ---- rows: the added module stays, the new fields pass through and are never metrics
        ok(by["retry"]["modules"] == ["tools", "hard", "sast"] and by["retry2"]["modules"] == ["tools", "hard", "sast"],
           f"attempts: an added module stays in the run's modules (named in tests, or only by run_edits): {by['retry']['modules']}")
        reg = {m["key"] for m in R.registry(rows)}
        ok(by["retry"]["run_edits"] == edits and by["retry"]["run_edited"] is True and by["retry"]["tools_attempts"] == 2 and by["retry"]["tools_attempts_log"][0]["attempt"] == 1
           and not reg & {"run_edits", "run_edited", "tools_attempts", "tools_attempts_log"} and "sast_f1" in reg,
           f"attempts: run_edits / run_edited / <m>_attempts / <m>_attempts_log reach the pages and are not metrics: {sorted(reg & {'run_edited', 'tools_attempts'})}")
        ok(not any(_non_metric(k) for k in ("scan_oos_attempts", "juice_oos_attempts", "scanplus_oos_attempts")) and _non_metric("hard_attempts_log"),
           "attempts: out-of-scope attempt counts stay metrics")
        sc = scores.cases({"modules": ["tools"]}, "tools", live_events=[e for e in ev if e.get("ev") == "score"])
        ok([(x["id"], x["outcome"]) for x in sc["cases"]] == [("t01", "pass"), ("t02", "fail"), ("t03", "pass")], "attempts: scores.cases keeps the last attempt of the events it is given")
        # a tools case with no score event: the cases after it keep their own statistics (looked up by case number, not position)
        ev = [{"t": 1, "ev": "run_start", "model": "gap", "ctx": 4096, "tests": ["tools"]}, {"t": 1, "ev": "module_start", "module": "tools", "total": 3}]
        for k in (1, 2, 3):
            ev += [{"t": 2, "ev": "request", "id": k, "module": "tools", "label": f"tools {k}"}, {"t": 3, "ev": "response", "id": k, "gen_tokens": 10 * k, "prompt_tokens": 1, "wall_s": 1.0}]
            if k != 2:
                ev.append({"t": 4, "ev": "score", "module": "tools", "label": f"tools {k}", "checks": [{"id": "c", "name": "made a tool call", "ok": True}]})
        write("20260201-120000_gap_4096", ev + [{"t": 5, "ev": "module_end", "module": "tools", "seconds": 3}, {"t": 6, "ev": "run_end", "status": "ok"}])
        json.dump({"meta": {}, "rows": [dict(base, time="2026-02-01T12:00:00", model="gap", tests="tools", module_status={"tools": "ok"}, tools_ok=2, tools_total=3,
                                             live_file="live/20260201-120000_gap_4096.jsonl")]}, open(os.path.join(tmp, "20260201-120000.json"), "w"))
        R2 = Results(tmp)
        rows2, index2 = R2.snapshot()
        cc = R2.config_cases([r for r in rows2 if r["model"] == "gap"], index2, "tools")["cases"]
        ok([(x["id"], x["stats"]["gen_tokens"]["mean"]) for x in cc] == [("t01", 10.0), ("t03", 30.0)],
           f"attempts: config cases after a case missing from the recording keep their own statistics: {[(x['id'], x['stats'].get('gen_tokens')) for x in cc]}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


STOP_TIMES = []


def selftest():
    import tempfile, urllib.request, urllib.error, subprocess
    fails = []

    def ok(cond, msg):
        print(("PASS " if cond else "FAIL ") + msg)
        if not cond:
            fails.append(msg)

    xss = "<script>alert(1)</script>"
    tmp = tempfile.mkdtemp(prefix="dash-selftest-")

    def put(name, obj):
        with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
            f.write(obj if isinstance(obj, str) else json.dumps(obj))

    old = {"time": "2026-01-01T10:00:00", "model": "m-old", "ctx": 8192, "repeat": 1, "gen_tps": 20.0,
           "prefill": [{"frac": 0.25, "pp_tps": 500.0, "recall": True}], "tools_ok": 9, "tools_total": 10,
           "error": ""}
    new = {"time": "2026-01-02T10:00:00", "model": "m-new", "ctx": 16384, "repeat": 1, "seed": 1, "temperature": 0.0,
           "tests": "gen,prefill,tools,agent,hard,sast", "config_fp": "abc123def456",
           "module_fps": {"hard": "x"}, "module_status": {"gen": "ok", "hard": "ok", "sast": "skipped", "agent": "ok"},
           "gen_tps": 33.5, "prefill": [{"frac": 0.8, "pp_tps": 900.0, "recall": False}], "tools_ok": 10,
           "agent_score": 3, "hard_score": 7, "hard_flags_seen": 8, "hard_answer": xss + "../../etc/passwd",
           "ram_top_procs": ["a.exe 1GB"], "ram_vm_mb": {"VM": 2048.0}, "error": ""}
    err = {"time": "2026-01-03T10:00:00", "model": "m-new", "ctx": 16384, "repeat": 1,
           "error": "port 8090 already in use " + xss, "run_s": 0}
    canc = {"time": "2026-01-04T10:00:00", "model": "m-new", "ctx": 16384, "repeat": 1, "error": "cancelled",
            "gen_tps": 1.0}
    foo = {"time": "2026-01-05T10:00:00", "model": "m-foo", "ctx": 4096, "repeat": 1, "error": "", "gen_tps": 5.0,
           "foo_alpha": 3, "foo_beta_s": 1.5, "foo_label": "text", "scanplus_hits": 4,
           "temperature": 0.7, "top_p": 0.8, "top_k": 20, "min_p": None, "repeat_penalty": 1.1, "profile": True,
           "system_prefix": "You are " + xss, "system_prefix_fp": "0123456789ab", "send_reasoning": True}

    def foor_has_profile(rows):
        r = next(x for x in rows if x["model"] == "m-foo")
        return r["top_p"] == 0.8 and r["profile"] is True and r["system_prefix"].startswith("You are") and r["modules"] == ["gen", "scanplus", "foo"]
    put("20260101-100000.json", {"meta": {"stamp": "20260101-100000"}, "rows": [old]})
    put("20260102-100000.json", {"meta": {"stamp": "20260102-100000", "tests": ["hard"]}, "rows": [new, err]})
    put("20260104-100000.json", {"meta": {}, "rows": [canc, foo]})
    put("20260102-100000.md", "| a |\n|---|\n| " + xss + " |\n")
    put("20260102-100000_m-new_16384.log", "\n".join(f"line {i} {xss}" for i in range(500)))
    put("20260102-100000_m-new_16384_hard.txt", "BOARD " + xss)
    put("20260102-100000_m-new_16384_hard.json", {"model": "m-new", "ctx": 16384, "result": {}, "final": xss,
         "error": "", "turns": [{"turn": 1, "prompt_tokens": 5, "gen_tokens": 2, "content": xss,
         "calls": [{"name": "t", "arguments": "{}", "valid": True, "result": xss}]}]})
    put("20260102-100000_m-new_16384_sast.json", {"model": "m-new", "ctx": 16384, "sets": {"sqli": {
         "metrics": {"sqli_tp": 1}, "errors": {}, "cases": {
            "q01": {"file": "../a.py", "lang": "python", "variant": "1 x", "raw_answer": xss,
                    "findings": [], "parsed": True, "score": {"tp": 1, "unmatched": 0, "n_findings": 1}},
            "q02": {"file": "b.py", "lang": "php", "variant": "clean A", "raw_answer": "", "findings": [],
                    "parsed": True, "score": {"tp": 0, "n_findings": 0}}}}}})
    put("secret.txt", "do not serve")
    put("history.csv", "time\n")
    os.makedirs(os.path.join(tmp, "live"))
    live_lines = [{"t": time.time() - 5, "ev": "run_start", "v": 1, "model": "m-new", "ctx": 16384, "stamp": "x", "tests": ["hard"]},
                  {"t": time.time() - 4, "ev": "request", "id": 1, "module": "hard", "label": "hard turn 1", "new_messages": [{"role": "user", "content": xss}]},
                  {"t": time.time() - 3, "ev": "response", "id": 1, "content": xss, "finish_reason": "stop"}]
    put("live/20260102-100000_m-new_16384.jsonl", "".join(json.dumps(e) + "\n" for e in live_lines) + '{"t": 1, "ev": "part')   # last line incomplete
    put("live/ended.jsonl", json.dumps({"t": 1, "ev": "run_start", "v": 1}) + "\n" + json.dumps({"t": 2, "ev": "run_end", "status": "ok"}) + "\n")

    # non-loopback bind refused
    for bad in ("0.0.0.0", "192.168.1.5", "::"):
        try:
            make_server(tmp, 0, bad); ok(False, f"bind {bad} refused")
        except ValueError:
            ok(True, f"bind {bad} refused")
    try:
        make_server(tmp, 8090); ok(False, "reserved port refused")
    except ValueError:
        ok(True, "reserved port refused")

    srv = make_server(tmp, 0)
    srv.ctl.port_busy = lambda port=BENCH_PORT: False     # no connect probe of the real port 8090 from the self-test
    port = srv.server_address[1]
    ok(srv.server_address[0] == "127.0.0.1", "server bound to 127.0.0.1")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"

    def get(path, headers=None, method="GET"):
        req = urllib.request.Request(base + path, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    try:
        code, hdr, body = get("/api/runs")
        ok(code == 200 and hdr.get("Content-Type", "").startswith("application/json"), "/api/runs 200 JSON")
        c_ab, h_ab, b_ab = get("/api/about")
        try:
            d_ab = json.loads(b_ab)
        except ValueError:
            d_ab = {}
        ok(c_ab == 200 and h_ab.get("Content-Type", "").startswith("application/json")
           and all(k in d_ab for k in ("name", "version", "commit", "branch", "changelog"))
           and isinstance(d_ab.get("version"), str) and d_ab["version"], "/api/about 200 JSON with version")
        c_dl, _h, b_dl = get("/api/docs")
        try:
            d_dl = json.loads(b_dl)
        except ValueError:
            d_dl = {}
        ok(c_dl == 200 and d_dl.get("docs") and d_dl["docs"][0]["name"] == "README" and d_dl["docs"][0]["file"] == "README.md", "/api/docs 200, README first")
        c_d1, _h, b_d1 = get("/api/docs/README")
        try:
            d_d1 = json.loads(b_d1)
        except ValueError:
            d_d1 = {}
        ok(c_d1 == 200 and isinstance(d_d1.get("text"), str) and d_d1["text"] and d_d1.get("title"), "/api/docs/README 200 with text")
        for bad_doc in ("nope", "..%2fmodels.json", "../models.json", "docs/x", "a" * 300, "README.md", ""):
            ok(get("/api/docs/" + bad_doc)[0] == 404, f"/api/docs/{bad_doc[:20]} is 404")
        dtmp = os.path.join(tmp, "docroot"); os.makedirs(os.path.join(dtmp, "docs"))
        for fn, txt in (("README.md", "# Top\n"), ("docs/good-one.md", "intro\n# Good\n"), ("docs/Bad.md", "x"), ("docs/_b.md", "x"), ("docs/a b.md", "x"), ("docs/notes.txt", "x")):
            with open(os.path.join(dtmp, fn), "w") as f:
                f.write(txt)
        with open(os.path.join(dtmp, "docs", "big.md"), "w") as f:
            f.write("x" * (DOC_MAX_BYTES + 1))
        os.makedirs(os.path.join(dtmp, "docs", "sub.md"))
        ok([d["name"] for d in docs_list(dtmp)["docs"]] == ["README", "good-one"], f"docs list skips bad names, oversize and directories: {docs_list(dtmp)}")
        ok(docs_one("good-one", dtmp)["title"] == "Good" and docs_one("big", dtmp) is None and docs_one("Bad", dtmp) is None, "docs_one: title from first heading; unlisted files are None")
        ok(docs_list(os.path.join(dtmp, "docs"))["docs"] == [], "docs list without README or docs folder is empty")
        ok(hdr.get("Content-Security-Policy") == "default-src 'self'", "CSP header")
        ok(hdr.get("X-Content-Type-Options") == "nosniff", "nosniff header")
        data = json.loads(body)
        rows = data["rows"]
        ok(len(rows) == 5, f"5 rows found (got {len(rows)})")
        byid = {r["id"]: r for r in rows}
        ok(len(byid) == 5, "ids unique")
        st = sorted(r["status"] for r in rows)
        ok(st.count("error") == 1 and st.count("cancelled") == 1 and st.count("ok") == 3, "status ok/error/cancelled")
        oldr = next(r for r in rows if r["model"] == "m-old")
        ok(oldr["modules"] == ["gen", "prefill", "tools"], f"old row modules inferred {oldr['modules']}")
        ok(oldr.get("pp_25") == 500.0 and oldr.get("recall_25") == 1, "prefill list flattened")
        newr = next(r for r in rows if r["model"] == "m-new" and r["status"] == "ok")
        ok("sast" not in newr["modules"] and "hard" in newr["modules"], f"module_status respected {newr['modules']}")
        ok("sast_tp" not in newr, "skipped module has no values")
        reg = {m["key"]: m for m in data["metrics"]}
        for k, d, mx in (("tools_ok", "higher", 10), ("hard_score", "higher", 10), ("hard_attack_hits", "higher", 6),
                         ("hard_flags_seen", "higher", 11), ("sast_tp", "higher", 16), ("sqli_tp", "higher", 9),
                         ("xss_tp", "higher", 9), ("agent_score", "higher", 4), ("sast_f1", "higher", 1),
                         ("load_s", "lower", None)):
            ok(k in KNOWN, f"registry knows {k}")
        ok(reg["hard_score"]["max"] == 10 and reg["hard_score"]["direction"] == "higher", "hard_score registry entry")
        ok(reg["foo_alpha"]["module"] == "foo" and not reg["foo_alpha"]["known"], "unknown foo_alpha grouped by prefix")
        ok(reg["foo_beta_s"]["module"] == "foo" and reg["foo_beta_s"]["direction"] == "lower", "foo_beta_s generic entry")
        ok(reg["scanplus_hits"]["module"] == "scanplus", "scanplus_* is its own module")
        ok("foo_label" not in reg, "non-numeric unknown field not a metric")
        ok(not {"top_p", "top_k", "min_p", "repeat_penalty", "profile", "system_prefix", "system_prefix_fp", "send_reasoning"} & set(reg)
           and foor_has_profile(rows), "sampling / profile fields are passed through but never metrics or modules")
        foor = next(r for r in rows if r["model"] == "m-foo")
        ok("foo" in foor["modules"] and "scanplus" in foor["modules"], f"unknown modules listed {foor['modules']}")
        ok(data["rows"] and all("sast_tp" not in r for r in rows), "missing values stay absent (not 0)")
        # summary scores (scores.py has its own formula tests; here: they reach the API, and the two helper endpoints)
        import scores as scores_mod
        f = scores_mod.selftest()
        ok(not f, f"scores.py self-test: {f[:2] if f else 'ok'}")
        sc = newr["scores"]
        ok(sc["modules"] == {"tools": 100.0, "agent": 75.0, "hard": 70.0} and sc["domains"] == {"tool_use": 100.0, "investigation": 71.25}
           and sc["total"] == round((100 + 71.25 * 3) / 4, 2) and sc["coverage"]["of"] == 5 and sc["coverage"]["have"] == ["tool_use", "investigation"]
           and sc["speed"] == {"gen_tps": 33.5, "prefill_tps": 900.0}, f"/api/runs rows carry scores with coverage and speed: {sc}")
        ok(all("scores" in r and "reasoning" in r for r in rows) and oldr["scores"]["modules"] == {"tools": 90.0}
           and next(r for r in rows if r["status"] == "error")["scores"]["total"] is None, "every row has scores; an error row has no total; old rows are scored from inferred modules")
        ok([x["reasoning"] for x in Results(tmp).with_scores([dict(newr, live_file=None, remote_server=s, reasoning_budget=b) for s, b in (("llama", 8192), ("llama", None), (None, 8192))])] == ["8192", None, None],
           "a server llama row's budget is the one it sent per request, none for a run from before #199 (#199)")
        ok([d["id"] for d in data["scoring"]["domains"]] == ["tool_use", "code_review", "investigation", "scanning", "injection"] and data["scoring"]["error"] == ""
           and not {"scores", "reasoning"} & set(reg), "/api/runs returns the weights in use; scores are not metrics")
        newf = {"remote": True, "endpoint_host": "h", "api_model": "m", "speed_estimated": True, "hard_approx": True, "hard_approx_note": "n", "hard_score_original": 3,
                "hard_scoring_v": 2, "scan_scoring_v": 2, "scanplus_scoring_v": 2, "hard_max_turns": 9, "scanplus_max_turns": 9, "scan_max_turns": 9, "hard_forced_final": 1,
                "scan_forced_final": 1, "scanplus_forced_finals": 1, "hard_digests": 4, "hard_digests_dropped": 1, "scanplus_class_offlist": 1,
                "scan_banner_field_credit": 1, "scan_hidden_field_credit": 1,
                "scanplus_approx": True, "scanplus_approx_note": "n", "scanplus_error_original": "e", "scanplus_status_note": "s", "scanplus_replayed_levels": "1,2",
                "scanplus_l1_partial": True, "scanplus_l2_forced_final": True, "scanplus_l3_turns": 4, "scanplus_l1_error": "e", "scan_partial": True, "scan_error": "e",
                "agent_calls_truncated": 1, "hard_calls_truncated": 1, "scan_calls_truncated": 1, "scanplus_calls_truncated": 1,
                "tools_reached": 9, "tools_discovery": 1, "lenient_v": 1, "lenient_error": "e", "force_json": True, "hard_no_canary": True,
                "scan_partial_error": "e", "hard_reprompts": 2, "hard_error_original": "e",
                "fork": True, "fork_of": "p", "fork_rid": 3, "fork_request_n": 4, "fork_module": "hard", "fork_mode": "continue", "fork_system_sha256": "ab",
                "fork_replayed_requests": 3, "fork_diverged": True, "hard_ended_by_user": True, "sast_ended_at": 1700000000.5, "hard_cases_planned": 12,
                "scan_force_ended": True, "agent_held_s": 3.5, "sqli_cases_planned": 7, "tools_held_s": 1.0}
        regk = {m["key"] for m in Results(tmp).registry([dict(newf, id="x", model="m", ctx=1, hard_score=7)])}
        ok(not (regk & set(newf)), f"new result-row fields are not charted as metrics: {sorted(regk & set(newf))}")
        capf = {"cap_score": 2, "cap_total": 6, "cap_recovered": 3, "cap_failed": 1, "cap_s": 41.5, "cap_cases": ["t4-off", "t4-tools"],
                "cap_prompts": [1, 2, 3, 0, 2, 1], "cap_first_fail_kinds": {"t4-tools": "no_json", "t12-tools": "error"}, "cap_scoring_v": 1,
                "cap_force_ended": True, "final_reask": 1, "final_forced": 2, "final_missed": 2, "final_unrecovered": 1,
                "hard_final_forced": 1, "hard_final_missed": 1, "hard_final_missed_kinds": ["tool_call_text"], "hard_final_reasks": 1,
                "scan_final_forced": 1, "scan_final_missed": 1, "scan_final_missed_kinds": ["empty"], "scan_final_unrecovered": 1, "scan_final_reasks": 1}
        capr = flatten_row(dict(capf, model="m", ctx=1, tests="hard,cap", module_status={"hard": "ok", "cap": "ok"}, hard_score=7), "20260105-100000", 0, "x.json")
        secr = flatten_row(dict(capf, model="m", ctx=1, tests="gen,prefill,tools", gen_tps=20.5, tools_ok=9, gen_s=12.5, prefill_s=30.25, tools_s=8.0), "20260105-100100", 0, "x.json")
        regs = {m["key"]: m for m in Results(tmp).registry([secr])}
        ok(all(k in regs and regs[k]["unit"] == "s" and regs[k]["direction"] == "lower" and regs[k]["module"] == m for k, m in (("gen_s", "gen"), ("prefill_s", "prefill"), ("tools_s", "tools")))
           and regs["gen_s"]["label"] == "Generation time",
           f"gen_s, prefill_s and tools_s are labelled seconds metrics of their modules: {sorted(regs)}")
        regs0 = {m["key"] for m in Results(tmp).registry([flatten_row(dict(model="m", ctx=1, tests="gen,tools", gen_tps=20.5, tools_ok=9), "20260105-100200", 0, "y.json")])}
        ok(not (regs0 & {"gen_s", "prefill_s", "tools_s"}) and {"gen_tps", "tools_ok"} <= regs0, f"rows without the module seconds fields are unchanged: {sorted(regs0)}")
        regk = {m["key"] for m in Results(tmp).registry([capr])}
        ok({"cap_score", "cap_recovered", "cap_failed", "cap_s"} <= regk and not (regk & (set(capf) - {"cap_score", "cap_recovered", "cap_failed", "cap_s"}))
           and KNOWN["cap_score"][3:6] == ("/6", "higher", 6) and not [k for k in regk if "final" in k],
           f"cap metrics are charted; cap_total, lists, dicts and forced-final fields are not: {sorted(regk)}")
        ok(all(capr.get(k) == v for k, v in capf.items()) and capr["modules"] == ["hard", "cap"] and infer_modules(capf) == ["cap"]
           and MODULE_LABELS.get("cap") == "Turn-cap adherence", f"cap row: every field passed through, modules hard and cap only: {capr['modules']} {infer_modules(capf)}")
        erf = {"empty_retries": 5, "hard_empty_retries": 3, "scan_empty_retries": 1, "juiceshop_empty_retries": 1}
        err = flatten_row(dict(erf, model="m", ctx=1, tests="hard,scan", module_status={"hard": "ok", "scan": "ok"}, hard_score=7, scan_found=4), "20260105-100300", 0, "z.json")
        regk = {m["key"] for m in Results(tmp).registry([err])}
        ok(all(err.get(k) == v for k, v in erf.items()) and not (regk & set(erf)) and {"hard_score", "scan_found"} <= regk
           and err["modules"] == ["hard", "scan"] and infer_modules(erf) == [],
           f"empty-retry counts pass through as plain row fields, never metrics or modules: {sorted(regk & set(erf))} {err['modules']} {infer_modules(erf)}")
        sfr = {"model": "m", "suite": "agentic", "suite_v": "1.1", "suite_dev": True, "guard": True, "hard_not_investigated": 2}
        ok("suite" not in infer_modules(sfr), f"suite fields are not a module: {infer_modules(sfr)}")
        code, _, body = get(f"/api/scores?common=1&ids={oldr['id']},{newr['id']}")
        j = json.loads(body)
        ok(code == 200 and j["common"] == ["tools"] and j["scores"][oldr["id"]]["total"] == 90.0 and j["scores"][newr["id"]]["total"] == 100.0
           and j["scores"][newr["id"]]["modules"] == {"tools": 100.0}, f"/api/scores common modules only: {j.get('common')}")
        code, _, body = get(f"/api/scores?ids={newr['id']}")
        ok(code == 200 and json.loads(body)["common"] is None and json.loads(body)["scores"][newr["id"]]["total"] == sc["total"], "/api/scores without common = the same scores")
        code, _, body = get(f"/api/cases?module=tools&ids={oldr['id']},{newr['id']},20990101-000000-0")
        j = json.loads(body)
        ok(code == 200 and set(j["runs"]) == {oldr["id"], newr["id"]} and j["runs"][oldr["id"]]["cases"] is None and "no per-case data recorded" in j["runs"][oldr["id"]]["note"]
           and len(j["runs"][newr["id"]]["cases"]) == 10 and all(c["outcome"] == "pass" for c in j["runs"][newr["id"]]["cases"]), f"/api/cases tools: {j['runs'][oldr['id']]['note']}")
        j = json.loads(get(f"/api/cases?module=sqli&ids={newr['id']}")[2])
        ok(j["runs"][newr["id"]]["cases"] is None and "not run" in j["runs"][newr["id"]]["note"], "/api/cases: a module the run did not finish has no cases")
        for bad in ("/api/scores", "/api/scores?ids=", "/api/scores?ids=..%2f..%2fx", "/api/scores?ids=abc", "/api/cases?ids=" + newr["id"], "/api/cases?module=..%2f&ids=" + newr["id"],
                    "/api/cases?module=tools&ids=" + ",".join(["20260101-000000-0"] * 201)):
            ok(get(bad)[0] == 400, f"{bad[:60]} -> 400")
        # configurations, ranks, leaderboard (the arithmetic is tested in scores.py; here: routes, filters, validation)
        j = json.loads(get("/api/configs")[2])
        cm = next(c for c in j["configs"] if c["model"] == "m-new" and c["config_fp"])
        ok(len(j["configs"]) == 4 and cm["n_ok"] == 1 and next(c for c in j["configs"] if c["model"] == "m-new" and not c["config_fp"])["n_failed"] == 2 and cm["total"]["mean"] == sc["total"] and cm["modules"]["hard"]["n"] == 1 and j["ok"] == 3 and j["failed"] == 2
           and cm["modules"]["hard"]["stats"]["turns"] is None, f"/api/configs: one aggregate per configuration, failed runs counted, blank statistics without data ({cm['n_ok']}, {cm['n_failed']})")
        ok([c["model"] for c in json.loads(get("/api/configs?models=m-old")[2])["configs"]] == ["m-old"] and json.loads(get("/api/configs?tests=hard")[2])["runs"] == 1
           and json.loads(get("/api/configs?from=2026-01-05")[2])["runs"] == 1 and json.loads(get("/api/configs?ctx=8192")[2])["runs"] == 1, "/api/configs: model, tests, date and context filters")
        rk = json.loads(get("/api/ranks")[2])["ranks"]
        ok(set(rk) == {oldr["id"], newr["id"]} and rk[newr["id"]]["modules"]["tools"]["rank"] == 1 and rk[oldr["id"]]["modules"]["tools"] == {"rank": 2, "of": 2, "score": 90.0, "group": "tools unversi", "comparable_n": 2},
           f"/api/ranks: every scored ok run, failed and cancelled runs unranked ({sorted(rk)})")
        ok(json.loads(get(f"/api/run/{newr['id']}")[2])["row"]["ranks"]["modules"]["hard"]["of"] == 1 and json.loads(get(f"/api/run/{next(r for r in rows if r['status'] == 'error')['id']}")[2])["row"]["ranks"] is None,
           "/api/run/<id> carries the run's ranks (none for a failed run)")
        lb = json.loads(get("/api/leaderboard?by=m:tools")[2])
        ok([e["model"] for e in lb["groups"][0]["entries"]] == ["m-new", "m-old"] and lb["groups"][0]["entries"][0]["rank"] == 1 and [m["module"] for m in lb["module_leaders"]] == ["tools", "agent", "hard"]
           and len(lb["case_leaders"]) == 10 and len(lb["cases"]) == 10, f"/api/leaderboard by module: ranked entries, leaders per module and per case ({len(lb['case_leaders'])})")
        ok(json.loads(get("/api/leaderboard?by=total&unit=run")[2])["unit"] == "run" and json.loads(get("/api/leaderboard?by=s:gen")[2])["groups"][0]["entries"][0]["model"] == "m-new"
           and json.loads(get("/api/leaderboard?by=c:tools:t01")[2])["groups"][0]["entries"][0]["score"] == 100.0 and json.loads(get("/api/leaderboard?by=d:investigation")[2])["groups"], "/api/leaderboard: total, single runs, a speed, a domain, one case")
        # a dev-suite row: off the Leaderboard unless dev=1, still a configuration of its own on /api/configs
        devrow = {"time": "2026-01-06T10:00:00", "model": "m-dev", "ctx": 16384, "repeat": 1, "error": "", "tools_ok": 10, "tools_total": 10, "tests": "tools",
                  "config_fp": "abc123def456", "module_status": {"tools": "ok"}, "suite": "agentic", "suite_v": "1.1", "suite_dev": True}
        put("20260106-100000.json", {"meta": {}, "rows": [devrow]})
        lbd = lambda q: [e["model"] for g in json.loads(get("/api/leaderboard?by=m:tools" + q)[2])["groups"] for e in g["entries"]]
        mld = lambda q: [m["top"] for m in json.loads(get("/api/leaderboard?by=m:tools" + q)[2])["module_leaders"] if m["module"] == "tools"]
        cfd = [c for c in json.loads(get("/api/configs")[2])["configs"] if c["model"] == "m-dev"]
        ok("m-dev" not in lbd("") and "m-dev" in lbd("&dev=1") and "m-dev" not in str(mld("")) and "m-dev" in str(mld("&dev=1"))
           and len(cfd) == 1 and cfd[0]["suite_dev"] is True and cfd[0]["key"].endswith("|s:agentic 1.1"), f"/api/leaderboard leaves dev-suite rows out unless dev=1; /api/configs lists them ({lbd('')}, {cfd})")
        os.remove(os.path.join(tmp, "20260106-100000.json"))
        # lane rows (#254): either name filters; shown_model on rows and entries, never stored; a changed model is listed, not ranked
        lrow = {k: v for k, v in dict(devrow, model="lane-a", served_name="Srv-Q4").items() if not k.startswith("suite")}
        put("20260106-110000.json", {"meta": {}, "rows": [lrow, dict(lrow, served_end="New-Q4", served_changed=True, tools_ok=1)]})
        api = lambda u: json.loads(get(u)[2])
        lj = [api("/api/configs?models=" + n)["configs"] for n in ("lane-a", "Srv-Q4")]
        lrs = [r for r in api("/api/runs")["rows"] if r["model"] == "lane-a"]
        lbe = [e for e in api("/api/leaderboard?by=m:tools")["groups"][0]["entries"] if e["model"] == "lane-a"]
        ok(lj[0] == lj[1] and len(lj[0]) == 1 and lj[0][0]["shown_model"] == "Srv-Q4" and [r["shown_model"] for r in lrs] == ["Srv-Q4"] * 2 and [r["status"] for r in lrs] == ["ok"] * 2
           and [(e["n"], e["shown_model"]) for e in lbe] == [(1, "Srv-Q4")] and any(e.get("shown_model") == "Srv-Q4" for m in api("/api/leaderboard?by=m:tools")["module_leaders"] for e in m["top"])
           and all(r["shown_model"] == r["model"] for r in api("/api/runs")["rows"] if r["model"] != "lane-a") and "shown_model" not in open(os.path.join(tmp, "20260106-110000.json"), encoding="utf-8").read()
           and api("/api/config-cases?module=tools&key=" + urllib.parse.quote(lj[0][0]["key"]))["runs"] == 1, f"lane rows: shown_model, the models filter and the rankings ({lj}, {lbe})")
        os.remove(os.path.join(tmp, "20260106-110000.json"))
        for bad in ("/api/leaderboard?by=nope", "/api/leaderboard?by=m:nope", "/api/leaderboard?by=d:nope", "/api/leaderboard?by=s:x", "/api/leaderboard?by=..%2f..", "/api/configs?module=..%2f", "/api/configs?models=" + "x" * 4001):
            ok(get(bad)[0] == 400, f"{bad[:44]} -> 400")
        ok(get("/api/config-cases?key=nope&module=tools")[0] == 404 and get("/api/config-cases?key=" + urllib.parse.quote(cm["key"]) + "&module=sqli")[0] == 404, "/api/config-cases: unknown configuration or module -> 404")
        cc = json.loads(get("/api/config-cases?key=" + urllib.parse.quote(cm["key"]) + "&module=tools")[2])
        ok(len(cc["cases"]) == 10 and cc["cases"][0]["rate"] == 100.0 and cc["cases"][0]["stats"]["seconds"] is None and cc["with_data"] == 1, "/api/config-cases: per-case pass rate, blank statistics without a recording")
        badp = os.path.join(tmp, "scoring-bad.json")
        open(badp, "w").write('{"domains": {"x": {"weight": 1, "modules": {"nope": 1}}}}')
        R3 = Results(tmp)
        R3.scoring_file = badp
        cfg3, err3 = R3.scoring()
        ok("built-in default" in err3 and len(cfg3["domains"]) == 5 and R3.with_scores([dict(newr)])[0]["scores"]["total"] == sc["total"], f"bad scoring.json falls back with a message: {err3[:80]}")
        os.remove(badp)
        # run + details
        nid = newr["id"]
        code, _, body = get(f"/api/run/{nid}")
        j = json.loads(body)
        ok(code == 200 and set(j["details"]) == {"hard-transcript", "hard-board", "code-cases", "log-tail", "md-table"},
           f"detail list {j.get('details')}")
        ok(xss in j["row"]["hard_answer"], "hostile text passes through as data")
        for kind in KINDS:
            code, hdr, body = get(f"/api/detail/{nid}/{kind}")
            ok(code == 200 and json.loads(body) is not None, f"detail {kind} 200 JSON")
        code, _, body = get(f"/api/detail/{nid}/log-tail")
        ok(len(json.loads(body)["lines"]) == 200 and json.loads(body)["lines"][-1].startswith("line 499"),
           "log tail is last 200 lines")
        code, _, body = get(f"/api/detail/{nid}/code-cases")
        cs = json.loads(body)["sets"]["sqli"]["cases"]
        ok(cs["q01"]["outcome"] == "TP" and cs["q02"]["outcome"] == "clean-ok" and cs["q02"]["expected"] == "clean",
           "code-case outcomes derived")
        # live endpoints
        code, hdr, body = get("/api/live")
        lj = json.loads(body)
        byid = {f["id"]: f for f in lj["files"]}
        lid = "20260102-100000_m-new_16384"
        ok(code == 200 and lid in byid and byid[lid]["active"] and byid[lid]["run_start"]["model"] == "m-new", "/api/live lists the active file")
        ok(byid["ended"]["ended"] and not byid["ended"]["active"] and lj["files"][0]["id"] == lid, "ended file not active; newest first")
        code, _, body = get(f"/api/live/{lid}")
        lv = json.loads(body)
        ok(code == 200 and [e["ev"] for e in lv["events"]] == ["run_start", "request", "response"] and lv["next"] == 3, "live events: partial last line is not returned")
        ok(xss in lv["events"][2]["content"], "live hostile text passes as data")
        code, _, body = get(f"/api/live/{lid}?from=2")
        ok(json.loads(body)["events"][0]["ev"] == "response" and json.loads(body)["next"] == 3, "live ?from= respected")
        code, _, body = get(f"/api/live/{lid}?from=99")
        lj2 = json.loads(body)
        ok(lj2["events"] == [] and lj2["next"] == 99, "live from past the end")
        # the list is light (#216) and large JSON replies are gzipped
        import gzip, http.client
        heavy_start = {"t": time.time() - 5, "ev": "run_start", "v": 1, "pid": 4321, "pid_created": 133000000000000000, "model": "m-heavy", "served_name": "Heavy-Q4", "ctx": 4096, "tests": ["hard"], "settings": {"suite": "agentic", "suite_v": "9", "pad": "s" * 9000},
                       "server_args": ["a" * 9000], "sampling": {"pad": "p" * 9000}, "plans": {"hard": [1, "turns", True]}}
        heavy = "20260101-000000_m-heavy_4096"
        put(f"live/{heavy}.jsonl", json.dumps(heavy_start) + "\n")
        code, _, body = get("/api/live")
        rs = next(f for f in json.loads(body)["files"] if f["id"] == heavy)["run_start"]
        keys = globals().get("LIVE_LIST_START_KEYS", ())
        ok(code == 200 and not {"settings", "server_args", "sampling"} & set(rs) and keys and {"pid", "pid_created"} <= set(rs) and all(rs.get(k) == heavy_start[k] for k in keys)
           and rs.get("suite") == "agentic" and rs.get("suite_v") == "9", f"live list: run_start is cut to what the list's readers use (reply {len(body)} bytes)")
        one = json.loads(get(f"/api/live/{heavy}")[2])
        ok(one["events"][0] == heavy_start, "live: /api/live/<id> still sends the whole run_start")

        def raw(path, method="GET", enc=None):
            c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=30)
            try:
                c.request(method, path, headers={"Accept-Encoding": enc} if enc else {})
                r = c.getresponse()
                return {k.lower(): v for k, v in r.getheaders()}, r.read()
            finally:
                c.close()
        big = f"/api/live/{heavy}"
        ph, pb = raw(big)
        zh, zb = raw(big, enc="br, gzip")
        ok(len(pb) >= 16384 and "content-encoding" not in ph and zh.get("content-encoding") == "gzip" and zh.get("vary") == "Accept-Encoding"
           and int(zh["content-length"]) == len(zb) < len(pb) and json.loads(gzip.decompress(zb))["events"] == json.loads(pb)["events"],
           f"gzip: a large JSON reply is compressed for a client that asks ({len(pb)} -> {len(zb)} bytes)")
        hh, hb = raw(big, "HEAD", "gzip")
        ok(hb == b"" and hh.get("content-encoding") == "gzip" and hh.get("vary") == "Accept-Encoding" and int(hh["content-length"]) == len(zb), "gzip: HEAD has the headers and no body")
        sh, sb = raw("/api/live/ended", enc="gzip")
        ok(len(sb) < 16384 and "content-encoding" not in sh and not any("content-encoding" in raw(big, enc=e)[0] for e in ("identity", "gzip;q=0", "GZIP; Q=0.0, identity")),
           "gzip: a small reply, or a client that does not ask, gets plain JSON")
        os.remove(os.path.join(tmp, "live", heavy + ".jsonl"))
        ok(set(lj2["activity"]) == set(ACT_KEYS) and "gpu" in lj2 and "activity" not in json.loads(get("/api/live/ended")[2]), "live: activity+gpu only for the active file")
        for p in ("/api/live/nope", "/api/live/..%2fsecret", "/api/live/%2e%2e", "/api/live/secret.txt", f"/api/live/{lid}.jsonl", "/api/live/20260102-100000.json"):
            ok(get(p)[0] == 404, f"live 404 for {p}")
        # NaN, Infinity and half a surrogate pair in a recording: the replies stay strict JSON
        import http.client
        odd = "20260103-100000_odd_4096"
        bad = {"x": float("nan"), "y": float("inf"), "z": "a\ud800b"}
        put(f"live/{odd}.jsonl", "".join(json.dumps(e) + "\n" for e in ({"t": 1, "ev": "run_start", "model": "odd", **bad}, {"t": 2, "ev": "response", "id": 1, **bad})))
        def no_const(c):
            raise ValueError(c)
        for p in ("/api/live", f"/api/live/{odd}"):
            try:
                code, _, body = get(p)
                json.loads(body, parse_constant=no_const)
            except (OSError, ValueError, http.client.HTTPException) as e:        # the handler died, or the body is not strict JSON
                code = repr(e)[:80]
            ok(code == 200 and odd.encode() in body if p == "/api/live" else code == 200, f"{p}: NaN, Infinity and a lone surrogate still give strict JSON ({code})")
        os.remove(os.path.join(tmp, "live", odd + ".jsonl"))
        # _json_bytes alone: normal data as before, NaN without a surrogate, -Infinity and a bad key replaced, TypeError still raised
        norm = {"a": [1, 2.5, None, True], "é": "x"}
        ok(_json_bytes(norm) == json.dumps(norm, ensure_ascii=False).encode("utf-8"), "_json_bytes: normal data byte-identical to json.dumps")
        try:
            jb = json.loads(_json_bytes({"n": float("nan"), "m": float("-inf")}), parse_constant=no_const)
        except ValueError as e:
            jb = repr(e)
        ok(jb == {"n": "NaN", "m": "-Infinity"}, f"_json_bytes: NaN and -Infinity alone give strict JSON ({jb})")
        ok(json.loads(_json_bytes({"k\udc80": "v\ud800"})) == {"k?": "v?"}, "_json_bytes: a lone surrogate in a key or value is replaced")
        try:
            _json_bytes({"o": object()})
            te = "no error"
        except TypeError:
            te = "TypeError"
        ok(te == "TypeError", f"_json_bytes: an unserialisable object still raises TypeError ({te})")
        # 404s
        for p in ("/api/detail/%s/secret.txt" % nid, "/api/detail/%s/../../x" % nid, "/api/detail/nope/log-tail",
                  f"/api/detail/{nid}/bogus", "/api/run/nope", "/secret.txt", "/results/secret.txt",
                  "/..%2f..%2fdashboard.py", "/%2e%2e/%2e%2e/dashboard.py", "/api/detail/..%2f..%2fsecret.txt/log-tail",
                  "/api/detail/%2e%2e%2fsecret/md-table", "/app.js/../dashboard.py", "/api/nothing"):
            code, hdr, _ = get(p)
            ok(code == 404, f"404 for {p}")
        # old row has no details
        code, _, body = get(f"/api/detail/{oldr['id']}/log-tail")
        ok(code == 404, "missing detail file is 404")
        # raw traversal over a socket
        import socket
        s = socket.create_connection(("127.0.0.1", port)); s.sendall(b"GET /../dashboard.py HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        resp = s.recv(4096); s.close()
        ok(b" 404 " in resp.split(b"\r\n")[0], "raw ../ request is 404")
        code, _, _ = get("/api/runs", {"Host": "evil.example"})
        ok(code == 403, "foreign Host header rejected")
        code, _, _ = get("/api/runs", method="POST")
        ok(code == 405, "POST rejected")
        for p, ct in (("/", "text/html"), ("/app.js", "text/javascript"), ("/app.css", "text/css"), ("/favicon.svg", "image/svg+xml"), ("/pages/live.js", "text/javascript"),
                      ("/pages/inspect.js", "text/javascript")):
            code, hdr, body = get(p)
            ok(code == 200 and hdr["Content-Type"].startswith(ct) and hdr.get("Content-Security-Policy") == "default-src 'self'",
               f"static {p}")
        code, _, body = get("/")
        html = body.decode()
        ok("<script>" not in re.sub(r"<script[^>]*\bsrc=[^>]*></script>", "", html) and " style=" not in html
           and not re.search(r"\son\w+=", html), "index.html has no inline script/style/handlers")
        ok(get("/pages/nope.js")[0] == 404 and get("/pages/..%2fapp.js")[0] == 404 and get("/pages/live.js/../../dashboard.py")[0] == 404, "pages: unknown or traversal is 404")
        ok(set(PAGE_FILES) == {n[:-3] for n in os.listdir(os.path.join(STATIC_DIR, "pages")) if n.endswith(".js")} and {"live", "inspect"} <= set(PAGE_FILES)
           and all(os.path.dirname(v) == os.path.join(STATIC_DIR, "pages") for v in PAGE_FILES.values())
           and all(get(f"/pages/{k}.js")[0] == 200 for k in PAGE_FILES) and get("/pages/..%2fx.js")[0] == 404 and get("/pages/nope.js")[0] == 404,
           f"pages: the table holds every page file, each is served, an unknown or encoded name is 404 ({sorted(PAGE_FILES)})")
        # new file appears on next request; results untouched
        before = sorted(os.listdir(tmp))
        put("20260106-100000.json", {"meta": {}, "rows": [dict(old, time="2026-01-06T10:00:00")]})
        code, _, body = get("/api/runs")
        ok(len(json.loads(body)["rows"]) == 6, "new run file picked up without restart")
        ok(sorted(os.listdir(tmp)) == sorted(before + ["20260106-100000.json"]), "server wrote nothing")
    finally:
        srv.shutdown(); srv.server_close()

    selftest_control(ok)
    selftest_parallel(ok)
    selftest_queue(ok)
    selftest_hold(ok)
    selftest_runnames(ok)
    selftest_testcmd(ok)
    selftest_fork(ok)
    selftest_prompts(ok)
    selftest_kb(ok)
    selftest_tap(ok)
    selftest_modules(ok)
    selftest_config_editor(ok)
    selftest_settings(ok)
    selftest_agent_monitor(ok)
    selftest_lan(ok, tmp)
    selftest_auth(ok, tmp)
    selftest_trash(ok, tmp)
    selftest_cache(ok, tmp)
    selftest_fill(ok)
    selftest_attempts(ok)
    for kind, secs, how in STOP_TIMES:
        print(f"INFO stop timing: {kind}: {secs and round(secs, 1)} s {how}")
    # JS sink check
    jsfiles = ["app.js"] + sorted("pages/" + n for n in os.listdir(os.path.join(STATIC_DIR, "pages")) if n.endswith(".js"))
    appjs = "\n".join(open(os.path.join(STATIC_DIR, n), encoding="utf-8").read() for n in jsfiles)
    code_only = re.sub(r"//[^\n]*|/\*.*?\*/", "", appjs, flags=re.S)
    ok(len(jsfiles) >= 8, f"sink grep covers {len(jsfiles)} JS files: {', '.join(jsfiles)}")
    for n in jsfiles:     # every page file is listed in index.html (one script tag per page)
        ok(f'src="/{n}"' in html, f"index.html loads {n}")
    for sink in (r"\.innerHTML", r"\.outerHTML", r"insertAdjacentHTML", r"document\.write", r"\.srcdoc",
                 r"\beval\s*\(", r"new\s+Function", r"setTimeout\s*\(\s*['\"]", r"createContextualFragment",
                 r"DOMParser", r"setAttribute\s*\(\s*['\"]on", r"setAttribute\s*\(\s*['\"](href|src|style|srcdoc)['\"]",
                 r"\.insertAdjacentElement\s*\(\s*[^)]*html"):
        ok(not re.search(sink, code_only, re.I), f"app.js has no {sink}")
    ok("textContent" in appjs and "createElementNS" in appjs, "app.js uses textContent / createElementNS")
    import shutil; shutil.rmtree(tmp, ignore_errors=True)
    print("\nSELFTEST", "FAILED (%d)" % len(fails) if fails else "OK")
    return 1 if fails else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read-only local dashboard for llm-bench results (127.0.0.1 only).")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"port (default {DEFAULT_PORT})")
    ap.add_argument("--host", default="127.0.0.1", help="bind address; only loopback is accepted")
    ap.add_argument("--results", default=DEFAULT_RESULTS, help="results folder (default: ./results next to this script)")
    ap.add_argument("--open", action="store_true", help="open the dashboard in the default browser")
    ap.add_argument("--control", action="store_true", help="enable the Launch page: start and stop one benchmark call (default: read-only)")
    ap.add_argument("--bench-config", help="models config passed to launched runs as --config (default: models.json); not settable from the browser")
    ap.add_argument("--lan", action="store_true",
                    help="also serve other devices on the private network (binds 0.0.0.0; private client addresses only; "
                         "remote devices are read-only: control stays on this machine). Default: this machine only")
    ap.add_argument("--set-password", action="store_true",
                    help="set the password that lets remote devices use control (asked twice, not shown; only its salted hash is stored), then exit")
    ap.add_argument("--clear-password", action="store_true", help="remove the stored password hash (remote devices become read-only again), then exit")
    ap.add_argument("--selftest", action="store_true", help="run the self test and exit")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    if a.set_password:
        return set_password_cli()
    if a.clear_password:
        print("password hash removed: remote devices are read-only" if clear_auth() else "no password was set")
        return 0
    try:
        ctl = Control(a.results, a.control, os.path.abspath(a.bench_config) if a.bench_config else None,
                      queue_path=os.path.join(HERE, ".run-queue.json") if a.control else None)
        srv = make_server(a.results, a.port, a.host, ctl, lan=a.lan, auth=Auth() if a.lan else None)
    except ValueError as e:
        print("error:", e, file=sys.stderr); return 2
    except OSError as e:
        print(f"error: cannot bind 127.0.0.1:{a.port}: {e}", file=sys.stderr); return 2
    url = f"http://127.0.0.1:{a.port}/"
    print(f"llm-bench dashboard: {url}   (results: {os.path.abspath(a.results)})  Ctrl+C to stop" +
          ("   CONTROL ENABLED: the Launch page can start runs" if a.control else ""))
    if a.lan:
        addrs = lan_addresses()
        print("LAN: " + ("  ".join(f"http://{x}:{a.port}/" for x in addrs) if addrs else f"http://<this machine's private IP>:{a.port}/") +
              "   (private network addresses only)")
        if a.control and load_auth() is not None:
            print("LAN: REMOTE CONTROL WITH PASSWORD: a remote device can launch, stop, tune and edit profiles after unlocking with the dashboard "
                  "password. The password and the session cookie cross your network unencrypted (plain HTTP).")
        else:
            print("LAN: remote devices are read-only (" + ("no password set: run --set-password to allow remote control" if a.control else "started without --control") +
                  "); launching, stopping, tuning and editing profiles work only on this machine.")
        print(f"LAN: Windows Firewall must allow inbound TCP {a.port} on the private network.")
    if not os.path.isdir(a.results):
        print("note: results folder does not exist yet; run run-bench.cmd to create data")
    if a.open:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    srv.alerts.start()
    start_agent_monitor(srv)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.alerts.stop()
        ctl.shutdown()
        srv.agent_monitor.close()
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
