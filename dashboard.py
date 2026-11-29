#!/usr/bin/env python3
"""Local results dashboard for the llm-bench harness.

    run-dashboard.cmd [--port 8765] [--open] [--results DIR] [--control] [--bench-config FILE] [--selftest]

Standard library only.  Binds to loopback only.  Read-only unless started with --control, which enables the Launch
page (start / stop one benchmark call, see the README); the dashboard itself writes nothing, the launched call does.
"""
import argparse, hmac, json, os, re, sys, threading, time, urllib.parse, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(HERE, "dashboard")
DEFAULT_RESULTS = os.path.join(HERE, "results")
DEFAULT_PORT = 8765
FORBIDDEN_PORTS = {8080, 8090, 18080} | set(range(18180, 18190))
STAMP_RE = re.compile(r"^\d{8}-\d{6}$")
LOG_TAIL_LINES = 200
MAX_TEXT = 400_000
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/index.html": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8")}
PAGE_RE = re.compile(r"^/pages/([a-z0-9_-]+)\.js$")
LIVE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$")
LIVE_ACTIVE_S = 120          # a live file is "active" when its last event is younger than this and it has no run_end
LIVE_MAX_EVENTS = 2000       # events returned per poll
KINDS = ("hard-transcript", "hard-board", "code-cases", "log-tail", "md-table")

# ---------------------------------------------------------------- metric registry
MODULE_LABELS = {"gen": "Generation", "prefill": "Prefill", "tools": "Tool calling", "agent": "Agent",
                 "hard": "Hard investigation", "sast": "SAST code review", "sqli": "SQL injection set",
                 "xss": "XSS set", "scan": "Scan", "system": "System / resources", "run": "Run"}
MODULE_ORDER = ["gen", "prefill", "tools", "agent", "hard", "sast", "sqli", "xss", "scan"]
# (key, label, module, unit, direction, max, headline group)
_K = [
    ("gen_tps", "Generation tok/s", "gen", "tok/s", "higher", None, "speed"),
    ("load_s", "Model load time", "gen", "s", "lower", None, "speed"),
    ("pp_25", "Prefill tok/s @25% ctx", "prefill", "tok/s", "higher", None, "speed"),
    ("pp_50", "Prefill tok/s @50% ctx", "prefill", "tok/s", "higher", None, "speed"),
    ("pp_80", "Prefill tok/s @80% ctx", "prefill", "tok/s", "higher", None, "speed"),
    ("recall_25", "Recall @25% ctx", "prefill", "", "higher", 1, None),
    ("recall_50", "Recall @50% ctx", "prefill", "", "higher", 1, None),
    ("recall_80", "Recall @80% ctx", "prefill", "", "higher", 1, "quality"),
    ("tools_ok", "Tools correct", "tools", "/10", "higher", 10, "quality"),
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
KNOWN = {k[0]: k for k in _K}
# fields that describe the configuration or are handled specially, never metrics
NON_METRIC = {"time", "model", "ctx", "repeat", "seed", "temperature", "tests", "error", "config_fp",
              "module_fps", "module_status", "tools_total", "id", "stamp", "file", "status", "modules",
              "config", "ts"}


def metric_entry(key):
    k = KNOWN.get(key)
    if k:
        return {"key": key, "label": k[1], "module": k[2], "unit": k[3], "direction": k[4],
                "max": k[5], "headline": k[6], "known": True}
    mod = key.split("_", 1)[0] if "_" in key else "other"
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
        if k in NON_METRIC or "_" not in k:
            continue
        m = KNOWN[k][2] if k in KNOWN else k.split("_", 1)[0]
        if m in ("system", "run") or m in mods:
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
    return r


KNOWN_MODULE_SET = set(MODULE_ORDER)


class Results:
    def __init__(self, folder):
        self.folder = os.path.abspath(folder)
        self._cache = {}      # path -> (mtime, size, parsed)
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

    def registry(self, rows):
        keys = set(KNOWN)
        for r in rows:
            for k, v in r.items():
                if k in NON_METRIC or k in KNOWN:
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
    def live_files(self):
        d, out = os.path.join(self.folder, "live"), {}
        try:
            with os.scandir(d) as it:
                for e in it:
                    if e.name.endswith(".jsonl") and e.is_file(follow_symlinks=False) and LIVE_ID_RE.match(e.name[:-6]):
                        out[e.name[:-6]] = e.path
        except OSError:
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
                    f.seek(max(0, size - 65536))
                    tail = f.read().splitlines()
                start = json.loads(first) if first.strip() else {}
                last = {}
                for line in reversed(tail):
                    try:
                        last = json.loads(line); break
                    except ValueError:
                        continue
            except (OSError, ValueError):
                continue
            lt = last.get("t") or start.get("t") or 0
            ended = last.get("ev") == "run_end"
            rows.append({"id": fid, "run_start": start, "last_t": lt, "ended": ended, "end_status": last.get("status") if ended else None,
                         "active": (not ended) and (time.time() - lt) < LIVE_ACTIVE_S, "size": size})
        rows.sort(key=lambda r: r["last_t"], reverse=True)
        return rows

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
                 "--hard-guard", "--scanplus-levels", "--scanplus-no-guard", "--no-record"}
CALL_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,40}$")
BENCH_PORT = 8090


class Control:
    def __init__(self, results_dir, enabled=False, bench_config=None):
        import secrets
        self.results, self.enabled = os.path.abspath(results_dir), enabled
        self.bench_config = bench_config
        self.token = secrets.token_urlsafe(24)
        self.proc, self.cid, self.stopping = None, None, False
        self.grace = 15.0            # seconds between the stop request and the forced kill
        self.lock = threading.Lock()

    # -- config / names
    def config_path(self):
        return self.bench_config or os.path.join(HERE, "models.json")

    def models(self):
        try:
            with open(self.config_path(), encoding="utf-8") as f:
                return [{"name": n, "ctx": m.get("ctx", []), "args": m.get("args", [])} for n, m in json.load(f)["models"].items()]
        except (OSError, ValueError, KeyError, AttributeError):
            return []

    def port_busy(self):
        import socket
        with socket.socket() as s:
            s.settimeout(0.5)
            return s.connect_ex(("127.0.0.1", BENCH_PORT)) == 0

    def active(self):
        return self.proc is not None and self.proc.poll() is None

    def info(self):
        import bench_fit
        return {"control": self.enabled, "token": self.token, "models": self.models(), "tests": list(bench_fit.MODULES),
                "aliases": bench_fit.ALIASES, "active": self.cid if self.active() else None, "port_busy": self.port_busy()}

    def translate(self, text):
        import bench_fit, nl2cmd
        return nl2cmd.translate(str(text)[:2000], self.models(), bench_fit.MODULES, bench_fit.ALIASES)

    # -- validation: raises ValueError(message) -> 400
    def validate(self, args):
        import bench_fit, contextlib, io
        if not isinstance(args, list) or len(args) > 40 or not all(isinstance(x, str) and len(x) < 500 and "\0" not in x for x in args):
            raise ValueError("args must be a list of at most 40 short strings")
        for a in args:
            if a.startswith("-") and a.split("=", 1)[0] not in ALLOWED_FLAGS:
                raise ValueError(f"flag not allowed here: {a.split('=', 1)[0]}. Allowed: {' '.join(sorted(ALLOWED_FLAGS))}")
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(err):
                ns = bench_fit.build_parser().parse_args(args)
        except SystemExit:
            lines = err.getvalue().strip().splitlines()
            raise ValueError(lines[-1] if lines else "cannot parse the arguments")
        names = [m["name"] for m in self.models()]
        for n in (ns.models.split(",") if ns.models else []):
            if n not in names:
                raise ValueError(f"unknown model '{n}'; valid models: {', '.join(names) or '(none: config not readable)'}")
        bench_fit.select_modules(ns.tests, ns.skip, ns.quick)          # ValueError names the valid modules
        for c in (ns.ctx.split(",") if ns.ctx else []):
            if not c.strip().isdigit() or int(c) < 512:
                raise ValueError("--ctx must be comma-separated integers of at least 512")
        if not (1 <= ns.repeat <= 50):
            raise ValueError("--repeat must be 1..50")
        if ns.rerun not in (None, "always", "never"):
            raise ValueError("--rerun must be always or never")
        return ns

    def build_cmd(self, args):
        return [sys.executable, os.path.join(HERE, "bench_fit.py"), *args]

    # -- launch / stop
    def launch(self, args, text=None):
        ns = self.validate(args)
        with self.lock:
            if self.active():
                return 409, {"error": "a call is already running; stop it first", "active": self.cid}
            if self.port_busy():
                return 409, {"error": f"port {BENCH_PORT} is in use (another benchmark or llama-server is running)"}
            import subprocess, uuid
            final = list(args) + ["--viz", "on", "--color", "never", "--no-keys"]
            if ns.rerun is None:
                final += ["--rerun", "always"]
            if self.bench_config:
                final += ["--config", self.bench_config]
            cid = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]
            os.makedirs(os.path.join(self.results, "calls"), exist_ok=True)
            env = dict(os.environ, LLMBENCH_CALL_ID=cid, LLMBENCH_CALL_SOURCE="dashboard", PYTHONUNBUFFERED="1",
                       PYTHONIOENCODING="utf-8", LLMBENCH_RESULTS=self.results,
                       LLMBENCH_CALL_TEXT=(str(text)[:500].replace("\0", "") if text else ""))
            out = open(os.path.join(self.results, "calls", cid + ".log"), "wb")
            try:
                self.proc = subprocess.Popen(self.build_cmd(final), cwd=HERE, stdin=subprocess.DEVNULL, stdout=out,
                                             stderr=subprocess.STDOUT, env=env,
                                             creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
            finally:
                out.close()
            self.cid, self.stopping = cid, False
            threading.Thread(target=self._watch, args=(self.proc, cid), daemon=True).start()
            return 200, {"id": cid, "argv": final}

    def _watch(self, p, cid):
        """When the child ends, make sure the call log has an end line (a force-killed run cannot write its own)."""
        rc = p.wait()
        time.sleep(0.3)
        if not any(c["id"] == cid and c.get("end") for c in self.calls()):
            try:
                with open(os.path.join(self.results, "calls.jsonl"), "a", encoding="utf-8") as f:
                    f.write(json.dumps({"ev": "call_end", "id": cid, "t": round(time.time(), 3), "exit_code": rc, "stamps": [],
                                        "status": "cancelled" if self.stopping else "error", "by": "dashboard"}) + "\n")
            except OSError:
                pass

    def stop(self):
        import signal
        p = self.proc
        if p is None or p.poll() is not None:
            return {"stopped": False, "message": "no call is running"}
        self.stopping = True
        try:
            os.kill(p.pid, signal.CTRL_BREAK_EVENT)      # reaches the child's own process group only
            how = "CTRL_BREAK sent"
        except (AttributeError, OSError, ValueError):
            how = "CTRL_BREAK unavailable; terminated the process tree"
            self._kill_tree(p)
        threading.Thread(target=self._force, args=(p,), daemon=True).start()
        return {"stopped": True, "message": how, "grace_s": self.grace}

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
        if self.active():
            self.stop()
            try:
                self.proc.wait(self.grace + 5)
            except Exception:
                self._kill_tree(self.proc)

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
        out = []
        for cid in reversed(order):
            c = merged[cid]
            c["active"] = bool(self.active() and self.cid == cid)
            c["status"] = "running" if c["active"] else (c["end"] or {}).get("status", "unfinished")
            c["has_output"] = os.path.isfile(os.path.join(self.results, "calls", cid + ".log"))
            out.append(c)
        return out

    def output(self, cid, start):
        if not CALL_ID_RE.match(cid) or (cid != self.cid and not any(c["id"] == cid for c in self.calls())):
            return None
        path = os.path.join(self.results, "calls", cid + ".log")
        try:
            with open(path, "rb") as f:
                f.seek(start)
                raw = f.read(200_000)
        except OSError:
            return {"text": "", "next": start, "active": False, "missing": True}
        act = bool(self.active() and self.cid == cid)
        if act and b"\n" in raw:
            raw = raw[:raw.rfind(b"\n") + 1]
        return {"text": raw.decode("utf-8", "replace"), "next": start + len(raw), "active": act}


# ---------------------------------------------------------------- HTTP
SEC_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}


def make_handler(results, ctl):
    class H(BaseHTTPRequestHandler):
        server_version = "bench-dashboard"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *a):
            if os.environ.get("BENCH_DASH_VERBOSE"):
                sys.stderr.write("[dash] " + fmt % a + "\n")

        def _send(self, code, body, ctype, head=False):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in SEC_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def _json(self, obj, code=200, head=False):
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                       "application/json; charset=utf-8", head)

        def _host_ok(self):
            host = (self.headers.get("Host") or "").strip().lower()
            h = host.rsplit(":", 1)[0] if not host.startswith("[") else host.split("]")[0] + "]"
            return h in ("127.0.0.1", "localhost", "[::1]")

        def _handle(self, head):
            if not self._host_ok():
                return self._json({"error": "bad host"}, 403, head)
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            m = PAGE_RE.match(path)
            if m and os.path.isfile(os.path.join(STATIC_DIR, "pages", m.group(1) + ".js")):
                with open(os.path.join(STATIC_DIR, "pages", m.group(1) + ".js"), "rb") as f:
                    return self._send(200, f.read(), "text/javascript; charset=utf-8", head)
            if path in STATIC:
                fn, ct = STATIC[path]
                try:
                    with open(os.path.join(STATIC_DIR, fn), "rb") as f:
                        body = f.read()
                except OSError:
                    return self._json({"error": "not found"}, 404, head)
                return self._send(200, body, ct, head)
            if path == "/api/runs":
                rows, _ = results.snapshot()
                return self._json({"rows": rows, "metrics": results.registry(rows),
                                   "modules": MODULE_LABELS, "module_order": MODULE_ORDER,
                                   "results_dir": results.folder, "generated": time.time()}, 200, head)
            parts = [urllib.parse.unquote(p) for p in path.split("/")[1:]]
            if parts == ["api", "live"]:
                return self._json({"files": results.live_list(), "now": time.time()}, 200, head)
            if len(parts) == 3 and parts[:2] == ["api", "live"]:
                try:
                    start = max(0, int(urllib.parse.parse_qs(parsed.query).get("from", ["0"])[0]))
                    d = results.live_events(parts[2], start) if LIVE_ID_RE.match(parts[2]) else None
                    if d is not None:
                        d.update(results.live_extra(parts[2]))
                except (ValueError, OSError):
                    d = None
                return self._json(d, 200, head) if d is not None else self._json({"error": "not found"}, 404, head)
            if parts == ["api", "control", "info"]:
                return self._json(ctl.info(), 200, head)
            if parts == ["api", "calls"]:
                return self._json({"calls": ctl.calls()}, 200, head)
            if len(parts) == 4 and parts[:2] == ["api", "call"] and parts[3] == "output":
                try:
                    d = ctl.output(parts[2], max(0, int(urllib.parse.parse_qs(parsed.query).get("from", ["0"])[0])))
                except ValueError:
                    d = None
                return self._json(d, 200, head) if d is not None else self._json({"error": "not found"}, 404, head)
            if len(parts) == 3 and parts[:2] == ["api", "run"]:
                rows, index = results.snapshot()
                for r in rows:
                    if r["id"] == parts[2]:
                        return self._json({"row": r, "details": sorted(index.get(r["id"], {}))}, 200, head)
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

        def do_GET(self):
            self._handle(False)

        def do_HEAD(self):
            self._handle(True)

        def _deny(self):
            self._json({"error": "read-only"}, 405)
        do_PUT = do_DELETE = do_PATCH = _deny

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            if path not in ("/api/control/translate", "/api/control/launch", "/api/control/stop"):
                self.close_connection = True
                return self._deny()
            # state-changing requests: loopback Host, JSON content type, the startup token, and (if sent) our own Origin
            host = (self.headers.get("Host") or "").strip().lower()
            origin = self.headers.get("Origin")
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            bad = ("bad host" if not self._host_ok() else
                   "content type must be application/json" if ctype != "application/json" else
                   "missing or wrong token" if not hmac.compare_digest((self.headers.get("X-Bench-Token") or "").encode("utf-8"), ctl.token.encode()) else
                   "foreign origin" if origin is not None and origin.lower() != "http://" + host else None)
            if not bad and path != "/api/control/translate" and not ctl.enabled:
                bad = "read-only: restart with --control to launch runs"
            if bad:
                self.close_connection = True       # the unread body must not be parsed as the next request
                return self._json({"error": bad}, 403)
            try:
                n = int(self.headers.get("Content-Length") or "")
                body = json.loads(self.rfile.read(n)) if 0 <= n <= 65536 else None
            except ValueError:
                body = None
            if not isinstance(body, dict):
                self.close_connection = True
                return self._json({"error": "body must be a JSON object (max 64 KB)"}, 400)
            if path.endswith("/translate"):
                return self._json(ctl.translate(body.get("text", "")))
            if path.endswith("/stop"):
                return self._json(ctl.stop())
            try:
                code, out = ctl.launch(body.get("args"), body.get("text"))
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


def make_server(results_dir, port, host="127.0.0.1", ctl=None):
    host = check_bind(host)
    if port in FORBIDDEN_PORTS:
        raise ValueError(f"port {port} is reserved for the benchmark servers")
    ctl = ctl or Control(results_dir)
    srv = QuietServer((host, port), make_handler(Results(results_dir), ctl))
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
log("call_start", argv=sys.argv[1:], source=os.environ["LLMBENCH_CALL_SOURCE"], text=os.environ["LLMBENCH_CALL_TEXT"] or None)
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
    ctl.build_cmd = lambda args: [sys.executable, dummy, *args]
    ctl.port_busy = lambda: False
    ro = Control(tmp, False, cfgp)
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
        # launch validation (all 400, nothing spawned)
        L = "/api/control/launch"
        for args, frag in ((["--config", "x.json"], "not allowed"), (["--viz", "off"], "not allowed"), (["--selftest"], "not allowed"),
                           (["--mod", "good"], "not allowed"), (["--models=good", "--demo-viz"], "not allowed"),
                           (["--models", "--config"], "not allowed"), (["--models", "nope"], "valid models"),
                           (["--tests", "nope"], "Valid modules"), (["--repeat", "abc"], "invalid"), (["--repeat", "0"], "1..50"),
                           (["--rerun", "ask"], "rerun"), (["--ctx", "12"], "ctx"), (["--skip", "all"], "empty"), ("--tests hard", "list"),
                           (["hard"], "unrecognized")):
            c, _, r = call(base1, L, {"args": args})
            ok(c == 400 and frag.lower() in json.dumps(r).lower(), f"launch {args}: 400 ({r.get('error', r) if isinstance(r, dict) else r})")
        ok(ctl.proc is None, "nothing was spawned by rejected launches")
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
        ctl.port_busy = lambda: True
        c, _, r = call(base1, L, {"args": ["--tests", "gen"]})
        ok(c == 409 and "8090" in r["error"], "launch while port 8090 is busy -> 409 naming the port")
        ok(call(base1, "/api/control/info")[2]["port_busy"] is True, "info reports port 8090 busy")
        ctl.port_busy = lambda: False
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
        c, _, r = call(base1, L, {"args": ["--tests", "gen"]})
        ok(wait(lambda: os.path.exists(pidfile) and os.path.getsize(pidfile) > 0), "third child started")
        gpid = int(open(pidfile).read())
        ctl.shutdown()
        ok(not ctl.active() and wait(lambda: not alive(gpid), 10) is not None, "shutdown() stops the child and its tree")
        ok(call(base1, "/api/control/stop", {})[2]["stopped"] is False, "stop with nothing running is harmless")
    finally:
        if ctl.active():
            ctl._kill_tree(ctl.proc)
        for s in (s1, s2):
            s.shutdown(); s.server_close()
        os.environ.pop("DUMMY_PIDFILE", None); os.environ.pop("DUMMY_STUBBORN", None)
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
           "foo_alpha": 3, "foo_beta_s": 1.5, "foo_label": "text", "scanplus_hits": 4}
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
        foor = next(r for r in rows if r["model"] == "m-foo")
        ok("foo" in foor["modules"] and "scanplus" in foor["modules"], f"unknown modules listed {foor['modules']}")
        ok(data["rows"] and all("sast_tp" not in r for r in rows), "missing values stay absent (not 0)")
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
        ok(set(lj2["activity"]) == set(ACT_KEYS) and "gpu" in lj2 and "activity" not in json.loads(get("/api/live/ended")[2]), "live: activity+gpu only for the active file")
        for p in ("/api/live/nope", "/api/live/..%2fsecret", "/api/live/%2e%2e", "/api/live/secret.txt", f"/api/live/{lid}.jsonl", "/api/live/20260102-100000.json"):
            ok(get(p)[0] == 404, f"live 404 for {p}")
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
        for p, ct in (("/", "text/html"), ("/app.js", "text/javascript"), ("/app.css", "text/css"), ("/pages/live.js", "text/javascript"),
                      ("/pages/inspect.js", "text/javascript")):
            code, hdr, body = get(p)
            ok(code == 200 and hdr["Content-Type"].startswith(ct) and hdr.get("Content-Security-Policy") == "default-src 'self'",
               f"static {p}")
        code, _, body = get("/")
        html = body.decode()
        ok("<script>" not in re.sub(r"<script[^>]*\bsrc=[^>]*></script>", "", html) and " style=" not in html
           and not re.search(r"\son\w+=", html), "index.html has no inline script/style/handlers")
        ok(get("/pages/nope.js")[0] == 404 and get("/pages/..%2fapp.js")[0] == 404 and get("/pages/live.js/../../dashboard.py")[0] == 404, "pages: unknown or traversal is 404")
        # new file appears on next request; results untouched
        before = sorted(os.listdir(tmp))
        put("20260106-100000.json", {"meta": {}, "rows": [dict(old, time="2026-01-06T10:00:00")]})
        code, _, body = get("/api/runs")
        ok(len(json.loads(body)["rows"]) == 6, "new run file picked up without restart")
        ok(sorted(os.listdir(tmp)) == sorted(before + ["20260106-100000.json"]), "server wrote nothing")
    finally:
        srv.shutdown(); srv.server_close()

    selftest_control(ok)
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
    ap.add_argument("--selftest", action="store_true", help="run the self test and exit")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    try:
        ctl = Control(a.results, a.control, os.path.abspath(a.bench_config) if a.bench_config else None)
        srv = make_server(a.results, a.port, a.host, ctl)
    except ValueError as e:
        print("error:", e, file=sys.stderr); return 2
    except OSError as e:
        print(f"error: cannot bind 127.0.0.1:{a.port}: {e}", file=sys.stderr); return 2
    url = f"http://127.0.0.1:{a.port}/"
    print(f"llm-bench dashboard: {url}   (results: {os.path.abspath(a.results)})  Ctrl+C to stop" +
          ("   CONTROL ENABLED: the Launch page can start runs" if a.control else ""))
    if not os.path.isdir(a.results):
        print("note: results folder does not exist yet; run run-bench.cmd to create data")
    if a.open:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        ctl.shutdown()
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
