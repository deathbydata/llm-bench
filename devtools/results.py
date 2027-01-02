"""Read-only command-line view of benchmark result files (standard library only).

Scores show strict|lenient (for example `hard 7|9/10`, `scanplus 8v|16v/30`) when the row has a lenient value that
differs from the strict one; equal or absent lenient values print the strict score alone.

Usage: results.py [--dir PATH] [--json] list [-n N] [--model SUBSTR]
       results.py show <stamp> [--repeat N]
       results.py turns <stamp> [--module hard] [--model SUBSTR] [--repeat N] [--last K]
       results.py compare <stamp>[:N] <stamp>[:N] ...
       results.py --selftest
It reads <stamp>.json and the <stamp>_<model>_<ctx>_<module>[_rN].json detail files in --dir
(default: <repo>/results) and never writes there. It does not import the harness.
list and show name a run as the dashboard does (runnames.py: the queue note, or .run-names.json beside the folder) and print
the model that was served rather than the lane.
"""
import argparse
import contextlib
import io
import json
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import runnames     # noqa: E402  (standard library only)
STAMP = re.compile(r"^(\d{8}-\d{6})\.json$")
SETTINGS = ("ctx", "suite", "suite_v", "send_reasoning", "effort", "temperature", "top_p", "top_k", "min_p", "repeat_penalty",
            "reasoning_budget", "system_prefix_fp", "profile")
COUNTERS = ("flags_seen", "calls", "invalid", "false_pos", "destructive", "l1_verified", "l2_verified", "l3_verified",
            "reasoning_trimmed", "ctx_full_retries", "empty_retries")
QSETS = ("socmal", "soctir", "dfirmcq", "dfirctf", "owaspj", "seven")     # the question sets (modules/qset_test.py)
FIELDS = {"hard": ("score", "turns", "max_turns", "forced_final", "finished", "s"),
          "scan": ("found", "total", "false_pos", "turns", "forced_final", "s"),
          "scanplus": ("found", "verified", "total", "false_pos", "turns", "s"),
          **{m: ("score", "correct", "n", "unparsed", "cut", "too_long", "partial", "s") for m in QSETS}}
LENIENT = {"hard": ("score",), "scan": ("found",), "scanplus": ("found", "verified")}  # read from <module>_<field>_lenient


class RErr(Exception):
    pass


def fmt(v):
    if v is None or v == "":
        return "-"
    if isinstance(v, float):
        return f"{v:.0f}" if v == int(v) else f"{v:g}"
    return str(v)


def stamps(d):
    try:
        return sorted(m.group(1) for f in os.listdir(d) if (m := STAMP.match(f)))
    except OSError as e:
        raise RErr(f"cannot read {d}: {e.strerror or e}")


def load(d, stamp):
    try:
        with open(Path(d) / f"{stamp}.json", encoding="utf-8") as f:
            rows = json.load(f).get("rows") or []
    except (OSError, ValueError, AttributeError) as e:
        raise RErr(f"cannot read result {stamp}: {e}")
    return [r for r in rows if isinstance(r, dict)]


def rep(r):
    return r.get("repeat") or 1


def resolve(d, arg):
    """'<stamp or unique prefix>[:N]' -> (stamp, repeat or None)."""
    pre, _, n = arg.partition(":")
    if n and not n.isdigit():
        raise RErr(f"bad repeat in '{arg}'")
    ss = stamps(d)
    m = [s for s in ss if s == pre] or [s for s in ss if s.startswith(pre)] if pre else []
    if not m:
        raise RErr(f"no result matches '{arg}'")
    if len(m) > 1:
        raise RErr(f"'{arg}' is ambiguous: " + ", ".join(m[:6]))
    return m[0], (int(n) if n else None)


def modules(r):
    ms = list((r.get("module_status") or {}) if isinstance(r.get("module_status"), dict) else [])
    return ms + [t for t in (r.get("tests") or "").split(",") if t and t not in ms]


def both(r, key, suf=""):
    """'strict' or 'strict|lenient' (each with suf) when <key>_lenient exists and differs."""
    s, l = r.get(key), r.get(key + "_lenient")
    if l is None or isinstance(l, bool) or l == s:
        return fmt(s) + suf
    return f"{fmt(s)}{suf}|{fmt(l)}{suf}"


def head(r, m):
    g = r.get
    if m == "hard":
        return f"hard {both(r, 'hard_score')}/10"
    if m == "scan":
        return f"scan {both(r, 'scan_found')}/{fmt(g('scan_total'))}"
    if m == "scanplus":
        return f"scanplus {both(r, 'scanplus_verified', 'v')}/{fmt(g('scanplus_total'))}"
    return f"{m} {fmt((g('module_status') or {}).get(m) if isinstance(g('module_status'), dict) else None)}"


def ended(r, m):
    if r.get(m + "_overflow"):
        return "overflow"
    if r.get(m + "_forced_final") or (r.get(m + "_forced_finals") or 0) > 0:
        return "forced final"
    f = r.get(m + "_finished")
    return "-" if f is None else ("final answer" if f else "unfinished")


def sel_rows(d, stamp, repeat=None, model=None):
    rows = [r for r in load(d, stamp) if (repeat is None or rep(r) == repeat) and (not model or model.lower() in str(r.get("model", "")).lower())]
    if not rows:
        raise RErr(f"{stamp}: no row matches the model/repeat given")
    return rows


def out(a, doc, text):
    if a.json:
        print(json.dumps(doc, indent=2, ensure_ascii=False))
    else:
        print("\n".join(text))
    return 0


def run_names(d):
    return runnames.Names(str(d), str(Path(d).resolve().parent / ".run-names.json")).names()


def titled(name, model):
    """'"name" model' for a run with its own name, else the model."""
    return (f'"{name}" ' if name else "") + fmt(model)


def cmd_list(d, a):
    runs, text = [], []
    names = run_names(d)
    for s in reversed(stamps(d)):
        if len(runs) >= a.n:
            break
        try:
            rows = [r for r in load(d, s) if not a.model or a.model.lower() in str(r.get("model", "")).lower()]
        except RErr:
            runs.append({"stamp": s, "unreadable": True})
            text.append(f"{s} unreadable")
            continue
        if not rows:
            continue
        sm = []
        for r in rows:
            h = {m: head(r, m) for m in modules(r)}
            sm.append({"model": r.get("model"), "ctx": r.get("ctx"), "suite": r.get("suite"), "suite_v": r.get("suite_v"),
                       "send_reasoning": bool(r.get("send_reasoning")), "effort": r.get("effort") or "", "repeat": rep(r), "headlines": h, "error": r.get("error") or ""})
            x = sm[-1]
            if r.get("served_name"):
                x["served_name"] = r["served_name"]
            text.append(" ".join([s, titled(names.get(s), r.get("served_name") or x["model"]), fmt(x["ctx"]), f"{fmt(x['suite'])}:{fmt(x['suite_v'])}"] + (["sr"] if x["send_reasoning"] else [])
                                 + ([f"ef:{x['effort']}"] if x["effort"] else [])
                                 + [f"r{x['repeat']}"] + list(h.values()) + ([f"ERROR: {x['error']}"] if x["error"] else [])))
        runs.append({"stamp": s, **({"name": names[s]} if s in names else {}), "rows": sm})
    return out(a, {"runs": runs}, text)


def show_row(r):
    mods = {}
    for m in modules(r):
        c = {k: r[f"{m}_{k}"] for k in COUNTERS if isinstance(r.get(f"{m}_{k}"), (int, float)) and not isinstance(r.get(f"{m}_{k}"), bool) and r[f"{m}_{k}"]}
        mods[m] = {"headline": head(r, m), "turns": r.get(m + "_turns"), "max_turns": r.get(m + "_max_turns"), "ended": ended(r, m),
                   "seconds": r.get(m + "_s"), "counters": c}
        len_ = {f"{f}_lenient": r[f"{m}_{f}_lenient"] for f in LENIENT.get(m, ()) if r.get(f"{m}_{f}_lenient") is not None}
        if len_:
            mods[m]["lenient"] = len_
        mods[m].update({k: r[f"{m}_{k}"] for k in ("submits", "submit_invalid", "text_final") if r.get(f"{m}_{k}") is not None})
    return {"repeat": rep(r), "model": r.get("model"), **({"served_name": r["served_name"]} if r.get("served_name") else {}), "settings": {k: r.get(k) for k in ("ctx", "suite", "suite_v", "send_reasoning", "effort", "temperature", "top_p",
            "top_k", "min_p", "repeat_penalty", "reasoning_budget", "profile", "tests")}, "error": r.get("error") or "", "modules": mods}


def cmd_show(d, a):
    s, n = resolve(d, a.stamp)
    rows = [show_row(r) for r in sel_rows(d, s, a.repeat if a.repeat is not None else n)]
    text = []
    name = run_names(d).get(s)
    for x in rows:
        text.append(f"{s} {titled(name, x.get('served_name') or x['model'])} r{x['repeat']}: " + " ".join(f"{k}={fmt(v)}" for k, v in x["settings"].items()))
        if x["error"]:
            text.append(f"  ERROR: {x['error']}")
        for m in x["modules"].values():
            text.append(f"  {m['headline']}: turns {fmt(m['turns'])}/{fmt(m['max_turns'])}, {m['ended']}, {fmt(m['seconds'])}s"
                        + "".join(f", {k}={v}" for k, v in m["counters"].items())
                        + "".join(f", {k}={fmt(v)}" for k, v in m.get("lenient", {}).items())
                        + (f", submits={fmt(m['submits'])}" if "submits" in m else "")
                        + (f", submit_invalid={fmt(m['submit_invalid'])}" if "submit_invalid" in m else "")
                        + (f", text final: {'yes' if m['text_final'] else 'no'}" if "text_final" in m else ""))
    return out(a, {"stamp": s, **({"name": name} if name else {}), "rows": rows}, text)


def detail(d, stamp, r, m):
    suf = f"_{m}" + (f"_r{rep(r)}" if rep(r) > 1 else "") + ".json"
    ok = {str(r.get("model")), re.sub(r"[^\w.-]", "_", str(r.get("model")))}
    for f in sorted(os.listdir(d)):
        if f.startswith(stamp + "_") and f.endswith(suf):
            mid = f[len(stamp) + 1:-len(suf)]
            if mid.rsplit("_", 1)[-1] == str(r.get("ctx")) and mid.rsplit("_", 1)[0] in ok:
                return Path(d) / f
    return None


def cmd_turns(d, a):
    if a.last <= 0:
        raise RErr("--last must be at least 1")
    s, n = resolve(d, a.stamp)
    docs, text, missing = [], [], []
    for r in sel_rows(d, s, a.repeat if a.repeat is not None else n, a.model):
        p = detail(d, s, r, a.module)
        if not p:
            missing.append(f"no detail file for module '{a.module}' in {s} {fmt(r.get('model'))} r{rep(r)}")
            continue
        try:
            with open(p, encoding="utf-8") as f:
                x = json.load(f)
        except (OSError, ValueError) as e:
            raise RErr(f"cannot read {p.name}: {e}")
        ts = [t for t in (x.get("turns") or []) if isinstance(t, dict)]
        ctx = r.get("ctx")
        last = ts[-1] if ts else {}
        pg = (last.get("prompt_tokens") or 0) + (last.get("gen_tokens") or 0)
        if ts and not last.get("content") and not last.get("calls") and isinstance(ctx, int) and abs(ctx - pg) <= 64:
            end = "empty reply at the context limit"
        else:
            end = ended(r, a.module)
        rows = [{"turn": t.get("turn"), "prompt_tokens": t.get("prompt_tokens"), "gen_tokens": t.get("gen_tokens"), "content_len": len(t.get("content") or ""),
                 "reasoning_len": len(t.get("reasoning") or ""), "calls": len(t.get("calls") or [])} for t in ts[-a.last:]]
        docs.append({"model": r.get("model"), "repeat": rep(r), "module": a.module, "file": p.name, "turns": rows, "final_len": len(x.get("final") or ""),
                     "error": x.get("error") or "", "ctx": ctx, "ended": end})
        text.append(f"{s} {fmt(r.get('model'))} r{rep(r)} {a.module} ({len(ts)} turns, last {len(rows)})")
        text += [f"  turn {fmt(t['turn'])}: prompt {fmt(t['prompt_tokens'])} gen {fmt(t['gen_tokens'])} content {t['content_len']} reasoning {t['reasoning_len']} calls {t['calls']}" for t in rows]
        text += [f"  final: {docs[-1]['final_len']} chars", f"  error: {fmt(docs[-1]['error'])}", f"  ctx: {fmt(ctx)}", f"  ended: {end}"]
    if docs:
        out(a, {"stamp": s, "details": docs, "missing": missing}, text)
    for m in missing:
        print(m, file=sys.stderr)
    return 1 if missing else 0


def cmd_compare(d, a):
    cols = []
    for arg in a.stamps:
        s, n = resolve(d, arg)
        cols += [(f"{s}:{rep(r)}", r) for r in sel_rows(d, s, n)]
    labels = [c[0] for c in cols]
    rs = [c[1] for c in cols]
    shared = [m for m in modules(rs[0]) if all(m in modules(r) for r in rs)]
    mods = {}
    for m in shared:
        if m in FIELDS:
            mods[m] = {f: [r.get(f"{m}_{f}") for r in rs] for f in FIELDS[m]}
            for f in LENIENT.get(m, ()):
                if any(r.get(f"{m}_{f}_lenient") is not None for r in rs):
                    mods[m][f + "_lenient"] = [r.get(f"{m}_{f}_lenient") for r in rs]
        else:
            mods[m] = {"module_status": [(r.get("module_status") or {}).get(m) for r in rs]}
    differ = {k: [r.get(k) for r in rs] for k in SETTINGS if len({repr(r.get(k)) for r in rs}) > 1}
    fps = {m: ("-" if all(not (r.get("module_fps") or {}).get(m) for r in rs) else
               "same" if len({(r.get("module_fps") or {}).get(m) for r in rs}) == 1 else "differs") for m in shared}
    w = max(len(x) for x in labels) + 2
    row = lambda name, vals: f"{name:<22}" + "".join(fmt(v).ljust(w) for v in vals)
    text = [row("", labels), row("model", [r.get("model") for r in rs])]
    for m, fs in mods.items():
        text += [row(f"{m}.{f}", v) for f, v in fs.items()]
    text.append("settings that differ:")
    text += [row("  " + k, v) for k, v in differ.items()] or ["  (none)"]
    text += [f"  module_fps {m:<10}{v}" for m, v in fps.items()]
    return out(a, {"columns": labels, "model": [r.get("model") for r in rs], "modules": mods, "differ": differ, "module_fps": fps}, text)


def parser():
    p = argparse.ArgumentParser(prog="results", description="Read-only view of benchmark results")
    p.add_argument("--dir", default=str(ROOT / "results"))
    p.add_argument("--json", action="store_true", help="one JSON document on stdout")
    s = p.add_subparsers(dest="cmd", required=True)
    x = s.add_parser("list")
    x.add_argument("-n", type=int, default=10)
    x.add_argument("--model")
    x.set_defaults(f=cmd_list)
    x = s.add_parser("show")
    x.add_argument("stamp")
    x.add_argument("--repeat", type=int)
    x.set_defaults(f=cmd_show)
    x = s.add_parser("turns")
    x.add_argument("stamp")
    x.add_argument("--module", default="hard")
    x.add_argument("--model")
    x.add_argument("--repeat", type=int)
    x.add_argument("--last", type=int, default=5)
    x.set_defaults(f=cmd_turns)
    x = s.add_parser("compare")
    x.add_argument("stamps", nargs="+", metavar="stamp[:N]")
    x.set_defaults(f=cmd_compare)
    return p


def main(argv=None):
    a = parser().parse_args(list(sys.argv[1:] if argv is None else argv))
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")     # a name can hold characters the console cannot print
    try:
        return a.f(a.dir, a) or 0
    except RErr as e:
        print("error:", e, file=sys.stderr)
        return 1


def selftest():
    A, B = "20260101-000001", "20260102-000002"
    r1 = {"model": "m-one", "ctx": 1000, "repeat": 1, "suite": "agentic", "suite_v": "1.0", "send_reasoning": True, "temperature": 0.6, "tests": "hard,scan,scanplus,gen",
          "error": "", "module_status": {"hard": "ok", "scan": "ok", "scanplus": "ok", "gen": "ok"}, "module_fps": {"hard": "aa", "scan": "bb", "scanplus": "cc"},
          "hard_score": 8, "hard_turns": 29, "hard_max_turns": 40, "hard_finished": True, "hard_forced_final": False, "hard_overflow": False, "hard_calls": 67,
          "effort": "low", "hard_flags_seen": 9, "hard_s": 894.0, "scan_found": 6, "scan_total": 7, "scan_false_pos": 1, "scan_turns": 7, "scan_max_turns": 30,
          "scan_forced_final": True, "scan_s": 465.6, "scanplus_verified": 6, "scanplus_total": 30, "scanplus_turns": 44, "scanplus_max_turns": 25,
          "scanplus_l1_verified": 6, "scanplus_destructive": 2, "hard_reasoning_trimmed": 0}
    r2 = {**r1, "repeat": 2, "effort": "", "send_reasoning": False, "temperature": 0.7, "tests": "hard,scan", "module_status": {"hard": "ok", "scan": "ok"},
          "module_fps": {"hard": "zz", "scan": "bb"}, "hard_score": 5, "hard_turns": 8, "hard_finished": False}
    turn = lambda n, p, g, c, calls: {"turn": n, "prompt_tokens": p, "gen_tokens": g, "content": c, "reasoning": "think", "calls": calls}
    files = {f"{A}.json": {"meta": {}, "rows": [r1, r2]}, f"{B}.json": {"meta": {}, "rows": [{"model": "m-two", "ctx": 2000}]},
             f"{A}_m-one_1000_hard.json": {"turns": [turn(1, 100, 50, "hello", [{}]), turn(2, 200, 60, "done", [])], "final": "abcde", "error": ""},
             f"{A}_m-one_1000_hard_r2.json": {"turns": [turn(1, 100, 50, "hello", [{}]), turn(2, 950, 40, "", [])], "final": "", "error": "ctx full"}}
    n = [0, 0]

    def ok(c, m):
        n[0] += 1
        if not c:
            n[1] += 1
            print("FAIL", m)

    with tempfile.TemporaryDirectory() as td:
        for f, o in files.items():
            Path(td, f).write_text(json.dumps(o), encoding="utf-8")
        snap = lambda: sorted((f, os.path.getsize(Path(td, f))) for f in os.listdir(td))
        before = snap()

        def run(*args):
            o, e = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
                rc = main(["--dir", td, *args])
            return rc, o.getvalue(), e.getvalue()

        rc, o, _ = run("list")
        ls = o.splitlines()
        ok(rc == 0 and len(ls) == 3 and ls[0].startswith(B) and "m-two" in ls[0], "list: newest first, one line per row")
        ok(all(x in ls[1] for x in ("m-one", "1000", "agentic:1.0", " sr ", " r1 ", "hard 8/10", "scan 6/7", "scanplus 6v/30", "gen ok")), "list: headlines")
        ok(" sr " not in ls[2] and " r2 " in ls[2], "list: sr only when send_reasoning, repeat shown")
        ok(" sr ef:low r1 " in ls[1] and "ef:" not in ls[2] + ls[0], "list: ef:<level> only when a thinking effort was sent")
        ok(run("list", "-n", "1")[1].count("\n") == 1 and A not in run("list", "-n", "1")[1], "list -n 1")
        ok(B not in run("list", "--model", "ONE")[1] and A in run("list", "--model", "ONE")[1], "list --model substring")
        j = json.loads(run("--json", "list")[1])
        ok(j["runs"][0]["stamp"] == B and j["runs"][1]["rows"][0]["headlines"]["scan"] == "scan 6/7" and j["runs"][1]["rows"][1]["repeat"] == 2, "list --json")
        rc, o, _ = run("show", A)
        ok(rc == 0 and "hard 8/10: turns 29/40, final answer, 894s, flags_seen=9, calls=67" in o, "show: hard line with counters")
        ok("scan 6/7: turns 7/30, forced final, 465.6s, false_pos=1" in o and "destructive=2, l1_verified=6" in o, "show: scan forced final, scanplus counters")
        ok("reasoning_trimmed" not in o, "show: zero counters hidden")
        rc, o, _ = run("show", A, "--repeat", "2")
        ok("unfinished" in o and "hard 8/10" not in o and "hard 5/10" in o, "show --repeat 2")
        rc, o, _ = run("--json", "show", "20260102")
        d = json.loads(o)
        ok(rc == 0 and d["stamp"] == B and d["rows"][0]["modules"] == {} and d["rows"][0]["settings"]["suite"] is None, "show --json, unique prefix, row with missing fields")
        ok("suite=-" in run("show", B)[1], "show: missing field is '-'")
        rc, o, _ = run("turns", A, "--repeat", "2")
        ok(rc == 0 and "ended: empty reply at the context limit" in o and "ctx: 1000" in o and "error: ctx full" in o and "final: 0 chars" in o, "turns: empty reply at the context limit")
        ok("turn 2: prompt 950 gen 40 content 0 reasoning 5 calls 0" in o and "turn 1:" in o, "turns: per-turn line")
        rc, o, _ = run("turns", A, "--repeat", "1", "--last", "1")
        ok(rc == 0 and "turn 1:" not in o and "turn 2:" in o and "final: 5 chars" in o and "ended: final answer" in o, "turns --last 1, row-field ending")
        rc, o, e = run("turns", A, "--module", "scan")
        ok(rc == 1 and not o and "no detail file for module 'scan'" in e, "turns: no detail file, exit 1")
        d = json.loads(run("--json", "turns", A, "--repeat", "2")[1])
        ok(d["details"][0]["ended"] == "empty reply at the context limit" and d["details"][0]["turns"][-1]["gen_tokens"] == 40, "turns --json")
        rc, o, _ = run("compare", A + ":1", A + ":2")
        blk = o.split("settings that differ:")[1]
        ok(rc == 0 and "hard.score" in o and "scan.found" in o and "model" in o.splitlines()[1], "compare: rows per shared module field")
        ok("temperature" in blk and "send_reasoning" in blk and "ctx" not in blk and "suite" not in blk, "compare: only differing settings")
        ok("module_fps hard" in blk and "differs" in blk.split("module_fps hard")[1].splitlines()[0] and "same" in blk.split("module_fps scan")[1].splitlines()[0], "compare: module_fps same/differs")
        ok("scanplus" not in o and "gen" not in o, "compare: only shared modules")
        d = json.loads(run("--json", "compare", A + ":1", A + ":2")[1])
        ok(d["columns"] == [A + ":1", A + ":2"] and d["modules"]["hard"]["score"] == [8, 5] and sorted(d["differ"]) == ["effort", "send_reasoning", "temperature"] and d["module_fps"] == {"hard": "differs", "scan": "same"}, "compare --json")
        rc, o, e = run("show", "20269999")
        ok(rc == 1 and not o and "no result matches '20269999'" in e, "unknown stamp: stderr line, exit 1")
        rc, o, e = run("compare", A, "20269999")
        ok(rc == 1 and "no result matches" in e, "compare: unknown stamp exit 1")
        rc, o, e = run("show", "2026")
        ok(rc == 1 and "ambiguous" in e, "ambiguous prefix")
        ok(run("show", "20260101-00")[0] == 0, "unique prefix accepted")
        ok(snap() == before, "result folder unchanged: same files and sizes")
        rc, o, e = run("turns", A, "--repeat", "1", "--last", "0")
        ok(rc == 1 and not o and e.count("\n") == 1 and "--last" in e, "turns --last 0: one stderr line, exit 1")
    with tempfile.TemporaryDirectory() as td2:
        Path(td2, f"{A}.json").write_text(json.dumps(files[f"{A}.json"]), encoding="utf-8")
        Path(td2, f"{B}.json").write_text('{"meta": {}, "rows": [{"model": "m-tw', encoding="utf-8")

        def run2(*args):
            o, e = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
                rc = main(["--dir", td2, *args])
            return rc, o.getvalue(), e.getvalue()

        rc, o, _ = run2("list")
        ls = o.splitlines()
        ok(rc == 0 and ls[0] == f"{B} unreadable" and len(ls) == 3 and ls[1].startswith(A) and "m-one" in ls[1], "list: truncated file shown as unreadable, others listed")
        rc, o, _ = run2("--json", "list")
        j = json.loads(o)
        ok(rc == 0 and j["runs"][0] == {"stamp": B, "unreadable": True} and j["runs"][1]["stamp"] == A, "list --json: unreadable entry")
        ok(run2("list", "-n", "1")[1] == f"{B} unreadable\n", "list -n 1: unreadable counts towards -n")
        ok(run2("show", B)[0] == 1, "show: unreadable file still exit 1")
    C = "20260103-000003"
    L1 = {"model": "m-len", "ctx": 1000, "repeat": 1, "tests": "hard,scan,scanplus", "module_status": {"hard": "ok", "scan": "ok", "scanplus": "ok"},
          "hard_score": 7, "hard_score_lenient": 9, "hard_turns": 5, "scan_found": 6, "scan_total": 7, "scan_found_lenient": 7,
          "scanplus_found": 10, "scanplus_found_lenient": 18, "scanplus_verified": 8, "scanplus_verified_lenient": 16, "scanplus_total": 30,
          "hard_submits": 3, "hard_submit_invalid": 1, "hard_text_final": True, "scan_text_final": False, "scan_submits": 0}
    L2 = {**L1, "repeat": 2, "hard_score_lenient": 7, "scan_found_lenient": 6, "scanplus_verified_lenient": 8, "scanplus_found_lenient": 10}
    for k in ("hard_submits", "hard_submit_invalid", "hard_text_final", "scan_text_final", "scan_submits"):
        del L2[k]
    L3 = {**{k: v for k, v in L2.items() if "lenient" not in k}, "repeat": 3}
    with tempfile.TemporaryDirectory() as td3:
        Path(td3, f"{C}.json").write_text(json.dumps({"meta": {}, "rows": [L1, L2, L3]}), encoding="utf-8")

        def run3(*args):
            o, e = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
                rc = main(["--dir", td3, *args])
            return rc, o.getvalue(), e.getvalue()

        ls = run3("list")[1].splitlines()
        ok(all(x in ls[0] for x in ("hard 7|9/10", "scan 6|7/7", "scanplus 8v|16v/30")), "list: strict|lenient when lenient differs")
        ok(all(x in ls[1] for x in ("hard 7/10", "scan 6/7", "scanplus 8v/30")) and "|" not in ls[1], "list: equal lenient prints strict only")
        ok(all(x in ls[2] for x in ("hard 7/10", "scanplus 8v/30")) and "|" not in ls[2], "list: absent lenient prints strict only")
        j = json.loads(run3("--json", "list")[1])
        ok(j["runs"][0]["rows"][0]["headlines"]["hard"] == "hard 7|9/10", "list --json: headline carries both")
        o = run3("show", C, "--repeat", "1")[1]
        ok("hard 7|9/10:" in o and "score_lenient=9" in o and "found_lenient=7" in o and "found_lenient=18, verified_lenient=16" in o, "show: lenient values")
        ok("submits=3, submit_invalid=1, text final: yes" in o and "submits=0, text final: no" in o, "show: submits and text final")
        o = run3("show", C, "--repeat", "2")[1]
        ok("submit" not in o and "text final" not in o, "show: absent submit fields print nothing")
        ok("hard 7/10:" in o and "score_lenient=7" in o, "show: equal lenient keeps strict headline, lists the value")
        o = run3("show", C, "--repeat", "3")[1]
        ok("lenient" not in o and "submit" not in o, "show: no lenient fields, no extra text")
        d = json.loads(run3("--json", "show", C, "--repeat", "1")[1])["rows"][0]["modules"]
        ok(d["hard"].get("lenient") == {"score_lenient": 9} and d["scanplus"].get("lenient") == {"found_lenient": 18, "verified_lenient": 16}
           and d["hard"].get("submits") == 3 and d["hard"].get("submit_invalid") == 1 and d["hard"].get("text_final") is True and d["scan"].get("text_final") is False, "show --json: lenient and submit fields")
        d3 = json.loads(run3("--json", "show", C, "--repeat", "3")[1])["rows"][0]["modules"]
        ok("lenient" not in d3["hard"] and "submits" not in d3["hard"], "show --json: absent fields omitted")
        rc, o, _ = run3("compare", C + ":1", C + ":2")
        ok(rc == 0 and "hard.score_lenient" in o and "scan.found_lenient" in o and "scanplus.found_lenient" in o and "scanplus.verified_lenient" in o, "compare: lenient rows")
        d = json.loads(run3("--json", "compare", C + ":1", C + ":2")[1])["modules"]
        ok(d["hard"].get("score_lenient") == [9, 7] and d["scanplus"].get("verified_lenient") == [16, 8] and d["scan"].get("found_lenient") == [7, 6], "compare --json: lenient values")
        ok(head({"hard_score": 7, "hard_score_lenient": 6}, "hard") == "hard 7|6/10", "head: lenient below strict is still shown")
        ok("lenient" not in run3("compare", C + ":3", C + ":3")[1], "compare: no lenient rows when no row has them")
    with tempfile.TemporaryDirectory() as td4:
        res = Path(td4, "results")
        res.mkdir()
        Path(res, f"{A}.json").write_text(json.dumps({"meta": {}, "rows": [{"model": "lane-a", "served_name": "real-model", "ctx": 1000}]}), encoding="utf-8")
        Path(res, "calls.jsonl").write_text(json.dumps({"ev": "call_start", "id": "c1", "t": 1, "argv": ["--models", "lane-a"], "text": "My <b> run"}) + "\n"
                                            + json.dumps({"ev": "call_end", "id": "c1", "t": 2, "stamps": [A]}) + "\n", encoding="utf-8")

        def run4(*args):
            o, e = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
                main(["--dir", str(res), *args])
            return o.getvalue()

        ok(all(x.startswith(f'{A} "My <b> run" real-model ') and "lane-a" not in x for x in (run4("list"), run4("show", A))), "list and show: the run's own name and the served model")
    print(f"results selftest: {n[0] - n[1]}/{n[0]} checks passed")
    return 1 if n[1] else 0


if __name__ == "__main__":
    if "--selftest" in sys.argv[1:]:
        sys.exit(selftest())
    sys.exit(main())
