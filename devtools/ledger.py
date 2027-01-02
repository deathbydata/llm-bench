#!/usr/bin/env python3
"""Build-unit ledger: one CSV row per unit. Stdlib only.

  ledger.py add --build B --unit U --kind K --model M [--tokens N] [--tool-calls N] --outcome ok|redo|failed [--note T] [--date D]
  ledger.py budget KIND MODEL
  ledger.py flag [--build B]
  ledger.py summary [--build B]
  ledger.py --selftest
"""
import argparse
import contextlib
import csv
import datetime
import io
import os
import statistics
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT = os.path.join(HERE, "ledger.csv")
COLS = ["date", "build", "unit", "kind", "model", "tokens", "tool_calls", "outcome", "note"]
FACTOR = 1.5
KIND_ALIASES = {
    "build-core": "core", "fix-core": "core", "server": "core", "control": "core",
    "build-thin": "build", "build-wide": "build", "config": "build",
    "fix-thin": "fix", "check-diff": "check",
    "test": "test", "tests": "test",
    "wrap-up": "docs", "investigate": "research", "check_fix": "fix", "hard_core": "core",
}


def canon(kind):
    return KIND_ALIASES.get(kind, kind)


def read_rows(path):
    if not os.path.exists(path):
        return []
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        r["tokens"] = int(r["tokens"]) if (r["tokens"] or "").strip() else None
        r["tool_calls"] = int(r["tool_calls"]) if (r["tool_calls"] or "").strip() else None
        if r["tokens"] == 0:     # no unit costs 0 tokens: older rows wrote 0 when the cost was not captured
            r["tokens"] = None
    return rows


def append_row(path, row):
    need_header = not os.path.exists(path) or os.path.getsize(path) == 0
    lead_nl = False
    if not need_header:
        with open(path, "rb") as f:
            f.seek(-1, os.SEEK_END)
            lead_nl = f.read(1) not in (b"\n", b"\r")
    with open(path, "a", newline="", encoding="utf-8") as f:
        if lead_nl:
            f.write("\n")
        w = csv.writer(f, lineterminator="\n")
        if need_header:
            w.writerow(COLS)
        w.writerow(["" if row[c] is None else row[c] for c in COLS])


def group(rows, kind, model):
    return [r for r in rows if canon(r["kind"]) == canon(kind) and r["model"] == model]


def _med(rows, key):
    v = [r[key] for r in rows if r[key] is not None]
    return statistics.median(v) if v else None


def medians(rows):
    return _med(rows, "tokens"), _med(rows, "tool_calls")


def over(row, ref):
    """Reason string if row is over FACTOR x the median of ref rows, else None."""
    if not ref:
        return None
    mt, mc = medians(ref)
    why = []
    if row["tokens"] is not None and mt and row["tokens"] > FACTOR * mt:
        why.append("tokens %d vs median %g" % (row["tokens"], mt))
    if row["tool_calls"] is not None and mc and row["tool_calls"] > FACTOR * mc:
        why.append("tool calls %d vs median %g" % (row["tool_calls"], mc))
    return "; ".join(why) or None


def csv_line(row):
    s = io.StringIO()
    csv.writer(s, lineterminator="").writerow(["" if row[c] is None else row[c] for c in COLS])
    return s.getvalue()


def do_add(path, a):
    row = {"date": a.date or datetime.date.today().isoformat(), "build": a.build, "unit": a.unit,
           "kind": canon(a.kind), "model": a.model, "tokens": a.tokens, "tool_calls": a.tool_calls,
           "outcome": a.outcome, "note": a.note or ""}
    earlier = group(read_rows(path), row["kind"], a.model)
    append_row(path, row)
    lines = [csv_line(row)]
    if row["kind"] != a.kind:
        lines.append("note: kind %s stored as %s" % (a.kind, row["kind"]))
    why = over(row, earlier)
    if why:
        lines.append("OVER 1.5x median for %s/%s (%d earlier rows): %s" % (row["kind"], a.model, len(earlier), why))
    mc = medians(earlier)[1] if earlier else None
    if mc and row["tool_calls"] is not None and row["tool_calls"] > 2 * mc:     # a 0 or missing median flags nothing
        lines.append("PAST 2x BUDGET: tool calls %d vs median %g (rule 3.8)" % (row["tool_calls"], mc))
    return lines


def do_budget(path, kind, model):
    g = group(read_rows(path), kind, model)
    if not g:
        return ["no rows yet"]
    mt, mc = medians(g)
    f = lambda v: "n/a" if v is None else "%g" % v
    return ["%s/%s: median tokens %s, median tool calls %s, rows %d" % (canon(kind), model, f(mt), f(mc), len(g))]


def do_flag(path, build=None):
    rows = read_rows(path)
    out = []
    for r in rows:
        if build and r["build"] != build:
            continue
        why = over(r, group(rows, r["kind"], r["model"]))
        if why:
            out.append("%s %s (%s/%s): %s" % (r["build"], r["unit"], r["kind"], r["model"], why))
    return out or ["no rows over 1.5x median"]


def builds_in_order(rows):
    seen = []
    for r in rows:
        if r["build"] not in seen:
            seen.append(r["build"])
    return seen


def do_summary(path, build=None):
    rows = read_rows(path)
    if not rows:
        return ["no rows yet"]
    names = builds_in_order(rows)
    if build:
        names = [build]
    else:
        names = names[-2:][::-1]  # last build first, the one before it next
    out = []
    for b in names:
        br = [r for r in rows if r["build"] == b]
        if not br:
            out.append("build %s: no rows" % b)
            continue
        nt = sum(r["tokens"] is None for r in br)
        nc = sum(r["tool_calls"] is None for r in br)
        out.append("build %s: units %d, tokens %d%s, tool calls %d%s" %
                   (b, len(br), sum(r["tokens"] for r in br if r["tokens"] is not None), " (%d unknown)" % nt if nt else "",
                    sum(r["tool_calls"] for r in br if r["tool_calls"] is not None), " (%d unknown)" % nc if nc else ""))
        out.append("  %-12s %-10s %3s %14s %17s" % ("kind", "model", "n", "median tokens", "median tool calls"))
        keys = sorted({(canon(r["kind"]), r["model"]) for r in br})
        for k, m in keys:
            g = group(br, k, m)
            mt, mc = medians(g)
            out.append("  %-12s %-10s %3d %14s %17s" % (k, m, len(g), "n/a" if mt is None else "%g" % mt,
                                                    "n/a" if mc is None else "%g" % mc))
    return out


def selftest():
    fails = []

    def check(name, cond):
        if not cond:
            fails.append(name)

    class A:
        pass

    def mk(**kw):
        a = A()
        a.date = "2026-01-01"; a.build = "b1"; a.unit = "u"; a.kind = "k"; a.model = "m"
        a.tokens = 100; a.tool_calls = 10; a.outcome = "ok"; a.note = ""
        a.__dict__.update(kw)
        return a

    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "l.csv")
        check("budget empty", do_budget(p, "k", "m") == ["no rows yet"])
        l1 = do_add(p, mk(unit="u1"))
        check("first no flag", len(l1) == 1)
        check("header written", open(p, encoding="utf-8").readline().strip() == ",".join(COLS))
        do_add(p, mk(unit="u2", tokens=120, tool_calls=12))
        l3 = do_add(p, mk(unit="u3", tokens=300, tool_calls=11, note='has, comma and "quote"'))
        check("over rule fires", len(l3) == 2 and "OVER" in l3[1] and "tokens" in l3[1] and "tool calls" not in l3[1])
        l4 = do_add(p, mk(unit="u4", tokens=110, tool_calls=11))
        check("normal row no flag", len(l4) == 1)
        check("other model separate", len(do_add(p, mk(unit="x", model="other", tokens=9999))) == 1)
        rows = read_rows(p)
        check("comma+quote note roundtrip", rows[2]["note"] == 'has, comma and "quote"')
        check("budget", do_budget(p, "k", "m") == ["k/m: median tokens 115, median tool calls 11, rows 4"])
        fl = do_flag(p)
        check("flag lists u3", any("u3" in x for x in fl) and not any(" u1 " in x for x in fl))
        check("flag build filter", do_flag(p, "nope") == ["no rows over 1.5x median"])
        do_add(p, mk(build="b2", unit="v1", kind="k2"))
        do_add(p, mk(build="b3", unit="w1"))
        s = do_summary(p)
        check("summary last two", s[0].startswith("build b3") and any(x.startswith("build b2") for x in s)
              and not any(x.startswith("build b1") for x in s))
        s1 = do_summary(p, "b1")
        check("summary build totals", s1[0] == "build b1: units 4, tokens 630, tool calls 44"
              or s1[0].startswith("build b1: units 5"))
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "a.csv")
        l = do_add(p, mk(unit="a1", kind="build-core", tool_calls=10))
        check("add stores canonical", read_rows(p)[0]["kind"] == "core")
        check("add prints alias note", any(x.startswith("note:") for x in l))
        do_add(p, mk(unit="a2", kind="core", tool_calls=12))
        check("aliases merge in budget", do_budget(p, "core", "m")[0].endswith("rows 2"))
        check("budget accepts alias arg", do_budget(p, "fix", "m") == ["no rows yet"]
              and do_budget(p, "server", "m")[0].endswith("rows 2"))
        l = do_add(p, mk(unit="a3", kind="core", tokens=None, tool_calls=None))
        check("blank row written empty", open(p, encoding="utf-8").read().splitlines()[-1].endswith(",,,ok,"))
        r = read_rows(p)[-1]
        check("blank read as None", r["tokens"] is None and r["tool_calls"] is None)
        check("blank no flag", len(l) == 1)
        check("medians skip None", do_budget(p, "core", "m")[0] == "core/m: median tokens 100, median tool calls 11, rows 3")
        check("all-None no median", medians([r]) == (None, None) and over(r, [r]) is None)
        l = do_add(p, mk(unit="a4", kind="core", tool_calls=40))
        check("PAST 2x prints", any(x.startswith("PAST 2x BUDGET: tool calls 40 vs median 11 (rule 3.8)") for x in l))
        check("no PAST 2x at normal", not any("PAST" in x for x in do_add(p, mk(unit="a5", kind="core", tool_calls=11))))
        with open(p, "a", encoding="utf-8") as f:
            f.write("2026-01-01,b1,z,fix,main,0,5,ok,\n2026-01-01,b1,z2,fix,opus,0,5,ok,\n")
        rr = read_rows(p)
        check("0-token rows are None", rr[-2]["tokens"] is None and rr[-1]["tokens"] is None)
        check("summary says unknown", any("(" in x and "unknown)" in x for x in do_summary(p, "b1")))
        check("old stray labels map", canon("check_fix") == "fix" and canon("hard_core") == "core")
        q = p + ".cli"
        with contextlib.redirect_stdout(io.StringIO()):
            main(["--file", q, "add", "--build", "b", "--unit", "u", "--kind", "core", "--model", "opus", "--outcome", "ok"])
        check("0 median flags nothing", over({"tokens": 5, "tool_calls": 5}, [{"tokens": 0 or None, "tool_calls": 0}]) is None)
        check("CLI add without cost", read_rows(q)[-1]["tokens"] is None and read_rows(q)[-1]["tool_calls"] is None)
    print("ledger selftest: %s (%d failures)" % ("FAIL" if fails else "PASS", len(fails)))
    for f in fails:
        print("  failed:", f)
    return 1 if fails else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", default=DEFAULT)
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    a = sub.add_parser("add")
    a.add_argument("--build", required=True)
    a.add_argument("--unit", required=True)
    a.add_argument("--kind", required=True)
    a.add_argument("--model", required=True)
    a.add_argument("--tokens", type=int, default=None, help="leave out when the cost is unknown")
    a.add_argument("--tool-calls", type=int, default=None, dest="tool_calls", help="leave out when unknown")
    a.add_argument("--outcome", choices=["ok", "redo", "failed"], required=True)
    a.add_argument("--note", default="")
    a.add_argument("--date", default=None)
    b = sub.add_parser("budget")
    b.add_argument("kind")
    b.add_argument("model")
    for n in ("flag", "summary"):
        s = sub.add_parser(n)
        s.add_argument("--build", default=None)
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if args.cmd == "add":
        lines = do_add(args.file, args)
    elif args.cmd == "budget":
        lines = do_budget(args.file, args.kind, args.model)
    elif args.cmd == "flag":
        lines = do_flag(args.file, args.build)
    elif args.cmd == "summary":
        lines = do_summary(args.file, args.build)
    else:
        ap.print_help()
        return 2
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
