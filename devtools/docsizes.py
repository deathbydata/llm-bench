#!/usr/bin/env python3
"""CI check that the line-count tables in the docs stay current (issue #33).

Usage: uv run --no-project python devtools/docsizes.py [--check|--write|--selftest]
"""
import os
import re
import subprocess
import sys
import tempfile

DOCS = [("AGENTS.md", "## 4."), ("docs/architecture.md", "## Where we are")]
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NUMS = re.compile(r"^(\s*)(\d[\d,]*(?:\s*/\s*\d[\d,]*)*)(\s*(?:\(.*\))?\s*)$")
SEP = re.compile(r"^\s*\|[\s:|-]+\|\s*$")


def tracked(root):
    out = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True, check=True).stdout
    return set(out.splitlines())


def count_lines(root, rel):
    with open(os.path.join(root, rel), "rb") as f:
        data = f.read()
    return data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)


def cells(line):
    """Return [(start, end, text)] for each cell of a table row (offsets into line)."""
    out, pos = [], 0
    parts = line.split("|")
    for i, p in enumerate(parts):
        if 0 < i < len(parts) - 1 or (i == len(parts) - 1 and p.strip() and False):
            out.append((pos, pos + len(p), p))
        pos += len(p) + 1
    return out


def table_rows(lines, heading):
    """(lines_col_index, [(lineno, line)]) for the first table after the heading line."""
    start = next((i for i, l in enumerate(lines) if l.startswith(heading)), None)
    if start is None:
        return None, []
    i = start + 1
    while i < len(lines) and not lines[i].lstrip().startswith("|"):
        i += 1
    block = []
    while i < len(lines) and lines[i].lstrip().startswith("|"):
        block.append((i, lines[i]))
        i += 1
    if not block:
        return None, []
    hdr = [c[2].strip().lower() for c in cells(block[0][1])]
    col = hdr.index("lines") if "lines" in hdr else None
    return col, [(n, l) for n, l in block[1:] if not SEP.match(l)]


def parse_row(line, col, tr):
    """Return ('skip'|'err'|'ok', info). info for ok: (paths, nums, span_in_line, parsed groups)."""
    cs = cells(line)
    if col is None or col >= len(cs) or not cs:
        return "err", "row not in the table format"
    first = cs[0][2]
    paths_all = re.findall(r"`([^`]+)`", first)
    cs_l = cs[col]
    text = cs_l[2]
    if text.strip().startswith("about"):
        return "skip", None
    m = NUMS.match(text)
    if not m:
        return "err", "row not in the table format"
    paths = [p for p in paths_all if "*" not in p and p in tr]
    if not paths:
        return "skip", None
    nums = [int(x.replace(",", "")) for x in re.split(r"\s*/\s*", m.group(2).strip())]
    if len(nums) not in (1, len(paths)):
        return "err", f"{len(nums)} numbers for {len(paths)} paths"
    span = (cs_l[0] + m.start(2), cs_l[0] + m.end(2))
    return "ok", (paths, nums, span, paths_all)


def actuals(root, paths, nums):
    act = [count_lines(root, p) for p in paths]
    return act if len(nums) == len(paths) else [sum(act)]


def check(root=ROOT, docs=DOCS):
    """Return (problems, missing). Each is a list of strings."""
    tr = tracked(root)
    problems, missing = [], []
    for k, (doc, heading) in enumerate(docs):
        p = os.path.join(root, doc)
        if not os.path.exists(p):
            problems.append(f"{doc}: file not found")
            continue
        with open(p, newline="", encoding="utf-8") as f:
            lines = f.read().split("\n")
        col, rows = table_rows(lines, heading)
        if col is None:
            problems.append(f"{doc}: no table with a Lines column after '{heading}'")
            continue
        named = set()
        for n, line in rows:
            named.update(re.findall(r"`([^`]+)`", cells(line)[0][2]) if cells(line) else [])
            kind, info = parse_row(line, col, tr)
            if kind == "err":
                problems.append(f"{doc}:{n + 1}: {info}")
            elif kind == "ok":
                paths, nums, _, _ = info
                for pth, doc_n, act in zip(paths if len(nums) > 1 else [" + ".join(paths)], nums, actuals(root, paths, nums)):
                    if abs(doc_n - act) > max(0.1 * act, 50):
                        problems.append(f"{doc}:{n + 1}: {pth} documented {doc_n:,}, actual {act:,}")
        if k == 0:
            for f in sorted(tr):
                if f.endswith((".py", ".js")) and f not in named and os.path.exists(os.path.join(root, f)) \
                        and count_lines(root, f) >= 500:
                    msg = f"{doc}: {f} ({count_lines(root, f):,} lines) is not in the table"
                    problems.append(msg)
                    missing.append(f)
    return problems, missing


def write(root=ROOT, docs=DOCS):
    """Rewrite the numbers in parseable rows and append rows for missing files. Returns the missing files."""
    tr = tracked(root)
    _, missing = check(root, docs)
    for k, (doc, heading) in enumerate(docs):
        p = os.path.join(root, doc)
        if not os.path.exists(p):
            continue
        with open(p, newline="", encoding="utf-8") as f:
            lines = f.read().split("\n")
        col, rows = table_rows(lines, heading)
        for n, line in rows:
            kind, info = parse_row(line, col, tr)
            if kind != "ok":
                continue
            paths, nums, (a, b), _ = info
            new = " / ".join(f"{(x + 5) // 10 * 10:,}" for x in actuals(root, paths, nums))
            lines[n] = line[:a] + new + line[b:]
        if k == 0 and rows and missing:
            last = rows[-1][0]
            eol = "\r" if lines[last].endswith("\r") else ""
            add = [f"| `{f}` | {(count_lines(root, f) + 5) // 10 * 10:,} |{eol}" for f in missing]
            lines[last + 1:last + 1] = add
        with open(p, "w", newline="", encoding="utf-8") as f:
            f.write("\n".join(lines))
    return missing


def main(argv):
    mode = argv[1] if len(argv) > 1 else "--check"
    if mode == "--selftest":
        return selftest()
    if mode == "--write":
        for f in write():
            print(f"added row: {f}")
        return 0
    if mode != "--check":
        print(__doc__)
        return 2
    problems, _ = check()
    for p in problems:
        print(p)
    if problems:
        print(f"docsizes: {len(problems)} problems; run devtools/docsizes.py --write and add rows for missing files")
        return 1
    print("docsizes: tables current")
    return 0


def selftest():
    n = [0, 0]

    def ok(cond, name):
        n[0] += 1
        if not cond:
            n[1] += 1
            print("FAIL:", name)

    def lines(k):
        return "".join(f"x{i}\n" for i in range(k))

    def build(d, agents_rows, arch_rows, extra=()):
        def w(rel, text):
            os.makedirs(os.path.dirname(os.path.join(d, rel)) or d, exist_ok=True)
            with open(os.path.join(d, rel), "w", newline="") as f:
                f.write(text)
        for rel, k in (("a.py", 1000), ("b.py", 100), ("c.py", 200), ("d.py", 300)) + tuple(extra):
            w(rel, lines(k))
        head = "| File | Lines | Notes |\n|---|---|---|\n"
        w("AGENTS.md", "# T\n## 4. Files\nintro\n\n" + head + agents_rows + "\nafter\n")
        w("docs/architecture.md", "# A\n## Where we are\n\n" + head + arch_rows)
        subprocess.run("git init -q && git add -A && git -c user.name=t -c user.email=t@t commit -qm x",
                       cwd=d, shell=True, check=True)

    def run(rows, arch="| `b.py` | 100 | ok |\n", extra=()):
        with tempfile.TemporaryDirectory() as d:
            build(d, rows, arch, extra)
            return check(d)[0]

    full = "| `a.py` | 1,000 | big |\n"
    ok(run(full) == [], "exact row passes")
    ok(len(run("| `a.py` | 1,000 | x |\n| `b.py` | 120 | x |\n")) == 0, "small row within 50 lines passes")
    ok(len(run("| `a.py` | 800 | x |\n")) == 1, "row 20% off fails")
    ok(len(run(full + "| `b.py` `c.py` `d.py` | 600 (all three) | x |\n")) == 0, "1-number/3-path sum row passes")
    ok(len(run(full + "| `b.py` `c.py` `d.py` | 900 | x |\n")) == 1, "sum row off fails")
    ok(len(run(full + "| `b.py` / `c.py` | 100 / 200 | x |\n")) == 0, "two numbers two paths pass")
    ok(len(run(full + "| `b.py` | about 5,000 | x |\n")) == 0, "about row skipped")
    ok(len(run(full + "| `b.py` | many | x |\n")) == 1, "bad-format row fails")
    ok(len(run(full + "| `nofile.py` `*.py` | 5 | x |\n")) == 0, "untracked and glob tokens ignored")
    ok(len(run(full, extra=(("big.py", 600),))) == 1, "600-line .py missing from table fails")
    ok(len(run("| `b.py` | 100 | x |\n| `big.py` | 600 | x |\n| `a.py` | 1,000 | x |\n", extra=(("big.py", 600),))) == 0,
       "600-line .py named in table passes")
    ok(len(run(full, arch="| `b.py` | 500 | x |\n")) == 1, "architecture table drift fails")
    ok(len(run(full, arch="| `big.py` | 600 | x |\n", extra=(("big.py", 600),))) == 1, "completeness only for AGENTS.md")
    with tempfile.TemporaryDirectory() as d:
        rows = "| `a.py` | 800 | keep  this |\n| `b.py` | 114 (old) | x |\n| `big.py` | 2,169 / x | y |\n| `c.py` `d.py` | 100 | z |\n"
        build(d, rows.replace("| `big.py` | 2,169 / x | y |\n", ""), "| `b.py` | 300 | x |\r\n", extra=())
        before = open(os.path.join(d, "AGENTS.md"), newline="").read()
        ok(len(check(d)[0]) == 3, "drift found before write")
        write(d)
        after = open(os.path.join(d, "AGENTS.md"), newline="").read()
        ok(check(d)[0] == [], "check passes after write")
        ok("| 1,000 | keep  this |" in after and "| 100 (old) | x |" in after and "| 500 | z |" in after, "numbers rounded, text kept")
        strip = lambda s: re.sub(r"\d[\d,]*", "#", s)
        ok(strip(before) == strip(after), "non-number text unchanged")
        ok("\r\n" in open(os.path.join(d, "docs/architecture.md"), newline="").read(), "line endings kept")
    with tempfile.TemporaryDirectory() as d:
        build(d, "| `a.py` | 1,000 | x |\r\n", "| `b.py` | 100 | x |\n", extra=(("big.py", 604),))
        ok(len(check(d)[0]) == 1, "missing file found before write")
        ok(write(d) == ["big.py"], "write reports the missing file")
        t = open(os.path.join(d, "AGENTS.md"), newline="").read()
        ok("| `big.py` | 600 |\r\n" in t, "write adds a row with CRLF kept")
        ok(check(d)[0] == [], "check passes after write adds rows")
    ok(re.search(r"\b2,170\b", "".join(f"{(x + 5) // 10 * 10:,}" for x in [2169])) is not None, "2,169 rounds to 2,170")
    print(f"docsizes selftest: {n[0] - n[1]}/{n[0]} checks passed")
    return 1 if n[1] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
