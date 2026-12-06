"""Re-score the lenient fields of finished runs from their live recordings (lenient.py), without a new run.

    uv run --no-project python devtools/rescore.py results/<stamp>.json [...] [--write]

Each row with a `live_file` is re-scored as engine/runner.py `_add_lenient` does it.  Dry-run by default: one line per
row whose lenient values change (stamp, model, repeat, each field as strict / old lenient -> new lenient, lenient_v) and
a total.  --write rewrites a changed json in place after copying it to <file>.bak (<file>.bak.1, .bak.2, ... when that
exists: a backup is never overwritten).  Only lenient fields are written (`*_lenient`, `*_lenient_reask`, `lenient_v`,
`*lenient_error`); strict fields never change.  A file whose lenient fields are already current is not rewritten.  A row
whose recording is missing or unreadable is skipped and reported, its lenient fields left as they are; an input file
that cannot be read makes the exit code 1.

The results .md (engine/results.py report_md, written from the same rows) shows no lenient field, so it is not
regenerated; history.csv is append-only and is not changed.  Files without a "rows" list (`<stamp>_<model>_*.json`
details) are skipped.
"""
import json, os, shutil, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

ONE_SHOT = ("tools", "sast", "sqli", "xss")
_NONE = object()


def is_lenient(k):
    return k == "lenient_v" or k.endswith(("_lenient", "_lenient_reask", "lenient_error"))


def new_fields(row, results_dir, tool_cases=None, extract_json=None, agent_expect=None):
    """({lenient field: value}, None) re-scored from the row's recording, or (None, reason) when it has none or it cannot
    be read (lenient.apply set lenient_error): the row is then skipped, never stripped of its lenient fields."""
    import lenient
    lf = row.get("live_file")
    if not lf:
        return None, "no live_file"
    path = os.path.join(results_dir, lf)
    if not os.path.isfile(path):
        return None, f"recording missing: {lf}"
    if tool_cases is None:
        from engine.core import TOOL_CASES as tool_cases, AGENT_EXPECT as agent_expect, extract_json     # as runner.py
    work = {k: v for k, v in row.items() if not is_lenient(k)}
    lenient.apply(work, path, tool_cases, extract_json, agent_expect)
    if "lenient_error" in work:
        return None, f"recording unreadable: {lf}: {work['lenient_error']}"
    for s in ONE_SHOT:          # engine/runner.py _add_lenient: an ended one-shot module has no lenient score
        if work.get(f"{s}_ended_by_user"):
            for k in (["tools_lenient"] if s == "tools" else [f"{s}_{x}_lenient" for x in ("tp", "fp", "parse_fail")]):
                work.pop(k, None)
    return {k: v for k, v in work.items() if is_lenient(k)}, None


def _strict_of(k):
    for suf in ("_lenient_reask", "_lenient_error", "_lenient"):
        if k.endswith(suf):
            return k[:-len(suf)]
    return None


def _delta(new, old):
    if isinstance(new, bool) or isinstance(old, bool):
        return int(bool(new)) - int(bool(old))
    return new - old if isinstance(new, int) and isinstance(old, int) else 0


def rescore_file(path, write=False, out=print, totals=None, **kw):
    """Rows changed in one results json (printed); with write, the json rewritten (and <path>.bak) when anything differs."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    rows = data.get("rows") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return 0
    results_dir = os.path.dirname(os.path.abspath(path))
    stamp = (data.get("meta") or {}).get("stamp") or os.path.basename(path)[:-5]
    changed, dirty = 0, False
    totals = {} if totals is None else totals
    for i, row in enumerate(rows):
        if not isinstance(row, dict):
            out(f"{stamp} row {i}: skipped (not an object)")
            continue
        new, why = new_fields(row, results_dir, **kw)
        if new is None:
            if row.get("live_file"):
                out(f"{stamp} {row.get('model')} r{row.get('repeat')}: skipped ({why})")
            continue
        old = {k: v for k, v in row.items() if is_lenient(k)}
        if old == new:
            continue
        dirty = True
        keys = [k for k in sorted(set(old) | set(new)) if k != "lenient_v" and old.get(k, _NONE) != new.get(k, _NONE)]
        if keys:
            changed += 1
            parts = []
            for k in keys:
                sk = _strict_of(k)
                sv = row.get(sk, "-") if sk and not k.endswith(("_reask", "error")) else "-"
                ov, nv = old.get(k, "-"), new.get(k, "-")
                parts.append(f"{k} {sv} / {ov} -> {nv}")
                if not k.endswith("error"):
                    base = old.get(k) if k in old else (0 if k.endswith("_reask") else row.get(sk))
                    totals[k] = totals.get(k, 0) + _delta(nv if nv != "-" else 0, base)
            out(f"{stamp} {row.get('model')} r{row.get('repeat')}: " + "; ".join(parts)
                + f"; lenient_v {old.get('lenient_v', '-')} -> {new.get('lenient_v', '-')}")
        if write:
            for k in old:
                if k not in new:
                    row.pop(k)
            row.update(new)
    if write and dirty:
        from engine.results import _replace_atomic
        bak, i = path + ".bak", 0
        while os.path.exists(bak):          # never overwrite an earlier backup
            i += 1
            bak = f"{path}.bak.{i}"
        shutil.copy2(path, bak)
        _replace_atomic(path, lambda f: json.dump(data, f, indent=2, default=str))       # as engine/results.py save()
    return changed


def main(argv=None, out=print, **kw):
    argv = list(sys.argv[1:] if argv is None else argv)
    write = "--write" in argv
    files = [a for a in argv if a != "--write"]
    if not files or any(a.startswith("-") for a in files):
        out(__doc__.strip().split("\n\n")[1])
        return 2
    totals, n, bad = {}, 0, 0
    for p in files:
        try:
            n += rescore_file(p, write, out, totals, **kw)
        except (OSError, ValueError) as e:
            bad += 1
            out(f"{p}: not read ({type(e).__name__}: {e})")
    per = ", ".join(f"{k} {v:+d}" for k, v in sorted(totals.items()) if v)
    out(f"total: {n} row(s) changed" + (f"; {per}" if per else "") + ("" if write else " (dry run: nothing written)")
        + (f"; {bad} file(s) not read" if bad else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
