#!/usr/bin/env python3
"""Re-apply the lenient pass (lenient.py) to stored runs that were recorded before a lenient field existed.

  lenient_backfill.py [--results DIR]            dry run: list what would change, write nothing
  lenient_backfill.py [--results DIR] --write    write it (<file>.bak once, then an atomic rewrite)
  lenient_backfill.py --selftest

For each DIR/*.json run file ({"meta":..., "rows":[...]}) and each row with a "live_file" whose recording exists
(DIR/<live_file>, as engine/runner.py _add_lenient reads it), lenient.rescore() gives the lenient fields.  Only lenient
fields move (name ends "_lenient" or "_lenient_error", or "lenient_v"), and only when missing from the row or different.
A row whose rescore raises is reported and left unchanged.  The post-step of runner._add_lenient (an ended one-shot
module drops its lenient keys) is mirrored in _drop_ended, not imported: engine.runner pulls in the whole engine.
"""
import argparse
import contextlib
import io
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def is_lenient_key(k):
    return k.endswith("_lenient") or k.endswith("_lenient_error") or k == "lenient_v"


def _drop_ended(row, new):
    """Mirror of engine/runner.py _add_lenient: an ended one-shot module has no lenient score."""
    for s in ("tools", "sast", "sqli", "xss"):
        if row.get(f"{s}_ended_by_user"):
            for k in (["tools_lenient"] if s == "tools" else [f"{s}_{x}_lenient" for x in ("tp", "fp", "parse_fail")]):
                new.pop(k, None)


def strict_twin(k):
    """The strict field a lenient field mirrors, or None when higher is not better (fp, parse_fail) or there is none."""
    if k == "tools_lenient":
        return "tools_ok"
    if not k.endswith("_lenient") or k.endswith(("_fp_lenient", "_parse_fail_lenient")):
        return None
    return k[:-len("_lenient")]


def lenient_changes(row, recording):
    """{field: new value} for the lenient fields that are missing from row or differ.  Raises when the rescore does."""
    import lenient
    new = dict(lenient.rescore(recording, row))
    _drop_ended(row, new)
    return {k: v for k, v in new.items() if is_lenient_key(k) and (k not in row or row[k] != v)}


def _write_atomic(path, data):
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", suffix=".tmp", dir=os.path.dirname(os.path.abspath(path)))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:     # the engine's results.save arguments
            json.dump(data, f, indent=2, default=str)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def run(results, write, out=print):
    """Returns {"scanned", "changed", "files", "above", "errors"}."""
    tot = {"scanned": 0, "changed": 0, "files": 0, "above": [], "errors": 0}
    for fn in sorted(os.listdir(results)):
        path = os.path.join(results, fn)
        if not fn.endswith(".json") or not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            continue
        if not isinstance(data, dict) or not isinstance(data.get("rows"), list):
            continue
        stamp, touched = fn[:-5], False
        for row in data["rows"]:
            if not isinstance(row, dict) or not row.get("live_file"):
                continue
            rec = os.path.join(results, row["live_file"])
            if not os.path.isfile(rec):
                continue
            tot["scanned"] += 1
            try:
                ch = lenient_changes(row, rec)
            except Exception as e:
                tot["errors"] += 1
                out(f"{stamp} {row.get('model')} ERROR rescore failed, row unchanged: {type(e).__name__}: {e}"[:300])
                continue
            if not ch:
                continue
            tot["changed"] += 1
            touched = True
            for k, v in ch.items():
                out(f"{stamp} {row.get('model')} {k}: {row.get(k, 'missing')} -> {v}")
                tw = strict_twin(k)
                sv = row.get(tw) if tw else None
                if isinstance(v, (int, float)) and not isinstance(v, bool) and isinstance(sv, (int, float)) and v > sv:
                    tot["above"].append((stamp, row.get("model"), k, sv, v))
            row.update(ch)
        if touched:
            tot["files"] += 1
            if write:
                if not os.path.exists(path + ".bak"):
                    with open(path, "rb") as f:
                        raw = f.read()
                    with open(path + ".bak", "xb") as f:
                        f.write(raw)
                _write_atomic(path, data)
    out(f"rows scanned: {tot['scanned']}, rows changed: {tot['changed']} (files: {tot['files']}), rescore errors: {tot['errors']}"
        f"{'' if write else ' [dry run, nothing written]'}")
    out(f"lenient now above strict (these change headline scores): {len(tot['above'])}")
    for stamp, model, k, sv, v in tot["above"]:
        out(f"  {stamp} {model} {k} {sv} -> {v}")
    return tot


def selftest():
    fails = []

    def chk(name, ok, msg=""):
        if not ok:
            fails.append(name)
            print(f"FAIL {name} {msg}")
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "live"))
        final = "{'initial_vector': 'phishing', 'patient_zero_host': 'ws-hr-07', 'patient_zero_user': 'mkowalski'}"
        evs = [{"t": 1.0, "ev": "module_start", "module": "hard", "total": 40, "unit": "turns", "bounded": False},
               {"t": 1.1, "ev": "request", "id": 1, "module": "hard", "label": "hard turn 1", "n_messages": 2},
               {"t": 1.2, "ev": "response", "id": 1, "content": final, "tool_calls": [], "finish_reason": "stop"}]
        with open(os.path.join(d, "live", "a.jsonl"), "w", encoding="utf-8") as f:
            f.write("\n".join(json.dumps(e) for e in evs) + "\n")
        row = {"model": "m1", "live_file": "live/a.jsonl", "hard_score": 0, "hard_attack_hits": 0, "hard_answer": final,
               "lenient_v": 1, "note": "strict x"}
        other = {"model": "m2", "tools_ok": 3}      # no recording: skipped
        run_path = os.path.join(d, "20261205-000000.json")
        _write_atomic(run_path, {"meta": {"a": 1}, "rows": [row, other]})
        with open(os.path.join(d, "notes.json"), "w") as f:
            f.write("[1, 2]")
        with open(run_path, "rb") as f:
            orig = f.read()
        lines = []
        with contextlib.redirect_stdout(io.StringIO()):
            t = run(d, False, out=lines.append)
        text = "\n".join(lines)
        chk("dry.line", "20261205-000000 m1 hard_score_lenient: missing -> " in text, text)
        chk("dry.totals", t["scanned"] == 1 and t["changed"] == 1 and t["errors"] == 0, str(t))
        chk("dry.above", any(a[2] == "hard_score_lenient" and a[3] == 0 and a[4] > 0 for a in t["above"]), str(t["above"]))
        with open(run_path, "rb") as f:
            chk("dry.untouched", f.read() == orig and not os.path.exists(run_path + ".bak"), "dry run wrote")
        run(d, True, out=lambda s: None)
        with open(run_path, encoding="utf-8") as f:
            new = json.load(f)
        r0, was = new["rows"][0], json.loads(orig.decode("utf-8"))["rows"][0]
        chk("write.lenient", r0.get("hard_score_lenient", 0) > 0 and "hard_attack_hits_lenient" in r0, str(r0))
        chk("write.strict", all(r0[k] == v for k, v in was.items() if not is_lenient_key(k)) and new["meta"] == {"a": 1} and new["rows"][1] == other, "strict fields moved")
        chk("write.only_lenient", all(is_lenient_key(k) for k in set(r0) - set(was)), str(set(r0) - set(was)))
        with open(run_path + ".bak", "rb") as f:
            chk("write.bak", f.read() == orig, ".bak is not the original")
        with open(run_path, "rb") as f:
            after1 = f.read()
        with open(run_path + ".bak", "rb") as f:
            bak1 = f.read()
        lines2 = []
        t2 = run(d, True, out=lines2.append)
        with open(run_path, "rb") as f:
            chk("again.same", f.read() == after1 and t2["changed"] == 0, f"second --write changed {t2['changed']}")
        with open(run_path + ".bak", "rb") as f:
            chk("again.bak", f.read() == bak1, ".bak overwritten")
        # a row whose rescore raises is reported and left unchanged
        import lenient
        keep = lenient.rescore

        def boom(*a, **k):
            raise ValueError("boom")
        lenient.rescore = boom
        try:
            _write_atomic(run_path, {"meta": {}, "rows": [dict(row, hard_score=0)]})
            with open(run_path, "rb") as f:
                before = f.read()
            lines3 = []
            t3 = run(d, True, out=lines3.append)
            with open(run_path, "rb") as f:
                chk("error.unchanged", f.read() == before and t3["errors"] == 1 and t3["changed"] == 0, str(t3))
            chk("error.reported", any("ERROR" in x and "boom" in x for x in lines3), str(lines3))
        finally:
            lenient.rescore = keep
    print("lenient_backfill selftest: %s (%d failures)" % ("FAIL" if fails else "PASS", len(fails)))
    return 1 if fails else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", default="results")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    run(args.results, args.write)
    return 0


if __name__ == "__main__":
    sys.exit(main())
