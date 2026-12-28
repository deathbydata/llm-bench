"""Convert an old prompttap log (`tap_start`, `blob`, `request`, `response`, `error` events) to the records of docs/contracts/prompt-stream.md.

  uv run --no-project python devtools/tapconvert.py taps/<old>.jsonl [-o <new>.jsonl]

The new file is written next to the old one as <old>.v1.jsonl; nothing is overwritten or deleted.  Tests: tests/prompttap_selftest.py."""
import argparse, os, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import prompttap

EVENTS = ("tap_start", "blob", "request", "response", "error")


class Refused(ValueError):
    """A file this does not convert; the text is for the user."""


def events(path):
    """The events of an old log; lines that are not one are skipped."""
    for e in prompttap.read_log(path):
        if "v" in e:
            raise Refused("this log is already in the new format")
        if e.get("ev") in EVENTS and isinstance(e.get("t"), (int, float)):
            yield e


def system_content(text):
    """A system prompt sent as a list of parts was logged as JSON text."""
    v = prompttap._loads(text) if text.startswith("[") else None
    return v if isinstance(v, list) and v and all(isinstance(p, dict) and "type" in p for p in v) else text


def body_of(e, blobs):
    """The request body as far as the old log has it, or None when the body was not JSON."""
    if "params" not in e:
        return None
    body = {**e["params"], "model": e.get("model")}
    blob = lambda d: blobs.get(d.get("hash"), "[system prompt missing in the old log]")
    if e.get("session") or e.get("messages"):
        body["messages"] = [{**m, "content": system_content(blob(m))} if "hash" in m and "content" not in m else m for m in e.get("messages") or []]
    if e.get("system"):
        body["system"] = system_content(blob(e["system"]))
    if e.get("tools"):
        tools = prompttap._loads(blobs.get(e["tools"].get("hash"), ""))       # None when it was cut at 2 MB: the names are left
        body["tools"] = tools if isinstance(tools, list) else [{"type": "function", "function": {"name": n}} for n in e["tools"].get("names") or []]
    return body


def convert(path):
    """The new records, in the order of the old events."""
    problems, answered = {}, set()      # an `error` follows its `response`: both make one end record
    for e in events(path):
        if e["ev"] == "error":
            problems.setdefault(e.get("id"), []).append((prompttap._text(e.get("kind")), prompttap._text(e.get("message"))))
        elif e["ev"] == "response":
            answered.add(e.get("id"))
    calls, blobs, running = prompttap.Calls("tap", "", 0), {}, {}
    for e in events(path):
        ev, rid, t, s = e["ev"], e.get("id"), e["t"], prompttap.Scrub()
        s.cut = e.get("truncated") is True
        if ev == "tap_start":
            host, _, port = prompttap._text(e.get("upstream")).partition("/")[0].rpartition(":")
            calls = prompttap.Calls(e.get("name"), host.strip("[]"), int(port) if port.isdigit() else 0)
        elif ev == "blob":
            blobs[e.get("hash")] = prompttap._text(e.get("text"))
        elif ev == "request":
            rec, commit = calls.begin(t, e.get("method"), prompttap._text(e.get("path")), e.get("bytes"), body_of(e, blobs), s, e.get("session"))
            commit()
            running[rid] = rec, t
            yield rec
        else:
            told = problems.get(rid, [])
            problem = next((p for p in told if p[0] != "parse"), None)
            if ev == "error" and (e.get("kind") == "parse" or rid in answered):
                if e.get("kind") == "parse" and rid not in running and "request not logged" in prompttap._text(e.get("message")):
                    rec = calls.bare(t, None, "", None, s)
                    rec["attributes"]["lab.record_error"] = prompttap._text(e.get("message"))
                    running[rid] = rec, t
                    yield rec
                continue
            rec, start = running.pop(rid, None) or (calls.bare(t, None, "", None, s), t)
            if ev == "error":
                yield calls.end(rec, t, round((t - start) * 1000), s, problem=problem)
                continue
            # the old log does not say whether the reply was a stream: one that was asked for and not refused was
            streamed = rec["attributes"].get("lab.stream") and (e.get("status") or 0) < 400
            out = {"bytes": None, "content": "", "reasoning": "", "tool_calls": [], "finish_reason": None, "usage": None,
                   **{k: v for k, v in e.items() if k != "id"}}
            yield calls.end(rec, t, e.get("ms"), s, e.get("status"), out, e.get("ttfb_ms") if streamed else None, problem,
                            any(p[0] == "parse" and p[1].startswith("part of the reply") for p in told))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tapconvert.py", description="Convert an old prompttap log to the prompt-stream records.")
    ap.add_argument("log")
    ap.add_argument("-o", "--out", help="default: next to the old log, ending in .v1.jsonl")
    a = ap.parse_args(argv)
    out, n, made = a.out or os.path.splitext(a.log)[0] + ".v1.jsonl", 0, False
    try:
        if next(events(a.log), None) is None:
            raise Refused("this is not a prompttap log, or it is empty")
        with open(out, "xb") as f:      # x: never over a file that is there, the old log included
            made = True
            for rec in convert(a.log):
                f.write(prompttap.dump(rec))
                n += 1
    except Exception as e:      # a damaged log can hold anything; no half-made file stays behind
        if made:
            os.remove(out)
        why = str(e) if isinstance(e, Refused) else e.strerror if isinstance(e, OSError) else f"unexpected content ({type(e).__name__})"
        print(f"tapconvert: {a.log}: {why}" + (f": {out}" if isinstance(e, FileExistsError) else ""), file=sys.stderr)
        return 2
    print(f"tapconvert: {n} records written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
