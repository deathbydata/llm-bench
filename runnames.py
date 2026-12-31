"""Each run's own name, {stamp: name}, for display only (the dashboard and devtools/results.py): never stored in results and
never part of a fingerprint, grouping or score.  The name is the queue note: results/calls.jsonl call_start "text", joined to
a finished run by call_end "stamps" and to a running one by its stamp's time and the model in the recording's run_start.  An optional .run-names.json
({stamp: name}) overrides it.  Read only; standard library only."""
import json
import os
import re
import threading
import time
import unicodedata

NAME_MAX = 200
FRESH_S = 600      # an unended recording written this recently counts as a second run of the same model
APART_S = 30       # two overlapping calls of one model started closer than this cannot be told apart by a stamp
STAMP = re.compile(r"^\d{8}-\d{6}")


def clean(v):
    """A name as one line of at most NAME_MAX characters without control characters; "" for anything else."""
    if not isinstance(v, str):
        return ""
    v = "".join(" " if c in "\t\r\n" else c for c in v)
    return "".join(c for c in v if unicodedata.category(c) not in ("Cc", "Cs")).strip()[:NAME_MAX]


def _sig(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_mtime_ns, st.st_size


def _models(argv):
    """The --models names of a call's argv; None when it has none (the run covers every model)."""
    for i, a in enumerate(argv):
        if a == "--models" and i + 1 < len(argv):
            return set(str(argv[i + 1]).split(","))
        if str(a).startswith("--models="):
            return set(str(a)[9:].split(","))
    return None


def _event(line):
    try:
        e = json.loads(line)
    except (ValueError, RecursionError):
        return {}
    return e if isinstance(e, dict) else {}


class Names:
    def __init__(self, results_dir, override):
        self.results, self.override = results_dir, override
        self._lock = threading.Lock()
        self._calls = (None, [], {})     # (calls.jsonl signature, call starts, {stamp: name} of finished runs)
        self._over = (None, {})
        self._starts = {}                # recording path -> its run_start event

    def signature(self):
        """Changes whenever a finished run's name can: calls.jsonl or the override file."""
        return _sig(os.path.join(self.results, "calls.jsonl")), _sig(self.override)

    def _read_calls(self):
        path = os.path.join(self.results, "calls.jsonl")
        sig = _sig(path)
        if sig != self._calls[0]:
            calls, done = {}, {}
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        e = _event(line)
                        cid = e.get("id")
                        if not isinstance(cid, str):
                            continue
                        if e.get("ev") == "call_start" and isinstance(e.get("argv"), list) and isinstance(e.get("t"), (int, float)):
                            if e.get("kind") != "tune":
                                calls[cid] = {"t": e["t"], "models": _models(e["argv"]), "name": clean(e.get("text")), "end": None}
                        elif e.get("ev") == "call_end" and cid in calls:
                            calls[cid]["end"] = e["t"] if isinstance(e.get("t"), (int, float)) else calls[cid]["t"]
                            for s in e.get("stamps") if isinstance(e.get("stamps"), list) else []:
                                if isinstance(s, str) and calls[cid]["name"]:
                                    done[s] = calls[cid]["name"]
            except OSError:
                if sig is not None:      # there but not readable now: keep the last names and try again next time
                    return self._calls[1], self._calls[2]
            self._calls = (sig, sorted(calls.values(), key=lambda c: c["t"]), done)
        return self._calls[1], self._calls[2]

    def _read_override(self):
        sig = _sig(self.override)
        if sig != self._over[0]:
            try:
                with open(self.override, encoding="utf-8-sig") as f:
                    d = json.load(f)
            except OSError:
                if sig is not None:
                    return self._over[1]
                d = None
            except (ValueError, RecursionError):
                d = None
            self._over = (sig, {k: clean(v) for k, v in d.items() if clean(v)} if isinstance(d, dict) else {})
        return self._over[1]

    def _running(self, calls, done):
        """Names of recordings whose call has not ended: the latest call_start naming the model at or before the
        stamp.  Not run_start: a call's later recordings (next context, model or repeat) can begin after another call has."""
        live = os.path.join(self.results, "live")
        try:
            with os.scandir(live) as it:
                files = [(e.path, e.name, e.stat().st_mtime) for e in it if e.name.endswith(".jsonl") and STAMP.match(e.name) and not e.name.endswith(".cmd.jsonl")]
        except OSError:
            return {}
        found, fresh, now = {}, {}, time.time()
        for path, name, mtime in files:
            if name[:15] in done:
                continue
            rs = self._starts.get(path)
            if rs is None:
                try:
                    with open(path, "rb") as f:
                        line = f.readline()
                except OSError:
                    continue
                rs = _event(line)
                if line.endswith(b"\n"):
                    self._starts[path] = rs
            stamp, model = rs.get("stamp"), rs.get("model")
            if rs.get("ev") != "run_start" or not (isinstance(stamp, str) and isinstance(model, str)) or stamp in done:
                continue
            try:
                t = time.mktime(time.strptime(stamp, "%Y%m%d-%H%M%S")) + 1      # the stamp is cut to the second
            except (ValueError, OverflowError):
                continue
            if now - mtime < FRESH_S and not self._ended(path):
                fresh.setdefault(model, set()).add(stamp)
            before = [c for c in calls if c["t"] < t and (c["models"] is None or model in c["models"])]
            if not before or before[-1]["end"] is not None or before[-1]["models"] is None or not before[-1]["name"]:
                continue
            last = before[-1]
            if any(last["t"] - c["t"] < APART_S and (c["end"] is None or c["end"] > last["t"]) for c in before[:-1]):
                continue
            found[stamp] = (model, before[-1]["name"])
        # two runs of one model writing at once cannot be told apart: neither gets a name
        return {s: n for s, (m, n) in found.items() if not (len(fresh.get(m, ())) > 1 and s in fresh[m])}

    @staticmethod
    def _ended(path):
        try:
            with open(path, "rb") as f:
                f.seek(max(0, os.path.getsize(path) - 4096))
                lines = f.read().splitlines()
        except OSError:
            return False
        return bool(lines) and _event(lines[-1]).get("ev") == "run_end"

    def names(self):
        with self._lock:
            calls, done = self._read_calls()
            return {**done, **self._running(calls, done), **self._read_override()}
