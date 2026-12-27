"""Engine self-tests: engine/locks.py, two processes writing one results folder."""
import _engine
import csv
import functools
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime

from engine import locks, results

# every child waits for the go file, so that they really run at the same time
_PRE = ("import os, sys, time\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import repo_paths\n"
        "d, n = sys.argv[2], sys.argv[3]\n"
        "def go():\n"
        "    open(os.path.join(d, 'ready' + n), 'w').close()\n"
        "    while not os.path.exists(os.path.join(d, 'go')): time.sleep(0.005)\n")


def _together(code, d, count):
    """Run `count` children of `code` at once; their stdout, or the error text of one that failed."""
    for f in os.listdir(d):
        if f == "go" or f.startswith("ready"):
            os.remove(os.path.join(d, f))
    ps = [subprocess.Popen([sys.executable, "-c", _PRE + code, _engine.ROOT, d, str(i)], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, text=True) for i in range(count)]
    end = time.time() + 30
    while time.time() < end and not all(os.path.exists(os.path.join(d, f"ready{i}")) or p.poll() is not None
                                        for i, p in enumerate(ps)):
        time.sleep(0.01)
    open(os.path.join(d, "go"), "w").close()
    out = []
    for p in ps:
        o, e = p.communicate(timeout=60)
        out.append(o.strip() if p.returncode == 0 else "ERROR " + e)
    return out


def selftest():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)

    d = tempfile.mkdtemp(prefix="bench_locks_")
    try:
        now = datetime(2026, 1, 2, 10, 0, 0)
        a, b = locks.reserve_stamp(d, now), locks.reserve_stamp(d, now)
        chk("locks.stamp.two", (a, b) == ("20260102-100000", "20260102-100001"), f"two reservations in one second: {a}, {b}")
        open(os.path.join(d, "20260102-110000.json"), "w").close()
        os.makedirs(os.path.join(d, "live"))
        open(os.path.join(d, "live", "20260102-110001_m_4096.jsonl"), "w").close()
        s = locks.reserve_stamp(d, datetime(2026, 1, 2, 11, 0, 0))
        chk("locks.stamp.taken", s == "20260102-110002", f"result file and recording are stepped over: {s}")
        old = os.path.join(d, ".stamps", "20260102-100000")
        os.utime(old, (time.time() - 3 * 86400,) * 2)
        locks.reserve_stamp(d, now.replace(hour=12))
        chk("locks.stamp.prune", not os.path.exists(old), "a marker older than two days is removed")
        chk("locks.stamp.unwritable", locks.reserve_stamp(os.path.join(d, "20260102-110000.json"), now) == "20260102-100000",
            "a folder that cannot be written gives the plain stamp")

        got = _together("from datetime import datetime\nfrom engine import locks\ngo()\n"
                        "print(locks.reserve_stamp(d, datetime(2026, 1, 2, 13, 0, 0)))\n", d, 6)
        chk("locks.stamp.procs", sorted(got) == [f"20260102-13000{i}" for i in range(6)], f"six processes at once: {got}")

        log = os.path.join(d, "calls.jsonl")
        got = _together("from engine import locks\ngo()\n"
                        "for i in range(40): locks.append_line(os.path.join(d, 'calls.jsonl'), '{\"p\": %s, \"i\": %d, \"x\": \"%s\"}' % (n, i, 'y' * 300))\n",
                        d, 4)
        with open(log, encoding="utf-8") as f:
            lines = f.read().splitlines()
        try:
            seen = {(r["p"], r["i"]) for r in map(json.loads, lines) if r["x"] == "y" * 300}
        except ValueError:
            seen = set()
        chk("locks.append.procs", len(lines) == 160 and len(seen) == 160, f"{len(lines)} lines, {len(seen)} whole: {got}")

        hist = os.path.join(d, "history.csv")
        with open(hist, "w", newline="", encoding="utf-8") as f:
            f.write("stamp,model\r\nold,m0\r\n")
        got = _together("from engine import results\ngo()\n"
                        "for i in range(15): results.append_history({'stamp': 'p%s-%d' % (n, i), 'model': 'm'}, d)\n", d, 2)
        with open(hist, newline="", encoding="utf-8") as f:
            r = csv.DictReader(f)
            stamps, hdr = [x["stamp"] for x in r], r.fieldnames
        chk("locks.history.procs", sorted(stamps) == sorted(["old"] + [f"p{p}-{i}" for p in range(2) for i in range(15)])
            and hdr[:len(results.HIST_COLS)] == results.HIST_COLS, f"old header, two writers: {len(stamps)} rows: {got}")

        p = os.path.join(d, "x")
        with open(p + ".lock", "w") as f:
            f.write("dead")
        os.utime(p + ".lock", (time.time() - 60,) * 2)
        with locks.locked(p, timeout=2) as held:
            with open(p + ".lock") as f:
                mine = f.read()
        chk("locks.stale", held and mine != "dead" and not os.path.exists(p + ".lock"), f"a stale lock is taken over: {held} {mine}")

        with open(p + ".lock", "w") as f:
            f.write("other")
        with locks.locked(p, timeout=0.2) as held:
            pass
        with open(p + ".lock") as f:
            left = f.read()
        chk("locks.fresh", not held and left == "other", f"a fresh lock of another holder stays: {held} {left}")
        with locks.locked(os.path.join(d, "y")):
            with open(os.path.join(d, "y.lock"), "w") as f:
                f.write("taken over")
        chk("locks.release.token", os.path.exists(os.path.join(d, "y.lock")), "release leaves a lock that is no longer ours")

        make = locks._create

        def interrupted(path, data=b""):       # Ctrl+C right after the lock file was made
            make(path, data)
            raise KeyboardInterrupt
        with _engine.patched(locks, _create=interrupted):
            try:
                with locks.locked(os.path.join(d, "z")):
                    pass
                hit = False
            except KeyboardInterrupt:
                hit = True
        chk("locks.interrupted", hit and not os.path.exists(os.path.join(d, "z.lock")), "an interrupt while acquiring leaves no lock behind")

        with _engine.patched(locks, locked=functools.partial(locks.locked, timeout=0.2)):
            locks.append_line(p, "kept")
        with open(p, encoding="utf-8") as f:
            text = f.read()
        chk("locks.timeout.writes", text == "kept\n", f"a lock timeout still writes: {text!r}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_locks", [selftest]))
