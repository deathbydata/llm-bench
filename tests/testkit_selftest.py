"""The test kit: check ids, --only, patched(), and that both counters agree.

  uv run --no-project python tests/testkit_selftest.py
"""
import contextlib
import importlib.util
import io
import os
import re
import subprocess
import sys
import tempfile

import _engine
from _engine import bf, holders, patched, record, state

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.dirname(os.path.abspath(__file__))
FAILS = []


def ok(cond, msg):
    if not cond:
        FAILS.append(msg)


def _src(body, engine=True):
    head = "import os, sys\nsys.path.insert(0, %r)\n" % TESTS
    if engine:
        head += "import _engine\n"
    return head + body


TWO = _src("""\
def selftest_main():
    fails = []
    def chk(c, m):
        if not c:
            fails.append(m)
    chk(True, "one")
    chk(True, "two")
    return fails

def selftest_mis():
    fails = []
    def verify(c, m):
        if not c:
            fails.append(m)
    verify(True, "a")
    verify(True, "b")
    return fails
""", engine=False)

THREE = _src("""\
def selftest_main():
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    chk("form.one", True, "one")
    chk("form.two", True, "two")
    return fails

def selftest_bad():
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    chk("cap.convs", False, "not equal")
    return fails
""")

ONLY = _src("""\
def hit(s):
    with open(os.environ["KIT_MARK"], "a", encoding="utf-8") as f:
        f.write(s + "\\n")

def selftest_alpha():
    hit("alpha")
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    chk("alpha.one", True, "a")
    return fails

def selftest_beta():
    hit("beta")
    fails = []
    def chk(c, m):
        if not c:
            fails.append(m)
    chk(True, "b1")
    chk(True, "b2")
    return fails

def selftest_gamma():
    hit("gamma")
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    chk("shared.one", True, "g")
    return fails

def selftest_delta():
    hit("delta")
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    chk("shared.one", True, "d")
    return fails

if __name__ == "__main__":
    sys.exit(_engine.run_tests("kitfile", [selftest_alpha, selftest_beta, selftest_gamma, selftest_delta]))
""")


ENTRY = _src("""\
def selftest_entry():
    return selftest_entry_scn()

def selftest_entry_scn():
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    chk("scn.one", True, "x")
    chk("scn.two", True, "y")
    return fails

if __name__ == "__main__":
    sys.exit(_engine.run_tests("entryfile", [selftest_entry]))
""")


def load_mod(directory, name, source):
    path = os.path.join(directory, name + ".py")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(source)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, path


def load_checkdump():
    path = os.path.join(ROOT, "devtools", "checkdump.py")
    spec = importlib.util.spec_from_file_location("checkdump_h12a", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_count(fn, title):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = _engine.run_tests(title, [fn])
    text = buf.getvalue()
    m = re.search(r"\((\d+) checks,", text)
    return (int(m.group(1)) if m else -1), rc, text


def run_file(path, args, mark):
    open(mark, "w", encoding="utf-8").close()
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8", KIT_MARK=mark)
    p = subprocess.run([sys.executable, path, *args], cwd=ROOT, env=env, capture_output=True,
                       text=True, encoding="utf-8", timeout=90)
    out = (p.stdout or "") + (p.stderr or "")
    with open(mark, encoding="utf-8") as f:
        got = f.read()
    return p.returncode, out, got


def check_ids():
    fails = []

    def chk(a, b, c=None):
        record(fails, a, b, c)
    chk("u.one", True, "a")
    chk("u.two", True, "b")
    ok(fails == [], "unique ids %s" % fails)
    fails = []

    def chk2(a, b, c=None):
        record(fails, a, b, c)
    chk2("dup.one", True, "a")
    chk2("dup.one", True, "b")
    ok(fails == ["dup.one: duplicate check id"], "duplicate %s" % fails)
    fails = []

    def chk3(a, b, c=None):
        record(fails, a, b, c)
    chk3(True, "fine")
    chk3(False, "boom")
    ok(fails == ["boom"], "two-arg %s" % fails)
    fails = []

    def chk4(a, b, c=None):
        record(fails, a, b, c)
    for _ in range(2):
        chk4("loop.one", True, "ok")
    ok(fails == [], "one call site in a loop is not a duplicate %s" % fails)


def check_patched():
    class Box:
        def __init__(self):
            object.__setattr__(self, "log", [])
            self.a = 1
            self.b = 2

        def __setattr__(self, name, value):
            self.log.append((name, value))
            object.__setattr__(self, name, value)

    box = Box()
    box.log.clear()
    try:
        with patched(box, a=10, b=20):
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    else:
        ok(False, "exception did not leave the block")
    ok((box.a, box.b) == (1, 2), "restored after exception %s %s" % (box.a, box.b))
    ok(box.log == [("a", 10), ("b", 20), ("b", 2), ("a", 1)], "reverse order %s" % (box.log,))

    box = Box()
    box.log.clear()
    try:
        with patched(box, a=9, missing=1):
            ok(False, "unknown name entered the block")
    except AttributeError as e:
        ok("unknown" in str(e), "unknown object %s" % e)
    else:
        ok(False, "unknown object did not raise")
    ok(box.a == 1 and box.log == [], "unknown changed nothing %s %s" % (box.a, box.log))

    box = Box()
    with patched(box, a=3):
        ok(box.a == 3 and box.b == 2, "outer")
        with patched(box, a=4, b=5):
            ok(box.a == 4 and box.b == 5, "inner")
        ok(box.a == 3 and box.b == 2, "nested restore")
    ok(box.a == 1 and box.b == 2, "outer restore")

    prefix, reask, temp = state.SYSTEM_PREFIX, state.FINAL_REASK, state.TEMPERATURE
    try:
        with patched(state, SYSTEM_PREFIX="zz", FINAL_REASK=7):
            ok(state.SYSTEM_PREFIX == "zz" and state.FINAL_REASK == 7, "state fields set")
            with patched(state, TEMPERATURE=0.25):
                ok(state.TEMPERATURE == 0.25, "kept field set")
                raise RuntimeError("state")
    except RuntimeError:
        pass
    ok(state.SYSTEM_PREFIX == prefix and state.FINAL_REASK == reask and state.TEMPERATURE == temp,
       "state restored %r %r %r" % (state.SYSTEM_PREFIX, state.FINAL_REASK, state.TEMPERATURE))
    try:
        with patched(state, NOT_A_FIELD_H12=1):
            ok(False, "unknown state entered")
    except AttributeError as e:
        ok("unknown" in str(e), "unknown state %s" % e)
    else:
        ok(False, "unknown state did not raise")
    ok(state.SYSTEM_PREFIX == prefix, "state unknown left the field")

    import engine.server as srv
    try:
        with patched(bf, NOT_A_NAME_H12=1):
            ok(False, "unknown bf entered")
    except AttributeError as e:
        ok("unknown" in str(e), "unknown bf %s" % e)
    else:
        ok(False, "unknown bf did not raise")
    try:
        with patched(srv, NOT_A_NAME_H12=1):
            ok(False, "unknown module entered")
    except AttributeError as e:
        ok("unknown" in str(e), "unknown module %s" % e)
    else:
        ok(False, "unknown module did not raise")

    name = "free_ram_gb"
    hs = holders(name)
    ok(len(hs) >= 2, "bf holders %d" % len(hs))
    before = [d[name] for d in hs]
    mid, sentinel = (lambda: "mid"), (lambda: "h12a")
    try:
        with patched(bf, **{name: mid}):
            ok(all(d[name] is mid for d in hs), "every holder set")
            with patched(bf, **{name: sentinel}):
                ok(all(d[name] is sentinel for d in hs), "every holder nested")
            ok(all(d[name] is mid for d in hs), "bf nest restored")
            raise RuntimeError("bf")
    except RuntimeError:
        pass
    ok(all(d[name] is before[i] for i, d in enumerate(hs)), "every holder restored")
    stub = lambda: 0
    with patched(srv, **{name: stub}):
        ok(srv.free_ram_gb is stub, "module set")
        ok(bf.free_ram_gb is before[0], "module patch leaves bf")
    ok(srv.free_ram_gb is before[0] or srv.free_ram_gb in before, "module restored")

    class K:
        v = 1
    k = K()
    with patched(k, v=2):
        ok(k.v == 2, "instance set")
    ok("v" not in vars(k) and k.v == 1, "class name restored by deleting the instance copy %r" % vars(k))
    K.v = 5
    ok(k.v == 5, "instance follows the class after restore %r" % k.v)


def check_counters(tmp, checkdump):
    ok(set(_engine.CHECK_NAMES) == set(checkdump.CHECK_NAMES) == {"chk", "eq", "check"}, "check names")
    two, _ = load_mod(tmp, "h12_two", TWO)
    three, _ = load_mod(tmp, "h12_three", THREE)
    n_run, rc, text = run_count(two.selftest_main, "two")
    n_dump = checkdump.count_checks(two.selftest_main)
    ok(n_run == n_dump == 2 and rc == 0, "two-arg counters %s %s rc %s\n%s" % (n_run, n_dump, rc, text))
    n_run, rc, text = run_count(two.selftest_mis, "mis")
    n_dump = checkdump.count_checks(two.selftest_mis)
    ok(n_run == n_dump == 0 and rc == 1 and "PASS" not in text.strip().splitlines()[-1],
       "misnamed counters %s %s rc %s\n%s" % (n_run, n_dump, rc, text))
    n_run, rc, text = run_count(three.selftest_main, "three")
    n_dump = checkdump.count_checks(three.selftest_main)
    ok(n_run == n_dump == 2 and rc == 0, "three-arg counters %s %s rc %s\n%s" % (n_run, n_dump, rc, text))
    n_run, rc, text = run_count(three.selftest_bad, "bad")
    n_dump = checkdump.count_checks(three.selftest_bad)
    ok(n_run == n_dump == 1 and rc == 1 and "cap.convs" in text and "not equal" in text,
       "failing id %s %s\n%s" % (n_run, n_dump, text))
    entry, _ = load_mod(tmp, "h12_entry", ENTRY)
    n_run, rc, text = run_count(entry.selftest_entry, "entry")
    n_dump = checkdump.count_checks(entry.selftest_entry)
    ok(n_run == n_dump == 2 and rc == 0, "entry calls scenario: counters %s %s rc %s\n%s" % (n_run, n_dump, rc, text))


def check_only(tmp):
    _, path = load_mod(tmp, "h12_only", ONLY)
    mark = os.path.join(tmp, "mark.txt")

    def passed(out, n):
        return re.search(r": PASS \(%d checks, 0 failed," % n, out) is not None

    code, out, got = run_file(path, ["--only", "alpha.one"], mark)
    ok(code == 0 and passed(out, 1) and got == "alpha\n", "only id %s %r\n%s" % (code, got, out))
    code, out, got = run_file(path, ["--only", "selftest_beta"], mark)
    ok(code == 0 and passed(out, 2) and got == "beta\n", "only function %s %r\n%s" % (code, got, out))
    code, out, got = run_file(path, ["--only", "no.such"], mark)
    ok(code != 0 and got == "" and "unknown" in out and not re.search(r": PASS \(", out)
       and re.search(r": FAIL \(0 checks, 1 failed,", out), "unknown %s %r\n%s" % (code, got, out))
    code, out, got = run_file(path, ["--only"], mark)
    ok(code != 0 and got == "" and not re.search(r": PASS \(", out), "missing --only %s\n%s" % (code, out))
    code, out, got = run_file(path, ["--only", "shared.one"], mark)
    ok(code != 0 and got == "" and "more than one" in out and not re.search(r": PASS \(", out),
       "ambiguous %s %r\n%s" % (code, got, out))
    code, out, _ = run_file(path, [], mark)
    ok(code != 0 and "shared.one: duplicate check id" in out and not re.search(r": PASS \(", out),
       "file duplicate %s\n%s" % (code, out))
    code, out, got = run_file(path, ["--only=alpha.one"], mark)
    ok(code == 0 and passed(out, 1) and got == "alpha\n", "only= id %s %r\n%s" % (code, got, out))
    _, epath = load_mod(tmp, "h12_entry_only", ENTRY)
    code, out, _ = run_file(epath, ["--only", "scn.two"], mark)
    ok(code == 0 and passed(out, 2), "only finds an id in a called scenario %s\n%s" % (code, out))

    def mk(v):
        def selftest_same():
            return [v]
        return selftest_same
    picked, err = _engine.select_only([mk(1), mk(2)], "selftest_same")
    ok(picked is None and err and "ambiguous" in err and "unknown" not in err, "same name %r" % err)


def check_selector():
    for f in ("tests/_engine.py", "tests/testkit_selftest.py", "devtools/checkdump.py"):
        p = subprocess.run([sys.executable, os.path.join(ROOT, "devtools", "select_tests.py"), f], cwd=ROOT,
                           capture_output=True, text=True, encoding="utf-8", timeout=60)
        line = next((x for x in p.stdout.splitlines() if x.startswith("tests:")), "")
        names = line[len("tests:"):].replace(",", " ").split()
        ok("testkit" in names and "checkdump" in names, "selector for %s: %r" % (f, line))


def main():
    check_ids()
    check_patched()
    check_selector()
    with tempfile.TemporaryDirectory(prefix="h12a-kit-") as tmp:
        check_counters(tmp, load_checkdump())
        check_only(tmp)
    if FAILS:
        print("testkit: FAIL (%d)" % len(FAILS))
        for item in FAILS:
            print("  " + str(item).replace("\n", "\n  "))
        return 1
    print("testkit: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
