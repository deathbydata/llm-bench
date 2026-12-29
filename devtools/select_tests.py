#!/usr/bin/env python3
"""Map changed source paths to the offline self-tests that cover them. Stdlib only.

  select_tests.py <paths...>            print selected test names and ready-made commands
  select_tests.py <paths...> --run      run them one by one under a lock with hard timeouts
  select_tests.py --check-syntax <files...>   bracket check for .js/.css/.html (not a parser)
  select_tests.py --selftest
"""
import argparse
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MAP_PATH = os.path.join(HERE, "test_map.json")
WIN = os.name == "nt"
PREFIX = "uv run --no-project python"

def _main_root():
    """The main checkout's folder, also when this file runs from a git worktree, so every worktree takes the SAME lock."""
    dotgit = os.path.join(ROOT, ".git")
    try:
        if os.path.isfile(dotgit):                                  # a worktree: ".git" is a file "gitdir: <main>/.git/worktrees/<name>"
            with open(dotgit, encoding="utf-8") as f:
                gitdir = f.read().strip().split(":", 1)[1].strip()
            if not os.path.isabs(gitdir):
                gitdir = os.path.join(ROOT, gitdir)
            with open(os.path.join(gitdir, "commondir"), encoding="utf-8") as f:
                common = os.path.normpath(os.path.join(gitdir, f.read().strip()))
            main = os.path.dirname(common)
            if os.path.isdir(os.path.join(main, "devtools")):
                return main
    except (OSError, IndexError):
        pass
    return ROOT


LOCK_PATH = os.path.join(_main_root(), "devtools", ".test.lock")      # one lock for the main checkout and all its worktrees


# ---------------------------------------------------------------- paths and rules
def normalise(p, root=ROOT):
    p = p.strip().strip('"')
    if os.path.isabs(p):
        try:
            rel = os.path.relpath(p, root)
            if not rel.startswith(".."):
                p = rel
        except ValueError:
            pass
    p = p.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def glob_to_re(g):
    i, out = 0, ""
    while i < len(g):
        if g.startswith("**/", i):
            out += "(?:.*/)?"; i += 3
        elif g.startswith("**", i):
            out += ".*"; i += 2
        elif g[i] == "*":
            out += "[^/]*"; i += 1
        elif g[i] == "?":
            out += "[^/]"; i += 1
        else:
            out += re.escape(g[i]); i += 1
    return re.compile("^" + out + "$", re.I if WIN else 0)


def glob_match(g, path):
    """A pattern without a slash matches the file name at any depth."""
    target = path if "/" in g else path.rsplit("/", 1)[-1]
    return bool(glob_to_re(g).match(target))


def load_map(path=MAP_PATH):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def select(paths, cmap):
    chosen, notes = set(), []
    for p in paths:
        if any(glob_match(g, p) for g in cmap.get("wide", [])):
            notes.append("wide change: %s (run the full set at the end of the build)" % p)
            continue
        hit = False
        for r in cmap["rules"]:
            if glob_match(r["match"], p):
                hit = True
                chosen.update(r["tests"])
        if not hit:
            notes.append("no mapped tests: %s" % p)
    return [n for n in cmap["tests"] if n in chosen], notes


def test_argv(name, cmap, paths):
    cmd = list(cmap["tests"][name]["cmd"])
    if name == "syntax":
        cmd += [p for p in paths if os.path.splitext(p)[1].lower() in (".js", ".css", ".html")]
    return cmd


# ---------------------------------------------------------------- syntax (bracket) check
def _regex_allowed(text, i, last):
    """True if a '/' at text[i] starts a JS regex literal rather than a division."""
    if last == "" or last in "(,=:[!&|?{};":
        return True
    if last.isalnum() or last == "_":
        k = i
        while k > 0 and text[k - 1] in " \t\r\n":
            k -= 1
        e = k
        while k > 0 and (text[k - 1].isalnum() or text[k - 1] in "_$"):
            k -= 1
        return text[k:e] in ("return", "typeof")
    return False


def check_brackets(text, ext):
    """Return None if (), [], {} balance, else (line, message). Bracket check, not a parser."""
    pairs = {")": "(", "]": "[", "}": "{"}
    js, css, html = ext in (".js", ".mjs"), ext == ".css", ext in (".html", ".htm")
    stack, i, n, line = [], 0, len(text), 1
    last = ""  # last significant char seen (comments and whitespace excluded)
    while i < n:
        c = text[i]
        if c not in " \t\r\n" and not text.startswith("/*", i) and not (js and text.startswith("//", i)) and not (js and c == "/"):
            last = c
        if c == "\n":
            line += 1; i += 1; continue
        if html and text.startswith("<!--", i):
            j = text.find("-->", i + 4)
            j = n if j < 0 else j + 3
            line += text.count("\n", i, j); i = j; continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            line += text.count("\n", i, j); i = j; continue
        if js and text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j; continue
        if (js or css) and c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                if text[j] == "\\":
                    if j + 1 < n and text[j + 1] == "\n":
                        line += 1
                    j += 2
                else:
                    j += 1
            i = j + 1 if j < n and text[j] == c else j
            continue
        if js and c == "`":
            j = i + 1
            while j < n and text[j] != "`":
                if text[j] == "\\":
                    if j + 1 < n and text[j + 1] == "\n":
                        line += 1
                    j += 2
                    continue
                if text[j] == "\n":
                    line += 1
                j += 1
            i = j + 1; continue
        if js and c == "/" and _regex_allowed(text, i, last):
            j, in_cls = i + 1, False
            while j < n and text[j] != "\n":
                d = text[j]
                if d == "\\":
                    j += 2; continue
                if d == "[":
                    in_cls = True
                elif d == "]":
                    in_cls = False
                elif d == "/" and not in_cls:
                    break
                j += 1
            if j < n and text[j] == "/":
                j += 1
                while j < n and (text[j].isalnum() or text[j] == "_"):
                    j += 1
                last = "/"; i = j; continue
        if js and c == "/":
            last = "/"
        if c in "([{":
            stack.append((c, line))
        elif c in pairs:
            if not stack or stack[-1][0] != pairs[c]:
                extra = " (innermost open '%s' from line %d)" % stack[-1] if stack else ""
                return line, "unexpected '%s'%s" % (c, extra)
            stack.pop()
        i += 1
    if stack:
        return stack[-1][1], "unclosed '%s'" % stack[-1][0]
    return None


def check_syntax_files(files, root=ROOT):
    print("syntax: bracket check of (), [], {} with strings and comments skipped; this is not a parser")
    bad = 0
    for f in files:
        full = f if os.path.isabs(f) else os.path.join(root, f)
        if not os.path.isfile(full):
            print("FAIL %s: file does not exist" % f); bad += 1; continue
        try:
            with open(full, "rb") as fh:
                text = fh.read().decode("utf-8")
        except UnicodeDecodeError as e:
            print("FAIL %s: not valid UTF-8 (%s)" % (f, e)); bad += 1; continue
        res = check_brackets(text, os.path.splitext(f)[1].lower())
        if res:
            print("FAIL %s:%d: %s" % (f, res[0], res[1])); bad += 1
        else:
            print("ok   %s" % f)
    return 1 if bad else 0


# ---------------------------------------------------------------- lock
def pid_alive(pid):
    if WIN:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        code = ctypes.c_ulong()
        ok = k.GetExitCodeProcess(h, ctypes.byref(code))
        k.CloseHandle(h)
        return bool(ok) and code.value == 259  # STILL_ACTIVE
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def read_lock(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def acquire_lock(path, wait_s, poll_s=15.0, break_stale=False, out=print):
    deadline = time.time() + wait_s
    while True:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            h = read_lock(path)
            pid = h.get("pid")
            if break_stale and pid and not pid_alive(pid):
                out("breaking stale lock: pid %s is no longer running" % pid)
                try:
                    os.remove(path)
                except OSError:
                    pass
                continue
            out("lock held by pid %s since %s (%s)" % (pid, h.get("started"), path))
            left = deadline - time.time()
            if left <= 0:
                return False
            time.sleep(min(poll_s, left))
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"pid": os.getpid(), "started": time.strftime("%Y-%m-%dT%H:%M:%S")}, f)
        return True


def release_lock(path):
    """Remove the lock only if it names this process."""
    if read_lock(path).get("pid") == os.getpid():
        try:
            os.remove(path)
        except OSError:
            pass


# ---------------------------------------------------------------- running
def kill_tree(p):
    try:
        if WIN:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
        else:
            os.killpg(p.pid, signal.SIGKILL)
    except Exception:
        pass
    try:
        p.kill()
    except Exception:
        pass


def _stack_dump_argv(argv, timeout_s):
    """Wrap a script so the child dumps every thread's stack shortly before the kill.

    A command that is not a script path (a -c snippet, the builtin syntax test) is left unchanged.
    Timeouts under 20s arm at half the timeout; longer ones arm 10s before the kill.
    """
    if (not argv or str(argv[0]).startswith("-") or not str(argv[0]).endswith(".py")
            or "--check-syntax" in argv):
        return argv
    delay = (float(timeout_s) / 2.0) if timeout_s < 20 else (float(timeout_s) - 10)
    if delay <= 0:
        return argv
    code = (
        "import faulthandler, os, runpy, sys\n"
        "script = sys.argv[1]\n"
        "sys.argv = sys.argv[1:]\n"
        "sys.path[0] = os.path.dirname(os.path.abspath(script)) or '.'\n"
        "faulthandler.dump_traceback_later(%s, exit=False, file=sys.stderr)\n"
        "runpy.run_path(script, run_name='__main__')\n"
    ) % repr(delay)
    return ["-c", code] + list(argv)


def run_one(argv, timeout_s, cwd=ROOT):
    """Run [python-args]; return (status, seconds, output)."""
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8",
               LLMBENCH_LOCK_HOLDER=str(os.getpid()))        # a test that takes the lock itself sees we hold it
    argv = _stack_dump_argv(argv, timeout_s)
    t0 = time.time()
    p = subprocess.Popen([sys.executable] + argv, cwd=cwd, env=env, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, start_new_session=not WIN)
    try:
        out, _ = p.communicate(timeout=timeout_s)
        status = "PASS" if p.returncode == 0 else "FAIL"
    except subprocess.TimeoutExpired:
        kill_tree(p)
        try:
            out, _ = p.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            out = b""
        status = "TIMEOUT"
    return status, time.time() - t0, out.decode("utf-8", "replace")


KNOWN_PATH = os.path.join(ROOT, "devtools", "known_failures.json")


def load_known(path=None):
    """{platform: {test: [prefix, ...]}}; a missing or unreadable file gives {}."""
    try:
        with open(path or KNOWN_PATH, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def split_known(out, prefixes):
    """Return (n_known, unknown_lines) over the output's `FAIL ` lines."""
    n, unknown = 0, []
    for l in out.splitlines():
        if l.startswith("Traceback "):
            unknown.append(l)  # a crash: later checks never ran
            continue
        if not l.startswith("FAIL "):
            continue
        if any(l[5:].startswith(p) for p in prefixes):
            n += 1
        else:
            unknown.append(l)
    return n, unknown


def run_selected(names, cmap, paths, args):
    known = {} if getattr(args, "no_known", False) else load_known().get(sys.platform, {})
    os.makedirs(os.path.dirname(LOCK_PATH), exist_ok=True)
    if not acquire_lock(LOCK_PATH, args.lock_wait, break_stale=args.break_stale_lock):
        print("could not get the test lock within %ds; nothing was run" % args.lock_wait)
        return 3
    worst = 0
    try:
        for n in names:
            if n in cmap.get("never_auto", []) and not args.include_never_auto:
                continue
            st, secs, out = run_one(test_argv(n, cmap, paths), cmap["tests"][n]["timeout_s"])
            nk, unk = split_known(out, known.get(n, [])) if st == "FAIL" else (0, [])
            if st == "FAIL" and nk and not unk:
                print("PASS %s %.1f (%d known %s failures)" % (n, secs, nk, sys.platform), flush=True)
                continue
            print("%s %s %.1f" % (st, n, secs), flush=True)
            if st != "PASS":
                worst = 1
                tail = 80 if st == "TIMEOUT" else 5
                if unk and nk:
                    print("\n".join("    " + l for l in unk))
                print("\n".join("    " + l for l in out.splitlines()[-tail:]))
    finally:
        release_lock(LOCK_PATH)
    return worst


# ---------------------------------------------------------------- selftest
def selftest():
    fails = []

    def check(name, cond):
        if not cond:
            fails.append(name)

    cmap = load_map()
    # normalisation
    check("norm backslash", normalise("dashboard\\pages\\runs.js") == "dashboard/pages/runs.js")
    check("norm absolute", normalise(os.path.join(ROOT, "bench_fit.py")) == "bench_fit.py")
    check("norm dot-slash", normalise("./a/b.py") == "a/b.py")
    # rules
    names, notes = select(["dashboard/pages/runs.js"], cmap)
    check("** nested", names == ["ui-render", "syntax"] and not notes)
    check("** zero dirs", select(["dashboard/app.js"], cmap)[0] == ["ui-render", "ui-columns", "syntax"])
    check("sast_data glob", select(["modules/sast_data_xss.py"], cmap)[0] == ["bench-sast"])
    names, _ = select(["recorder.py", "bench_fit.py", "scores.py"], cmap)
    check("dedupe + map order", names == ["bench", "fpdump", "checkdump", "dashboard", "scores", "recorder"] or
          names == [n for n in cmap["tests"] if n in {"bench", "fpdump", "checkdump", "dashboard", "scores", "recorder"}])
    check("dedupe count", len(names) == len(set(names)))
    names, notes = select(["README.md", "devtools/x.py"], cmap)
    check("matched no tests", names == [] and notes == [])
    names, notes = select(["unknown.xyz"], cmap)
    check("no mapped msg", notes == ["no mapped tests: unknown.xyz"] and names == [])
    names, notes = select(["models.example.json", "run-all.cmd"], cmap)
    check("wide msg", names == [] and notes[0].startswith("wide change: models.example.json (run the full set"))
    names, _ = select(["modules/scanplus_test.py"], cmap)
    check("never_auto listed", names == ["scanplus"] and "scanplus" in cmap["never_auto"])
    names, _ = select(["modules/scan_test.py"], cmap)       # its scoring self-test runs in bench; it is fingerprinted
    check("scan_test auto tests", {"bench", "fpdump", "checkdump"} <= set(names))
    check("syntax argv", test_argv("syntax", cmap, ["a.js", "b.py"])[-1] == "a.js")
    tdir = os.path.join(ROOT, "tests")
    for f in sorted(os.listdir(tdir)) if os.path.isdir(tdir) else []:
        if f.startswith("engine_") and f.endswith(".py"):     # each test file runs itself when it changes
            check("tests/%s mapped" % f, any(cmap["tests"][n]["cmd"] == ["tests/" + f] for n in select(["tests/" + f], cmap)[0]))
    check("tests shared helper runs checkdump", select(["tests/_engine.py"], cmap)[0] == ["checkdump"])
    names, _ = select(["engine/runner.py"], cmap)
    check("engine module baselines and area",
          "fpdump" in names and "checkdump" in names and any(n.startswith("engine-") for n in names))
    check("baseline checks.json runs checkdump", select(["tests/baseline/checks.json"], cmap)[0] == ["checkdump"])
    # bracket checker
    good = "function f(a){ var s = '(' + \"]\" + `{${x}`; // )))\n /* } */ return [a]; }\n"
    check("brackets good", check_brackets(good, ".js") is None)
    bad = "function f(a){\n  return [a;\n}\n"
    r = check_brackets(bad, ".js")
    check("brackets bad", r is not None and r[0] in (2, 3))
    r = check_brackets("a {\n color: red;\n}}\n", ".css")
    check('regex brackets quotes', check_brackets('var r = /[}\\])\'"]+}/g; f(r);\n', ".js") is None)
    check('regex class slash', check_brackets('x = /[/}]/.test(s) ? 1 : 2;\n', ".js") is None)
    check('division', check_brackets('var q = a / b / c; g(q);\n', ".js") is None)
    check('regex then comment', check_brackets("s.replace(/a}/g, ''); // } )\nf();\n", ".js") is None)
    check('template slash', check_brackets('var t = `a/b}${x}/c`; f(t);\n', ".js") is None)
    check('return regex', check_brackets('function f(){ return /\\)/.test(a); }\n', ".js") is None)
    check("css extra closer", r is not None and r[0] == 3)
    check("css url comment", check_brackets("/* ( */ a{background:url(http://x/y)}", ".css") is None)
    with tempfile.TemporaryDirectory() as d:
        # lock
        lk = os.path.join(d, ".test.lock")
        msgs = []
        check("acquire", acquire_lock(lk, 0, out=msgs.append) and read_lock(lk).get("pid") == os.getpid())
        check("held", acquire_lock(lk, 0, out=msgs.append) is False and os.path.exists(lk)
              and any("held by pid" in m for m in msgs))
        release_lock(lk)
        check("release own", not os.path.exists(lk))
        with open(lk, "w", encoding="utf-8") as f:
            json.dump({"pid": os.getpid() + 1, "started": "x"}, f)
        release_lock(lk)
        check("never removes other's", os.path.exists(lk))
        check("live holder not broken", acquire_lock(lk, 0, break_stale=True, out=msgs.append) is False or
              not pid_alive(os.getpid() + 1))
        os.remove(lk)
        done = subprocess.Popen([sys.executable, "-c", "pass"])
        done.wait()
        with open(lk, "w", encoding="utf-8") as f:
            json.dump({"pid": done.pid, "started": "x"}, f)
        m2 = []
        check("stale not broken by default", acquire_lock(lk, 0, out=m2.append) is False and os.path.exists(lk))
        check("stale broken on request", acquire_lock(lk, 0, break_stale=True, out=m2.append) is True
              and any("stale" in m for m in m2))
        release_lock(lk)
        # timeout kill, including a grandchild
        argv = ["-c", "import subprocess,sys,time;"
                "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);"
                "print(p.pid,flush=True);time.sleep(60)"]
        st, secs, out = run_one(argv, 3, cwd=d)
        check("timeout status", st == "TIMEOUT" and secs < 25)
        time.sleep(1)
        try:
            gpid = int(out.split()[0])
            check("grandchild killed", not pid_alive(gpid))
        except (ValueError, IndexError):
            check("grandchild pid read", False)
        st, _, _ = run_one(["-c", "pass"], 20, cwd=d)
        check("pass status", st == "PASS")
        st, _, out = run_one(["-c", "import sys;print('boom');sys.exit(2)"], 20, cwd=d)
        check("fail status", st == "FAIL" and "boom" in out)
        # script hang: sibling import, then a stack dump at half of a 6s timeout (3s)
        open(os.path.join(d, "sibmod.py"), "w", encoding="utf-8").write("MARKER = 'imported-ok'\n")
        open(os.path.join(d, "hang.py"), "w", encoding="utf-8").write(
            "import sibmod\n"
            "def sleep_here():\n"
            "    import time\n"
            "    time.sleep(60)\n"
            "print(sibmod.MARKER, flush=True)\n"
            "sleep_here()\n")
        st, secs, out = run_one(["hang.py"], 6, cwd=d)
        check("hang dump timeout", st == "TIMEOUT" and secs < 25)
        check("hang dump stack", "imported-ok" in out and "in sleep_here" in out)
        open(os.path.join(d, "quick.py"), "w", encoding="utf-8").write("print('quick-ok')\n")
        st, _, out = run_one(["quick.py"], 20, cwd=d)
        check("script pass unchanged", st == "PASS" and out.replace("\r\n", "\n") == "quick-ok\n")
        # syntax over files
        gf, bf = os.path.join(d, "g.js"), os.path.join(d, "b.js")
        open(gf, "w", encoding="utf-8").write(good)
        open(bf, "w", encoding="utf-8").write(bad)
        open(os.path.join(d, "u.css"), "wb").write(b"a{\xff}")
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = check_syntax_files([gf, bf, os.path.join(d, "u.css"), os.path.join(d, "none.html")])
        o = buf.getvalue()
        check("syntax files", rc == 1 and "not a parser" in o and "UTF-8" in o and "does not exist" in o
              and "b.js:" in o)
    # known failures (fake output, no real runs)
    kp = ["alpha ", "beta"]
    n, u = split_known("FAIL alpha 1\nFAIL beta (0)\nok\n", kp)
    check("known all", n == 2 and not u)
    n, u = split_known("FAIL alpha 1\nFAIL gamma 2\n", kp)
    check("known one unknown", n == 1 and u == ["FAIL gamma 2"])
    check("known none", split_known("boom\n", kp) == (0, []))
    n, u = split_known("FAIL alpha 1\nTraceback (most recent call last):\n", kp)
    check("known then crash is unknown", n == 1 and len(u) == 1)
    with tempfile.TemporaryDirectory() as kd:
        kf = os.path.join(kd, "k.json")
        open(kf, "w", encoding="utf-8").write(json.dumps({"linux": {"t": ["a"]}, "win32": {"t": ["z"]}}))
        check("other platform not used", load_known(kf).get("win32", {}).get("t") == ["z"]
              and load_known(kf).get("darwin", {}) == {})
        check("missing file ignored", load_known(os.path.join(kd, "none.json")) == {})
        cm = {"tests": {"t": {"timeout_s": 20}}}
        fake = ["-c", "print('FAIL a1');import sys;sys.exit(1)"]
        old = (globals()["KNOWN_PATH"], globals()["test_argv"], globals()["acquire_lock"], globals()["release_lock"])
        globals().update(KNOWN_PATH=kf, test_argv=lambda *a: fake, acquire_lock=lambda *a, **k: True,
                         release_lock=lambda *a: None)
        try:
            for nk, want in ((False, 0), (True, 1)):
                a = argparse.Namespace(lock_wait=1, break_stale_lock=False, include_never_auto=False, no_known=nk)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = run_selected(["t"], cm, [], a)
                check("run_selected no_known=%s" % nk, rc == want)
            sys_plat = sys.platform
            open(kf, "w", encoding="utf-8").write(json.dumps({sys_plat: {"t": ["a"]}}))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run_selected(["t"], cm, [], argparse.Namespace(
                    lock_wait=1, break_stale_lock=False, include_never_auto=False, no_known=False))
            check("run known platform passes", rc == 0 and "1 known" in buf.getvalue())
            open(kf, "w", encoding="utf-8").write(json.dumps({sys_plat: {"t": ["q"]}}))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run_selected(["t"], cm, [], argparse.Namespace(
                    lock_wait=1, break_stale_lock=False, include_never_auto=False, no_known=False))
            check("run unknown fails", rc == 1)
        finally:
            globals().update(KNOWN_PATH=old[0], test_argv=old[1], acquire_lock=old[2], release_lock=old[3])
    print("select_tests selftest: %s (%d failures)" % ("FAIL" if fails else "PASS", len(fails)))
    for f in fails:
        print("  failed:", f)
    return 1 if fails else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--lock-wait", type=int, default=900)
    ap.add_argument("--break-stale-lock", action="store_true")
    ap.add_argument("--include-never-auto", action="store_true")
    ap.add_argument("--check-syntax", action="store_true")
    ap.add_argument("--no-known", action="store_true", help="do not forgive known platform failures")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if args.check_syntax:
        return check_syntax_files(args.paths)
    cmap = load_map()
    paths = [normalise(p) for p in args.paths]
    names, notes = select(paths, cmap)
    print("tests: " + (" ".join(names) if names else "(none)"))
    for n in names:
        print(PREFIX + " " + " ".join(test_argv(n, cmap, paths)))
        if n in cmap.get("never_auto", []):
            print("not run automatically: %s" % n)
    for m in notes:
        print(m)
    if args.run:
        return run_selected(names, cmap, paths, args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
