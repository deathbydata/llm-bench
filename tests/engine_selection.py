"""Engine self-tests: module selection, fingerprints, rerun prompt, --list-models (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import json
import os
import re
import scan_test
import sys
from _engine_helpers import _rbudget_restore, _rbudget_save

def selftest_selection():
    fails = []
    def eq(got, want, msg):
        if got != want:
            fails.append(f"{msg}: got {got}, want {want}")
    def raises(**kw):
        try:
            bf.select_modules(**kw)
        except ValueError:
            return True
        return False
    eq(bf.select_modules(), ["gen", "prefill", "tools", "agent"], "default")
    eq(bf.select_modules(quick=True), ["gen", "prefill", "tools"], "quick")
    eq(bf.select_modules(skip="agent"), ["gen", "prefill", "tools"], "skip agent")
    eq(bf.select_modules(tests="perf"), ["gen", "prefill"], "alias perf")
    eq(bf.select_modules(tests="code"), ["sast", "sqli", "xss"], "alias code")
    eq(bf.select_modules(tests="reasonloop"), ["reasonloop"], "reasonloop opt-in")
    eq("reasonloop" not in bf.ALIASES["all"], True, "reasonloop not in all")
    eq(bf.select_modules(tests="all"), bf.ALIASES["all"], "alias all")
    eq(bf.select_modules(tests="web"), ["scan", "scanplus"], "alias web")
    eq(bf.select_modules(tests="all")[-1], "scanplus", "scanplus is last in 'all' (juiceshop excluded)")
    eq("juiceshop" in bf.select_modules(tests="all"), False, "juiceshop excluded from 'all'")
    eq(bf.select_modules(tests="juiceshop"), ["juiceshop"], "juiceshop selectable explicitly")
    eq(bf.select_modules(), bf.DEFAULT_MODULES, "default selection excludes scanplus/juiceshop")
    def all_but(*skip):     # expected lists derive from the 'all' alias so they stay right when modules are added
        return [m for m in bf.ALIASES["all"] if m not in skip]
    eq(bf.select_modules(tests="all", skip="code"), all_but("sast", "sqli", "xss"), "all skip code")
    eq(bf.select_modules(tests="all", skip="hard,xss"), all_but("hard", "xss"), "all skip hard,xss")
    eq(bf.select_modules(tests="xss,hard,gen"), ["gen", "hard", "xss"], "fixed order")
    eq(bf.select_modules(tests="hard", quick=True), ["hard"], "quick with hard")
    eq(bf.select_modules(tests="hard,code"), ["hard", "sast", "sqli", "xss"], "hard,code")
    if not raises(tests="bogus"):
        fails.append("unknown --tests name must raise")
    if not raises(skip="nope"):
        fails.append("unknown --skip name must raise")
    if not raises(tests="agent", skip="agent"):
        fails.append("empty selection must raise")
    if not raises(tests=""):
        fails.append("empty --tests must raise")
    return fails

def selftest_rerun():
    import contextlib, copy, io, subprocess, tempfile
    fails = []
    def chk(cond, msg):
        if not cond:
            fails.append(msg)
    with tempfile.TemporaryDirectory() as d:
        model, exe, res = os.path.join(d, "m.gguf"), os.path.join(d, "srv.exe"), os.path.join(d, "results")
        os.makedirs(res)
        for p in (model, exe):
            with open(p, "wb") as f:
                f.write(b"x" * 100)
            os.utime(p, (1_700_000_000, 1_700_000_000))
        cfg = {"llama_server": exe, "base_args": ["-ngl", "auto"], "prefill_fractions": [0.25, 0.5],
               "models": {"m1": {"path": model, "args": ["--x", "1"], "ctx": [4096, 8192]},
                          "gone": {"path": os.path.join(d, "absent.gguf"), "ctx": [2048]}}}
        mc = cfg["models"]["m1"]
        f0 = bf.config_fp(cfg, mc, 4096, 0.0, 42)
        chk(f0 == bf.config_fp(cfg, mc, 4096, 0.0, 42) and len(f0) == 12, "config_fp stable, 12 hex")
        chk(f0 != bf.config_fp(cfg, mc, 8192, 0.0, 42), "config_fp changes with ctx")
        c2 = copy.deepcopy(cfg); c2["models"]["m1"]["args"] = ["--x", "2"]
        chk(f0 != bf.config_fp(c2, c2["models"]["m1"], 4096, 0.0, 42), "config_fp changes with a model argument")
        c2 = copy.deepcopy(cfg); c2["base_args"] = ["-ngl", "0"]
        chk(f0 != bf.config_fp(c2, c2["models"]["m1"], 4096, 0.0, 42), "config_fp changes with a base argument")
        chk(f0 != bf.config_fp(cfg, mc, 4096, 0.7, 42), "config_fp changes with temperature")
        chk(f0 == bf.config_fp(cfg, mc, 4096, 0.0, 43), "seed ignored at temperature 0")
        chk(bf.config_fp(cfg, mc, 4096, 0.7, 42) != bf.config_fp(cfg, mc, 4096, 0.7, 43), "seed counts at temperature > 0")
        os.utime(model, (1_700_000_500, 1_700_000_500))
        chk(f0 != bf.config_fp(cfg, mc, 4096, 0.0, 42), "config_fp changes with model mtime")
        os.utime(model, (1_700_000_000, 1_700_000_000))
        chk(f0 == bf.config_fp(cfg, mc, 4096, 0.0, 42), "config_fp back after mtime restore")
        with open(model, "ab") as f:
            f.write(b"y")
        os.utime(model, (1_700_000_000, 1_700_000_000))
        chk(f0 != bf.config_fp(cfg, mc, 4096, 0.0, 42), "config_fp changes with model size")
        f0 = bf.config_fp(cfg, mc, 4096, 0.0, 42)
        os.utime(exe, (1_700_000_900, 1_700_000_900))
        chk(f0 != bf.config_fp(cfg, mc, 4096, 0.0, 42), "config_fp changes with server executable mtime")
        f0 = bf.config_fp(cfg, mc, 4096, 0.0, 42)
        # module fingerprints
        mods = [m for m in bf.MODULES]
        mf = {m: bf.module_fp(m, cfg) for m in mods}
        chk(mf == {m: bf.module_fp(m, cfg) for m in mods}, "module_fp stable")
        chk(len(set(mf.values())) == len(mods), "module_fp differs per module")
        chk(bf.module_fp("hard", cfg, True) != mf["hard"] and bf.module_fp("gen", cfg, True) == mf["gen"], "--hard-guard changes hard only")
        chk(bf.module_fp("hard", cfg, False, True) != mf["hard"] and bf.module_fp("hard", cfg, False, False) == mf["hard"]
            and all(bf.module_fp(m, cfg, False, True) == mf[m] for m in mods if m != "hard"), "--hard-no-canary changes hard only")
        c2 = copy.deepcopy(cfg); c2["prefill_fractions"] = [0.25]
        chk(bf.module_fp("prefill", c2) != mf["prefill"] and bf.module_fp("gen", c2) == mf["gen"], "fractions change prefill only")
        c2 = copy.deepcopy(cfg); c2["scan"] = {"target_port": 1}
        chk(bf.module_fp("scan", c2) != mf["scan"] and bf.module_fp("hard", c2) == mf["hard"], "scan block changes scan only")
        chk(not any("viz" in f for fl in bf.FP_FILES.values() for f in fl) and
            not any(getattr(o, "__module__", "") == "viz" for m in mods for o in bf._fp_objects(m)),
            "viz.py must not be a fingerprint input")
        fpf = sorted({f for fl in bf.FP_FILES.values() for f in fl})     # docs/contracts/repo-layout.md
        chk(all(os.path.isfile(os.path.join(bf.HERE, "modules", f)) for f in fpf) and not any(os.path.exists(os.path.join(bf.HERE, f)) for f in fpf),
            f"every FP_FILES file is under modules/ and none is at the repo root ({[f for f in fpf if os.path.exists(os.path.join(bf.HERE, f))]})")
        # a second bind raises and leaves the one home's values as they are
        saved = state.snapshot()
        msg = ""
        try:
            state.bind({})
        except RuntimeError as e:
            msg = str(e)
        chk("engine.core is bound once" in msg and state.snapshot() == saved,
            f"second state.bind raises and changes nothing: {msg!r}")
        import engine.fingerprints as fp
        keys, nh = fp.SAMPLING_KEYS, len(fp._HOMES)
        msg = ""
        try:
            fp.bind({})
        except RuntimeError as e:
            msg = str(e)
        chk("engine.core is bound once" in msg and fp.SAMPLING_KEYS == keys and len(fp._HOMES) == nh
            and state.snapshot() == saved, f"second fingerprints.bind raises and changes nothing: {msg!r}")
        # importing fingerprints or state alone, before engine.core, raises a clear AttributeError
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        guard = (
            "import engine.fingerprints as fp\n"
            "errs = []\n"
            "def grab(label, fn):\n"
            "    try:\n"
            "        fn()\n"
            "        errs.append(label + ' did not raise')\n"
            "    except AttributeError as e:\n"
            "        if 'engine.core is not loaded' not in str(e):\n"
            "            errs.append(label + ': ' + str(e))\n"
            "    except Exception as e:\n"
            "        errs.append(label + ': ' + type(e).__name__ + ' ' + str(e))\n"
            "grab('config_fp', lambda: fp.config_fp({}, {}, 0))\n"
            "grab('module_fp', lambda: fp.module_fp('gen', {}))\n"
            "try:\n"
            "    from engine.state import state\n"
            "    state.TEMPERATURE\n"
            "    errs.append('TEMPERATURE did not raise')\n"
            "except AttributeError as e:\n"
            "    if 'engine.core is not loaded' not in str(e):\n"
            "        errs.append('TEMPERATURE: ' + str(e))\n"
            "except Exception as e:\n"
            "    errs.append('TEMPERATURE: ' + type(e).__name__ + ' ' + str(e))\n"
            "import sys\n"
            "sys.stderr.write('; '.join(errs))\n"
            "raise SystemExit(1 if errs else 0)\n"
        )
        p = subprocess.run([sys.executable, "-c", guard], cwd=root, capture_output=True, text=True, timeout=60)
        chk(p.returncode == 0, "import-order guard: " + (p.stderr or p.stdout or "").strip())
        # lookup
        def row(t, status, fps=None, cf=f0, **kw):
            return dict({"time": t, "model": "m1", "ctx": 4096, "config_fp": cf, "module_fps": fps or dict(mf),
                         "module_status": status}, **kw)
        def put(name, rows):
            with open(os.path.join(res, name), "w", encoding="utf-8") as f:
                json.dump(rows if not isinstance(rows, list) else {"meta": {}, "rows": rows}, f)
        put("a.json", [row("2026-01-01T10:00:00", {"gen": "ok", "sqli": "ok", "hard": "error: x", "sast": "cancelled", "xss": "skipped"},
                           gen_tps=19.9, sqli_tp=9, sqli_clean_ok=4, sqli_f1=0.95)])
        put("b.json", [row("2026-01-02T10:00:00", {"tools": "ok"}, fps=dict(mf, tools="000000000000"), tools_ok=10),
                       {"time": "2026-01-03T10:00:00", "model": "m1", "ctx": 4096, "agent_score": 4, "tests": "agent"},
                       row("2026-01-04T10:00:00", {"agent": "ok"}, cf="ffffffffffff", agent_score=4)])
        put("c_hard.json", {"model": "m1", "result": {}})
        put("d.json", "just a string")
        with open(os.path.join(res, "e.json"), "w") as f:
            f.write("{not json")
        prior = bf.load_prior(res)
        found = sorted(m for m in mods if (f0, m, mf[m]) in prior)
        chk(found == ["gen", "sqli"], f"lookup must find only ok rows with equal fingerprints, got {found}")
        combo = [{"name": "m1", "ctx": 4096, "tests": ["gen", "tools", "agent", "hard", "sast", "sqli", "xss"],
                  "config_fp": f0, "module_fps": mf}]
        def plan(mode, answers):
            it, asked, lines = iter(answers), [], []
            def ask(q):
                asked.append(q)
                return next(it)
            p = bf.plan_reruns(combo, mode, prior, ask, lines.append)
            return p[0], asked, lines
        (run, skip), asked, lines = plan("ask", ["", "y"])
        chk(skip == ["gen"] and "sqli" in run and len(asked) == 2, f"Enter = skip, y = rerun: {run} {skip}")
        chk(asked and asked[0] == "Rerun gen for m1 ctx 4096? [y/N/a=rerun all/s=skip all] ", f"prompt text: {asked[:1]}")
        chk(any("19.9 tok/s" in l for l in lines) and any("TP 9/9, clean 4/4, F1 0.95" in l for l in lines), f"headlines: {lines}")
        (run, skip), asked, _ = plan("ask", ["N", "n"])
        chk(skip == ["gen", "sqli"] and run == ["tools", "agent", "hard", "sast", "xss"], f"N/n skip: {run} {skip}")
        (run, skip), asked, _ = plan("ask", ["a"])
        chk(skip == [] and len(asked) == 1, f"a = rerun all remaining without asking: {skip} {asked}")
        (run, skip), asked, _ = plan("ask", ["s"])
        chk(skip == ["gen", "sqli"] and len(asked) == 1, f"s = skip all remaining without asking: {skip} {asked}")
        (run, skip), asked, _ = plan("ask", ["what", "y", "s"])
        chk(skip == ["sqli"] and len(asked) == 3, f"unknown answer asks again: {skip} {asked}")
        (run, skip), asked, _ = plan("never", [])
        chk(skip == ["gen", "sqli"] and not asked, "--rerun never skips matches without asking")
        (run, skip), asked, lines = plan("always", [])
        chk(skip == [] and not asked and not lines and run == combo[0]["tests"], "--rerun always runs everything silently")
        try:
            bf.plan_reruns(combo, "ask", prior, lambda q: (_ for _ in ()).throw(KeyboardInterrupt()), lambda s: None)
            chk(False, "Ctrl+C at the prompt must propagate")
        except KeyboardInterrupt:
            pass
        # skip key
        put("f.json", [row("2026-02-01T10:00:00", {"agent": "skipped by user"}, agent_score=4)])
        chk((f0, "agent", mf["agent"]) not in bf.load_prior(res), "lookup must ignore 'skipped by user'")
        def keys(script):
            """script: list of (time, [keys]) consumed in order by successive polls."""
            now, said, queue = [0.0], [], []
            k = bf.Keys(lambda: queue.pop(0) if queue else None, lambda: now[0], said.append)
            def step(t, new=()):
                now[0] = t
                queue.extend(new)
                k.poll()
            return k, said, queue, step
        k, said, queue, step = keys([])
        queue.extend("sx")                       # typed before the module started
        k.begin("gen")
        step(0.0)
        chk(not said and not queue, f"keys typed before the module must be drained: {said}")
        step(1.0, "s")
        chk(said == ["skip gen? press s again within 5 s to confirm"], f"first s asks: {said}")
        step(5.9)
        chk(len(said) == 1, "still waiting inside 5 s")
        step(6.5)
        chk(said[-1] == "skip not confirmed" and len(said) == 2, f"timeout cancels: {said}")
        step(7.0, "s"); step(7.5, "x")
        chk(said[-1] == "skip not confirmed" and len(said) == 4, f"another key cancels: {said}")
        step(8.0, "x")
        chk(len(said) == 4, "a key other than s does nothing")
        try:
            step(9.0, "S"); step(9.5, "s")
            chk(False, "s, s must raise SkipModule")
        except bf.SkipModule as e:
            chk(str(e) == "gen", "SkipModule names the module")
        k.end()
        step(10.0, "ss")
        chk(queue == ["s", "s"], "keys are not read between modules")
        k2 = bf.Keys(None)
        k2.begin("gen"); k2.poll()               # no key source (not a terminal): silently off
        saved_keys, said2 = bf.KEYS, []
        try:
            bf.KEYS = bf.Keys(lambda: None, say=said2.append)
            r2, st2, errs2, store2, order = {}, {"gen": "not run", "tools": "not run", "sqli": "not run"}, [], {}, []
            def skipping():
                order.append("gen")
                raise bf.SkipModule("gen")          # raised from inside the module: nothing is returned to the row
            def code():
                order.append("sqli")
                store2["sqli"] = {"errors": {}}
                raise bf.SkipModule("sqli")
            with contextlib.redirect_stdout(io.StringIO()) as out2:
                bf.run_modules([("gen", skipping), ("sqli", code),
                             ("tools", lambda: order.append("tools") or {"tools_ok": 7})], r2, st2, store2, errs2)
            chk(order == ["gen", "sqli", "tools"], f"the next module must run after a skip: {order}")
            chk(isinstance(r2.pop("tools_s", None), float) and r2 == {"tools_ok": 7, "final_forced": 0, "final_missed": 0, "final_unrecovered": 0}, f"skipped modules leave their fields blank: {r2}")
            chk(st2 == {"gen": "skipped by user", "sqli": "skipped by user", "tools": "ok"} and not errs2 and not store2,
                f"skip status/no error/no stored cases: {st2} {errs2} {store2}")
            chk(re.search(r"gen: skipped by user after \d\d:\d\d", out2.getvalue()), f"skip line: {out2.getvalue()!r}")
        finally:
            bf.KEYS = saved_keys
        # --list-models
        cpath = os.path.join(d, "cfg.json")
        with open(cpath, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        lines = []
        chk(bf.list_models(cpath, lines.append) and len(lines) == 2, f"list_models lines: {lines}")
        chk("m1" in lines[0] and "4096,8192" in lines[0] and "--x 1" in lines[0] and "m.gguf" in lines[0] and d not in lines[0]
            and "MISSING" not in lines[0], f"list_models m1 line: {lines[:1]}")
        chk(len(lines) == 2 and "gone" in lines[1] and lines[1].rstrip().endswith("MISSING"), f"list_models missing file: {lines[1:]}")
        lines = []
        chk(bf.list_models(os.path.join(d, "nope.json"), lines.append) is False and "models.example.json" in lines[0], "list_models without config")
        # end to end: everything already run -> main() must not start a server and must write no row
        saved = (bf.RESULTS, bf.start_server, state.R, state.TEMPERATURE, state.SAMPLING_SEED, sys.argv)
        saved_rb = _rbudget_save()        # main() reads settings.json (rbudget_setup): not left on for the later self-tests
        bf.CALLS_ON = False
        saved_src, saved_poll = bf.KEYS.source, getattr(scan_test, "POLL", None)
        started = []
        try:
            bf.RESULTS = res
            bf.start_server = lambda *a, **k: started.append(a) or (_ for _ in ()).throw(RuntimeError("server must not start"))
            state.TEMPERATURE, state.SAMPLING_SEED = 0.0, bf.SEED
            before = sorted(os.listdir(res))
            buf, code = io.StringIO(), 0
            for extra, want_code in (([], 0), (["--list-models"], 0)):
                sys.argv = ["bench_fit.py", "--config", cpath, "--models", "m1", "--ctx", "4096", "--tests", "gen,sqli",
                            "--rerun", "never", "--viz", "off"] + extra
                with contextlib.redirect_stdout(buf):
                    try:
                        bf.main()
                    except SystemExit as e:
                        code = e.code or 0
                chk(code == want_code, f"main {extra} exit code {code}")
            chk(not started, "all modules skipped: start_server must not be called")
            chk("Nothing to run" in buf.getvalue(), f"all-skipped message missing: {buf.getvalue()[-300:]!r}")
            chk(sorted(os.listdir(res)) == before, "all modules skipped: no result file may be written")
            # --ctx abc and bad JSON: one line on the exit, not a traceback. a.ctx stays the string.
            def _exit(argv):
                sys.argv = ["bench_fit.py", *argv]
                try:
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        bf.main()
                except SystemExit as e:
                    msg = e.code if isinstance(e.code, str) else ""
                    code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
                    return code, msg
                except Exception as e:
                    return -1, f"{type(e).__name__}: {e}"
                return 0, ""
            code, msg = _exit(["--config", cpath, "--models", "m1", "--ctx", "abc", "--tests", "gen",
                               "--rerun", "never", "--viz", "off"])
            chk(code == 1 and msg.startswith("error:") and "abc" in msg and "\n" not in msg and "Traceback" not in msg,
                f"--ctx abc one line: {code} {msg!r}")
            code, msg = _exit(["--config", cpath, "--models", "m1", "--ctx", "0", "--tests", "gen",
                               "--rerun", "never", "--viz", "off"])
            chk(code == 1 and msg.startswith("error:") and "positive" in msg and "\n" not in msg and "Traceback" not in msg,
                f"--ctx 0 one line: {code} {msg!r}")
            kept = bf.build_parser().parse_args(["--ctx", "2048,4096"])
            chk(bf._parse_ctx(kept.ctx) == [2048, 4096] and kept.ctx == "2048,4096",
                f"--ctx parsed once, string kept for forks: {kept.ctx!r}")
            badp = os.path.join(d, "bad.json")
            with open(badp, "w", encoding="utf-8") as f:
                f.write("{")
            code, msg = _exit(["--config", badp, "--models", "m1", "--ctx", "4096", "--tests", "gen",
                               "--rerun", "never", "--viz", "off"])
            chk(code == 1 and msg.startswith("error:") and "JSON" in msg and "\n" not in msg and "Traceback" not in msg,
                f"bad JSON one line: {code} {msg!r}")
            held = []
            try:
                bf._load_config(badp)
            except SystemExit as e:
                held.append(e)
            removed = True
            try:
                os.remove(badp)
            except OSError as e:
                removed = False
                held.append(e)
            chk(len(held) == 1 and removed and not os.path.exists(badp), f"bad JSON load closes the file: {held!r}")
            chk(bf._load_config(os.path.join(d, "no-such.json")) == {}, "missing config loads as {}")
            with open(badp, "w", encoding="utf-8") as f:
                f.write("{")
            try:
                bf.list_models(badp, lambda _s: None)
                lm_code, lm_msg = 0, ""
            except SystemExit as e:
                lm_msg = e.code if isinstance(e.code, str) else ""
                lm_code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
            chk(lm_code == 1 and lm_msg.startswith("error:") and "\n" not in lm_msg and "Traceback" not in lm_msg,
                f"list_models bad JSON: {lm_code} {lm_msg!r}")
            with open(badp, "w", encoding="utf-8") as f:
                f.write("[]")
            try:
                bf.list_models(badp, lambda _s: None)
                arr_code, arr_msg = 0, ""
            except SystemExit as e:
                arr_msg = e.code if isinstance(e.code, str) else ""
                arr_code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
            chk(arr_code == 1 and arr_msg.startswith("error:") and "object" in arr_msg and "\n" not in arr_msg,
                f"list_models JSON array: {arr_code} {arr_msg!r}")
        finally:
            bf.RESULTS, bf.start_server, state.R, state.TEMPERATURE, state.SAMPLING_SEED, sys.argv = saved
            _rbudget_restore(saved_rb)
            bf.CALLS_ON = True
            bf.KEYS.source, scan_test.POLL = saved_src, saved_poll
    # Each non-run flag reaches its handler and skips the call log. --dry-run alone is logged, then exits with its error.
    saved_argv = sys.argv
    saved_log = bf.call_log
    early_names = []
    for _flags, _dests, name, early in bf._NONRUN:
        if early and name not in early_names:
            early_names.append(name)
    saved_cmds = {n: getattr(bf, n) for n in early_names}
    hit, logged = [], []
    try:
        bf.call_log = lambda ev, **kw: logged.append(ev)
        for n in early_names:
            def _stub(a, n=n):
                hit.append(n)
            setattr(bf, n, _stub)
        for flags, _dests, name, early in bf._NONRUN:
            if not early:
                continue
            for flag in flags:
                del hit[:], logged[:]
                sys.argv = ["bench_fit.py", flag]
                exited = None
                try:
                    bf.main()
                except SystemExit as e:
                    exited = e.code
                chk(exited is None and hit == [name] and not logged,
                    f"{flag} reaches {name} and skips the call log: exit={exited!r} hit={hit} log={logged}")
        for flags, _dests, _name, early in bf._NONRUN:
            if early:
                continue
            for flag in flags:
                del logged[:]
                sys.argv = ["bench_fit.py", flag]
                code, msg = 0, ""
                try:
                    bf.main()
                except SystemExit as e:
                    msg = e.code if isinstance(e.code, str) else ""
                    code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
                chk("call_start" in logged and code == 1 and msg == "error: --dry-run only applies to --rescan",
                    f"{flag} alone is logged and exits with its error: {code} {msg!r} {logged}")
    finally:
        sys.argv = saved_argv
        bf.call_log = saved_log
        for n, fn in saved_cmds.items():
            setattr(bf, n, fn)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_selection", [selftest_selection, selftest_rerun]))
