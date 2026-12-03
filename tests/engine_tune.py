"""Engine self-tests: tune.py (moved from tune.py)."""
import _engine
import tune as tn
from _engine import bf     # bench_fit: an assignment also reaches the engine module tune looks the name up in
import engine.server as srv     # tune.py starts and stops the server through engine.server: its stubs go there
from _engine import state
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import traceback


def _raised(fails, e):
    fails.append(f"raised: {e!r} {traceback.format_exc()[-600:]}")


def _tune_cfg(model):
    return {"llama_server": "srv.exe", "base_args": ["-ngl", "auto"], "load_timeout_s": 5, "models": {
        "m": {"path": model, "args": ["--x", "1", "--reasoning-budget", "1024"], "ctx": [4096],
              "sampling": {"top_k": 20}, "system_prefix": "You are M."},
        "bare": {"path": model, "ctx": [4096]}}}


@contextlib.contextmanager
def fixture():
    """A temp results dir, the model config, and the stubbed server the numbered tune scenarios share, restored on the way out."""
    d = tempfile.mkdtemp(prefix="tune-selftest-")
    try:
        model = os.path.join(d, "m.gguf")
        open(model, "wb").close()
        results = os.path.join(d, "results")
        os.makedirs(results)
        cfg = _tune_cfg(model)
        text0 = json.dumps(cfg)
        env = {"script": None, "starts": [], "stops": 0, "load_err": None, "seen": [], "running": None}

        class Proc:
            returncode = None
            def poll(self):
                return self.returncode

        def start_server(cfg_, mcfg, ctx, logpath):
            env["starts"].append(tn.budget_of(mcfg["args"]))
            env["running"] = Proc()
            env["args"] = list(mcfg["args"])
            return env["running"], None

        def stop_server(proc, log):
            if proc is not None:
                env["stops"] += 1
                proc.returncode = 0

        def wait_ready(proc, timeout, logpath):
            e = env["load_err"](env["starts"][-1]) if env["load_err"] else None
            return (None, e) if e else (1.0, None)

        def active():
            return {"prefix": state.SYSTEM_PREFIX, "temperature": state.TEMPERATURE, "extra": dict(state.SAMPLING_EXTRA), "seed": state.SAMPLING_SEED,
                    "reasoning": env["starts"][-1]}

        def scripted():     # (tools_ok, sqli_tp, sqli_clean_ok, agent_score) for the active setting; may raise
            return env["script"](active())

        def test_tools():
            env["seen"].append(active())
            state.REC.response(1, {"timings": {"predicted_n": 100, "predicted_per_second": 25.0}}, 4.0)
            return {"tools_ok": scripted()[0], "tools_total": 10, "tool_fails": []}

        def test_code(setname, store):
            return {"sqli_tp": scripted()[1], "sqli_clean_ok": scripted()[2], "sqli_s": 1.0}

        def test_agent():
            return {"agent_score": scripted()[3], "agent_turns": 3}

        def run(script, model_name="m", params=tn.PARAMS, seeds=3, load_err=None):
            env.update(script=script, starts=[], stops=0, load_err=load_err, seen=[], running=None)
            lines = []
            code = tn.run_tune(cfg, model_name, 4096, list(params), seeds, out=lines.append)
            path = sorted(os.path.join(bf.RESULTS, "tune", n) for n in os.listdir(os.path.join(bf.RESULTS, "tune")) if n.endswith(".jsonl"))[-1]
            evs = [json.loads(l) for l in open(path, encoding="utf-8")]
            os.rename(path, path + f".{len(os.listdir(os.path.dirname(path)))}.done")     # the next run in the same second gets its own file
            return code, evs, lines

        def trials(evs):
            return [(e["param"], e["value"]) for e in evs if e["ev"] == "trial_end"]

        def verd(evs):
            return {e["param"]: e["verdict"] for e in evs if e["ev"] == "param_done"}

        def end(evs):
            return evs[-1]

        with _engine.patched(state, TEMPERATURE=state.TEMPERATURE, SAMPLING_EXTRA=state.SAMPLING_EXTRA,
                             SYSTEM_PREFIX=state.SYSTEM_PREFIX, SAMPLING_SEED=state.SAMPLING_SEED, REC=state.REC):
            with _engine.patched(bf, RESULTS=results, CALLS_ON=False, test_tools=test_tools, test_code=test_code, test_agent=test_agent):
                with _engine.patched(srv, start_server=start_server, stop_server=stop_server, wait_ready=wait_ready,
                                     port_in_use=(lambda: False), free_ram_gb=(lambda: 16.0)):
                    yield {"d": d, "cfg": cfg, "text0": text0, "env": env, "run": run, "trials": trials, "verd": verd, "end": end}
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ------------------------------------------------------------------ self test (offline; nothing is started)
def selftest():
    """Budget parsing, a failed server start, and the scripted search. The entry name stays selftest: tune.py calls it."""
    fails = []
    for fn in (selftest_tune_budget, selftest_tune_popen, selftest_tune_flat, selftest_tune_winners,
               selftest_tune_bare, selftest_tune_failures, selftest_tune_cancel):
        fails.extend(fn())
    return fails


def selftest_tune_budget():
    """Case counts, budget flags (including the H10a forms), the win rule, the plan and check_request."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="tune-selftest-")
    try:
        model = os.path.join(d, "m.gguf")
        open(model, "wb").close()
        cfg = _tune_cfg(model)
        with _engine.patched(bf, RESULTS=os.path.join(d, "results"), CALLS_ON=False):
            os.makedirs(bf.RESULTS)
            c = tn.cases()
            chk("tune.budget.cases", (c["tools"], c["sqli"], c["sqli_files"], c["agent"]) == (10, 13, 12, 4), f"case counts read from the test definitions: {c}")
            saved_state = state.snapshot("TEMPERATURE", "SAMPLING_EXTRA", "SYSTEM_PREFIX", "SAMPLING_SEED", "REC")
            try:
                tn.activate({"prefix": False, "temperature": 0.1, "top_p": None, "repeat_penalty": 1.05},
                            {"sampling": {"top_k": 20, "presence_penalty": 1.5, "frequency_penalty": 0.0, "top_p": 0.9}})
                chk("tune.budget.activate", state.SAMPLING_EXTRA == {"top_k": 20, "repeat_penalty": 1.05, "presence_penalty": 1.5, "frequency_penalty": 0.0},
                    f"activate keeps the profile's presence/frequency penalty as they are: {state.SAMPLING_EXTRA}")
            finally:
                state.restore(saved_state)
            chk("tune.budget.of", tn.budget_of(["--reasoning-budget", "0", "-b", "1"]) == "0" and tn.budget_of(["-b", "1"]) is None and tn.budget_of([]) is None, "budget_of")
            chk("tune.budget.swap", tn.with_budget(["--x", "1", "--reasoning-budget", "1024"], "0") == ["--x", "1", "--reasoning-budget", "0"]
                and tn.with_budget(["-b", "1"], "4096") == ["-b", "1", "--reasoning-budget", "4096"] and tn.with_budget(["-b", "1"], None) == ["-b", "1"], "with_budget swaps or appends")
            chk("tune.budget.equals", tn.budget_of(["--reasoning-budget=1024", "-ngl", "99"]) == "1024"
                and tn.with_budget(["--x", "1", "--reasoning-budget=1024"], "0") == ["--x", "1", "--reasoning-budget=0"],
                "the '=' form: read, and rewritten in place")
            chk("tune.budget.two", tn.budget_of(["--reasoning-budget", "512", "--reasoning-budget=1024"]) == "1024"
                and tn.with_budget(["--reasoning-budget", "512", "-ngl", "99", "--reasoning-budget", "1024"], "0")
                == ["--reasoning-budget", "512", "-ngl", "99", "--reasoning-budget", "0"],
                "two budget flags: only the last is read and rewritten")
            chk("tune.budget.last", tn.budget_of(["--reasoning-budget", "7"]) == "7" and tn.budget_of(["--reasoning-budget=3"]) == "3"
                and tn.with_budget(["--reasoning-budget", "7"], "8") == ["--reasoning-budget", "8"]
                and tn.with_budget(["--reasoning-budget=3"], "4") == ["--reasoning-budget=4"],
                "a budget that is the last argument")
            chk("tune.budget.bare", tn.budget_of(["--reasoning-budget", "--jinja"]) is None
                and tn.with_budget(["-ngl", "99", "--reasoning-budget", "--jinja"], "8")
                == ["-ngl", "99", "--reasoning-budget", "--jinja", "--reasoning-budget", "8"],
                "a bare --reasoning-budget followed by another flag is not a budget")
            ok3 = {"score": 0.5, "min": 0.5, "max": 0.5}
            chk("tune.budget.better", tn.better(dict(ok3, score=0.54), ok3) and not tn.better(dict(ok3, score=0.53), ok3) and not tn.better(dict(ok3, score=0.6, min=0.5, max=0.65), ok3)
                and not tn.better(dict(ok3, score=0.6), dict(ok3, min=0.4, max=0.55)) and tn.better(dict(ok3, score=0.7, min=0.65, max=0.75), dict(ok3, min=0.45, max=0.55)),
                "win rule: more than 0.03 and more than the larger min-max range")
            chk("tune.budget.plan", tn.plan(cfg["models"]["m"], tn.PARAMS)[1] == 1 + 1 + 3 + 4 + 3 + 2 and tn.plan(cfg["models"]["bare"], tn.PARAMS)[1] == 1 + 0 + 3 + 4 + 3 + 3
                and tn.trial_counts(cfg["models"]["bare"]) == {"prefix": 0, "temperature": 3, "top_p": 4, "repeat_penalty": 3, "reasoning": 3}
                and tn.plan(cfg["models"]["m"], ["reasoning", "temperature"])[0][0]["param"] == "temperature", "plan: trial counts and fixed order")
            for bad in (("nope", 4096, ["prefix"], 3), ("m", 100, ["prefix"], 3), ("m", "4096", ["prefix"], 3), ("m", 4096, ["speed"], 3), ("m", 4096, [], 3),
                        ("m", 4096, ["prefix", "prefix"], 3), ("m", 4096, "prefix", 3), ("m", 4096, ["prefix"], 0), ("m", 4096, ["prefix"], 6), ("m", True, ["prefix"], 3)):
                try:
                    tn.check_request(cfg["models"], *bad); chk("tune.budget.reject", False, f"check_request must reject {bad}")
                except ValueError:
                    pass
            chk("tune.budget.request", tn.check_request(cfg["models"], "m", 4096, ["reasoning", "prefix"], 5) == ("m", 4096, ["prefix", "reasoning"], 5), "check_request: params in search order")
    except Exception as e:
        _raised(fails, e)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


def selftest_tune_popen():
    """Popen raising closes the server log and the same exception reaches the caller."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="tune-selftest-")
    try:
        model = os.path.join(d, "m.gguf")
        open(model, "wb").close()
        cfg = _tune_cfg(model)
        class _Log:
            def __init__(self):
                self.closed = False
            def write(self, _s):
                pass
            def flush(self):
                pass
            def close(self):
                self.closed = True
        opened = []
        def fake_open(*_a, **_k):
            opened.append(_Log())
            return opened[-1]
        err = OSError("popen failed")
        def boom(*_a, **_k):
            raise err
        old_popen = subprocess.Popen
        vars(srv)["open"] = fake_open
        subprocess.Popen = boom
        try:
            with _engine.patched(bf, RESULTS=os.path.join(d, "results"), CALLS_ON=False):
                os.makedirs(bf.RESULTS)
                got = None
                try:
                    srv.start_server(cfg, cfg["models"]["m"], 4096, os.path.join(d, "boom.log"))
                except OSError as e:
                    got = e
                chk("tune.popen.closed", got is err and len(opened) == 1 and opened[0].closed,
                    f"Popen raises: the same exception reaches the caller and the log is closed: {got!r} closed={opened[0].closed if opened else None}")
        finally:
            vars(srv).pop("open", None)
            subprocess.Popen = old_popen
    except Exception as e:
        _raised(fails, e)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


def selftest_tune_flat():
    """Flat scores: order, caching, top_p skipped at temperature 0, one server restart per budget, event file."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            saved_state = state.snapshot("TEMPERATURE", "SAMPLING_EXTRA", "SYSTEM_PREFIX", "SAMPLING_SEED", "REC")
            run, trials, verd, end, env = fx["run"], fx["trials"], fx["verd"], fx["end"], fx["env"]
            # 1. flat scores: order, caching, top_p skipped at temperature 0, one server restart per budget, event file
            code, evs, lines = run(lambda s: (8, 7, 4, 3))
            chk("tune.flat.order", code == 0 and trials(evs) == [(None, None), ("prefix", False), ("temperature", 0.1), ("temperature", 0.3), ("temperature", 0.7),
                                              ("repeat_penalty", 1.0), ("repeat_penalty", 1.05), ("repeat_penalty", 1.1), ("reasoning", "0"), ("reasoning", "4096")],
                f"search order, incumbent values not re-run: {trials(evs)}")
            chk("tune.flat.start", evs[0]["ev"] == "tune_start" and evs[0]["v"] == 1 and evs[0]["trials_max"] == 14 and evs[0]["cases"]["sqli"] == 13 and [p["param"] for p in evs[0]["plan"]] == list(tn.PARAMS)
                and evs[0]["start"] == {"prefix": True, "temperature": 0.0, "top_p": None, "repeat_penalty": None, "reasoning": "1024"}, f"tune_start carries the plan: {evs[0]}")
            kinds = [e["ev"] for e in evs]
            chk("tune.flat.kinds", kinds.count("trial_start") == kinds.count("trial_end") == 10 and kinds.count("param_done") == 5 and kinds[-1] == "tune_end" and all("t" in e for e in evs), f"event kinds: {kinds}")
            v = verd(evs)
            chk("tune.flat.verdicts", v["top_p"].startswith("skipped: top_p has no effect at temperature 0") and v["temperature"] == "no clear difference (kept 0)"
                and v["prefix"] == "no clear difference (kept on)" and v["reasoning"] == "no clear difference (kept 1024)" and v["repeat_penalty"] == "no clear difference (kept not sent)", f"verdicts: {v}")
            e = end(evs)
            chk("tune.flat.end", e["status"] == "ok" and e["changed"] == [] and e["recommended"] == e["baseline"] and e["baseline_score"] == e["recommended_score"] == round((0.8 + 11 / 13 + 0.75) / 3, 4)
                and e["recommended_sampling"] == {"top_k": 20} and e["args_line"] is None and e["prefix_off"] is False, f"tune_end without a winner: {e}")
            chk("tune.flat.summary", any("current settings are as good as any tested" in l for l in lines) and not any(l.startswith("recommended:") for l in lines), "summary does not present a winner when nothing was clearly better")
            chk("tune.flat.restarts", env["starts"] == ["1024", "0", "4096"] and env["stops"] == 3 and env["running"].returncode == 0, f"model loaded once, restarted only for the reasoning budget, stopped at the end: {env['starts']}")
            te = [x for x in evs if x["ev"] == "trial_end"]
            chk("tune.flat.runs", [x["runs"] for x in te] == [1, 1, 3, 3, 3, 1, 1, 1, 1, 1] and te[2]["min"] == te[2]["max"] == te[2]["score"] and te[0]["tps"] == 25.0
                and (te[0]["tools"], te[0]["agent"]) == (0.8, 0.75) and te[0]["sqli"] == round(11 / 13, 4), f"temperature 0 runs once, > 0 runs --seeds times: {[x['runs'] for x in te]}")
            seeds_seen = [s["seed"] for s in env["seen"]]
            chk("tune.flat.seeds", seeds_seen[2:5] == [42, 43, 44] and seeds_seen[0] == 42, f"different seeds per run: {seeds_seen[:6]}")
            chk("tune.flat.settings", env["seen"][0]["prefix"] == "You are M." and env["seen"][1]["prefix"] == "" and env["seen"][0]["extra"] == {"top_k": 20}
                and env["seen"][11]["extra"] == {"top_k": 20, "repeat_penalty": 1.0} and env["seen"][2]["temperature"] == 0.1, "settings reach bench_fit's request globals (profile top_k kept)")
            chk("tune.flat.lines", len(lines) > 12 and sum(l.startswith("[") and "] trial " in l and "score" in l for l in lines) == 10 and any(l.lstrip().startswith("1  baseline") for l in lines), "one console line per trial and a summary table")
            chk("tune.flat.files", sorted(os.listdir(bf.RESULTS)) == ["tune"], f"no rows in results/*.json, no history.csv, no call log: {os.listdir(bf.RESULTS)}")
            chk("tune.flat.restored", (state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX) == (saved_state["TEMPERATURE"], saved_state["SAMPLING_EXTRA"], saved_state["SYSTEM_PREFIX"]), "bench_fit globals restored")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_tune_winners():
    """Win rule both ways, top_p not skipped once temperature > 0, incumbent carried forward, budget winner gives an args line."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            run, verd, end, env = fx["run"], fx["verd"], fx["end"], fx["env"]
            # 2. win rule both ways, top_p not skipped once temperature > 0, incumbent carried forward, budget winner -> args line
            def script2(s):
                sc = [6, 6, 3, 2]                                  # baseline
                if s["temperature"] == 0.7:
                    sc = [9, 8, 4, 3]                              # clear winner, small spread
                    if s["seed"] == 43:
                        sc = [9, 8, 4, 3]
                if s["temperature"] == 0.3:
                    sc = [10, 9, 4, 4] if s["seed"] == 42 else [4, 3, 1, 1]      # high mean? no: huge spread
                if s["temperature"] == 0.7 and s["extra"].get("top_p") == 0.9:
                    sc = [10, 8, 4, 3]                             # +0.033 over the incumbent only on tools: 1/30 > 0.03 but see range
                    if s["seed"] == 44:
                        sc = [8, 8, 4, 3]
                if s["temperature"] == 0.7 and s["reasoning"] == "4096" and "top_p" not in s["extra"]:
                    sc = [10, 9, 4, 4]                             # clear winner
                if not s["prefix"]:
                    sc = [2, 2, 1, 0]                              # clearly worse
                return sc
            code, evs, lines = run(script2)
            v, e = verd(evs), end(evs)
            chk("tune.win.verdicts", v["prefix"] == "no clear difference (kept on)" and v["temperature"] == "clear winner: 0.7" and v["top_p"] == "no clear difference (kept not sent)"
                and v["reasoning"] == "clear winner: 4096", f"verdicts with winners: {v}")
            pd = {x["param"]: x for x in evs if x["ev"] == "param_done"}
            chk("tune.win.outcomes", [c_["outcome"] for c_ in pd["prefix"]["candidates"]] == ["clearly worse"] and [c_["outcome"] for c_ in pd["temperature"]["candidates"]] == ["no clear difference", "no clear difference", "clearly better"]
                and [c_["value"] for c_ in pd["top_p"]["candidates"]] == [1.0, 0.95, 0.9, 0.8] and all(c_["outcome"] == "no clear difference" for c_ in pd["top_p"]["candidates"]),
                f"per-candidate outcomes (a higher mean inside the min-max range is not a win): {pd['temperature']['candidates']} {pd['top_p']['candidates']}")
            chk("tune.win.end", e["changed"] == ["temperature", "reasoning"] and e["recommended"] == {"prefix": True, "temperature": 0.7, "top_p": None, "repeat_penalty": None, "reasoning": "4096"}
                and e["recommended_sampling"] == {"temperature": 0.7, "top_k": 20} and e["args_line"] == '["--x", "1", "--reasoning-budget", "4096"]'
                and e["recommended_score"] > e["baseline_score"] and any(l.startswith("recommended:") for l in lines), f"tune_end with winners: {e}")
            chk("tune.win.incumbent", all(x["setting"]["temperature"] == 0.7 for x in evs if x["ev"] == "trial_end" and x["param"] in ("top_p", "repeat_penalty", "reasoning")), "later parameters are tried on the new incumbent")
            chk("tune.win.args", env["args"] == ["--x", "1", "--reasoning-budget", "4096"], f"reasoning trial swaps only the value after --reasoning-budget: {env['args']}")
            cfg = fx["cfg"]
            cfg["models"]["pen"] = {"path": cfg["models"]["m"]["path"], "ctx": [4096], "sampling": {"top_k": 20, "presence_penalty": 1.5, "frequency_penalty": 0.5}}
            try:
                code, evs, lines = run(lambda s: (8, 7, 4, 3), model_name="pen", params=["prefix"])
            finally:
                del cfg["models"]["pen"]
            chk("tune.win.penalties", code == 0 and end(evs)["recommended_sampling"] == {"top_k": 20, "presence_penalty": 1.5, "frequency_penalty": 0.5},
                f"recommended_sampling keeps the profile's presence/frequency penalty (the Apply button saves it whole): {end(evs)['recommended_sampling']}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_tune_bare():
    """A model without a profile, prefix or budget flag: prefix is skipped with a reason and the flag is appended."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            run, trials, verd, end, env = fx["run"], fx["trials"], fx["verd"], fx["end"], fx["env"]
            # 3. a model without profile, prefix or budget flag; prefix skipped with a reason; flag appended
            code, evs, lines = run(lambda s: (8, 7, 4, 3), model_name="bare", params=("prefix", "reasoning"))
            chk("tune.bare.model", code == 0 and trials(evs) == [(None, None), ("reasoning", "0"), ("reasoning", "1024"), ("reasoning", "4096")] and "no system_prefix" in verd(evs)["prefix"]
                and env["starts"] == [None, "0", "1024", "4096"] and env["args"] == ["--reasoning-budget", "4096"] and end(evs)["recommended_sampling"] == {}, f"bare model: {trials(evs)} {env['starts']}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_tune_failures():
    """A load failure and a request error are recorded and the search continues; three failures or a failed baseline abort."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            run, end, env = fx["run"], fx["end"], fx["env"]
            # 4. failures: a load failure and a request error are recorded and the search continues
            def script4(s):
                if s["temperature"] == 0.3:
                    state.REC.problem("error", "POST /v1/chat/completions: HTTP 500")
                return (8, 7, 4, 3)
            code, evs, lines = run(script4, load_err=lambda b: "server exited (code 1) during load: out of memory" if b == "0" else None)
            te = {(x["param"], x["value"]): x for x in evs if x["ev"] == "trial_end"}
            chk("tune.fail.recorded", code == 0 and te[("temperature", 0.3)]["status"] == "failed" and "HTTP 500" in te[("temperature", 0.3)]["reason"] and te[("reasoning", "0")]["status"] == "failed"
                and "out of memory" in te[("reasoning", "0")]["reason"] and te[("reasoning", "4096")]["status"] == "ok" and te[("temperature", 0.7)]["status"] == "ok"
                and end(evs)["status"] == "ok", f"failed trials recorded, search continues: {[(k, x['status']) for k, x in te.items()]}")
            chk("tune.fail.candidate", [c_["outcome"] for c_ in {x["param"]: x for x in evs if x["ev"] == "param_done"}["reasoning"]["candidates"]] == ["failed", "no clear difference"], "a failed candidate never wins")

            def boom(s):
                if s["temperature"] > 0:
                    raise RuntimeError("HTTP 500: slot unavailable")
                return (8, 7, 4, 3)
            code, evs, lines = run(boom)
            chk("tune.fail.abort", code == 1 and end(evs)["status"] == "aborted" and "3 consecutive" in end(evs)["reason"] and [x["status"] for x in evs if x["ev"] == "trial_end"] == ["ok", "ok", "failed", "failed", "failed"]
                and env["running"].returncode == 0 and end(evs)["recommended"] == end(evs)["baseline"], f"three consecutive failures abort; the server is stopped: {end(evs)}")
            code, evs, lines = run(lambda s: (8, 7, 4, 3), load_err=lambda b: "load timeout after 5s")
            chk("tune.fail.baseline", code == 1 and end(evs)["status"] == "aborted" and "baseline" in end(evs)["reason"] and end(evs)["baseline_score"] is None, f"a failed baseline aborts: {end(evs)}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_tune_cancel():
    """Ctrl+C and an unexpected exception stop the server and write tune_end; a remote endpoint is refused."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            run, end, env, cfg, text0, d = fx["run"], fx["end"], fx["env"], fx["cfg"], fx["text0"], fx["d"]
            # 5. Ctrl+C / CTRL_BREAK and an unexpected exception: the server is always stopped, tune_end is written
            def cancel(s):
                if s["temperature"] == 0.3:
                    raise KeyboardInterrupt
                return (8, 7, 4, 3)
            code, evs, lines = run(cancel)
            chk("tune.cancel.stop", code == 130 and end(evs)["ev"] == "tune_end" and end(evs)["status"] == "cancelled" and env["running"].returncode == 0 and env["stops"] == 1, f"cancel: {end(evs)}")

            def crash(s):
                if s["temperature"] == 0.1:
                    raise SystemError("unexpected")
                return (8, 7, 4, 3)
            code, evs, lines = run(crash)        # a test function's exception is a failed trial, not a crash of the tune
            chk("tune.cancel.trial", code == 0 and [x["status"] for x in evs if x["ev"] == "trial_end"][2] == "failed" and env["running"].returncode == 0, "an exception inside a test is a failed trial")
            chk("tune.cancel.config", json.dumps(cfg) == text0, "the config object is never modified")
            chk("tune.cancel.files", sorted(os.listdir(bf.RESULTS)) == ["tune"], "still nothing outside results/tune")
            rpath = os.path.join(d, "remote.json")
            with open(rpath, "w", encoding="utf-8") as f:
                json.dump({"models": {"hosted": {"endpoint": "http://example.invalid/v1", "api_model": "x", "ctx": [4096]}}}, f)
            errbuf = io.StringIO()
            with contextlib.redirect_stderr(errbuf):
                rcode = tn.main(["--model", "hosted", "--ctx", "4096", "--config", rpath])
            chk("tune.cancel.remote", rcode == 2 and "tune needs a local model; 'hosted' is a remote endpoint" in errbuf.getvalue(), f"remote endpoint refused cleanly: {rcode} {errbuf.getvalue()!r}")
    except Exception as e:
        _raised(fails, e)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_tune", [selftest]))
