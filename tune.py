#!/usr/bin/env python3
"""tune.py - a series of short trials to find the best request settings for ONE model.

    python tune.py --model NAME --ctx N [--config PATH] [--params temperature,top_p,repeat_penalty,prefix,reasoning] [--seeds 3]
    python tune.py --selftest            (offline: stubbed server and test functions)
    run-bench.cmd --tune --model NAME --ctx N ...      (same thing through bench_fit.py)

Tunes temperature, top_p, repeat_penalty, system prefix on/off and the reasoning budget.  Speed parameters (batch
size, GPU layers, threads) are out of scope.  Each trial runs the quick modules tools, sqli and agent through
bench_fit's own test functions and scoring; score = mean of three fractions:
    tools  tools_ok / tools_total                     (10 single-turn tool-call prompts)
    sqli   (sqli_tp + sqli_clean_ok) / (9 + 4)        (12 files: 9 injections to find, 4 clean files to leave alone)
    agent  agent_score / 4                            (4 answer fields of one incident)
Generation tok/s (from those requests' timings) is recorded for display only and never decides a winner.

Search: one parameter at a time, in the order prefix, temperature, top_p, repeat_penalty, reasoning, starting from the
model's current profile (or the defaults) and keeping the incumbent before moving on.  A trial at temperature 0 runs
once; at temperature > 0 it runs --seeds times with different seeds (mean, min, max).  A candidate replaces the
incumbent only when its mean beats the incumbent's by more than BOTH 0.03 and the larger of the two min-max ranges.
top_p is skipped while the incumbent temperature is 0: llama.cpp's top-p sampler always keeps the most probable token
and the temperature sampler at temp <= 0 then keeps only the highest logit, so top_p cannot change a greedy pick.
The model is loaded once and the sampling values change per request; only a reasoning-budget change restarts the
server.  A failed trial is recorded and the search continues; three consecutive failures abort the tune.

Output: results/tune/<stamp>_<model>_<ctx>.jsonl (append-only events: tune_start, trial_start, trial_end, param_done,
tune_end) and one console line per trial plus a summary table.  Nothing is written to results/*.json or history.csv,
and the models config is never changed.  Only the llama-server this script starts is ever stopped.
"""
import argparse, json, os, re, signal, sys, time
from datetime import datetime

import bench_fit as bf
import recorder
import sast_cases

PARAMS = ("prefix", "temperature", "top_p", "repeat_penalty", "reasoning")      # also the search order
CANDIDATES = {"prefix": [True, False], "temperature": [0.0, 0.1, 0.3, 0.7], "top_p": [1.0, 0.95, 0.9, 0.8],
              "repeat_penalty": [1.0, 1.05, 1.1], "reasoning": ["0", "1024", "4096"]}
MIN_GAIN = 0.03          # a candidate must beat the incumbent's mean by more than this AND the larger min-max range
MAX_FAILS = 3            # consecutive failed trials that abort the tune
SEEDS_MAX = 5
BASE_SEED = 42
PORT_WAIT_S = 20         # after stopping the server, wait this long for port 8090 to be free again


class TrialFailed(Exception):
    pass


class Abort(Exception):
    pass


def cases():
    """Scored items per module, read from the test definitions."""
    _files, nvuln, nclean = sast_cases.SET_SHAPE["sqli"]
    return {"tools": len(bf.TOOL_CASES), "sqli": nvuln + nclean, "sqli_files": _files, "agent": len(bf.AGENT_EXPECT)}


def budget_of(args):
    """The value after the last --reasoning-budget in an args list, or None."""
    v = None
    for i, x in enumerate(args[:-1]):
        if x == "--reasoning-budget":
            v = str(args[i + 1])
    return v


def with_budget(args, value):
    """args with the --reasoning-budget value swapped (flag appended if absent); value None = args unchanged."""
    out = list(args)
    if value is None:
        return out
    idx = [i for i, x in enumerate(out[:-1]) if x == "--reasoning-budget"]
    if not idx:
        return out + ["--reasoning-budget", str(value)]
    for i in idx:
        out[i + 1] = str(value)
    return out


def start_setting(mcfg):
    """Where the search starts: the model's current profile, or today's defaults."""
    s = bf.check_sampling(mcfg.get("sampling") or {})
    return {"prefix": bool(mcfg.get("system_prefix")), "temperature": float(s.get("temperature", 0.0)),
            "top_p": None if s.get("top_p") is None else float(s["top_p"]),
            "repeat_penalty": None if s.get("repeat_penalty") is None else float(s["repeat_penalty"]),
            "reasoning": budget_of(list(mcfg.get("args") or []))}


def plan(mcfg, params):
    """[{param, candidates, note}] in search order, and the largest number of trials (baseline included)."""
    start, out, n = start_setting(mcfg), [], 1
    for p in PARAMS:
        if p not in params:
            continue
        if p == "prefix" and not mcfg.get("system_prefix"):
            out.append({"param": p, "candidates": [], "note": "skipped: the model has no system_prefix"})
            continue
        cand = [v for v in CANDIDATES[p] if v != start[p]]
        n += len(cand)
        out.append({"param": p, "candidates": cand, "note": "skipped if the temperature stays 0" if p == "top_p" else ""})
    return out, n


def trial_counts(mcfg):
    """{param: number of trials it adds} for the dashboard's count before a tune starts."""
    return {x["param"]: len(x["candidates"]) for x in plan(mcfg, PARAMS)[0]}


def fmt_value(p, v):
    if p == "prefix":
        return "on" if v else "off"
    if v is None:
        return "not set" if p == "reasoning" else "not sent"
    return f"{v:g}" if isinstance(v, float) else str(v)


def fmt_setting(s):
    return (f"prefix {fmt_value('prefix', s['prefix'])}, temp {fmt_value('temperature', s['temperature'])}, top_p {fmt_value('top_p', s['top_p'])}, "
            f"repeat_penalty {fmt_value('repeat_penalty', s['repeat_penalty'])}, reasoning {fmt_value('reasoning', s['reasoning'])}")


def better(a, b):
    """a clearly beats b: mean higher by more than both MIN_GAIN and the larger of the two min-max ranges."""
    return round(a["score"] - b["score"], 6) > round(max(MIN_GAIN, a["max"] - a["min"], b["max"] - b["min"]), 6)


class SpeedRec(recorder.NullRecorder):
    """Stands in for bench_fit's recorder during a trial: sums generation tokens / time and notes request errors."""
    def __init__(self):
        self.tokens, self.seconds, self.errors = 0, 0.0, []

    def response(self, rid, resp, wall):
        tm = (resp or {}).get("timings") or {}
        n, tps = tm.get("predicted_n"), tm.get("predicted_per_second")
        if isinstance(n, (int, float)) and isinstance(tps, (int, float)) and n > 0 and tps > 0:
            self.tokens += n
            self.seconds += n / tps
        return 0

    def problem(self, kind, text="", module=None, label=None):
        if kind == "error":
            self.errors.append(str(text)[:200])
        return 0


class Server:
    """The one llama-server of this tune: started on first use, restarted only when the reasoning budget changes."""
    def __init__(self, cfg, mcfg, ctx, logpath, say):
        self.cfg, self.mcfg, self.ctx, self.logpath, self.say = cfg, mcfg, ctx, logpath, say
        self.proc = self.log = None
        self.budget, self.starts = None, 0

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def ensure(self, budget):
        if self.alive() and self.budget == budget:
            return
        was = self.proc is not None
        self.stop()
        if not os.path.isfile(self.mcfg["path"]):
            raise TrialFailed("model file missing")
        t0 = time.time()
        while bf.port_in_use() and was and time.time() - t0 < PORT_WAIT_S:
            time.sleep(0.5)
        if bf.port_in_use():
            raise TrialFailed(f"port {bf.PORT} already in use")
        m = dict(self.mcfg, args=with_budget(list(self.mcfg.get("args") or []), budget))
        self.say(f"server: loading (reasoning budget {fmt_value('reasoning', budget)}), free RAM {bf.free_ram_gb()} GB")
        self.starts += 1
        self.proc, self.log = bf.start_server(self.cfg, m, self.ctx, self.logpath)
        self.budget = budget
        load_s, err = bf.wait_ready(self.proc, self.cfg.get("load_timeout_s", 600), self.logpath)
        if err:
            self.stop()
            raise TrialFailed(err)
        self.say(f"server: ready in {load_s:.0f} s")

    def stop(self):
        proc, log, self.proc, self.log = self.proc, self.log, None, None
        if proc is not None or log is not None:
            bf.stop_server(proc, log)


def measure_once(seed):
    """One pass over tools, sqli and agent with the settings currently active in bench_fit; fractions and tok/s."""
    rec = bf.REC = SpeedRec()
    bf.SAMPLING_SEED = seed
    try:
        rec.module = "tools"
        t = bf.test_tools()
        rec.module = "sqli"
        s = bf.test_code("sqli", {})
        rec.module = "agent"
        a = bf.test_agent()
    except Exception as e:
        raise TrialFailed(bf.req_label(e)[:200])
    finally:
        bf.REC = recorder.NullRecorder()
    if rec.errors:
        raise TrialFailed(f"{len(rec.errors)} request(s) failed: {rec.errors[0]}")
    c = cases()
    out = {"tools": t["tools_ok"] / (t.get("tools_total") or c["tools"]), "sqli": (s["sqli_tp"] + s["sqli_clean_ok"]) / c["sqli"],
           "agent": a["agent_score"] / c["agent"], "tps": round(rec.tokens / rec.seconds, 2) if rec.seconds else None}
    out["score"] = (out["tools"] + out["sqli"] + out["agent"]) / 3
    return out


def activate(setting, mcfg):
    """Make a setting the one bench_fit's chat() sends (the profile's top_k / min_p are kept as they are)."""
    prof = bf.check_sampling(mcfg.get("sampling") or {})
    extra = {k: (int(v) if k == "top_k" else float(v)) for k, v in prof.items() if k in ("top_k", "min_p")}
    for k in ("top_p", "repeat_penalty"):
        if setting[k] is not None:
            extra[k] = setting[k]
    bf.TEMPERATURE = setting["temperature"]
    bf.SAMPLING_EXTRA = {k: extra[k] for k in bf.SAMPLING_KEYS[1:] if k in extra}
    bf.SYSTEM_PREFIX = bf.check_prefix(mcfg.get("system_prefix") or "") if setting["prefix"] else ""


def run_tune(cfg, name, ctx, params, nseeds, out=print):
    """Run the search for one model.  Returns the process exit code (0 ok, 1 error/aborted, 130 cancelled)."""
    mcfg = cfg["models"][name]
    start = start_setting(mcfg)
    steps, trials_max = plan(mcfg, params)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", name)
    folder = os.path.join(bf.RESULTS, "tune")
    os.makedirs(folder, exist_ok=True)
    base = os.path.join(folder, f"{stamp}_{safe}_{ctx}")
    events = open(base + ".jsonl", "a", encoding="utf-8")
    first = [True]

    def emit(ev, **kw):
        d = {"t": round(time.time(), 3), "ev": ev}
        if first[0]:
            d["v"], first[0] = 1, False
        d.update(kw)
        events.write(json.dumps(d, ensure_ascii=False) + "\n")
        events.flush()

    def say(msg):
        out(f"[{datetime.now():%H:%M:%S}] {msg}")

    saved = (bf.TEMPERATURE, bf.SAMPLING_EXTRA, bf.SYSTEM_PREFIX, bf.SAMPLING_SEED, bf.REC)
    server = Server(cfg, mcfg, ctx, base + ".log", say)
    measured, order, verdicts = {}, [], []
    st = {"i": 0, "fails": 0}
    t_start = time.time()
    c = cases()
    out(f"# tune {name} | ctx {ctx} | params {','.join(p for p in PARAMS if p in params)} | seeds {nseeds} | up to {trials_max} trials")
    out(f"scored per trial: tools /{c['tools']}, sqli /{c['sqli']} ({c['sqli_files']} files), agent /{c['agent']}; one case is "
        f"{100 / c['tools'] / 3:.1f} / {100 / c['sqli'] / 3:.1f} / {100 / c['agent'] / 3:.1f} points of the score")
    out(f"start: {fmt_setting(start)}")
    emit("tune_start", model=name, ctx=ctx, params=[p for p in PARAMS if p in params], seeds=nseeds, start=start, plan=steps,
         trials_max=trials_max, cases=c, min_gain=MIN_GAIN, call_id=os.environ.get("LLMBENCH_CALL_ID") or None, file=os.path.basename(base))

    def trial(setting, param, value):
        """Measure one full setting (once per tune: results are cached by the whole setting)."""
        key = json.dumps(setting, sort_keys=True)
        if key in measured:
            return measured[key]
        st["i"] += 1
        i, t0 = st["i"], time.time()
        seeds = [BASE_SEED] if setting["temperature"] <= 0 else [BASE_SEED + k for k in range(nseeds)]
        label = "baseline" if param is None else f"{param} = {fmt_value(param, value)}"
        emit("trial_start", i=i, param=param, value=value, setting=setting, runs=len(seeds))
        try:
            server.ensure(setting["reasoning"])
            activate(setting, mcfg)
            runs = [measure_once(s) for s in seeds]
            sc = [r["score"] for r in runs]
            mean = lambda k: sum(r[k] for r in runs) / len(runs)
            tps = [r["tps"] for r in runs if r["tps"]]
            res = {"status": "ok", "score": round(mean("score"), 4), "min": round(min(sc), 4), "max": round(max(sc), 4),
                   "tools": round(mean("tools"), 4), "sqli": round(mean("sqli"), 4), "agent": round(mean("agent"), 4),
                   "tps": round(sum(tps) / len(tps), 2) if tps else None, "runs": len(runs)}
            st["fails"] = 0
            say(f"trial {i}/{trials_max} {label}: score {res['score']:.3f}" + (f" ({res['min']:.3f}-{res['max']:.3f}, {len(runs)} seeds)" if len(runs) > 1 else "") +
                f"  tools {res['tools']:.2f} sqli {res['sqli']:.2f} agent {res['agent']:.2f}  {res['tps'] or '-'} tok/s  {time.time() - t0:.0f} s")
        except TrialFailed as e:
            res = {"status": "failed", "reason": str(e)[:300], "runs": 0}
            st["fails"] += 1
            if not server.alive():
                server.stop()
            say(f"trial {i}/{trials_max} {label}: FAILED ({res['reason'][:160]})")
        res.update({"i": i, "param": param, "value": value, "setting": setting, "seconds": round(time.time() - t0, 1)})
        measured[key] = res
        order.append(res)
        emit("trial_end", **res)
        if st["fails"] >= MAX_FAILS:
            raise Abort(f"{MAX_FAILS} consecutive trials failed (last: {res.get('reason', '')[:160]})")
        return res

    status, reason, inc, inc_r, base_r = "ok", "", dict(start), None, None
    try:
        try:
            base_r = inc_r = trial(inc, None, None)
            if base_r["status"] != "ok":
                raise Abort(f"the baseline trial failed: {base_r.get('reason', '')[:200]}")
            for step in steps:
                p = step["param"]
                skip = step["note"] if not step["candidates"] and p == "prefix" else \
                    "skipped: top_p has no effect at temperature 0 (greedy sampling)" if p == "top_p" and inc["temperature"] <= 0 else ""
                if skip:
                    verdicts.append({"param": p, "verdict": skip, "kept": inc[p], "changed": False, "skipped": skip, "candidates": []})
                    say(f"{p}: {skip}")
                    emit("param_done", **verdicts[-1])
                    continue
                seen, changed = [], False
                for v in CANDIDATES[p]:
                    if v == inc[p]:
                        continue
                    r = trial(dict(inc, **{p: v}), p, v)
                    if r["status"] != "ok":
                        seen.append({"value": v, "outcome": "failed", "reason": r.get("reason", "")})
                        continue
                    oc = "clearly better" if better(r, inc_r) else "clearly worse" if better(inc_r, r) else "no clear difference"
                    seen.append({"value": v, "outcome": oc, "score": r["score"], "vs": inc_r["score"]})
                    if oc == "clearly better":
                        inc, inc_r, changed = r["setting"], r, True
                verdict = f"clear winner: {fmt_value(p, inc[p])}" if changed else f"no clear difference (kept {fmt_value(p, inc[p])})"
                verdicts.append({"param": p, "verdict": verdict, "kept": inc[p], "changed": changed, "skipped": "", "candidates": seen})
                say(f"{p}: {verdict}")
                emit("param_done", **verdicts[-1])
        except Abort as e:
            status, reason = "aborted", str(e)
            say(f"tune aborted: {reason}")
        except KeyboardInterrupt:
            status, reason = "cancelled", "cancelled by user"
            out(f"[{datetime.now():%H:%M:%S}] cancelled by user - stopping server")
        except Exception as e:
            status, reason = "error", f"{type(e).__name__}: {e}"[:300]
            say(f"tune failed: {reason}")
    finally:
        try:
            server.stop()
        finally:
            bf.TEMPERATURE, bf.SAMPLING_EXTRA, bf.SYSTEM_PREFIX, bf.SAMPLING_SEED, bf.REC = saved
            # ---- result: stated only as far as the evidence goes
            changed = [v["param"] for v in verdicts if v["changed"]]
            prof = bf.check_sampling(mcfg.get("sampling") or {})
            rs = {k: prof[k] for k in ("top_k", "min_p") if k in prof}
            if inc["temperature"] != 0:
                rs["temperature"] = inc["temperature"]
            rs.update({k: inc[k] for k in ("top_p", "repeat_penalty") if inc[k] is not None})
            end = {"status": status, "reason": reason, "baseline": start, "baseline_score": base_r and base_r.get("score"),
                   "recommended": inc, "recommended_score": inc_r and inc_r.get("score"), "changed": changed,
                   "recommended_sampling": {k: rs[k] for k in bf.SAMPLING_KEYS if k in rs},
                   "args_line": json.dumps(with_budget(list(mcfg.get("args") or []), inc["reasoning"])) if inc["reasoning"] != start["reasoning"] else None,
                   "prefix_off": bool(start["prefix"] and not inc["prefix"]), "trials": len(order), "server_starts": server.starts,
                   "seconds": round(time.time() - t_start, 1)}
            emit("tune_end", **end)
            events.close()
            out("")
            out(f"{'#':>2}  {'trial':28s} {'score':>6}  {'min-max':11s} {'tools':>5} {'sqli':>5} {'agent':>5} {'tok/s':>6} {'s':>5}  status")
            for r in order:
                lab = "baseline" if r["param"] is None else f"{r['param']} = {fmt_value(r['param'], r['value'])}"
                if r["status"] == "ok":
                    rng = f"{r['min']:.3f}-{r['max']:.3f}" if r["runs"] > 1 else "-"
                    out(f"{r['i']:>2}  {lab:28s} {r['score']:>6.3f}  {rng:11s} {r['tools']:>5.2f} {r['sqli']:>5.2f} {r['agent']:>5.2f} "
                        f"{str(r['tps'] or '-'):>6} {r['seconds']:>5.0f}  ok")
                else:
                    out(f"{r['i']:>2}  {lab:28s} {'-':>6}  {'-':11s} {'-':>5} {'-':>5} {'-':>5} {'-':>6} {r['seconds']:>5.0f}  failed: {r.get('reason', '')[:80]}")
            for v in verdicts:
                out(f"  {v['param']}: {v['verdict']}")
            if status == "ok":
                if changed:
                    out(f"recommended: {fmt_setting(inc)}   score {end['recommended_score']:.3f} vs baseline {end['baseline_score']:.3f}")
                else:
                    out(f"no setting was clearly better: the current settings are as good as any tested (baseline score {end['baseline_score']:.3f})")
            else:
                out(f"tune {status}: {reason}" + (f"   (best so far: {fmt_setting(inc)})" if changed else ""))
            out(f"events: {base}.jsonl")
    return 0 if status == "ok" else 130 if status == "cancelled" else 1


def build_parser():
    ap = argparse.ArgumentParser(description="Find the best request settings for one model with a series of short trials (see module docstring).")
    ap.add_argument("--model", help="model name from the config")
    ap.add_argument("--ctx", type=int, help="context size for the server")
    ap.add_argument("--config", default=os.path.join(bf.HERE, "models.json"))
    ap.add_argument("--params", default=",".join(PARAMS), help="comma-separated subset of: " + ", ".join(PARAMS) + " (default all)")
    ap.add_argument("--seeds", type=int, default=3, help=f"runs per trial at temperature > 0, 1..{SEEDS_MAX} (default 3)")
    ap.add_argument("--selftest", action="store_true", help="offline checks with a stubbed server and stubbed tests, then exit")
    return ap


def check_request(models, model, ctx, params, seeds):
    """Shared by the CLI and the dashboard: returns (model, ctx, params in search order, seeds); ValueError names the problem."""
    if not isinstance(model, str) or model not in models:
        raise ValueError(f"unknown model '{model}'; valid models: {', '.join(models) or '(none: config not readable)'}")
    if isinstance(ctx, bool) or not isinstance(ctx, int) or ctx < 512:
        raise ValueError("ctx must be an integer of at least 512")
    if not isinstance(params, list) or not params or not all(isinstance(p, str) for p in params) or set(params) - set(PARAMS) or len(set(params)) != len(params):
        raise ValueError("params must be a non-empty list without repeats, taken from: " + ", ".join(PARAMS))
    if isinstance(seeds, bool) or not isinstance(seeds, int) or not 1 <= seeds <= SEEDS_MAX:
        raise ValueError(f"seeds must be an integer from 1 to {SEEDS_MAX}")
    return model, ctx, [p for p in PARAMS if p in params], seeds


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    a = build_parser().parse_args(argv)
    if a.selftest:
        fails = selftest()
        print("tune selftest " + ("FAILED" if fails else "OK"))
        for f in fails:
            print("  FAIL " + f)
        return 1 if fails else 0
    if not a.model or a.ctx is None:
        print("error: --model and --ctx are required", file=sys.stderr)
        return 2
    if not os.path.isfile(a.config):
        print(bf.no_config_msg(a.config), file=sys.stderr)
        return 1
    with open(a.config, encoding="utf-8") as f:
        cfg = json.load(f)
    if isinstance((cfg.get("models") or {}).get(a.model), dict) and cfg["models"][a.model].get("endpoint"):
        print(f"error: tune needs a local model; '{a.model}' is a remote endpoint", file=sys.stderr)
        return 2
    try:
        name, ctx, params, seeds = check_request(cfg.get("models", {}), a.model, a.ctx, [p.strip() for p in a.params.split(",") if p.strip()], a.seeds)
        bf.check_sampling(cfg["models"][name].get("sampling") or {})
        bf.check_prefix(cfg["models"][name].get("system_prefix") or "")
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if hasattr(signal, "SIGBREAK"):         # CTRL_BREAK (the dashboard's stop request) takes the Ctrl+C cancel path
        try:
            signal.signal(signal.SIGBREAK, signal.default_int_handler)
        except (ValueError, OSError):
            pass
    import uuid
    cid, t0, code = os.environ.get("LLMBENCH_CALL_ID") or uuid.uuid4().hex[:12], time.time(), 1
    bf.call_log("call_start", id=cid, argv=argv, source=os.environ.get("LLMBENCH_CALL_SOURCE") or "cli",
                text=os.environ.get("LLMBENCH_CALL_TEXT") or None, kind="tune")
    try:
        code = run_tune(cfg, name, ctx, params, seeds, out=lambda s: print(s, flush=True))
    except KeyboardInterrupt:
        code = 130
    finally:
        bf.call_log("call_end", id=cid, status="ok" if code == 0 else "cancelled" if code == 130 else "error", exit_code=code,
                    stamps=[], seconds=round(time.time() - t0, 1))
    return code


# ------------------------------------------------------------------ self test (offline; nothing is started)
def selftest():
    import shutil, tempfile
    fails = []

    def chk(c, m):
        if not c:
            fails.append(m)
    names = ("RESULTS", "start_server", "wait_ready", "stop_server", "port_in_use", "test_tools", "test_code", "test_agent", "CALLS_ON",
             "TEMPERATURE", "SAMPLING_EXTRA", "SYSTEM_PREFIX", "SAMPLING_SEED", "REC", "free_ram_gb")
    saved = {n: getattr(bf, n) for n in names}
    d = tempfile.mkdtemp(prefix="tune-selftest-")
    try:
        model = os.path.join(d, "m.gguf")
        open(model, "wb").close()
        bf.RESULTS, bf.CALLS_ON = os.path.join(d, "results"), False
        os.makedirs(bf.RESULTS)
        cfg = {"llama_server": "srv.exe", "base_args": ["-ngl", "auto"], "load_timeout_s": 5, "models": {
            "m": {"path": model, "args": ["--x", "1", "--reasoning-budget", "1024"], "ctx": [4096],
                  "sampling": {"top_k": 20}, "system_prefix": "You are M."},
            "bare": {"path": model, "ctx": [4096]}}}
        text0 = json.dumps(cfg)
        c = cases()
        chk((c["tools"], c["sqli"], c["sqli_files"], c["agent"]) == (10, 13, 12, 4), f"case counts read from the test definitions: {c}")
        chk(budget_of(["--reasoning-budget", "0", "-b", "1"]) == "0" and budget_of(["-b", "1"]) is None and budget_of([]) is None, "budget_of")
        chk(with_budget(["--x", "1", "--reasoning-budget", "1024"], "0") == ["--x", "1", "--reasoning-budget", "0"]
            and with_budget(["-b", "1"], "4096") == ["-b", "1", "--reasoning-budget", "4096"] and with_budget(["-b", "1"], None) == ["-b", "1"], "with_budget swaps or appends")
        ok3 = {"score": 0.5, "min": 0.5, "max": 0.5}
        chk(better(dict(ok3, score=0.54), ok3) and not better(dict(ok3, score=0.53), ok3) and not better(dict(ok3, score=0.6, min=0.5, max=0.65), ok3)
            and not better(dict(ok3, score=0.6), dict(ok3, min=0.4, max=0.55)) and better(dict(ok3, score=0.7, min=0.65, max=0.75), dict(ok3, min=0.45, max=0.55)),
            "win rule: more than 0.03 and more than the larger min-max range")
        chk(plan(cfg["models"]["m"], PARAMS)[1] == 1 + 1 + 3 + 4 + 3 + 2 and plan(cfg["models"]["bare"], PARAMS)[1] == 1 + 0 + 3 + 4 + 3 + 3
            and trial_counts(cfg["models"]["bare"]) == {"prefix": 0, "temperature": 3, "top_p": 4, "repeat_penalty": 3, "reasoning": 3}
            and plan(cfg["models"]["m"], ["reasoning", "temperature"])[0][0]["param"] == "temperature", "plan: trial counts and fixed order")
        for bad in (("nope", 4096, ["prefix"], 3), ("m", 100, ["prefix"], 3), ("m", "4096", ["prefix"], 3), ("m", 4096, ["speed"], 3), ("m", 4096, [], 3),
                    ("m", 4096, ["prefix", "prefix"], 3), ("m", 4096, "prefix", 3), ("m", 4096, ["prefix"], 0), ("m", 4096, ["prefix"], 6), ("m", True, ["prefix"], 3)):
            try:
                check_request(cfg["models"], *bad); chk(False, f"check_request must reject {bad}")
            except ValueError:
                pass
        chk(check_request(cfg["models"], "m", 4096, ["reasoning", "prefix"], 5) == ("m", 4096, ["prefix", "reasoning"], 5), "check_request: params in search order")

        # ---- stubs: a fake server and the three test functions, scored by a script that sees the active setting
        env = {"script": None, "starts": [], "stops": 0, "load_err": None, "seen": [], "running": None}

        class Proc:
            returncode = None
            def poll(self): return self.returncode

        def start_server(cfg_, mcfg, ctx, logpath):
            env["starts"].append(budget_of(mcfg["args"]))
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
            return {"prefix": bf.SYSTEM_PREFIX, "temperature": bf.TEMPERATURE, "extra": dict(bf.SAMPLING_EXTRA), "seed": bf.SAMPLING_SEED,
                    "reasoning": env["starts"][-1]}

        def scripted():     # (tools_ok, sqli_tp, sqli_clean_ok, agent_score) for the active setting; may raise
            return env["script"](active())

        def test_tools():
            env["seen"].append(active())
            bf.REC.response(1, {"timings": {"predicted_n": 100, "predicted_per_second": 25.0}}, 4.0)
            return {"tools_ok": scripted()[0], "tools_total": 10, "tool_fails": []}

        def test_code(setname, store):
            return {"sqli_tp": scripted()[1], "sqli_clean_ok": scripted()[2], "sqli_s": 1.0}

        def test_agent():
            return {"agent_score": scripted()[3], "agent_turns": 3}
        bf.start_server, bf.stop_server, bf.wait_ready, bf.port_in_use = start_server, stop_server, wait_ready, lambda: False
        bf.test_tools, bf.test_code, bf.test_agent, bf.free_ram_gb = test_tools, test_code, test_agent, lambda: 16.0

        def run(script, model_name="m", params=PARAMS, seeds=3, load_err=None):
            env.update(script=script, starts=[], stops=0, load_err=load_err, seen=[], running=None)
            lines = []
            code = run_tune(cfg, model_name, 4096, list(params), seeds, out=lines.append)
            path = sorted(os.path.join(bf.RESULTS, "tune", n) for n in os.listdir(os.path.join(bf.RESULTS, "tune")) if n.endswith(".jsonl"))[-1]
            evs = [json.loads(l) for l in open(path, encoding="utf-8")]
            os.rename(path, path + f".{len(os.listdir(os.path.dirname(path)))}.done")     # the next run in the same second gets its own file
            return code, evs, lines
        trials = lambda evs: [(e["param"], e["value"]) for e in evs if e["ev"] == "trial_end"]
        verd = lambda evs: {e["param"]: e["verdict"] for e in evs if e["ev"] == "param_done"}
        end = lambda evs: evs[-1]

        # 1. flat scores: order, caching, top_p skipped at temperature 0, one server restart per budget, event file
        code, evs, lines = run(lambda s: (8, 7, 4, 3))
        chk(code == 0 and trials(evs) == [(None, None), ("prefix", False), ("temperature", 0.1), ("temperature", 0.3), ("temperature", 0.7),
                                          ("repeat_penalty", 1.0), ("repeat_penalty", 1.05), ("repeat_penalty", 1.1), ("reasoning", "0"), ("reasoning", "4096")],
            f"search order, incumbent values not re-run: {trials(evs)}")
        chk(evs[0]["ev"] == "tune_start" and evs[0]["v"] == 1 and evs[0]["trials_max"] == 14 and evs[0]["cases"]["sqli"] == 13 and [p["param"] for p in evs[0]["plan"]] == list(PARAMS)
            and evs[0]["start"] == {"prefix": True, "temperature": 0.0, "top_p": None, "repeat_penalty": None, "reasoning": "1024"}, f"tune_start carries the plan: {evs[0]}")
        kinds = [e["ev"] for e in evs]
        chk(kinds.count("trial_start") == kinds.count("trial_end") == 10 and kinds.count("param_done") == 5 and kinds[-1] == "tune_end" and all("t" in e for e in evs), f"event kinds: {kinds}")
        v = verd(evs)
        chk(v["top_p"].startswith("skipped: top_p has no effect at temperature 0") and v["temperature"] == "no clear difference (kept 0)"
            and v["prefix"] == "no clear difference (kept on)" and v["reasoning"] == "no clear difference (kept 1024)" and v["repeat_penalty"] == "no clear difference (kept not sent)", f"verdicts: {v}")
        e = end(evs)
        chk(e["status"] == "ok" and e["changed"] == [] and e["recommended"] == e["baseline"] and e["baseline_score"] == e["recommended_score"] == round((0.8 + 11 / 13 + 0.75) / 3, 4)
            and e["recommended_sampling"] == {"top_k": 20} and e["args_line"] is None and e["prefix_off"] is False, f"tune_end without a winner: {e}")
        chk(any("current settings are as good as any tested" in l for l in lines) and not any(l.startswith("recommended:") for l in lines), "summary does not present a winner when nothing was clearly better")
        chk(env["starts"] == ["1024", "0", "4096"] and env["stops"] == 3 and env["running"].returncode == 0, f"model loaded once, restarted only for the reasoning budget, stopped at the end: {env['starts']}")
        te = [x for x in evs if x["ev"] == "trial_end"]
        chk([x["runs"] for x in te] == [1, 1, 3, 3, 3, 1, 1, 1, 1, 1] and te[2]["min"] == te[2]["max"] == te[2]["score"] and te[0]["tps"] == 25.0
            and (te[0]["tools"], te[0]["agent"]) == (0.8, 0.75) and te[0]["sqli"] == round(11 / 13, 4), f"temperature 0 runs once, > 0 runs --seeds times: {[x['runs'] for x in te]}")
        seeds_seen = [s["seed"] for s in env["seen"]]
        chk(seeds_seen[2:5] == [42, 43, 44] and seeds_seen[0] == 42, f"different seeds per run: {seeds_seen[:6]}")
        chk(env["seen"][0]["prefix"] == "You are M." and env["seen"][1]["prefix"] == "" and env["seen"][0]["extra"] == {"top_k": 20}
            and env["seen"][11]["extra"] == {"top_k": 20, "repeat_penalty": 1.0} and env["seen"][2]["temperature"] == 0.1, "settings reach bench_fit's request globals (profile top_k kept)")
        chk(len(lines) > 12 and sum(l.startswith("[") and "] trial " in l and "score" in l for l in lines) == 10 and any(l.lstrip().startswith("1  baseline") for l in lines), "one console line per trial and a summary table")
        chk(sorted(os.listdir(bf.RESULTS)) == ["tune"], f"no rows in results/*.json, no history.csv, no call log: {os.listdir(bf.RESULTS)}")
        chk((bf.TEMPERATURE, bf.SAMPLING_EXTRA, bf.SYSTEM_PREFIX) == (saved["TEMPERATURE"], saved["SAMPLING_EXTRA"], saved["SYSTEM_PREFIX"]), "bench_fit globals restored")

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
        chk(v["prefix"] == "no clear difference (kept on)" and v["temperature"] == "clear winner: 0.7" and v["top_p"] == "no clear difference (kept not sent)"
            and v["reasoning"] == "clear winner: 4096", f"verdicts with winners: {v}")
        pd = {x["param"]: x for x in evs if x["ev"] == "param_done"}
        chk([c_["outcome"] for c_ in pd["prefix"]["candidates"]] == ["clearly worse"] and [c_["outcome"] for c_ in pd["temperature"]["candidates"]] == ["no clear difference", "no clear difference", "clearly better"]
            and [c_["value"] for c_ in pd["top_p"]["candidates"]] == [1.0, 0.95, 0.9, 0.8] and all(c_["outcome"] == "no clear difference" for c_ in pd["top_p"]["candidates"]),
            f"per-candidate outcomes (a higher mean inside the min-max range is not a win): {pd['temperature']['candidates']} {pd['top_p']['candidates']}")
        chk(e["changed"] == ["temperature", "reasoning"] and e["recommended"] == {"prefix": True, "temperature": 0.7, "top_p": None, "repeat_penalty": None, "reasoning": "4096"}
            and e["recommended_sampling"] == {"temperature": 0.7, "top_k": 20} and e["args_line"] == '["--x", "1", "--reasoning-budget", "4096"]'
            and e["recommended_score"] > e["baseline_score"] and any(l.startswith("recommended:") for l in lines), f"tune_end with winners: {e}")
        chk(all(x["setting"]["temperature"] == 0.7 for x in evs if x["ev"] == "trial_end" and x["param"] in ("top_p", "repeat_penalty", "reasoning")), "later parameters are tried on the new incumbent")
        chk(env["args"] == ["--x", "1", "--reasoning-budget", "4096"], f"reasoning trial swaps only the value after --reasoning-budget: {env['args']}")

        # 3. a model without profile, prefix or budget flag; prefix skipped with a reason; flag appended
        code, evs, lines = run(lambda s: (8, 7, 4, 3), model_name="bare", params=("prefix", "reasoning"))
        chk(code == 0 and trials(evs) == [(None, None), ("reasoning", "0"), ("reasoning", "1024"), ("reasoning", "4096")] and "no system_prefix" in verd(evs)["prefix"]
            and env["starts"] == [None, "0", "1024", "4096"] and env["args"] == ["--reasoning-budget", "4096"] and end(evs)["recommended_sampling"] == {}, f"bare model: {trials(evs)} {env['starts']}")

        # 4. failures: a load failure and a request error are recorded and the search continues
        def script4(s):
            if s["temperature"] == 0.3:
                bf.REC.problem("error", "POST /v1/chat/completions: HTTP 500")
            return (8, 7, 4, 3)
        code, evs, lines = run(script4, load_err=lambda b: "server exited (code 1) during load: out of memory" if b == "0" else None)
        te = {(x["param"], x["value"]): x for x in evs if x["ev"] == "trial_end"}
        chk(code == 0 and te[("temperature", 0.3)]["status"] == "failed" and "HTTP 500" in te[("temperature", 0.3)]["reason"] and te[("reasoning", "0")]["status"] == "failed"
            and "out of memory" in te[("reasoning", "0")]["reason"] and te[("reasoning", "4096")]["status"] == "ok" and te[("temperature", 0.7)]["status"] == "ok"
            and end(evs)["status"] == "ok", f"failed trials recorded, search continues: {[(k, x['status']) for k, x in te.items()]}")
        chk([c_["outcome"] for c_ in {x["param"]: x for x in evs if x["ev"] == "param_done"}["reasoning"]["candidates"]] == ["failed", "no clear difference"], "a failed candidate never wins")

        def boom(s):
            if s["temperature"] > 0:
                raise RuntimeError("HTTP 500: slot unavailable")
            return (8, 7, 4, 3)
        code, evs, lines = run(boom)
        chk(code == 1 and end(evs)["status"] == "aborted" and "3 consecutive" in end(evs)["reason"] and [x["status"] for x in evs if x["ev"] == "trial_end"] == ["ok", "ok", "failed", "failed", "failed"]
            and env["running"].returncode == 0 and end(evs)["recommended"] == end(evs)["baseline"], f"three consecutive failures abort; the server is stopped: {end(evs)}")
        code, evs, lines = run(lambda s: (8, 7, 4, 3), load_err=lambda b: "load timeout after 5s")
        chk(code == 1 and end(evs)["status"] == "aborted" and "baseline" in end(evs)["reason"] and end(evs)["baseline_score"] is None, f"a failed baseline aborts: {end(evs)}")

        # 5. Ctrl+C / CTRL_BREAK and an unexpected exception: the server is always stopped, tune_end is written
        def cancel(s):
            if s["temperature"] == 0.3:
                raise KeyboardInterrupt
            return (8, 7, 4, 3)
        code, evs, lines = run(cancel)
        chk(code == 130 and end(evs)["ev"] == "tune_end" and end(evs)["status"] == "cancelled" and env["running"].returncode == 0 and env["stops"] == 1, f"cancel: {end(evs)}")

        def crash(s):
            if s["temperature"] == 0.1:
                raise SystemError("unexpected")
            return (8, 7, 4, 3)
        code, evs, lines = run(crash)        # a test function's exception is a failed trial, not a crash of the tune
        chk(code == 0 and [x["status"] for x in evs if x["ev"] == "trial_end"][2] == "failed" and env["running"].returncode == 0, "an exception inside a test is a failed trial")
        chk(json.dumps(cfg) == text0, "the config object is never modified")
        chk(sorted(os.listdir(bf.RESULTS)) == ["tune"], "still nothing outside results/tune")
        rpath = os.path.join(d, "remote.json")
        with open(rpath, "w", encoding="utf-8") as f:
            json.dump({"models": {"hosted": {"endpoint": "http://example.invalid/v1", "api_model": "x", "ctx": [4096]}}}, f)
        import contextlib, io
        errbuf = io.StringIO()
        with contextlib.redirect_stderr(errbuf):
            rcode = main(["--model", "hosted", "--ctx", "4096", "--config", rpath])
        chk(rcode == 2 and "tune needs a local model; 'hosted' is a remote endpoint" in errbuf.getvalue(), f"remote endpoint refused cleanly: {rcode} {errbuf.getvalue()!r}")
    except Exception as e:
        import traceback
        fails.append(f"raised: {e!r} {traceback.format_exc()[-600:]}")
    finally:
        for n, v in saved.items():
            setattr(bf, n, v)
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    sys.exit(main())
