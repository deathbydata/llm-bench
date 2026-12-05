"""Engine self-tests: forkplay.py (moved from forkplay.py)."""
import _engine
import forkplay as fp
import json
import os
import recorder
import sys


def selftest():
    """Offline: plan loading, reply rebuilding, the player's decisions, system substitution, path checks.  Returns failures."""
    import shutil, tempfile, types
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    from engine.state import CONTINUE_DEFAULT, CONTINUE_MAX_DEFAULT, EMPTY_RETRIES_DEFAULT, EMPTY_RETRY_RESEED_DEFAULT
    chk("forkplay.continue.gone", not hasattr(fp, "CONTINUE"), "CONTINUE is gone; no alias left")
    chk("forkplay.continue.modules", fp.CONTINUE_MODULES == ("agent", "hard", "scan", "scanplus", "juiceshop"), f"CONTINUE_MODULES: {fp.CONTINUE_MODULES}")
    chk("forkplay.continue.defaults", fp.CONTINUE_DEFAULTS == {"continue": CONTINUE_DEFAULT, "continue_max": CONTINUE_MAX_DEFAULT}
        and fp.EMPTY_DEFAULTS == {"empty_retries": EMPTY_RETRIES_DEFAULT, "empty_retry_reseed": EMPTY_RETRY_RESEED_DEFAULT},
        f"defaults from engine.state: {fp.CONTINUE_DEFAULTS} {fp.EMPTY_DEFAULTS}")
    d = tempfile.mkdtemp(prefix="forkplay-selftest-")
    try:
        os.makedirs(os.path.join(d, "forks"))
        path = os.path.join(d, "live", "p1.jsonl")
        r = recorder.Recorder(path)
        r.run_start(model="m", ctx=4096, send_reasoning=True, force_json=False, sampling={"temperature": 0.0}, system_prefix="", profile=False)
        r.module_start("hard")
        msgs = [{"role": "system", "content": "OLD"}, {"role": "user", "content": "go"}]
        for t in range(1, 4):
            r.request(msgs, None, 10)
            resp = {"choices": [{"message": {"content": f"c{t}", "reasoning_content": f"r{t}", "tool_calls": [
                {"id": f"srv{t}", "type": "function", "function": {"name": "read_log", "arguments": "{\"a\": 1}"}}]}, "finish_reason": "tool_calls"}],
                "usage": {"prompt_tokens": 10 * t, "completion_tokens": 5}, "timings": {"prompt_per_second": 100.0, "predicted_per_second": 9.0}}
            r.response(r.last_id, resp, 0.1)
            msgs = msgs + [{"role": "assistant", "content": f"c{t}", "tool_calls": resp["choices"][0]["message"]["tool_calls"]},
                           {"role": "tool", "tool_call_id": f"srv{t}", "content": "x"}]
        r.f.close()
        p = fp.load(path, 3)
        chk("forkplay.plan.fields", (p.module, p.mode, p.k, p.parent_system, p.rec_id) == ("hard", "continue", 3, "OLD", "p1"), f"plan: {(p.module, p.mode, p.k, p.parent_system)}")
        rb = p.reqs[0]["resp"]
        m = rb["choices"][0]["message"]
        chk("forkplay.plan.ids", m["tool_calls"][0]["id"] == "srv1" and m["reasoning_content"] == "r1" and m["content"] == "c1", f"ids recovered from the next request: {m}")
        chk("forkplay.plan.usage", rb["timings"] == {"prompt_n": 10, "prompt_per_second": 100.0, "predicted_n": 5, "predicted_per_second": 9.0} and rb["usage"]["completion_tokens"] == 5
            and rb["choices"][0]["finish_reason"] == "tool_calls", f"usage and timings rebuilt: {rb}")
        chk("forkplay.plan.point", p.reqs[2]["resp"] is None, "the fork point is not replayed")
        chk("forkplay.plan.fallback", fp.rebuild({"tool_calls": [{"name": "x", "arguments": "{}"}]}, 7)["choices"][0]["message"]["tool_calls"][0]["id"] == "call_7_0", "no next request: call_<n>_<i>")
        pl = fp.Player(p)
        a1, w1 = pl.next(2)
        a2, w2 = pl.next(5)
        a3, w3 = pl.next(6)
        chk("forkplay.player.continue", a1 is not None and w1 is None and a2 is not None and w2 and a3 is None and pl.replayed == 2 and pl.diverged,
            f"continue: replay 1-2, divergence noted once, 3 live: {w1} {w2}")
        a1["choices"][0]["message"]["tool_calls"][0]["id"] = "mutated"
        chk("forkplay.player.copies", p.reqs[0]["resp"]["choices"][0]["message"]["tool_calls"][0]["id"] == "srv1", "replies are copies")
        p.mode = "single"
        p.reqs[2]["resp"] = p.reqs[0]["resp"]
        ps = fp.Player(p)
        out = [ps.next(n)[0] is not None for n in (2, 4, 6)] + [ps.next(8)]
        chk("forkplay.player.single", out[:3] == [True, True, False] and out[3][0] is None and out[3][1] and ps.all_live, f"single: only the fork point live; past the parent's end live: {out}")
        chk("forkplay.system.copy", fp.with_system([{"role": "user", "content": "u"}], "S") == [{"role": "system", "content": "S"}, {"role": "user", "content": "u"}]
            and fp.with_system(msgs[:2], "S")[0] == {"role": "system", "content": "S"} and msgs[0]["content"] == "OLD", "with_system replaces or inserts, on a copy")
        # clipping, rid checks
        lines = open(path, encoding="utf-8").read().splitlines()
        bad = [json.dumps(dict(json.loads(x), content="y" * recorder.MAX_TEXT)) if '"ev": "response"' in x else x for x in lines]
        with open(os.path.join(d, "live", "clip.jsonl"), "w", encoding="utf-8") as f:
            f.write("\n".join(bad) + "\n")
        for args, want in (((os.path.join(d, "live", "clip.jsonl"), 3), "clipped"), ((path, 99), "not a chat request")):
            try:
                fp.load(*args)
                chk("forkplay.load.fail", False, f"load{args[1:]} should fail")
            except fp.ForkError as e:
                chk("forkplay.load.error", want in str(e), f"load error: {e}")
        # a parent that re-asked a forced final (a final_reask event, then the extra request): no fork at or after it
        r = recorder.Recorder(os.path.join(d, "live", "p2.jsonl"))
        r.run_start(model="m", ctx=4096)
        r.module_start("hard")
        for t in range(1, 5):
            if t == 3:
                r.ev("final_reask", module="hard", n=1)
            r.request([{"role": "system", "content": "OLD"}] + [{"role": "user", "content": "u"}] * t, None, 10)
            r.response(r.last_id, {"choices": [{"message": {"content": f"c{t}"}, "finish_reason": "stop"}]}, 0.1)
        r.module_start("scan")
        r.request([{"role": "system", "content": "OLD"}, {"role": "user", "content": "scan"}], None, 10)
        r.f.close()
        got = []
        for rid in (1, 2, 3, 4, 5):
            try:
                got.append(fp.load(os.path.join(d, "live", "p2.jsonl"), rid).k)
            except fp.ForkError as e:
                got.append("a final re-ask (forced or natural) before this point" in str(e) and "final_reask 0" in str(e))
        chk("forkplay.reask.block", got == [1, 2, True, True, 1], f"a fork at or after a re-asked forced final is refused; before it, and in another module, allowed: {got}")
        # a parent that continued replies cut at max_tokens (bench_fit._continue: a continue event, then the piece as its own
        # request '<label> continue <n>'): pieces are not test requests; a continued reply is replayed joined
        chk("forkplay.caps", fp.CAPS == ("fork_after_continue", "fork_after_empty_retry"), f"CAPS: {fp.CAPS}")
        def rp(c, fin="stop", gt=5):
            return {"choices": [{"message": {"content": c}, "finish_reason": fin}], "usage": {"prompt_tokens": 9, "completion_tokens": gt}}
        def piece(r, label, n, resp, drop=None):
            r.ev("continue", module=r.module, n=n)
            r.set_label(f"{label} continue {n}")
            r.request([{"role": "system", "content": "OLD"}, {"role": "user", "content": "go on"}], None, 10)
            r.response(r.last_id, resp, 0.1)
            if drop:
                r.ev("continue_dropped", module=r.module, n=n, why=drop)
            return r.last_id
        def turn(r, t, resp):
            r.set_label(f"hard turn {t}")
            r.request([{"role": "system", "content": "OLD"}] + [{"role": "user", "content": "u"}] * t, None, 10)
            r.response(r.last_id, resp, 0.1)
            return r.last_id
        p3 = os.path.join(d, "live", "p3.jsonl")
        r = recorder.Recorder(p3)
        r.run_start(model="m", ctx=4096)
        r.module_start("hard")
        ids = {1: turn(r, 1, rp("c1"))}
        ids[2] = turn(r, 2, rp("a2", "length", 7))                  # one continuation
        ids["2.1"] = piece(r, "hard turn 2", 1, rp(" b2", "stop", 3))
        ids[3] = turn(r, 3, rp("a3", "length"))                     # two continuations of one reply
        piece(r, "hard turn 3", 1, rp(" b3", "length"))
        piece(r, "hard turn 3", 2, rp(" c3", "stop"))
        ids[4] = turn(r, 4, rp("a4", "length"))                     # the second piece dropped (a loop: only the event says so)
        piece(r, "hard turn 4", 1, rp(" b4", "length"))
        piece(r, "hard turn 4", 2, rp(" LOOP", "length"), drop="loop")
        ids[5] = turn(r, 5, rp("c5"))
        r.module_start("scan")
        r.request([{"role": "system", "content": "OLD"}, {"role": "user", "content": "scan"}], None, 10)
        sc = r.last_id
        r.f.close()
        p = fp.load(p3, ids[5])
        got = [(x["resp"]["choices"][0]["message"]["content"], x["resp"]["choices"][0]["finish_reason"], x["resp"]["usage"]["completion_tokens"])
               for x in p.reqs[:4]]
        chk("forkplay.continue.joined", (p.k, len(p.reqs), p.reqs[4]["resp"]) == (5, 5, None) and got == [("c1", "stop", 5), ("a2 b2", "stop", 10), ("a3 b3 c3", "stop", 15), ("a4 b4", "length", 10)],
            f"continued replies replayed joined (pieces in order, the dropped one left out, tokens summed, the last kept finish): {(p.k, len(p.reqs))} {got}")
        pl = fp.Player(p)
        nx = [pl.next(n) for n in (2, 3, 4, 5, 6)]
        chk("forkplay.player.count", [x[0] is not None for x in nx] == [True] * 4 + [False] and not pl.diverged and pl.replayed == 4,
            f"the player counts test requests only: {[x[0] is not None for x in nx]} {pl.diverged}")
        p2c = fp.load(p3, ids[2])
        chk("forkplay.continue.live", (p2c.k, len(p2c.reqs), p2c.reqs[1]["resp"], p2c.reqs[0]["resp"]["choices"][0]["message"]["content"]) == (2, 5, None, "c1"),
            "a fork at the continued request itself: it goes live (its continuation then runs live)")
        try:
            fp.load(p3, ids["2.1"])
            chk("forkplay.piece.fail", False, "a fork at a continuation piece should fail")
        except fp.ForkError as e:
            chk("forkplay.piece.refused", "continuation piece" in str(e) and f"(request {ids[2]})" in str(e), f"a continuation piece refused: {e}")
        chk("forkplay.continue.module", fp.load(p3, sc).k == 1, "another module after a continuation: unaffected")
        # a continue event with no piece requests (a recording without the hold wrapper): the recorded reply is already joined
        r = recorder.Recorder(os.path.join(d, "live", "p3b.jsonl"))
        r.run_start(model="m", ctx=4096)
        r.module_start("hard")
        for t in range(1, 5):
            if t == 3:
                r.ev("continue", module="hard", n=1)
            r.request([{"role": "system", "content": "OLD"}] + [{"role": "user", "content": "u"}] * t, None, 10)
            r.response(r.last_id, {"choices": [{"message": {"content": f"c{t}"}, "finish_reason": "length"}]}, 0.1)
        r.f.close()
        p3b = fp.load(os.path.join(d, "live", "p3b.jsonl"), 4)
        chk("forkplay.continue.bare", p3b.k == 4 and p3b.reqs[2]["resp"]["choices"][0]["message"]["content"] == "c3", "a continue event without pieces: forkable, the reply as recorded")
        # continuation in attempt 1 (its piece dropped), fork in attempt 2 (its own continuation joined)
        r = recorder.Recorder(os.path.join(d, "live", "p3a.jsonl"))
        r.run_start(model="m", ctx=4096)
        r.module_start("hard", attempt=1)
        turn(r, 1, rp("x", "length"))
        piece(r, "hard turn 1", 1, rp(" X", "length"), drop="loop")
        r.module_start("hard", attempt=2)
        turn(r, 1, rp("y", "length"))
        piece(r, "hard turn 1", 2, rp(" z", "stop"))
        turn(r, 2, rp("w"))
        a2 = turn(r, 3, rp("v"))
        r.f.close()
        pa2 = fp.load(os.path.join(d, "live", "p3a.jsonl"), a2)
        chk("forkplay.attempt.own", (pa2.attempt, pa2.k, len(pa2.reqs)) == (2, 3, 3) and [x["resp"] and x["resp"]["choices"][0]["message"]["content"] for x in pa2.reqs] == ["y z", "w", None],
            f"continuation in attempt 1, fork in attempt 2: attempt 2's requests and joined replies only: {(pa2.attempt, pa2.k, len(pa2.reqs))}")
        # a module run twice (a retry): a fork from a request of attempt 2 replays attempt 2's replies only
        pa = os.path.join(d, "live", "p4.jsonl")
        r = recorder.Recorder(pa)
        r.run_start(model="m", ctx=4096)
        for a, n in ((1, 3), (2, 3)):
            r.module_start("hard", attempt=a)
            if a == 1:
                r.ev("final_reask", module="hard", n=1)     # attempt 1's re-ask does not block a fork in attempt 2
            for t in range(1, n + 1):
                r.request([{"role": "system", "content": "OLD"}] + [{"role": "user", "content": "u"}] * t, None, 10)
                r.response(r.last_id, {"choices": [{"message": {"content": f"a{a}c{t}"}, "finish_reason": "stop"}]}, 0.1)
        r.f.close()
        p4 = fp.load(pa, 5)
        pl4 = fp.Player(p4)
        got = [pl4.next(n) for n in (2, 3, 4)]
        chk("forkplay.retry.attempt", (p4.attempt, p4.k, len(p4.reqs)) == (2, 2, 3) and got[0][0]["choices"][0]["message"]["content"] == "a2c1" and got[0][1] is None
            and got[1][0] is None and got[2][0] is None and pl4.replayed == 1,
            f"fork in attempt 2: k, reqs and replies of attempt 2 only: {(p4.attempt, p4.k, len(p4.reqs))} {[g[0] and g[0]['choices'][0]['message']['content'] for g in got]}")
        # paths and prepare
        sysf = os.path.join(d, "forks", "s.txt")
        with open(sysf, "w", encoding="utf-8") as f:
            f.write("NEW")
        with open(os.path.join(d, "outside.txt"), "w", encoding="utf-8") as f:
            f.write("NEW")
        with open(os.path.join(d, "forks", "big.txt"), "w", encoding="utf-8") as f:
            f.write("z" * (fp.SYSTEM_MAX + 1))
        base = dict(fork_from="p1", fork_rid=3, fork_system_file=sysf, tests=None, models="m", ctx=None, repeat=1, no_record=False,
                    send_reasoning=False, force_json=False, rerun=None)
        fk = fp.prepare(types.SimpleNamespace(**base), d)
        chk("forkplay.prepare.text", fk.system == "NEW" and fk.meta["system_sha256"] == fp.sha256("NEW") and fk.meta["parent_system_sha256"] == fp.sha256("OLD"), "prepare: system text and hashes")
        a = types.SimpleNamespace(**base)
        fp.prepare(a, d)
        chk("forkplay.prepare.sets", (a.tests, a.ctx, a.rerun, a.send_reasoning) == ("hard", "4096", "always", True), f"prepare sets tests, ctx, rerun and the parent's send_reasoning: {vars(a)}")
        for over, want in (({"fork_system_file": os.path.join(d, "outside.txt")}, "directly inside"), ({"fork_system_file": os.path.join(d, "forks", "big.txt")}, "at most"),
                           ({"fork_from": "../live/p1"}, "no path separator"), ({"fork_from": "a/b"}, "no path separator"), ({"models": "other"}, "parent's model"),
                           ({"ctx": "8192"}, "differs"), ({"tests": "agent"}, "only the recording's module"), ({"fork_rid": 42}, "not a chat request"),
                           ({"repeat": 2}, "--repeat"), ({"force_json": True}, "ran without it"), ({"fork_rid": None}, "required together")):
            try:
                fp.prepare(types.SimpleNamespace(**dict(base, **over)), d)
                chk("forkplay.prepare.fail", False, f"prepare {over} should fail")
            except fp.ForkError as e:
                chk("forkplay.prepare.error", want in str(e), f"prepare {over}: {e}")
        chk("forkplay.profile", fk.check_profile({"temperature": 0.0}, "", False) == "" and "differ" in fk.check_profile({"temperature": 0.7}, "", False), "profile check")
        old5 = {"temperature": 0.0, "top_p": None, "top_k": None, "min_p": None, "repeat_penalty": None}    # a parent recorded before presence/frequency existed
        new7 = dict(old5, presence_penalty=None, frequency_penalty=None)
        fk.plan.run_start = dict(fk.plan.run_start, sampling=old5)
        chk("forkplay.profile.presence", fk.check_profile(new7, "", False) == "" and "differ" in fk.check_profile(dict(new7, presence_penalty=1.5), "", False),
            "profile check: a parent without presence/frequency matches a fork that leaves them unset, not one that sets them")
        fk.plan.run_start = dict(fk.plan.run_start, sampling=dict(new7, frequency_penalty=0.0))
        chk("forkplay.profile.frequency", fk.check_profile(dict(new7, frequency_penalty=0.0), "", False) == "" and "differ" in fk.check_profile(new7, "", False),
            "profile check: a parent's frequency_penalty must match")
    except Exception as e:
        fails.append(f"raised: {e!r}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_forkplay", [selftest]))
