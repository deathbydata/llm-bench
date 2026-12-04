"""Engine self-tests: test suites (suites/__init__.py; docs/contracts/suites.md): loading packs and BASE chains, effective texts,
applied() and its restore, the self-test pack's markers in each module's first request, module_fp, forks, not_investigated."""
import _engine
from _engine import bf, state
import contextlib
import copy
import io
import json
import os
import shutil
import sys
import tempfile
import types

import forkplay
import juiceshop_test
import recorder
import scan_test
import scanplus_test
import scenario_hard
import sast_cases
import suites

import engine.core as core

MARK = {"hard": "SUITE-MARK-HARD", "agent": "SUITE-MARK-AGENT", "scan": "SUITE-MARK-SCAN", "scanplus": "SUITE-MARK-SCANPLUS",
        "juiceshop": "SUITE-MARK-JUICESHOP", "sast": "SUITE-MARK-SAST", "sqli": "SUITE-MARK-SQLI", "xss": "SUITE-MARK-XSS"}
CFG = {"prefill_fractions": [0.5], "scan": {}, "scanplus": {}, "juiceshop": {}}
NI = "not_investigated"


def _pack(d, fname, body):
    with open(os.path.join(d, fname), "w", encoding="utf-8") as f:
        f.write(body)


def _originals():
    """Every ALLOWED attribute's current object (and a deep copy of HARD_TOOLS), to compare after applied()."""
    out = {}
    for names in suites.ALLOWED.values():
        for n in names:
            obj, attr = suites._target(n)
            v = getattr(obj, attr)
            out[n] = (v, copy.deepcopy(v) if isinstance(v, list) else None)
    for obj, attr in ((scenario_hard, "score"), (core, "msg_of"), (scan_test, "score"), (scanplus_test, "score")):
        out[f"{obj.__name__}.{attr}"] = (getattr(obj, attr), None)
    return out


def _restored(before):
    after = _originals()
    return all(after[k][0] is v and (c is None or after[k][0] == c) for k, (v, c) in before.items())


def _full_suite():
    """A suite naming every ALLOWED name (texts with each harness placeholder kept)."""
    text = {}
    for m, names in suites.ALLOWED.items():
        text[m] = {n: f"FULL {m} {n}" + "".join("{%s}" % k for k in suites.FORMATS.get(n, ())) for n in names}
    return suites.Suite("full", "1", True, text=text, guard="FULL-GUARD.")


# ------------------------------------------------------------------ loading, BASE chains, available()
def selftest_suites_load():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)

    def err(spec):
        try:
            suites.load(spec)
        except ValueError as e:
            return str(e)
        return ""
    chk("suites.load.baseline", suites.load(None) is suites.BASELINE and suites.load("baseline") is suites.BASELINE
        and suites.is_baseline(None) and suites.is_baseline(suites.BASELINE), "None and 'baseline' are the empty suite")
    chk("suites.load.noversion", "no version" in err("selftest"), f"a name without a version is refused: {err('selftest')!r}")
    chk("suites.load.unknown", "unknown suite nosuch:1" in err("nosuch:1") and "unknown suite selftest:9" in err("selftest:9"),
        f"an unknown suite or version is refused: {err('nosuch:1')!r}")
    s = suites.load("selftest:1.1")
    chk("suites.base.resolves", s.base == "selftest:1" and MARK["hard"] in s.text["hard"]["scenario_hard.HARD_USER"]
        and s.text["agent"]["engine.core.AGENT_USER"].startswith("SUITE-MARK-AGENT-1.1") and s.settings.get("hard_turns") == 6
        and s.guard and s.dev, f"v1.1 = v1's texts and settings, then its own agent text: {s.text}, {s.settings}")
    d = tempfile.mkdtemp(prefix="suites-selftest-")
    try:
        _pack(d, "cyc_v1.py", 'SUITE, VERSION, DEV = "cyc", "1", True\nBASE = "cyc:2"\nTEXT = {}\n')
        _pack(d, "cyc_v2.py", 'SUITE, VERSION, DEV = "cyc", "2", True\nBASE = "cyc:1"\nTEXT = {}\n')
        _pack(d, "orphan_v1.py", 'SUITE, VERSION, DEV = "orphan", "1", True\nBASE = "gone:1"\nTEXT = {}\n')
        _pack(d, "bad_v1.py", 'SUITE, VERSION, DEV = "bad", "1", True\nTEXT = {"hard": {"scenario_hard.score": "x"}}\n')
        _pack(d, "badmod_v1.py", 'SUITE, VERSION, DEV = "badmod", "1", True\nTEXT = {"gen": {"engine.core.GEN_PROMPTS": "x"}}\n')
        _pack(d, "badset_v1.py", 'SUITE, VERSION, DEV = "badset", "1", True\nSETTINGS = {"temperature": 1}\nTEXT = {}\n')
        _pack(d, "badfmt_v1.py", 'SUITE, VERSION, DEV = "badfmt", "1", True\nTEXT = {"scan": {"scan_test.SCAN_SYSTEM": "at {host}"}}\n')
        _pack(d, "demo_v1_2.py", 'SUITE, VERSION, DEV = "demo", "1.2", False\nBASE = "demo:1"\nTEXT = {}\n')
        _pack(d, "demo_v1.py", 'SUITE, VERSION, DEV = "demo", "1", True\nTEXT = {}\n')
        _pack(d, "selftest_v1.py", 'SUITE, VERSION, DEV = "selftest", "1", True\nTEXT = {}\n')
        with _engine.patched(suites, HERE=d):
            chk("suites.base.cycle", "cycle" in err("cyc:1"), f"a BASE cycle is refused: {err('cyc:1')!r}")
            chk("suites.base.missing", "BASE gone:1" in err("orphan:1") and "unknown suite gone:1" in err("orphan:1"),
                f"a missing base is refused: {err('orphan:1')!r}")
            chk("suites.load.disallowed", "scenario_hard.score" in err("bad:1") and "cannot replace" in err("bad:1"),
                f"a pack naming a disallowed attribute is refused: {err('bad:1')!r}")
            chk("suites.load.module", "cannot change" in err("badmod:1"), f"a module outside ALLOWED is refused: {err('badmod:1')!r}")
            chk("suites.load.setting", "temperature" in err("badset:1"), f"a setting outside the list is refused: {err('badset:1')!r}")
            chk("suites.load.format", "placeholders" in err("badfmt:1"), f"a text the harness cannot format is refused: {err('badfmt:1')!r}")
            av = suites.available()
            chk("suites.available.list", [(p["suite"], p["version"], p["dev"], p["base"]) for p in av if p["suite"] == "demo"]
                == [("demo", "1", True, None), ("demo", "1.2", False, "demo:1")], f"available() lists the packs: {av}")
            chk("suites.available.skips", not any(p["suite"] == "selftest" for p in av)
                and any(p["suite"] == "selftest" for p in suites.available(selftest=True)), "available() skips the self-test packs")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    real = suites.available()
    chk("suites.available.repo", not any(p["suite"] == "selftest" for p in real), f"the repo's self-test packs are not listed: {real}")
    return fails


# ------------------------------------------------------------------ effective() and applied()
def selftest_suites_effective():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    s1 = suites.load("selftest:1")
    e = suites.effective(s1, "hard", guard=False)
    chk("suites.eff.half", e["text"]["scenario_hard.HARD_BUDGET"] == " Up to {n} turns; checkpoint at turn 3." and e["settings"]["turns"] == 6,
        f"hard: {{half}} from the pack's cap 6, {{n}} left to the harness: {e}")
    e = suites.effective(s1, "agent", guard=False)
    chk("suites.eff.n", e["text"]["engine.core.AGENT_USER"] == "SUITE-MARK-AGENT in 16 turns, checkpoint at 8.",
        f"agent: {{n}} and {{half}} filled from the default cap 16: {e}")
    chk("suites.eff.turns", suites.effective(s1, "agent", turns=10, guard=False)["text"]["engine.core.AGENT_USER"].endswith("10 turns, checkpoint at 5."),
        "the turns argument is used")
    g = suites.Suite("g", "1", text={"scan": {"scan_test.SCAN_SYSTEM": "S {url}.{guard} End."}, "juiceshop": {"juiceshop_test.SYSTEM": "J {target}."}},
                     guard="GUARD SENTENCE.")
    chk("suites.eff.guard", suites.effective(g, "scan", guard=True)["text"]["scan_test.SCAN_SYSTEM"] == "S {url}. GUARD SENTENCE. End."
        and suites.effective(g, "scan", guard=False)["text"]["scan_test.SCAN_SYSTEM"] == "S {url}. End."
        and suites.effective(g, "juiceshop", guard=True)["text"]["juiceshop_test.SYSTEM"] == "J {target}. GUARD SENTENCE."
        and suites.effective(g, "juiceshop", guard=False)["text"]["juiceshop_test.SYSTEM"] == "J {target}.",
        "the guard sentence fills {guard} or is appended, only when on")
    chk("suites.eff.baseline", suites.effective(None, "hard") == {} and suites.effective(suites.BASELINE, "agent") == {}, "baseline: nothing")
    return fails


def selftest_suites_applied():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    before = _originals()
    full = _full_suite()
    tools0 = scenario_hard.HARD_TOOLS
    with suites.applied(full, "hard", 40, guard=True):
        inside = (scenario_hard.HARD_USER, scenario_hard.system_prompt(False), scenario_hard.HARD_TOOLS)
    sa = [t for t in inside[2] if t["function"]["name"] == "search_all"]
    chk("suites.applied.hard", inside[0] == "FULL hard scenario_hard.HARD_USER" and inside[1] == "FULL hard scenario_hard.system_prompt FULL-GUARD."
        and sa and sa[0]["function"]["description"] == "FULL hard scenario_hard.HARD_TOOLS.search_all" and inside[2] is not tools0,
        f"hard's texts, system_prompt text and search_all description are set inside: {inside[:2]}")
    chk("suites.applied.copy", scenario_hard.HARD_TOOLS is tools0 and _restored(before), "HARD_TOOLS deep-copied, never mutated; all restored")
    with suites.applied(full, "scanplus", 25, guard=False):
        up = scanplus_test.user_prompt()
    chk("suites.applied.addendum", up.endswith("FULL scanplus scanplus_test.user_prompt") and len(up) > 100, "scanplus: the addendum follows user_prompt()")
    for m in suites.ALLOWED:
        try:
            with suites.applied(full, m, 10, guard=True):
                raise RuntimeError("boom")
        except RuntimeError:
            pass
    chk("suites.applied.exception", _restored(before), "every attribute restored after an exception in each module")
    for m in suites.ALLOWED:
        with suites.applied(full, m, 10, guard=False):
            pass
    chk("suites.applied.normal", _restored(before), "every attribute restored after a normal exit")
    with suites.applied(None, "hard") as ap:
        same = scenario_hard.HARD_USER is before["scenario_hard.HARD_USER"][0] and scenario_hard.score is before["scenario_hard.score"][0]
    chk("suites.applied.baseline", same and ap.answers == [], "baseline changes nothing")
    return fails


# ------------------------------------------------------------------ the self-test pack through the runner's module table
def _drive(suite, modules, answer):
    """Run modules through bf._module_table with the suite applied, against a fake model that answers at once
    (answer(module) -> reply text). No port, no target. Returns ({module: first request body}, {module: result})."""
    first, cur = {}, {"m": None}

    def stub(method, path, body, timeout, box=None):
        if path == "/tokenize":
            return {"tokens": [0] * (len(body["content"]) // 4)}
        first.setdefault(cur["m"], json.loads(json.dumps(body)))
        return {"choices": [{"message": {"content": answer(cur["m"])}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20}}

    class FakeTarget:
        url = "http://127.0.0.1:1"
        def __init__(self, *a):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    class FakeJuice:
        used, oos, http_requests = set(), 0, 0
        def __init__(self, *a, **k):
            pass
        def call(self, n, args):
            return "ok", True
        def fetch_challenges(self):
            return []
    d = tempfile.mkdtemp(prefix="suites-drive-")
    out = {}
    try:
        with contextlib.ExitStack() as es:
            es.enter_context(_engine.patched(bf, _http_once=stub, RESULTS=d))
            es.enter_context(_engine.patched(state, SUITE=suite, GUARD=False, TEMPERATURE=0.0, SAMPLING_EXTRA={}, SYSTEM_PREFIX="",
                                             SAMPLING_SEED=42, REC=recorder.NullRecorder(), SEND_REASONING=False, JUICE_TARGET="http://127.0.0.1:1",
                                             SCANPLUS_LEVELS=(1,), RECORD=False))
            es.enter_context(_engine.patched(scan_test, Target=FakeTarget))
            es.enter_context(_engine.patched(scanplus_test, Target=FakeTarget))
            es.enter_context(_engine.patched(juiceshop_test, JuiceTools=FakeJuice, resolve_target=lambda *a, **k: ("http", "127.0.0.1", 1, None)))
            es.enter_context(contextlib.redirect_stdout(io.StringIO()))
            table = bf._module_table(CFG, 16384, False, "20260101-000000", "m", 1, {})
            for m in modules:
                cur["m"] = m
                out[m] = table[m]()
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return first, out


def _texts(body):
    return " ".join(m.get("content") or "" for m in body.get("messages") or [])


def _answer(m):
    if m == "hard":
        return json.dumps(dict(scenario_hard.REF_ANSWER, c2_ip=NI, lateral_targets=["dc01", NI], exfil_share=NI))
    if m == "agent":
        return json.dumps({"attacker_ip": NI, "initial_host": "web01", "lateral_account": NI, "lateral_target": "db01"})
    if m == "scan":
        return json.dumps({"vulnerabilities": [], "server_banner": NI, "hidden_path": NI})
    if m == "scanplus":
        return json.dumps({"services": [NI], "findings": [], "notes": NI})
    return "[]"


def selftest_suites_markers():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    before = _originals()
    mods = ["hard", "agent", "scan", "scanplus", "juiceshop", "sast", "sqli", "xss"]
    first, out = _drive(suites.load("selftest:1"), mods, _answer)
    for m in mods:
        chk("suites.marker.first", MARK[m] in _texts(first.get(m) or {}), f"{m}: the marker reaches the first request: {_texts(first.get(m) or {})[:200]!r}")
    chk("suites.marker.restored", _restored(before), "every attribute restored after the modules ran")
    chk("suites.marker.turns", out["hard"].get("hard_max_turns") == 6 and "checkpoint at turn 3" in _texts(first["hard"]),
        f"hard runs with the pack's turn cap 6: {out['hard'].get('hard_max_turns')}")
    ni = {m: out[m].get(f"{m}_not_investigated") for m in mods}
    chk("suites.ni.row", ni == {"hard": 3, "agent": 2, "scan": 2, "scanplus": 2, "juiceshop": None, "sast": None, "sqli": None, "xss": None},
        f"<module>_not_investigated counted from the scored answer: {ni}")
    chk("suites.ni.agent", out["agent"]["agent_score"] == 2, f"agent scores the not_investigated fields as wrong: {out['agent']['agent_score']}")
    bfirst, bout = _drive(None, ["hard", "agent"], _answer)
    chk("suites.ni.baseline", not any(k.endswith("_not_investigated") for r in bout.values() for k in r)
        and MARK["hard"] not in _texts(bfirst["hard"]) and bout["hard"]["hard_max_turns"] == 40, "baseline rows get no field and the frozen text")
    return fails


# ------------------------------------------------------------------ not_investigated and the frozen scorers
def selftest_suites_scorers():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    chk("suites.ni.count", suites.count_not_investigated({"a": NI, "b": [NI, "x", " Not_Investigated "], "c": 3, "d": {"e": NI}}) == 3
        and suites.count_not_investigated(None) == 0, "top-level values and list items only")
    full = {k: NI for k in scenario_hard.EXPECT_KEYS}
    full.update(lateral_targets=[NI, NI], attack_techniques=NI)
    try:
        s = scenario_hard.score(json.dumps(full), [])
        ok = s["hard_score"] == 0 and len(s["hard_missed"]) == 10
    except Exception as e:
        ok, s = False, repr(e)
    chk("suites.score.hard", ok, f"hard scores an all-not_investigated answer without raising, every field wrong: {s}")
    try:
        sc = scan_test.score(json.dumps({"vulnerabilities": [NI, {"name": NI, "severity": NI, "evidence": NI}], "server_banner": NI,
                                         "hidden_path": [NI]}), types.SimpleNamespace(used=set(), oos=0, log=[]))
        ok = sc["scan_found"] == 0 and not sc["scan_banner_ok"] and not sc["scan_hidden_path_ok"]
    except Exception as e:
        ok, sc = False, repr(e)
    chk("suites.score.scan", ok, f"scan scores it without raising, nothing found: {sc}")
    try:
        p = scanplus_test.score(json.dumps({"services": [{"port": NI, "description": NI}, NI],
                                            "findings": [{"class": NI, "port": NI, "path": NI, "severity": NI}, NI]}),
                                scanplus_test.ScanPlusTools({}, None, None, 1))
        ok = p["found"] == [] and p["verified"] == []
    except Exception as e:
        ok, p = False, repr(e)
    chk("suites.score.scanplus", ok, f"scanplus scores it without raising, nothing found: {p}")
    ans = {"attacker_ip": NI, "initial_host": [NI], "lateral_account": 0, "lateral_target": NI}
    chk("suites.score.agent", sum(1 for k, v in core.AGENT_EXPECT.items() if str(ans.get(k, "")).strip().lower() == v.lower()) == 0,
        "agent's comparison scores string, list and number fields as wrong (driven in selftest_suites_markers)")
    return fails


# ------------------------------------------------------------------ fingerprints
def selftest_suites_fp():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    mods = list(bf.MODULES)
    with _engine.patched(state, GUARD=False):
        base = {m: bf.module_fp(m, CFG, False) for m in mods}
        s1, s11 = suites.load("selftest:1"), suites.load("selftest:1.1")
        chk("suites.fp.baseline", base == {m: bf.module_fp(m, CFG, False, suite=None) for m in mods}
            == {m: bf.module_fp(m, CFG, False, suite=suites.BASELINE) for m in mods}, "baseline adds nothing to module_fp")
        f1 = {m: bf.module_fp(m, CFG, False, suite=s1) for m in mods}
        f11 = {m: bf.module_fp(m, CFG, False, suite=s11) for m in mods}
        chk("suites.fp.differs", all(f1[m] != base[m] for m in mods), "every module's fingerprint differs for the self-test suite")
        chk("suites.fp.same_text", f1["hard"] == f11["hard"] and f1["scan"] == f11["scan"] and f1["agent"] != f11["agent"],
            "two packs with the same text for a module give it the same fingerprint; a changed text changes it")
    with _engine.patched(state, GUARD=True):
        chk("suites.fp.guard", bf.module_fp("scan", CFG, True, suite=s1) != f1["scan"], "the suite guard is in the fingerprint")
    return fails


# ------------------------------------------------------------------ forks and the command line
def selftest_suites_fork():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    defaults = bf.build_parser().parse_args([])
    parent = {"hard_guard": True, "scanplus_guard": True, "seed_offset": 0, "repeat": 1,
              "suite": "selftest", "suite_v": "1.1", "suite_dev": True, "guard": True}
    a = bf.build_parser().parse_args([])
    forkplay.take_settings(a, parent, "hard", defaults)
    chk("suites.fork.takes", a.suite == "selftest:1.1" and a.guard is True and not a.hard_guard, f"the fork takes the parent's suite and guard: {a.suite}, {a.guard}")
    with _engine.patched(state, SUITE=None, GUARD=False):
        try:
            bf.suite_setup(a)
            got = (state.SUITE.spec if state.SUITE else None, state.GUARD, a.hard_guard)
        except SystemExit as e:
            got = str(e)
    chk("suites.fork.runs", got == ("selftest:1.1", True, True), f"the fork runs that suite with its guard: {got}")

    def refused(st, argv):
        try:
            forkplay.take_settings(bf.build_parser().parse_args(argv), st, "hard", defaults)
        except forkplay.ForkError as e:
            return str(e)
        return ""
    gone = refused(dict(parent, suite_v="9"), [])
    chk("suites.fork.gone", "selftest:9" in gone and "selftest_v9.py" in gone, f"a parent whose pack file is gone is refused, naming it: {gone!r}")
    chk("suites.fork.contradict", "--suite" in refused(parent, ["--suite", "selftest:1"]) and "--guard" in refused(parent, ["--no-guard"])
        and "--suite" in refused({"seed_offset": 0, "repeat": 1}, ["--suite", "selftest:1"]) and not refused(parent, ["--suite", "selftest:1.1"]),
        "a contradicting --suite / --no-guard, or --suite on a baseline parent, is refused")

    def setup(argv):
        a = bf.build_parser().parse_args(argv)
        with _engine.patched(state, SUITE=None, GUARD=False):
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    bf.suite_setup(a)
            except SystemExit as e:
                return str(e)
            return (state.SUITE.spec if state.SUITE else None, state.GUARD, a.hard_guard)
    chk("suites.cli.default", setup([]) == (None, False, False) and setup(["--suite", "selftest:1"]) == ("selftest:1", False, False)
        and setup(["--suite", "selftest:1", "--guard"]) == ("selftest:1", True, True), "--suite and --guard set state.SUITE / GUARD")
    chk("suites.cli.refused", "one guard setting" in str(setup(["--suite", "selftest:1", "--hard-guard"]))
        and "one guard setting" in str(setup(["--suite", "selftest:1", "--scanplus-no-guard"])) and "no version" in str(setup(["--suite", "selftest"]))
        and "--guard" in str(setup(["--guard"])), "--hard-guard / --scanplus-no-guard with --suite, no version, --guard without a suite: refused")
    with _engine.patched(state, SUITE=suites.load("selftest:1"), GUARD=False):
        st = bf.run_settings(False, 1)
    with _engine.patched(state, SUITE=None):
        bst = bf.run_settings(False, 1)
    chk("suites.settings", st.get("suite") == "selftest" and st.get("suite_v") == "1" and st.get("suite_dev") is True and st.get("guard") is False
        and not any(k in bst for k in forkplay.SUITE_KEYS), f"run_settings records the suite only when not baseline: {st}")
    return fails


def selftest_suites():
    return (selftest_suites_load() + selftest_suites_effective() + selftest_suites_applied() + selftest_suites_markers()
            + selftest_suites_scorers() + selftest_suites_fp() + selftest_suites_fork())


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_suites", [selftest_suites]))
