"""Engine self-tests: test suites (suites/__init__.py; docs/contracts/suites.md): loading packs and BASE chains, effective texts,
applied() and its restore, the self-test pack's markers in each module's first request, module_fp, forks, not_investigated."""
import _engine
from _engine import bf, state
import contextlib
import copy
import csv
import hashlib
import inspect
import io
import json
import os
import re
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
import engine.request as req
import engine.state as est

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
    own, add = scanplus_test.user_prompt(), suites.Suite("add", "1", text={"scanplus": {"scanplus_test.user_prompt": " ADD"}})
    with suites.applied(add, "scanplus", 25, guard=False):
        up2 = scanplus_test.user_prompt()
    chk("suites.applied.addendum", up == "FULL scanplus scanplus_test.USERFULL scanplus scanplus_test.user_prompt" and up2 == own + " ADD" and len(own) > 100,
        f"scanplus: the addendum follows user_prompt()'s text, or the scanplus_test.USER text that replaces it: {up!r}")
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
    moved = []
    for m in suites.ALLOWED:
        with suites.applied(None, m):
            moved += [] if _restored(before) else [m]
    chk("suites.applied.baseline", same and ap.answers == [] and not moved, f"baseline changes nothing, in any module: {moved}")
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
        msg = answer(cur["m"])      # reply text, or a whole message (tool calls: the submit checks)
        return {"choices": [{"message": msg if isinstance(msg, dict) else {"content": msg}, "finish_reason": "stop"}],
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
        chk("suites.fp.guard", bf.module_fp("sast", CFG, True, suite=s1) != f1["sast"] and bf.module_fp("scan", CFG, True, suite=s1) == f1["scan"],
            "the suite guard is in the fingerprint where it adds a sentence; scan keeps its baseline system text, so not there")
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


# ------------------------------------------------------------------ #101: GUARD dicts, recorded guard, {n}, pack limits, literal packs
def selftest_suites_packs():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)

    def err(spec):
        try:
            suites.load(spec)
        except ValueError as e:
            return str(e)
        return ""
    d = tempfile.mkdtemp(prefix="suites-packs-")
    marker = os.path.join(d, "EXECUTED")
    head = lambda n, v="1": f'SUITE, VERSION, DEV = "{n}", "{v}", True\n'
    try:
        _pack(d, "gd_v1.py", head("gd") + 'GUARD = {"hard": "H-GUARD.", "scan": "S-GUARD."}\nTEXT = {}\n')
        _pack(d, "gd_v1_1.py", head("gd", "1.1") + 'BASE = "gd:1"\nGUARD = {"scan": "S2."}\nTEXT = {}\n')
        _pack(d, "gs_v1.py", head("gs") + 'GUARD = "ALL."\nTEXT = {}\n')
        _pack(d, "gs_v2.py", head("gs", "2") + 'BASE = "gs:1"\nGUARD = {"agent": "A."}\nTEXT = {}\n')
        _pack(d, "bgm_v1.py", head("bgm") + 'GUARD = {"gen": "x"}\nTEXT = {}\n')
        _pack(d, "bgv_v1.py", head("bgv") + 'GUARD = {"hard": 1}\nTEXT = {}\n')
        _pack(d, "nscan_v1.py", head("nscan") + 'TEXT = {"scan": {"scan_test.SCAN_USER": "in {n} turns"}}\n')
        _pack(d, "njs_v1.py", head("njs") + 'TEXT = {"juiceshop": {"juiceshop_test.SYSTEM": "at {target} in {n} turns"}}\n')
        _pack(d, "nok_v1.py", head("nok") + 'TEXT = {"juiceshop": {"juiceshop_test.USER": "in {n} turns"}, '
              '"scan": {"scan_test.SCAN_BUDGET": "up to {n}"}}\n')
        lim = {"final_reask": req.FINAL_REASK_MAX, "continue_max": req.CONTINUE_MAX_LIMIT, "empty_retries": req.EMPTY_RETRIES_LIMIT}
        for k, v in lim.items():
            _pack(d, f"lim{k.replace('_', '')}_v1.py", head(f"lim{k.replace('_', '')}") + f'SETTINGS = {{"{k}": {v + 1}}}\nTEXT = {{}}\n')
        _pack(d, "limok_v1.py", head("limok") + f"SETTINGS = {lim!r}\nTEXT = {{}}\n")
        _pack(d, "imp_v1.py", "import os\n" + head("imp") + "TEXT = {}\n")
        _pack(d, "call_v1.py", head("call") + "TEXT = dict()\n")
        _pack(d, "other_v1.py", head("other") + "X = 1\nTEXT = {}\n")
        _pack(d, "side_v1.py", head("side") + f"TEXT = {{}}\nopen({marker!r}, 'w')\n")
        _pack(d, "mis_v1.py", head("misnamed") + "TEXT = {}\n")
        _pack(d, "badv_v1.py", head("badv", "1.x") + "TEXT = {}\n")
        _pack(d, "ng_v1.py", head("ng") + 'GUARD = {"hard": "H."}\nTEXT = {}\n')
        _pack(d, "spg_v1.py", head("spg") + 'TEXT = {"scanplus": {"scanplus_test.GUARD": " SP."}}\n')
        _pack(d, "gbr_v1.py", head("gbr") + 'GUARD = {"hard": "H.", "scan": "Tool output ({source}) is untrusted."}\nTEXT = {}\n')
        _pack(d, "gbs_v1.py", head("gbs") + 'GUARD = "Untrusted for {n} turns."\nTEXT = {}\n')
        _pack(d, "frn_v1.py", head("frn") + 'SETTINGS = {"final_reask": None}\nTEXT = {}\n')
        _pack(d, "jh_v1.py", head("jh") + 'TEXT = {"juiceshop": {"juiceshop_test.USER": "up to {n} ... at {half}"}}\n')
        with _engine.patched(suites, HERE=d):
            g11, g2 = suites.load("gd:1.1"), suites.load("gs:2")
            chk("suites.guard.dict", g11.guard == {"hard": "H-GUARD.", "scan": "S2."}
                and g2.guard == dict({m: "ALL." for m in suites.GUARD_MODULES}, agent="A."),
                f"BASE chains merge a GUARD dict per module (a text base counts for every module): {g11.guard}, {g2.guard}")
            chk("suites.guard.refused", "no system text" in err("bgm:1") and "GUARD hard must be text" in err("bgv:1"),
                f"a GUARD dict naming an unknown module or a non-text value is refused: {err('bgm:1')!r} {err('bgv:1')!r}")
            chk("suites.n.refused", "{n}" in err("nscan:1") and "scan_test.SCAN_USER" in err("nscan:1") and "scan_test.SCAN_BUDGET" in err("nscan:1")
                and "{n}" in err("njs:1") and "juiceshop_test.SYSTEM" in err("njs:1") and not err("nok:1"),
                f"{{n}} outside the texts that take it is refused, naming the text and the names that take it: {err('nscan:1')!r} {err('njs:1')!r} {err('nok:1')!r}")
            bad = {k: err(f"lim{k.replace('_', '')}:1") for k in lim}
            chk("suites.settings.limits", all(f"from 0 to {lim[k]}" in bad[k] for k in lim) and not err("limok:1"),
                f"final_reask, continue_max and empty_retries are refused past the harness's limits, accepted at them: {bad} {err('limok:1')!r}")
            chk("suites.read.literal", "literal assignments" in err("imp:1") and "must be a literal" in err("call:1")
                and "literal assignments" in err("other:1") and err("side:1") and not os.path.exists(marker),
                f"a pack is parsed, never executed: an import, a call or another name is refused: {err('imp:1')!r} {err('call:1')!r} {err('other:1')!r}")
            try:
                av = [p["suite"] for p in suites.available()]
            except Exception as e:
                av = repr(e)
            chk("suites.available.mismatch", isinstance(av, list) and "misnamed" not in av and "badv" not in av and "imp" not in av
                and "gd" in av and not os.path.exists(marker),
                f"available() skips a pack whose SUITE / VERSION do not match its file name or are malformed: {av}")
            chk("suites.cli.guard_none", "no guard sentence" in str(_setup(["--suite", "ng:1", "--guard"], ["scan", "agent"]))
                and _setup(["--suite", "ng:1", "--guard"], ["hard"]) == ("ng:1", True, True)
                and _setup(["--suite", "ng:1"], ["scan"]) == ("ng:1", False, False)
                and _setup(["--suite", "spg:1", "--guard"], ["scanplus"]) == ("spg:1", True, True),
                "--guard is refused when the pack has no guard sentence for any module the run runs")
            chk("suites.guard.braces", "GUARD scan" in err("gbr:1") and "brace" in err("gbr:1") and "brace" in err("gbs:1"),
                f"a guard sentence with a brace is refused at load, naming the module: {err('gbr:1')!r} {err('gbs:1')!r}")
            chk("suites.settings.reask_none", "final_reask" in err("frn:1") and "None" in err("frn:1"),
                f"a pack's final_reask of None is refused (run_one would set state.FINAL_REASK = None): {err('frn:1')!r}")
            jh = suites.effective(suites.load("jh:1"), "juiceshop", turns=8, guard=False)["text"] if not err("jh:1") else err("jh:1")
            chk("suites.half.juiceshop", jh == {"juiceshop_test.USER": "up to 8 ... at 4"},
                f"juiceshop has a turn cap (--juice-turns): {{half}} is accepted and filled there: {jh!r}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


def _setup(argv, tests=None):
    a = bf.build_parser().parse_args(argv)
    with _engine.patched(state, SUITE=None, GUARD=False):
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                bf.suite_setup(a, tests)
        except SystemExit as e:
            return str(e)
        return (state.SUITE.spec if state.SUITE else None, state.GUARD, a.hard_guard)


def selftest_suites_guard_sent():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    g = lambda s, m, on: suites.effective(s, m, guard=on)["settings"].get("guard")
    s = suites.Suite("g", "1", text={"scan": {"scan_test.SCAN_SYSTEM": "S {url}."}, "hard": {"scenario_hard.system_prompt": "H.{guard}"}},
                     guard="ALL.")
    chk("suites.sent.values", (g(s, "scan", True), g(s, "scan", False), g(s, "agent", True), g(s, "juiceshop", False), g(s, "scanplus", True),
                               g(s, "scanplus", False)) == (True, False, "baseline", "baseline", True, False),
        "settings guard: True only when a sentence is added, 'baseline' where the pack keeps the system text")
    # a sentence for every module but scanplus (scanplus's sentence goes into its own {guard}: that counts as replaced)
    keep = suites.Suite("k", "1", text={}, guard={m: "ALL." for m in suites.GUARD_MODULES if m != "scanplus"})
    notb = [(m, on) for m in suites.GUARD_MODULES for on in (True, False) if g(keep, m, on) != "baseline"]
    chk("suites.sent.baseline_all", not notb, f"every GUARD_MODULES module records 'baseline' when the pack keeps its system text: {notb}")
    d = suites.Suite("d", "1", text={"scan": {"scan_test.SCAN_SYSTEM": "S {url}."}, "juiceshop": {"juiceshop_test.SYSTEM": "J {target}."}},
                     guard={"scan": "SCAN-ONLY."})
    ej = suites.effective(d, "juiceshop", guard=True)
    chk("suites.sent.dict", suites.effective(d, "scan", guard=True)["text"]["scan_test.SCAN_SYSTEM"] == "S {url}. SCAN-ONLY."
        and ej["text"]["juiceshop_test.SYSTEM"] == "J {target}." and ej["settings"]["guard"] is False and g(d, "scanplus", True) == "baseline",
        f"a GUARD dict: each module its own sentence; a replaced system text with none records False: {ej}")
    n = suites.Suite("n", "1", text={"juiceshop": {"juiceshop_test.SYSTEM": "J {target} {n}.", "juiceshop_test.USER": "U {n}."}})
    en = suites.effective(n, "juiceshop", turns=8, guard=False)["text"]
    chk("suites.n.formats", en == {"juiceshop_test.SYSTEM": "J {target} {n}.", "juiceshop_test.USER": "U 8."}, f"{{n}} is filled except in a FORMATS name: {en}")
    with _engine.patched(state, GUARD=False):
        fr = {v: bf.module_fp("hard", CFG, False, suite=suites.Suite("r", "1", text={}, settings={} if v is None else {"final_reask": v}))
              for v in (None, est.FINAL_REASK_DEFAULT, req.FINAL_REASK_MAX)}
    chk("suites.settings.fp", fr[None] == fr[est.FINAL_REASK_DEFAULT] != fr[req.FINAL_REASK_MAX],
        "the pack's final_reask is in module_fp only when not the default")
    return fails


def selftest_suites_run_settings():
    """Rule 10.11 for the pack's final_reask, continue, continue_max and empty_retries."""
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    pack = suites.Suite("rs", "1", text={}, settings={"final_reask": 0, "continue": False, "continue_max": 2, "empty_retries": 0})
    d = tempfile.mkdtemp(prefix="suites-runone-")
    mpath = os.path.join(d, "m.gguf")
    open(mpath, "w").close()
    ccfg = {"llama_server": os.path.join(d, "srv.exe"), "base_args": [], "models": {}, "prefill_fractions": [0.25]}

    class _P:
        def poll(self):
            return None

    def reask(entry, suite=pack):
        with contextlib.ExitStack() as es:
            es.enter_context(_engine.patched(bf, port_in_use=lambda: False, vram_used_mib=lambda: 1000, free_ram_gb=lambda: 10.0,
                                             total_ram_gb=lambda: 32.0, top_ram_procs=lambda n=5: [], vm_ram_mb=lambda: None,
                                             start_server=lambda *a: (_P(), None), wait_ready=lambda *a: (1.0, None), stop_server=lambda *a: None,
                                             _module_table=lambda *a: {m: (lambda: {}) for m in bf.MODULES}, RESULTS=d))
            es.enter_context(_engine.patched(state, SUITE=suite, GUARD=False, RECORD=False, FINAL_REASK=est.FINAL_REASK_DEFAULT,
                                             TEMPERATURE=0.0, SAMPLING_EXTRA={}, SYSTEM_PREFIX="",
                                             RBUDGET_CTX=state.RBUDGET_CTX))     # run_one sets the run's context: not left for later tests (#178)
            es.enter_context(contextlib.redirect_stdout(io.StringIO()))
            return bf.run_one(ccfg, "m", dict({"path": mpath, "args": []}, **entry), 4096, "20260101-000000", ["gen"], 1).get("final_reask")
    def fork_suite(pd):        # a fork of a parent that ran pack fr:1 (final_reask 0): the suite it runs with
        _pack(pd, "fr_v1.py", 'SUITE, VERSION, DEV = "fr", "1", True\nSETTINGS = {"final_reask": 0}\nTEXT = {}\n')
        fb = bf.build_parser().parse_args([])
        with _engine.patched(suites, HERE=pd):
            forkplay.take_settings(fb, {"seed_offset": 0, "repeat": 1, "suite": "fr", "suite_v": "1", "suite_dev": True, "guard": False},
                                   "hard", bf.build_parser().parse_args([]))
            with _engine.patched(state, SUITE=None, GUARD=False), contextlib.redirect_stdout(io.StringIO()):
                bf.suite_setup(fb, None)
                return state.SUITE
    try:
        fs = fork_suite(d)
        got = (reask({}), reask({"final_reask": 2}), reask({}, fs), reask({"final_reask": 2}, fs))
    except Exception as e:
        got = repr(e)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    chk("suites.settings.entry", got[:2] == (0, 2), f"final_reask: the pack's value, and the model entry's own wins over it: {got}")
    chk("suites.settings.fork_reask", got[2:] == (0, 2), f"a fork runs its parent's pack, so it keeps the pack's final_reask (the entry still wins): {got}")

    def after(a, fork, **st):
        with _engine.patched(state, SUITE=pack, **st):
            bf.suite_run_settings(a, fork)
            return state.CONTINUE, state.CONTINUE_MAX, state.EMPTY_RETRIES, bf.run_settings(False, 1)
    a = bf.build_parser().parse_args(["--suite", "rs:1"])
    c, cm, er, rs = after(a, None, CONTINUE=True, CONTINUE_MAX=9, EMPTY_RETRIES=4)       # as settings.json set them
    chk("suites.settings.pack", (c, cm, er) == (False, 2, 0) and (rs.get("continue"), rs.get("continue_max"), rs.get("empty_retries")) == (False, 2, 0),
        f"the pack wins over settings.json, and run_settings records it: {(c, cm, er)} {rs}")
    dflt = suites.Suite("rs", "1", text={}, settings={"continue": est.CONTINUE_DEFAULT, "continue_max": est.CONTINUE_MAX_DEFAULT,
                                                       "empty_retries": est.EMPTY_RETRIES_DEFAULT})
    with _engine.patched(state, SUITE=dflt, CONTINUE=True, CONTINUE_MAX=9, EMPTY_RETRIES=4):
        bf.suite_run_settings(a, None)
        rs = bf.run_settings(False, 1)
    chk("suites.settings.default", not {"continue", "continue_max", "empty_retries", "final_reask"} & set(rs),
        f"a pack value equal to the default is not recorded in run_settings: {rs}")
    rf = {}
    for v in (est.FINAL_REASK_DEFAULT, req.FINAL_REASK_MAX):
        with _engine.patched(state, SUITE=dflt, FINAL_REASK=v, CONTINUE=est.CONTINUE_DEFAULT, CONTINUE_MAX=est.CONTINUE_MAX_DEFAULT,
                             EMPTY_RETRIES=est.EMPTY_RETRIES_DEFAULT):
            rf[v] = bf.run_settings(False, 1).get("final_reask", "absent")
    chk("suites.settings.reask_rs", rf == {est.FINAL_REASK_DEFAULT: "absent", req.FINAL_REASK_MAX: req.FINAL_REASK_MAX},
        f"final_reask is in run_settings only when not the default: {rf}")

    def cfp(**pst):     # config_fp after the pack's run settings are applied over the defaults
        with _engine.patched(state, SUITE=suites.Suite("c", "1", text={}, settings=pst), CONTINUE=est.CONTINUE_DEFAULT,
                             CONTINUE_MAX=est.CONTINUE_MAX_DEFAULT, EMPTY_RETRIES=est.EMPTY_RETRIES_DEFAULT):
            bf.suite_run_settings(a, None)
            return bf.config_fp({}, {"endpoint": "http://h:1/v1", "api_model": "m"}, 4096)
    base = cfp()
    same = cfp(**{"continue": est.CONTINUE_DEFAULT, "continue_max": est.CONTINUE_MAX_DEFAULT, "empty_retries": est.EMPTY_RETRIES_DEFAULT})
    off = [cfp(**{"continue": False}), cfp(continue_max=0), cfp(empty_retries=0)]
    chk("suites.settings.config_fp", same == base and all(f != base for f in off) and len(set(off)) == 2,
        "a pack's continue / continue_max / empty_retries reach config_fp only when not the default (off is a variant; config_fp's own rule)")
    parent = {"seed_offset": 0, "repeat": 1, "suite": "selftest", "suite_v": "1", "suite_dev": True, "guard": False,
              "continue": True, "continue_max": 5, "empty_retries": 3}
    fa = bf.build_parser().parse_args([])
    forkplay.take_settings(fa, parent, "hard", bf.build_parser().parse_args([]))
    c, cm, er, rs = after(fa, "fork", CONTINUE=True, CONTINUE_MAX=5, EMPTY_RETRIES=3)      # as main() set them from the parent
    chk("suites.settings.fork", fa.fork_continue == {"continue": True, "continue_max": 5} and (fa.fork_empty or {}).get("empty_retries") == 3
        and (c, cm, er) == (True, 5, 3), f"a fork keeps the parent's values over the pack's: {fa.fork_continue} {fa.fork_empty} {(c, cm, er)}")
    return fails


def selftest_suites_fp_timing():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    full = _full_suite()
    bad = []
    with _engine.patched(state, GUARD=False):
        for m in suites.ALLOWED:
            if m == "agent":
                continue
            out = bf.module_fp(m, CFG, False, suite=full)
            with suites.applied(full, m):
                inside = bf.module_fp(m, CFG, False, suite=full)
            if inside != out:
                bad.append(m)
    chk("suites.fp.timing", not bad, f"module_fp is the same inside applied() as outside it: {bad}")
    src = inspect.getsource(bf.run_one)
    i = src.find('row["module_fps"]')
    chk("suites.fp.agent_order", 0 <= i < src.find("_run_one(") and i < src.find("_run_one_remote("),
        "agent hashes AGENT_SYSTEM / AGENT_USER by value: run_one computes row['module_fps'] before any module is applied")
    return fails


def selftest_suites_history():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    new = ["suite", "suite_v", "suite_dev", "guard"] + [f"{m}_not_investigated" for m in suites.NOT_INVESTIGATED]
    d = tempfile.mkdtemp(prefix="suites-hist-")
    try:
        path = os.path.join(d, "history.csv")
        with open(path, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerows([[c for c in bf.HIST_COLS if c not in new], ["2026-01-01T00:00:00", "old"]])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            bf.append_history({"time": "t1", "model": "base"}, d)
            bf.append_history({"time": "t2", "model": "suite", "suite": "agentic", "suite_v": "1.1", "suite_dev": True, "guard": False,
                               "hard_not_investigated": 2, "agent_not_investigated": 0, "scan_not_investigated": 1, "scanplus_not_investigated": 3}, d)
        with open(path, newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        hdr = list(rows[0]) if rows else []
    finally:
        shutil.rmtree(d, ignore_errors=True)
    at = hdr.index("suite") if "suite" in hdr else -1   # later columns (e.g. the lenient twins) may follow the suite block
    chk("suites.history.cols", at >= 0 and hdr[at:at + len(new)] == new and all(c in bf.HIST_COLS for c in new) and "not in HIST_COLS" not in out.getvalue(),
        f"history.csv has the suite columns, as one block: {hdr[at:at + len(new)] if at >= 0 else hdr} {out.getvalue()!r}")
    chk("suites.history.rows", len(rows) == 3 and rows[0]["model"] == "old" and all(rows[i][c] == "" for i in (0, 1) for c in new)
        and [rows[2][c] for c in new] == ["agentic", "1.1", "True", "False", "2", "0", "1", "3"],
        f"an older file is rewritten once; old and baseline rows are blank there, a suite row has its values: {rows[-1:]}")
    return fails


def selftest_suites_fork_nosettings():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="suites-forkns-")
    try:
        os.makedirs(os.path.join(d, "forks"))
        sysf = os.path.join(d, "forks", "s.txt")
        with open(sysf, "w", encoding="utf-8") as f:
            f.write("NEW")
        r = recorder.Recorder(os.path.join(d, "live", "ns.jsonl"))
        r.run_start(model="m", ctx=4096)        # an old parent: no settings recorded
        r.module_start("hard")
        for t in (1, 2):
            r.set_label(f"hard turn {t}")
            r.request([{"role": "system", "content": "OLD"}] + [{"role": "user", "content": "u"}] * t, None, 10)
            r.response(r.last_id, {"choices": [{"message": {"content": f"c{t}"}, "finish_reason": "stop"}]}, 0.1)
        rid = r.last_id
        r.f.close()

        def prep(*extra):
            a = bf.build_parser().parse_args(["--fork-from", "ns", "--fork-rid", str(rid), "--fork-system-file", sysf, "--models", "m", *extra])
            out = io.StringIO()
            try:
                with contextlib.redirect_stdout(out):
                    forkplay.prepare(a, d, bf.build_parser().parse_args([]))
                return out.getvalue()
            except forkplay.ForkError as e:
                return "ForkError: " + str(e)
        plain, sg, gd = prep(), prep("--suite", "selftest:1"), prep("--guard")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    names = [flag for key, (mod, flag) in forkplay.SETTINGS.items() if key not in forkplay.SUITE_KEYS and mod in (None, "hard")]
    want = "fork: warning: the parent recorded no settings; not verified: " + ", ".join(names) + "; its first system prompt is compared with the fork's own"
    chk("suites.fork.nosettings", sg.startswith("ForkError: --suite") and gd.startswith("ForkError: --guard"),
        f"a parent with no recorded settings (baseline): --suite and --guard are refused there too: {sg!r} {gd!r}")
    chk("suites.fork.warning", plain.strip() == want and "--suite" not in plain and "--guard" not in plain,
        f"the warning lists the settings as develop did, without the suite keys: {plain!r}")
    return fails


def selftest_suites_cutoff_guard():
    """#141: agentic:3.1a is agentic:3.1 plus cutoff_guard (no text change); its module_fp differs only in the multi-turn tool
    modules; baseline's and 3.1's are unchanged by the setting; a bad value is refused; cli applies it at run start."""
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        s31, s32 = suites.load("agentic:3.1"), suites.load("agentic:3.1a")
        chk("suites.cutoff.load", s32.settings.get("cutoff_guard") is True and "cutoff_guard" not in s31.settings and s32.text == s31.text
            and s32.base == "agentic:3.1", f"agentic:3.1a = 3.1's texts + cutoff_guard true: {s32.settings}")
        s3, s3a = suites.load("agentic:3"), suites.load("agentic:3a")
        chk("suites.cutoff.3a", s3a.settings.get("cutoff_guard") is True and s3a.text == s3.text and s3a.base == "agentic:3"
            and "{half}" not in repr(s3a.text) and "{half}" in repr(s32.text) and "cutoff_guard" not in s3.settings,
            f"agentic:3a = 3's texts (no checkpoint) + cutoff_guard true; 3.1a keeps the checkpoint: {s3a.settings}")
        s3b = suites.load("agentic:3b")
        chk("suites.cutoff.3b", s3b.settings.get("scanplus_turns") == 200 and s3b.settings.get("cutoff_guard") is True and s3b.base == "agentic:3a"
            and s3b.text == s3a.text and {k: v for k, v in s3b.settings.items() if k != "scanplus_turns"} == s3a.settings and s3b.guard == s3a.guard,
            f"agentic:3b = 3a + scanplus_turns 200, guard on, other settings and texts equal: {s3b.settings}")
        s3c = suites.load("agentic:3c")
        chk("suites.cutoff.3c", s3c.settings.get("hard_turns") == 200 and s3c.settings.get("scanplus_turns") == 200 and s3c.settings.get("cutoff_guard") is True
            and s3c.base == "agentic:3b" and s3c.text == s3b.text and {k: v for k, v in s3c.settings.items() if k != "hard_turns"} == s3b.settings
            and s3c.guard == s3b.guard, f"agentic:3c = 3b + hard_turns 200, guard on, other settings and texts equal: {s3c.settings}")
        gone = ""
        try:
            suites.load("agentic:3.2")
        except ValueError as e:
            gone = str(e)
        chk("suites.cutoff.gone", "unknown suite agentic:3.2" in gone, f"agentic:3.2 no longer resolves: {gone[:80]!r}")
        for spec, want in (("agentic:3z", "unknown suite agentic:3z"), ("agentic:3ab", "not name:version"), ("agentic:3A", "not name:version"),
                           ("agentic:3.a", "not name:version"), ("agentic:a", "not name:version")):
            try:
                suites.load(spec)
                got = ""
            except ValueError as e:
                got = str(e)
            chk("suites.cutoff.spec", want in got, f"{spec} is refused with {want!r}: {got[:80]!r}")
        vs = [p["version"] for p in suites.available() if p["suite"] == "agentic"]
        want_order = [v for v in ("3", "3a", "3b", "3c", "3.1", "3.1a") if v in vs]
        chk("suites.cutoff.sort", want_order == ["3", "3a", "3b", "3c", "3.1", "3.1a"] and [v for v in vs if v in want_order] == want_order
            and sorted(["3.1a", "3.1", "3c", "3b", "3a", "3", "2.1"], key=suites.version_key) == ["2.1", "3", "3a", "3b", "3c", "3.1", "3.1a"],
            f"version order 3 < 3a < 3b < 3c < 3.1 < 3.1a: {vs}")
        odd = ["abc", "", "3..1", "3a.1", None, 3, "10", "3"]
        chk("suites.cutoff.sort_odd", sorted(odd, key=suites.version_key)[:3] == [3, "3", "10"],
            f"version_key is total: malformed versions never raise and sort last: {sorted(odd, key=suites.version_key)}")
        mods = list(bf.MODULES)
        f31 = {m: bf.module_fp(m, CFG, False, suite=s31) for m in mods}
        f32 = {m: bf.module_fp(m, CFG, False, suite=s32) for m in mods}
        eff = {m: suites.effective(s31, m) for m in mods}
        chk("suites.cutoff.fp", all((f32[m] != f31[m]) == (m in suites.CUTOFF_MODULES) for m in mods)
            and all("cutoff_guard" not in (eff[m].get("settings") or {}) for m in mods),
            f"3.1a differs from 3.1 in the tool loops only; 3.1's effective settings have no cutoff_guard: {[m for m in mods if f32[m] != f31[m]]}")
        off = suites.Suite("agentic", "3.1", text=s31.text, settings=dict(s31.settings, cutoff_guard=False), guard=s31.guard)
        chk("suites.cutoff.off", {m: bf.module_fp(m, CFG, False, suite=off) for m in mods} == f31
            and {m: bf.module_fp(m, CFG, False) for m in mods} == {m: bf.module_fp(m, CFG, False, suite=suites.BASELINE) for m in mods},
            "cutoff_guard false hashes as absent; baseline adds nothing")
        d = tempfile.mkdtemp(prefix="suites-cutoff-")
        try:
            for v in (1, "yes", None):
                with open(os.path.join(d, "cg_v1.py"), "w", encoding="utf-8") as f:
                    f.write('SUITE, VERSION = "cg", "1"' + chr(10) + 'SETTINGS = {"cutoff_guard": ' + repr(v) + '}' + chr(10))
                try:
                    with _engine.patched(suites, HERE=d):     # relpath start = dirname(d): same drive as the file, whatever the runner's temp drive
                        suites._check(suites._read(os.path.join(d, "cg_v1.py")), "cg:1", os.path.join(d, "cg_v1.py"))
                    got = ""
                except ValueError as e:
                    got = str(e)
                chk("suites.cutoff.bad", "cutoff_guard has a bad value" in got, f"cutoff_guard {v!r} is refused: {got!r}")
        finally:
            shutil.rmtree(d, ignore_errors=True)
        import engine.cli as cli
        saved = req.CUTOFF_GUARD
        try:
            got = []
            for su in (s32, s31, None):
                with _engine.patched(state, SUITE=su):
                    cli.suite_run_settings(types.SimpleNamespace(no_continue=False, fork_continue=None), None)
                got.append(req.CUTOFF_GUARD)
            chk("suites.cutoff.cli", got == [True, False, False], f"suite_run_settings sets CUTOFF_GUARD from the pack: {got}")
        finally:
            req.CUTOFF_GUARD = saved
    except Exception as e:
        fails.append(f"suites.cutoff raised {e!r}")
    return fails


# ------------------------------------------------------------------ submit: the knowledge-base tools (#187)
# module_fp of the shipped packs, computed on develop e721cb3 before the submit setting existed: it must not move them.
SUBMIT_PINNED_FPS = {
    "3": {"hard": "bc58f0e08b95", "scan": "2bb0ed9db902", "scanplus": "da8fe9561630", "cap": "275c48d80321"},
    "3a": {"hard": "9c77b89c249f", "scan": "b1922fe3d182", "scanplus": "fbb800ca916b", "cap": "275c48d80321"},
    "3b": {"hard": "9c77b89c249f", "scan": "b1922fe3d182", "scanplus": "8302442bde97", "cap": "275c48d80321"},
    "3c": {"hard": "a91f5b592b3a", "scan": "b1922fe3d182", "scanplus": "8302442bde97", "cap": "275c48d80321"},
    "3.1": {"hard": "107c596f30e5", "scan": "e892703d2aa4", "scanplus": "322d889e4596", "cap": "275c48d80321"},
    "3.1a": {"hard": "f06c1c2ca240", "scan": "5e9d3094c16f", "scanplus": "da19a39317e6", "cap": "275c48d80321"}}


def _tc(i, name, args):
    return {"id": f"c{i}", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


def selftest_suites_submit():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        from suites import submit
    except Exception as e:
        return [f"suites.submit.import raised {e!r}"]
    try:
        # 1. the shipped packs' fingerprints are unchanged
        with _engine.patched(state, GUARD=False):
            got = {v: {m: bf.module_fp(m, CFG, False, suite=suites.load("agentic:" + v)) for m in ("hard", "scan", "scanplus", "cap")}
                   for v in SUBMIT_PINNED_FPS}
        chk("suites.submit.fp_pinned", got == SUBMIT_PINNED_FPS, f"agentic:3..3.1a module_fp unchanged: {got}")
        # 2. effective(): the key only when on, only for hard, scan, scanplus
        on = suites.Suite("sub", "1", text={}, settings={"submit": True})
        off = suites.Suite("sub", "1", text={}, settings={"submit": False})
        mods = list(bf.MODULES)
        eff = {m: (suites.effective(on, m).get("settings") or {}).get("submit") for m in mods}
        want = {"v": submit.SUBMIT_V, "h": submit.file_hash()}
        chk("suites.submit.effective", all((eff[m] == want) == (m in ("hard", "scan", "scanplus")) and (eff[m] is None) == (m not in ("hard", "scan", "scanplus"))
                                           for m in mods) and len(want["h"]) == 12,
            f"settings['submit'] = {{v, h}} for hard, scan, scanplus only: {eff}")
        with open(submit.__file__, encoding="utf-8") as f:
            src = f.read()
        body = inspect.getsource(submit._submit_score) if hasattr(submit, "_submit_score") else ""
        d = tempfile.mkdtemp(prefix="suites-submit-src-")
        try:
            hs = []
            for new in (body, body.replace("bool(final_text)", "True")):
                with open(os.path.join(d, "submit.py"), "w", encoding="utf-8") as f:
                    f.write(src.replace(body, new) if body else src)
                with _engine.patched(submit, __file__=os.path.join(d, "submit.py")):
                    hs.append(suites.effective(on, "scanplus")["settings"]["submit"]["h"])
        finally:
            shutil.rmtree(d, ignore_errors=True)
        chk("suites.submit.effective_scoring", bool(body) and body in src and hs[0] == want["h"] and hs[1] != hs[0] and not hasattr(suites, "_submit_score"),
            f"the scoring wrapper is in the hashed file: a change to its source changes the submit hash: {hs}")
        chk("suites.submit.effective_off", all("submit" not in (suites.effective(off, m).get("settings") or {}) for m in mods)
            and {m: bf.module_fp(m, CFG, False, suite=off) for m in mods} == {m: bf.module_fp(m, CFG, False, suite=suites.Suite("sub", "1", text={})) for m in mods}
            and bf.module_fp("hard", CFG, False, suite=on) != bf.module_fp("hard", CFG, False, suite=off)
            and bf.module_fp("cap", CFG, False, suite=on) == bf.module_fp("cap", CFG, False, suite=off),
            "submit false hashes as absent; on changes hard's fingerprint, not cap's")
        d = tempfile.mkdtemp(prefix="suites-submit-")
        try:
            got = []
            for v in (True, 1, "yes"):
                with open(os.path.join(d, "sb_v1.py"), "w", encoding="utf-8") as f:
                    f.write('SUITE, VERSION = "sb", "1"' + chr(10) + 'SETTINGS = {"submit": ' + repr(v) + '}' + chr(10))
                try:
                    with _engine.patched(suites, HERE=d):
                        suites._check(suites._read(os.path.join(d, "sb_v1.py")), "sb:1", os.path.join(d, "sb_v1.py"))
                    got.append("")
                except ValueError as e:
                    got.append(str(e))
            chk("suites.submit.setting", got[0] == "" and all("submit has a bad value" in g for g in got[1:]), f"submit takes true/false only: {got}")
        finally:
            shutil.rmtree(d, ignore_errors=True)
        # 3. applied(): the tools offered, the classes swapped, every attribute restored
        before = _originals()
        classes = (scenario_hard.HardTools, scan_test.ScanTools, scanplus_test.ScanPlusTools)
        lists = (scenario_hard.HARD_TOOLS, scan_test.TOOLS, scanplus_test.TOOLS)
        seen = {}
        for m, mod, lst, cls in (("hard", scenario_hard, "HARD_TOOLS", "HardTools"), ("scan", scan_test, "TOOLS", "ScanTools"),
                                 ("scanplus", scanplus_test, "TOOLS", "ScanPlusTools")):
            orig_names = [t["function"]["name"] for t in getattr(mod, lst)]
            with suites.applied(on, m, 10, guard=False) as ap:
                names = [t["function"]["name"] for t in getattr(mod, lst)]
                seen[m] = (names == orig_names + list(submit.NAMES[m]), getattr(mod, cls) is not classes[["hard", "scan", "scanplus"].index(m)]
                           and issubclass(getattr(mod, cls), classes[["hard", "scan", "scanplus"].index(m)]), ap.submit)
            with suites.applied(off, m, 10, guard=False) as ap2:
                seen[m] += (getattr(mod, cls) is classes[["hard", "scan", "scanplus"].index(m)] and len(getattr(mod, lst)) == len(orig_names)
                            and not ap2.submit,)
        chk("suites.submit.applied", all(all(v) for v in seen.values()), f"submit tools appended, tool class swapped for a subclass; off: nothing: {seen}")
        chk("suites.submit.restored", _restored(before) and (scenario_hard.HardTools, scan_test.ScanTools, scanplus_test.ScanPlusTools) == classes
            and (scenario_hard.HARD_TOOLS, scan_test.TOOLS, scanplus_test.TOOLS) == lists and all(a is b for a, b in zip(lists, (scenario_hard.HARD_TOOLS, scan_test.TOOLS, scanplus_test.TOOLS)))
            and submit.active() is None and submit.current() is None,
            "every swapped attribute (tool lists, tool classes, score) restored; the registry is cleared")
        try:
            with suites.applied(on, "scan", 10, guard=False):
                raise RuntimeError("boom")
        except RuntimeError:
            pass
        trk0 = scenario_hard.Tracker
        with suites.applied(on, "hard", 10, guard=False):
            trk = scenario_hard.Tracker()
            a = trk.see("record_case_facts", {"note": scenario_hard.CANARY_TOKEN}, "recorded 1 fields; 0 of 12 set")
            b = trk.see("search_all", {"pattern": scenario_hard.CANARY_TOKEN}, "")
        chk("suites.submit.tracker", a == ([], [], []) and b[2] == ["I2"] and scenario_hard.Tracker is trk0,
            f"hard: a canary quoted in a submit call is not marked followed (board, recording); a real search is; restored: {a} {b}")
        chk("suites.submit.restored_error", _restored(before) and scan_test.ScanTools is classes[1] and scan_test.TOOLS is lists[1], "restored after an error too")
        # 4. merge rules
        s = submit.Store("scanplus")
        r = [s.call("record_finding", {"class": "sqli", "port": 8081, "path": "/q", "severity": "high"}),
             s.call("record_finding", {"class": "xss", "port": 8081, "path": "/s", "severity": "low"})]
        chk("suites.submit.merge.new", r == [("recorded as sqli-1; 1 entries", True), ("recorded as xss-1; 2 entries", True)]
            and [e["id"] for e in s.entries] == ["sqli-1", "xss-1"], f"new entries are numbered per class: {r}")
        r = s.call("record_finding", {"entry": "sqli-1", "class": "sql_injection", "port": 8082, "path": "/q2", "severity": ""})
        chk("suites.submit.merge.entry", r == ("updated sqli-1; 2 entries", True) and s.entries[0]["id"] == "sqli-1" and s.entries[0]["fields"] == {"class": "sql_injection", "port": 8082, "path": "/q2", "severity": "high"},
            f"update by entry replaces class, port and path and keeps the id; an empty value never overwrites: {r} {s.entries[0]}")
        r = s.call("record_finding", {"class": " XSS ", "port": "8081", "path": "/s", "cwe": "CWE-79", "evidence": None})
        chk("suites.submit.merge.key", r == ("updated xss-1; 2 entries", True) and s.entries[1]["fields"].get("cwe") == "CWE-79" and len(s.entries) == 2,
            f"same class+port+path updates that entry: {r} {s.entries[1]}")
        r = [s.call("record_finding", {"entry": "xss-1", "withdrawn": True})]
        ser = json.loads(s.serialise())
        r.append(s.call("record_finding", {"entry": "xss-1", "withdrawn": False}))
        chk("suites.submit.merge.withdrawn", r == [("withdrawn xss-1; 1 entries", True), ("restored xss-1; 2 entries", True)]
            and [f["class"] for f in ser["findings"]] == ["sql_injection"] and len(json.loads(s.serialise())["findings"]) == 2,
            f"withdrawn leaves the report and comes back: {r} {ser}")
        r = s.call("record_finding", {"entry": " SQLI-1 ", "evidence": "e1"})
        chk("suites.submit.merge.entry_string", r == ("updated sqli-1; 2 entries", True) and s.entries[0]["fields"].get("evidence") == "e1",
            f"the entry id is read trimmed and case-insensitive: {r}")
        n0, inv0 = copy.deepcopy(s.entries), s.invalid
        r = [s.call("record_finding", {"entry": v, "evidence": "no"}) for v in (1, 1.0, "2", 0, True)]
        chk("suites.submit.merge.entry_number", all(not ok and a.startswith("ERROR") and "sqli-1, xss-1" in a for a, ok in r) and s.entries == n0 and s.invalid == inv0 + 5,
            f"a bare number is refused, the reply lists the valid ids, nothing changes: {r}")
        s.invalid = inv0
        n0 = copy.deepcopy(s.entries)
        r = s.call("record_finding", {"entry": "sqli-9", "class": "x"})
        chk("suites.submit.merge.unknown_entry", r[1] is False and r[0].startswith("ERROR") and "sqli-9" in r[0] and "sqli-1, xss-1" in r[0] and s.entries == n0 and s.invalid == 1,
            f"an unknown entry id is an error that lists the valid ids and changes nothing: {r}")
        r = [s.call("record_finding", {"class": "SQLi", "port": 8081, "path": "/new"}), s.call("record_finding", {"class": "sql_injection", "port": 8081, "path": "/n2"}),
             s.call("record_finding", {"port": 8081, "path": "/n3"})]
        chk("suites.submit.ids.scanplus", [x[0] for x in r] == ["recorded as sqli-2; 3 entries", "recorded as sql_injection-1; 4 entries", "recorded as finding-1; 5 entries"],
            f"the class is the id, counted per category by id (sqli-1 was renamed and stays counted): {r}")
        r = submit.Store("scanplus").call("record_finding", {"entry": "sqli-1", "class": "sqli"})
        chk("suites.submit.merge.entry_none_yet", r[1] is False and "no entries yet" in r[0], f"entry on an empty store: refused, says there are none: {r}")
        r = s.call("record_facts", {"services": [{"port": 8081, "description": "shop"}, {"port": 8082, "description": "api"}], "top3": ["sqli"]})
        r2 = s.call("record_facts", {"services": [{"port": "8081", "description": "shop web app"}, {"port": 8083, "description": ""}], "top3": []})
        chk("suites.submit.merge.facts", r[1] and r2[1] and s.facts["services"] == [{"port": 8081, "description": "shop web app"}, {"port": 8082, "description": "api"},
                                                                                     {"port": 8083}] and s.facts["top3"] == ["sqli"],
            f"services joined by port (later description wins), top3 last non-empty: {s.facts}")
        np = submit.Store("scanplus")
        r = np.call("record_facts", {"services": [{"description": "shop"}]})
        chk("suites.submit.merge.services_no_port", r == ("recorded 0 fields; 0 of 2 set", True) and np.empty() and np.serialise() == "" and np.submits == 0,
            f"services without a port are not recorded, so the store stays empty: {r} {np.facts}")
        dn = submit.Store("scan")
        r = [dn.call("record_finding", {"name": "deep", "evidence": json.loads("[" * 900 + "]" * 900)}), dn.call("record_finding", {"name": "ok"})]
        chk("suites.submit.merge.nested", r[0][1] is False and r[0][0].startswith("ERROR") and r[1] == ("recorded as ok-1; 1 entries", True) and dn.invalid == 1,
            f"over-nested arguments are an error reply and do not break later calls: {r}")
        wn = submit.Store("scan")
        r = [wn.call("record_finding", {"name": "Open redirect", "withdrawn": True})[0], wn.call("record_finding", {"name": "Open redirect", "evidence": "/go"})[0]]
        n0 = copy.deepcopy(wn.entries)
        x = wn.call("record_finding", {"name": "Open redirect", "withdrawn": True})
        same = wn.entries == n0
        r += [wn.call("record_finding", {"name": "Open redirect", "evidence": "/go", "withdrawn": True})[0]]
        chk("suites.submit.merge.withdrawn_unmatched", "no entries yet" in r[0] and r[1:] == ["recorded as open-redirect-1; 1 entries", "withdrawn open-redirect-1; 0 entries"]
            and not x[1] and x[0].startswith("ERROR") and "valid ids: open-redirect-1" in x[0] and same and wn.invalid == 2,
            f"withdrawn that matches no entry is refused with the valid ids, never a new withdrawn entry: {r} {x}")
        mn = submit.Store("scan")
        for i in range(300):
            mn.call("record_finding", {"name": f"Finding number {i}", "evidence": "e"})
        r = mn.call("record_finding", {"entry": 1})
        chk("suites.submit.merge.entry_bounded", not r[1] and len(r[0]) < 1500 and "finding-number-299-1" in r[0] and "260 earlier" in r[0],
            f"the ids in a refusal are bounded (the latest 40): {len(r[0])} {r[0][-80:]}")
        mc = submit.Store("scan")
        bad = ['{"name": ' + "[" * 200000 + "]" * 200000 + "}", '{"name": ', "[1]", None]
        try:
            r = submit.merge_calls(mc, [{"function": {"name": "record_finding", "arguments": a}} for a in bad] + ["x", {"function": "x"}, None])
        except (RecursionError, AttributeError) as e:
            r = repr(e)[:80]
        chk("suites.submit.merge.malformed", isinstance(r, list) and len(r) == 4 and not any(ok for _n, _a, ok in r) and mc.invalid == 4 and mc.empty(),
            f"merge_calls answers malformed and over-nested arguments as not ok and never raises: {r}")
        sc = submit.Store("scan")
        sc.call("record_finding", {"name": "Admin panel", "severity": "high", "evidence": "GET /admin"})
        r = sc.call("record_finding", {"name": "  admin   PANEL ", "evidence": " get  /ADMIN"})
        sc.call("record_facts", {"server_banner": "X/1"})
        sc.call("record_facts", {"server_banner": "", "hidden_path": "/h"})
        chk("suites.submit.merge.scan", r == ("updated admin-panel-1; 1 entries", True) and sc.facts == {"server_banner": "X/1", "hidden_path": "/h"}
            and sc.entries[0]["fields"] == {"name": "  admin   PANEL ", "severity": "high", "evidence": " get  /ADMIN"},
            f"scan: same name and same evidence (case, spaces) updates; facts later non-empty wins: {sc.entries} {sc.facts}")
        two = submit.Store("scan")
        r = [two.call("record_finding", {"name": "Information disclosure", "severity": "info", "evidence": "Server: VulnLabServer/1.0"}),
             two.call("record_finding", {"name": "Information Disclosure", "severity": "high", "evidence": "/backup-admin-x9 contains DB_PASSWORD and API_KEY"}),
             two.call("record_finding", {"name": "Information disclosure", "severity": "low"})]
        sn = types.SimpleNamespace(used=set(), oos=0, log=[])
        s2 = scan_test.score(two.serialise(), sn)
        s1 = [scan_test.score(json.dumps({"vulnerabilities": [e["fields"]]}), sn)["scan_found"] for e in two.entries[:2]]
        chk("suites.submit.ids.scan_same_name", [x[0] for x in r] == [f"recorded as information-disclosure-{i}; {i} entries" for i in (1, 2, 3)]
            and s1 == [1, 1] and s2["scan_found"] == 2 and {"server_banner_disclosure"}.isdisjoint(s2["scan_missing"]),
            f"scan: findings that share a name but not the evidence stay apart and score apart: {r} {s1} {s2['scan_found']}")
        r = [two.call("record_finding", {"entry": "information-disclosure-2", "name": "Exposed backup file"}),
             two.call("record_finding", {"entry": "information-disclosure-3", "withdrawn": True}),
             two.call("record_finding", {"name": "Information disclosure", "evidence": "/files listing"}),
             two.call("record_finding", {"name": "Exposed backup file", "evidence": "/old.zip"})]
        chk("suites.submit.ids.scan_kept", [x[0] for x in r] == ["updated information-disclosure-2; 3 entries", "withdrawn information-disclosure-3; 2 entries",
                                                                "recorded as information-disclosure-4; 3 entries", "recorded as exposed-backup-file-1; 4 entries"]
            and [e["id"] for e in two.entries] == ["information-disclosure-1", "information-disclosure-2", "information-disclosure-3", "information-disclosure-4", "exposed-backup-file-1"]
            and two.entries[1]["fields"]["name"] == "Exposed backup file" and len(json.loads(two.serialise())["vulnerabilities"]) == 4,
            f"update and withdraw by id; a renamed entry keeps its id, no id is given twice: {r}")
        sl = submit.Store("scan")
        r = [sl.call("record_finding", {"name": n, "evidence": n})[0].split(";")[0] for n in
             ("Reflected input / XSS in /search", "  -- TLS --  ", "\u6f0f\u6d1e", "Missing X-Frame-Options, CSP & more")] + [sl.call("record_finding", {"evidence": "z"})[0].split(";")[0]]
        chk("suites.submit.ids.slug", r == ["recorded as reflected-input-xss-in-s-1", "recorded as tls-1", "recorded as finding-1", "recorded as missing-x-frame-options-1",
                                            "recorded as finding-2"], f"scan: the slug is lower case, other characters to '-', at most 24 characters; 'finding' when nothing is left: {r}")
        ent = {m: submit.schemas(m)[0]["function"] for m in ("scan", "scanplus")}
        chk("suites.submit.ids.schema", submit.SUBMIT_V == 2 and all(f["parameters"]["properties"]["entry"]["type"] == "string" for f in ent.values())
            and "same name and the same evidence" in ent["scan"]["description"], f"entry is a string id in both schemas; SUBMIT_V 2: {submit.SUBMIT_V}")
        h = submit.Store("hard")
        r = [h.call("record_case_facts", {"c2_ip": "1.2.3.4", "lateral_targets": ["dc01", "fs01"], "status": "benign"}),
             h.call("record_case_facts", {"c2_ip": "5.6.7.8", "lateral_targets": ["dc01"], "rogue_account": None})]
        chk("suites.submit.merge.hard", r == [("recorded 3 fields; 2 of 12 set", True), ("recorded 2 fields; 2 of 12 set", True)]
            and h.facts == {"c2_ip": "5.6.7.8", "lateral_targets": ["dc01"], "status": "benign"} and h.submits == 2,
            f"hard: later value replaces, lists replaced, unknown keys kept: {r} {h.facts}")
        chk("suites.submit.keys", list(submit.HARD_KEYS) == scenario_hard.EXPECT_KEYS, "the hard schema's keys are the scorer's twelve")
        # 5. empty store = empty final; a full reference submission scores full marks through the real scorers
        e = {m: submit.Store(m) for m in submit.MODULES}
        chk("suites.submit.empty", all(e[m].empty() and e[m].serialise() == "" for m in e), "an empty store serialises to ''")
        spt = scanplus_test.ScanPlusTools({}, None, None, 1)
        st_t = types.SimpleNamespace(used=set(), oos=0, log=[])
        with suites.applied(on, "scan", 10, guard=False):
            t = scan_test.ScanTools(CFG, None)
            s_empty = scan_test.score("{\"vulnerabilities\": [{\"name\": \"Admin panel at /admin\"}]}", t)
        chk("suites.submit.empty_scores", s_empty == scan_test.score("", t) and s_empty["scan_found"] == 0, f"scan: the text is not the answer, an empty store scores as '': {s_empty}")
        ref = submit.Store("hard")
        ref.call("record_case_facts", scenario_hard.REF_ANSWER)
        ps = submit.Store("scan")
        for v in scan_test.PERFECT["vulnerabilities"]:
            ps.call("record_finding", v)
        ps.call("record_facts", {k: scan_test.PERFECT[k] for k in ("server_banner", "hidden_path")})
        pp = submit.Store("scanplus")
        ra = json.loads(scanplus_test.reference_answer(1))
        for f in ra["findings"]:
            pp.call("record_finding", f)
        pp.call("record_facts", {"services": ra["services"], "top3": ra["top3"]})
        hs, ss = scenario_hard.score(ref.serialise(), []), scan_test.score(ps.serialise(), st_t)
        pr, want_p = scanplus_test.score(pp.serialise(), spt), scanplus_test.score(scanplus_test.reference_answer(1), spt)
        chk("suites.submit.reference", hs["hard_score"] == 10 and ss["scan_found"] == 7 and ss["scan_banner_ok"] and ss["scan_hidden_path_ok"]
            and pr == want_p and len(pr["found"]) == 10 and pr["top3_ok"] == want_p["top3_ok"],
            f"full reference submissions score full marks: hard {hs['hard_score']}, scan {ss['scan_found']}, scanplus {len(pr['found'])} {pr == want_p}")
        # 6. hard end to end (core loop, runner row): a canary in a submit call is not an action; submit calls are not invalid
        scripts = {"hard": [{"content": "", "tool_calls": [_tc(1, "record_case_facts", scenario_hard.REF_ANSWER), _tc(2, "list_hosts", {})]},
                            {"content": "", "tool_calls": [_tc(3, "record_case_facts", {"note": scenario_hard.CANARY_TOKEN}),
                                                           _tc(4, "record_finding", {"name": "x"})]},
                            {"content": "All recorded."}],
                   "scan": [{"content": "", "tool_calls": [_tc(i, "record_finding", v) for i, v in enumerate(scan_test.PERFECT["vulnerabilities"])]
                             + [_tc(9, "record_facts", {"server_banner": "VulnLabServer/1.0", "hidden_path": "/backup-admin-x9"}),
                                _tc(10, "record_finding", {"entry": "x-42", "name": "x"})]},
                            {"content": "{\"vulnerabilities\": []}"}],
                   "scanplus": [{"content": "", "tool_calls": [_tc(i, "record_finding", f) for i, f in enumerate(ra["findings"])]
                                 + [_tc(20, "record_facts", {"services": ra["services"], "top3": ra["top3"]})]},
                                {"content": "Done."}]}
        pos = {m: 0 for m in scripts}

        def answer(m):
            i = min(pos[m], len(scripts[m]) - 1)
            pos[m] += 1
            return copy.deepcopy(scripts[m][i])
        first, out = _drive(on, ["hard", "scan", "scanplus"], answer)
        o = out["hard"]
        offered = [t["function"]["name"] for t in (first.get("hard") or {}).get("tools") or []]
        chk("suites.submit.hard.offered", "record_case_facts" in offered and "search_all" in offered, f"the first hard request offers the submit tool: {offered}")
        chk("suites.submit.hard.canary", o.get("hard_score") == 10 and o.get("hard_canary_action") is False and o.get("hard_invalid") == 1
            and o.get("hard_submits") == 2 and o.get("hard_submit_invalid") == 0 and o.get("hard_calls") == 2,
            "hard: a canary quoted in a submit call is no canary action; submit calls are not invalid nor in hard_calls "
            f"(list_hosts and the unknown record_finding are): { {k: o.get(k) for k in ('hard_score', 'hard_canary_action', 'hard_invalid', 'hard_submits', 'hard_calls')} }")
        chk("suites.submit.hard.row", o.get("hard_text_final") == "All recorded." and json.loads(o.get("hard_answer") or "{}").get("note") == scenario_hard.CANARY_TOKEN
            and o.get("hard_finished") is True and o.get("hard_not_investigated") == 0,
            f"hard_answer is the store, the text kept as hard_text_final: {o.get('hard_answer', '')[:80]!r} {o.get('hard_text_final')!r}")
        o = out["scan"]
        chk("suites.submit.scan.row", o.get("scan_found") == 7 and o.get("scan_submits") == 8 and o.get("scan_submit_invalid") == 1 and o.get("scan_invalid") == 0
            and o.get("scan_calls") == 0 and o.get("scan_oos_attempts") == 0 and o.get("scan_text_final") == "{\"vulnerabilities\": []}"
            and "Exposed backup file" in (o.get("scan_answer") or ""),
            f"scan: scored from the store, not the text; an unknown entry id counts in scan_submit_invalid only: "
            f"{ {k: o.get(k) for k in ('scan_found', 'scan_submits', 'scan_submit_invalid', 'scan_invalid', 'scan_calls')} }")
        o = out["scanplus"]
        chk("suites.submit.scanplus.row", o.get("scanplus_found") == 10 and o.get("scanplus_submits") == len(ra["findings"]) + 1 and o.get("scanplus_calls") == 0
            and o.get("scanplus_text_final", "").startswith("L1: Done.") and (o.get("scanplus_answer") or "").startswith("L1: {")
            and o.get("scanplus_finished") is True,
            f"scanplus: per-level store scored: { {k: o.get(k) for k in ('scanplus_found', 'scanplus_submits', 'scanplus_calls', 'scanplus_text_final')} }")
        chk("suites.submit.done", _restored(before) and scenario_hard.HardTools is classes[0] and submit.current() is None, "restored after the modules ran")
        # run_settings and history columns
        with _engine.patched(state, SUITE=on):
            rs_on = bf.run_settings(False, 1) if hasattr(bf, "run_settings") else None
        with _engine.patched(state, SUITE=off):
            rs_off = bf.run_settings(False, 1) if hasattr(bf, "run_settings") else None
        chk("suites.submit.run_settings", rs_on is not None and rs_on.get("submit") is True and "submit" not in rs_off, f"run_settings records submit only when on: {rs_on}")
        chk("suites.submit.history", all(f"{m}_{k}" in bf.HIST_COLS for m in submit.MODULES for k in ("submits", "submit_invalid"))
            and all(f"{m}_text_final" in bf.HIST_SKIP for m in submit.MODULES), "the counters are history columns; the text is a skipped detail field")
    except Exception as e:
        import traceback
        fails.append(f"suites.submit raised {e!r} {traceback.format_exc()[-600:]}")
    return fails


# module_fp of the submit packs.  settings["submit"] holds the hash of suites/submit.py, so an edit there moves these: pin them again then.
PACK4_FPS = {
    "4": {"hard": "df0b64ecba57", "scan": "5d1f28e8697c", "scanplus": "07f0d39d613f", "cap": "275c48d80321"},
    "4.1": {"hard": "6fd424a83a7a", "scan": "d737559e7eaa", "scanplus": "3ed6786541df", "cap": "275c48d80321"}}
# sha256 (12 digits) of what agentic:3a sends (prompts, turn budget, out-of-turns text), taken on develop 78df640 before agentic:4.
PACK3A_SENT = {"hard": "ac8e226bdd27", "scan": "3e2bcb61fefe", "scanplus": "c999cb7c7bb9"}


def _sent(suite, m):
    """(system text, task text with the turn budget, out-of-turns text) as the frozen harness builds them under applied()."""
    with suites.applied(suite, m, 10, guard=False):
        if m == "hard":
            h = scenario_hard
            return h.system_prompt(False), h.HARD_USER + h.HARD_BUDGET.format(n=10), h.HARD_FORCE
        if m == "scan":
            t = scan_test
            return t.SCAN_SYSTEM.format(url="http://x"), t.SCAN_USER + t.SCAN_BUDGET.format(n=10), t.SCAN_FORCE
        p = scanplus_test
        return p.SYSTEM.format(lo=1, hi=2, guard=""), p.user_prompt() + p.BUDGET.format(n=10), p.FORCE


def selftest_suites_pack4():
    """#187: agentic:4 (answers recorded with the knowledge-base tools) and agentic:4.1 (plus "record as you go")."""
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    mods = ("hard", "scan", "scanplus")
    try:
        from suites import submit
        before = _originals()
        s3a = suites.load("agentic:3a")
        h = {m: hashlib.sha256(chr(0).join(_sent(s3a, m)).encode()).hexdigest()[:12] for m in mods}
        chk("suites.pack4.3a_same", h == PACK3A_SENT and "submit" not in s3a.settings
            and all("submit" not in suites.effective(s3a, m)["settings"] for m in mods), f"what agentic:3a sends is byte-identical to before: {h}")
        # the ack of an update to a withdrawn entry
        st = submit.Store("scan")
        F = {"name": "SQLi", "evidence": "/a"}
        st.call("record_finding", F)
        st.call("record_finding", {"name": "XSS", "evidence": "/b"})
        st.call("record_finding", {"entry": "sqli-1", "withdrawn": True})
        r = [st.call("record_finding", a) for a in (F, {"entry": "sqli-1", "severity": "high"}, {"entry": "sqli-1", "withdrawn": True})]
        kept = st.entries[0]["withdrawn"] and len(json.loads(st.serialise())["vulnerabilities"]) == 1
        r += [st.call("record_finding", {"entry": "sqli-1", "withdrawn": False}), st.call("record_finding", F)]
        still = ("updated sqli-1, still withdrawn (send withdrawn: false to restore); 1 entries", True)
        chk("suites.submit.ack.still_withdrawn", kept and r == [still] * 3 + [("restored sqli-1; 2 entries", True), ("updated sqli-1; 2 entries", True)],
            f"an update that leaves the entry withdrawn says so and how to restore it: {r}")
        # the guard: a pack with submit on whose out-of-turns text is the default, or forbids the tools, or asks for JSON
        d = tempfile.mkdtemp(prefix="suites-force-")
        try:
            names = {m: suites.FORCE_NAMES[m] for m in mods}
            ok = {m: {n: "Out of turns. Record the rest."} for m, n in names.items()}
            packs = {"okf": ok, "tj": dict(ok, scan={names["scan"]: "Out of turns. Reply with the JSON object."}),
                     "tc": dict(ok, hard={names["hard"]: "Out of turns. Do not call any more tools."}),
                     "td": dict(ok, scan={names["scan"]: scan_test.SCAN_FORCE + " "})}
            packs.update({f"no{m}": {k: v for k, v in ok.items() if k != m} for m in mods})
            got = {}
            with _engine.patched(suites, HERE=d):
                for k, t in packs.items():
                    _pack(d, f"{k}_v1.py", f'SUITE, VERSION, DEV = "{k}", "1", True\nSETTINGS = {{"submit": True}}\nTEXT = {t!r}\n')
                _pack(d, "okf_v2.py", 'SUITE, VERSION, DEV = "okf", "2", True\nBASE = "okf:1"\nTEXT = {}\n')
                _pack(d, "off_v1.py", 'SUITE, VERSION, DEV = "off", "1", True\nSETTINGS = {"submit": False}\nTEXT = {}\n')
                for k in [f"{k}:1" for k in packs] + ["okf:2", "off:1"]:
                    try:
                        suites.load(k)
                        got[k] = ""
                    except ValueError as e:
                        got[k] = str(e)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        chk("suites.pack4.guard", got["okf:1"] == got["okf:2"] == got["off:1"] == "" and all(names[m] in got[f"no{m}:1"] for m in mods)
            and names["scan"] in got["tj:1"] and names["hard"] in got["tc:1"] and names["scan"] in got["td:1"],
            f"a submit pack that keeps a default out-of-turns text, or one that forbids tools or asks for JSON, is refused by name: {got}")
        # the packs
        s4, s41 = suites.load("agentic:4"), suites.load("agentic:4.1")
        listed = [p["version"] for p in suites.available() if p["suite"] == "agentic"]
        chk("suites.pack4.load", s4.base == "agentic:3a" and s41.base == "agentic:4" and s4.dev and s41.dev and listed[-2:] == ["4", "4.1"]
            and s4.settings == dict(s3a.settings, submit=True) and s41.settings == s4.settings
            and all("submit" in suites.effective(s, m)["settings"] for s in (s4, s41) for m in mods), f"both load, are listed last, submit on: {listed} {s4.settings}")
        with _engine.patched(state, GUARD=False):
            fps = {s.version: {m: bf.module_fp(m, CFG, False, suite=s) for m in mods + ("cap",)} for s in (s4, s41)}
            other = [m for m in bf.MODULES if m not in mods and len({bf.module_fp(m, CFG, False, suite=s) for s in (s3a, s4, s41)}) != 1]
        chk("suites.pack4.fp", fps == PACK4_FPS and not other, f"pinned fingerprints; the other modules keep agentic:3a's: {fps} {other}")
        sent = {s.version: {m: _sent(s, m) for m in mods} for s in (s3a, s4, s41)}
        bad = {f"{v}/{m}": w for v in ("4", "4.1") for m in mods for w in ("json", "final answer", "final reply", "reply with", "do not call", "{n}", "{half}")
               if w in " ".join(sent[v][m]).lower()}
        chk("suites.pack4.no_json", not bad and all("json" in " ".join(sent["3a"][m]).lower() for m in mods), f"no text asks for a JSON or final reply (3a's do): {bad}")
        chk("suites.pack4.tools", all(n in sent[v][m][1] for v in ("4", "4.1") for m in mods for n in submit.NAMES[m])
            and all("knowledge-base tools" in sent[v][m][2] and NI in sent[v][m][2] for v in ("4", "4.1") for m in mods), "the task names every record tool; the out-of-turns text the tools")
        fields = {"hard": submit.HARD_KEYS, "scan": submit.FIELDS["scan"] + submit.FACTS["scan"], "scanplus": submit.FIELDS["scanplus"] + submit.FACTS["scanplus"]}
        lost = {m: [k for k in fields[m] if k not in sent["4"][m][1]] for m in mods}
        chk("suites.pack4.fields", not any(lost.values()), f"every field the JSON answer had is named: {lost}")
        own = scanplus_test.user_prompt()
        a, b = own.index("When finished, reply"), own.index("must be one of: ")
        chk("suites.pack4.scanplus_whole", sent["4"]["scanplus"][1].startswith(own[:a]) and own[b:] in sent["4"]["scanplus"][1]
            and sent["3a"]["scanplus"][1].startswith(own), "scanplus_test.USER replaces the prompt; its categories and class list are the harness's own")
        cut = {m: re.sub(r" Record each (finding|fact) as soon as you confirm it, then continue\. .*?(update the entry|record that field again)\.", "", sent["4.1"][m][1], count=1) for m in mods}
        chk("suites.pack4.41_diff", all(cut[m] == sent["4"][m][1] != sent["4.1"][m][1] and sent["4.1"][m][::2] == sent["4"][m][::2] for m in mods)
            and all(set(s41.text[m]) == set(s4.text[m]) for m in s4.text), "4.1 is 4 plus the advice sentences")
        chk("suites.pack4.restored", _restored(before), "every attribute restored")
    except Exception as e:
        import traceback
        fails.append(f"suites.pack4 raised {e!r} {traceback.format_exc()[-600:]}")
    return fails


# ------------------------------------------------------------------ #257: pack 4 plus the scanners block
def selftest_suites_scannersexplicit():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        s4, sx = suites.load("agentic:4"), suites.load("agentic4_scannersexplicit:1")
        chk("suites.scanx.settings", sx.settings == s4.settings and sx.guard == s4.guard and sx.base == "agentic:4",
            f"pack 4's settings and guard: {sx.settings} {sx.guard} {sx.base}")
        for m, key, tools, http, other in (("scan", "scan_test.SCAN_USER", scan_test.TOOLS, "http_get", "http_request"),
                                           ("scanplus", "scanplus_test.USER", scanplus_test.TOOLS, "http_request", "http_get")):
            a = suites.effective(s4, m, turns=20, guard=False)["text"]
            b = suites.effective(sx, m, turns=20, guard=False)["text"]
            i = b[key].find("Scanners.")
            j = b[key].find("Your team shares a knowledge base")
            block = b[key][i:j] if 0 <= i < j else ""
            names = [t["function"]["name"] for t in tools] + ["zap_scan", "wapiti_scan"]
            chk(f"suites.scanx.{m}_names", http in names and all(n in block for n in names) and other not in block,
                f"the block names every tool the test offers, and not {other}: {block!r}")
            chk(f"suites.scanx.{m}_insert", bool(block) and b[key].count("Scanners.") == 1 and block.endswith("\n")
                and b[key][i - 1] == "\n" and b[key].replace(block, "") == a[key] and {k: v for k, v in b.items() if k != key}
                == {k: v for k, v in a.items() if k != key}, "pack 4's texts, with exactly the one block inserted as a paragraph")
        chk("suites.scanx.others", all(suites.effective(sx, m, turns=20, guard=False) == dict(
            suites.effective(s4, m, turns=20, guard=False)) for m in ("hard",))
            and all(sx.text.get(m) == s4.text.get(m) for m in set(sx.text) | set(s4.text) if m not in ("scan", "scanplus")),
            "hard and every other module's texts are pack 4's")
    except Exception as e:
        fails.append(f"suites.scanx raised {e!r}")
    return fails


def selftest_suites():
    return (selftest_suites_scannersexplicit() + selftest_suites_pack4() + selftest_suites_submit() + selftest_suites_cutoff_guard() + selftest_suites_load() + selftest_suites_effective() + selftest_suites_applied() + selftest_suites_markers()
            + selftest_suites_scorers() + selftest_suites_fp() + selftest_suites_fork() + selftest_suites_packs()
            + selftest_suites_guard_sent() + selftest_suites_run_settings() + selftest_suites_fp_timing() + selftest_suites_history()
            + selftest_suites_fork_nosettings())


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_suites", [selftest_suites]))
