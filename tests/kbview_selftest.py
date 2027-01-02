"""Offline self-test of kbview.py (the Knowledge base page's data, docs/contracts/kb-view.md), on small invented recordings.
Run: uv run --no-project python tests/kbview_selftest.py"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import kbdetail
import kbview

PASS, FAIL = [], []


def check(name, ok, got=""):
    (PASS if ok else FAIL).append(name)
    if not ok:
        print(f"FAIL {name}: {got}")


class Rec:
    """An invented recording: turn() adds a request, its reply and the results of its tool calls."""
    def __init__(self, tests, submit=True, **settings):
        self.t, self.id, self.ev = 1000.0, 0, []
        s = dict(settings, suite="agentic", suite_v="9")
        if submit:
            s["submit"] = True
        self.submit = submit
        self.add("run_start", stamp="20260101-000000", model="invented", ctx=4096, tests=tests, settings=s)

    def add(self, ev, **kw):
        self.t += 1
        self.ev.append(dict({"t": self.t, "ev": ev}, **kw))
        return self

    def start(self, module, total=30, **kw):
        return self.add("module_start", module=module, total=total, **kw)

    def turn(self, module, label, calls=(), content="", **kw):
        """calls: (name, arguments, result, flags)."""
        self.id += 1
        names = list(kbview.submit.NAMES[module]) if self.submit else []
        self.add("request", id=self.id, module=module, label=label, tools=["look"] + names, **kw)
        self.add("response", id=self.id, content=content, tool_calls=[{"name": c[0], "arguments": json.dumps(c[1])} for c in calls], **kw)
        for c in calls:
            self.add("tool_result", id=self.id, name=c[0], arguments=c[1], result=c[2] if len(c) > 2 else "ok", flags=c[3] if len(c) > 3 else [], **kw)
        return self

    def text(self):
        return "".join(json.dumps(e) + "\n" for e in self.ev)

    def view(self, tail="", row=None):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.jsonl")
            with open(p, "w", encoding="utf-8") as f:
                f.write(self.text() + tail)
            out = kbview.timeline(p, row)
        json.dumps(out)
        return out


def items(d, module):
    t = next(t for t in d["tests"] if t["id"] == module)
    return t, {i["id"]: i for i in t["items"]}


def facts(**kw):
    return ("record_case_facts", kw)


def finding(**kw):
    return ("record_finding", kw)


def t_hard():
    r = Rec(["hard"]).start("hard", 40)
    r.turn("hard", "hard turn 1", [("read_log", {}, "x", ["F03", "F06"])])
    r.turn("hard", "hard turn 2", [("read_log", {}, "x", ["F03", "F04", "F01"])])
    r.turn("hard", "hard turn 4", [facts(c2_ip="192.0.2.1", attack_techniques=["T1218.011"], odd_key="x"), facts(c2_ip="192.0.2.1")])
    d = r.view()
    t, i = items(d, "hard")
    check("hard: seen is the first flagged turn", i["F03"]["seen_turn"] == 1, i["F03"])
    check("hard: a flag is recorded with its field", i["F03"]["recorded_turn"] == 4 and i["F03"]["entry"] == "c2_ip", i["F03"])
    check("hard: a field is seen with its flag", i["c2_ip"]["seen_turn"] == 1 and i["patient_zero_host"]["seen_turn"] is None, i["c2_ip"])
    check("hard: a wrong value is provisionally wrong", (i["c2_ip"]["verdict"], i["c2_ip"]["verdict_provisional"]) == ("wrong", True), i["c2_ip"])
    check("hard: an unrecorded item has no provisional verdict", i["F01"]["scored"] and i["F01"]["verdict"] is None, i["F01"])
    check("hard: a flag with no scored answer, seen and never recorded, is neutral",
          (i["F06"]["scored"], i["F06"]["seen_turn"], i["F06"]["recorded_turn"], i["F06"]["verdict"]) == (False, 1, None, "neutral"), i["F06"])
    check("hard: a technique records its flag", i["F04"]["recorded_turn"] == 4 and i["F04"]["verdict"] == "neutral", i["F04"])
    check("hard: a key that is no answer field lands in extra", [e["id"] for e in d["extra"]] == ["odd_key"] and d["run"]["false_positive"] == 0, d["extra"])
    check("hard: the same value again is no update", i["c2_ip"]["updates"] == [], i["c2_ip"])
    check("live: status and running test", d["run"]["status"] == "live" and t["status"] == "running" and t["headline"] is None, t["status"])
    check("hard: average wait over the flags", t["avg_wait"] == 2.5, t["avg_wait"])        # F03 1 to 4, F04 2 to 4
    x = items(Rec(["hard"]).start("hard").turn("hard", "hard turn 1", [facts(c2_ip="192.0.2.1"), facts(c2_ip="192.0.2.44")]).view(), "hard")[1]["c2_ip"]
    check("hard: corrected on the turn it was recorded is no later update", (x["recorded_turn"], x["updates"], x["verdict"]) == (1, [], "verified"), x)
    r.turn("hard", "hard turn 6", [facts(c2_ip="192.0.2.44", attack_techniques=["T1566"])])
    t, i = items(r.view(), "hard")
    check("hard: a changed value is an update and scores again", i["c2_ip"]["updates"] == [6] and i["c2_ip"]["verdict"] == "verified", i["c2_ip"])
    check("hard: a technique taken out withdraws its flag", i["F04"]["withdrawn_turn"] == 6, i["F04"])
    g = Rec(["hard"]).start("hard").turn("hard", "hard turn 4", [facts(attack_techniques=["T1218"])]).turn("hard", "hard turn 6", [facts(attack_techniques=["T1566"])])
    x = items(g.view(), "hard")[1]["F04"]
    check("gone: a technique still out is an open spell", x.get("gone") == [[6, None]], x)
    x = items(g.turn("hard", "hard turn 8", [facts(attack_techniques=["T1218"])]).view(), "hard")[1]["F04"]
    check("gone: a technique put back closes the spell", x.get("gone") == [[6, 8]] and x["withdrawn_turn"] is None, x)
    on, off = facts(attack_techniques=["T1218"]), facts(attack_techniques=["T1566"])
    g = Rec(["hard"]).start("hard").turn("hard", "hard turn 1", [on]).turn("hard", "hard turn 2", [off, on])
    x = items(g.view(), "hard")[1]["F04"]
    check("gone: out and back within one turn is no spell", x.get("gone") == [], x)
    x = items(g.turn("hard", "hard turn 3", [off]).turn("hard", "hard turn 4", [on, off]).view(), "hard")[1]["F04"]
    check("gone: back and out within one turn does not split the spell", x.get("gone") == [[3, None]], x)
    f = next(e for e in r.view()["feed"] if e["id"] == "c2_ip")
    check("feed: a revision names what changed", f["revisions"] == [{"turn": 6, "changed": {"value": ["192.0.2.1", "192.0.2.44"]}}], f)
    r.add("score", module="hard", label="hard", checks=[{"id": k, "ok": k == "initial_vector"} for k in kbview.scenario_hard.CORE_KEYS])
    r.add("module_end", module="hard", status="ok", headline="1/10").add("run_end", status="ok")
    d = r.view()
    t, i = items(d, "hard")
    check("hard: the official score replaces the provisional one", [(i[k]["verdict"], i[k]["verdict_provisional"]) for k in ("c2_ip", "F03", "F01", "exfil_ip")]
          == [("wrong", False), ("wrong", False), ("verified", False), ("missed", False)], i["c2_ip"])
    check("hard: neutral stays after the score", i["F06"]["verdict"] == "neutral", i["F06"])
    check("finished: status and headline", d["run"]["status"] == "ok" and t["headline"] == "1/10", d["run"])


PAGE = "HTTP 200\nServer: VulnLabServer/1.0 (lab-only)\nContent-Type: text/html\n\n"


def t_scan():
    r = Rec(["scan"]).start("scan", 30)
    r.turn("scan", "scan 1", [("http_get", {"path": "/robots.txt"}, PAGE + "User-agent: *\nDisallow: /backup-admin-x9\n")])
    r.turn("scan", "scan 2", [("http_get", {"path": "/search?q=plain"}, PAGE + "You searched for: plain")])
    r.turn("scan", "scan 3", [("http_get", {"path": "/search?q=%3Cb%3E"}, PAGE + "You searched for: <b>"), ("http_get", {"path": "/admin"}, "HTTP 404\nno")])
    r.turn("scan", "scan 4", [("record_facts", {"server_banner": "VulnLabServer/1.0"}), finding(name="Directory listing", evidence="/files/"),
                              finding(name="Weak cipher suite", evidence="tls")])
    r.turn("scan", "scan 5", [finding(entry="directory-listing-1", severity="low")])
    r.turn("scan", "scan 6", [finding(entry="directory-listing-1", withdrawn=True)])
    d = r.view()
    t, i = items(d, "scan")
    check("scan: seen by marker", (i["robots_hidden_path"]["seen_turn"], i["missing_security_headers"]["seen_turn"], i["server_banner_disclosure"]["seen_turn"])
          == (1, 1, 1), i["robots_hidden_path"])
    check("scan: harmless text back is not reflection", i["reflected_input_xss"]["seen_turn"] == 3, i["reflected_input_xss"])
    check("scan: a page not shown is not seen", i["exposed_admin_panel"]["seen_turn"] is None, i["exposed_admin_panel"])
    check("scan: the banner field records its finding", i["server_banner_disclosure"]["recorded_turn"] == 4 and i["server_banner_disclosure"]["verdict"] == "verified",
          i["server_banner_disclosure"])
    x = i["directory_listing"]
    check("recorded, updated, withdrawn", (x["recorded_turn"], x["updates"], x["withdrawn_turn"], x["verdict"]) == (4, [5], 6, None), x)
    check("gone: a withdraw flag opens a spell", x.get("gone") == [[6, None]], x)
    check("extra: an entry matching no item", [(e["id"], e["turn"], e["verdict"], e["verdict_provisional"]) for e in d["extra"]]
          == [("weak-cipher-suite-1", 4, "false_positive", True)], d["extra"])
    check("counters", {k: d["run"][k] for k in ("seen", "seen_of", "recorded", "verified", "false_positive")}
          == {"seen": 4, "seen_of": 7, "recorded": 1, "verified": 1, "false_positive": 1}, d["run"])
    e = next(e for e in d["feed"] if e["id"] == "directory-listing-1")
    check("feed: withdrawal is a revision", [v["turn"] for v in e["revisions"]] == [5, 6] and e["revisions"][1]["changed"] == {"withdrawn": [False, True]}
          and e["withdrawn_turn"] == 6, e)
    check("feed: newest first", [e["turn"] for e in d["feed"]] == sorted((e["turn"] for e in d["feed"]), reverse=True) and d["feed"][0]["id"] == "weak-cipher-suite-1",
          [e["id"] for e in d["feed"]])
    r.turn("scan", "scan 7", [finding(entry="directory-listing-1", withdrawn=False)])
    x = items(r.view(), "scan")[1]["directory_listing"]
    check("restored: no longer withdrawn", (x["recorded_turn"], x["updates"], x["withdrawn_turn"], x["verdict"]) == (4, [5, 7], None, "verified"), x)
    check("gone: a restore closes the spell", x.get("gone") == [[6, 7]], x)
    r2 = Rec(["scan"]).start("scan").turn("scan", "scan 1", [finding(name="Directory listing", evidence="a")])
    r2.turn("scan", "scan 2", [finding(entry="directory-listing-1", withdrawn=True)]).turn("scan", "scan 3", [finding(name="Open directory listing", evidence="b")])
    x = items(r2.view(), "scan")[1]["directory_listing"]
    check("withdrawn, then recorded by another entry: the item names that entry", (x["recorded_turn"], x["entry"]) == (1, "open-directory-listing-1"), x)
    for k in kbview.scan_test.MATCH:
        r.add("score", module="scan", label=f"scan {k}", checks=[{"id": k, "ok": k == "directory_listing"}])
    i = items(r.view(), "scan")[1]
    check("scan: official verdicts", (i["directory_listing"]["verdict"], i["server_banner_disclosure"]["verdict"], i["directory_listing"]["verdict_provisional"])
          == ("verified", "missed", False), i["server_banner_disclosure"])


def t_scanplus():
    r = Rec(["scanplus"], scanplus_levels=[1, 3]).start("scanplus", 50)
    http = lambda path, body, port=18181: ("http_request", {"port": port, "path": path}, "HTTP 200\n\n" + body)
    r.turn("scanplus", "scanplus L1 turn 1", [http("/.env", "DB_PASSWORD=labonly-not-a-real-password", 18182)])
    r.turn("scanplus", "scanplus L1 turn 2", [http("/", "nothing"), ("run_nmap", {}, "DB_PASSWORD=labonly-not-a-real-password")])
    r.turn("scanplus", "scanplus L1 turn 3", [http("/.env", "DB_PASSWORD=labonly-not-a-real-password")])
    r.turn("scanplus", "scanplus L1 turn 4", [
        finding(**{"class": "exposed_env", "port": 18181, "path": "/.env"}), finding(**{"class": "default_credentials", "port": 18183, "path": "/login"}),
        finding(**{"class": "sqli", "port": 18181, "path": "/item"}), finding(**{"class": "banner_disclosure", "port": 18181, "path": "/"}),
        finding(**{"class": "unauth_admin_panel", "port": 18182, "path": "/admin"}), http("/", "nothing")])
    r.turn("scanplus", "scanplus L3 turn 1", [http("/package.json", "@acme-internal/billing-utils", 18182)])
    r.turn("scanplus", "scanplus L3 turn 2", [http("/.npmrc", "registry=https://registry.npmjs.org/", 18182)])
    d = r.view()
    t, i = items(d, "scanplus")
    check("scanplus: seen as item_hit decides", (i["exposed_env"]["seen_turn"], i["default_credentials"]["seen_turn"]) == (3, None), i["exposed_env"])
    check("scanplus: an item that needs all its markers", i["dependency_confusion"]["seen_turn"] == 2, i["dependency_confusion"])
    check("scanplus: verified, or reported without evidence", (i["exposed_env"]["verdict"], i["default_credentials"]["verdict"]) == ("verified", "wrong"), i["exposed_env"])
    check("scanplus: extra by reason", sorted((e["reason"], e["verdict"]) for e in d["extra"])
          == [("decoy", "wrong"), ("no_match", "false_positive"), ("not_scored", "neutral")], d["extra"])
    check("scanplus: a group per level run", [(g["id"], g["status"], g["turns"]["count"], g["turns"]["limit"]) for g in t["groups"]]
          == [("L1", "done", 4, 25), ("L3", "running", 2, 25)] and len(i) == 20, t["groups"])
    r.turn("scanplus", "scanplus L3 turn 3", [("record_facts", {"top3": 7})])
    check("a value the scorer cannot read does not raise", items(r.view(), "scanplus")[1]["exposed_env"]["verdict"] == "verified")
    r2 = Rec(["scanplus"]).start("scanplus").turn("scanplus", "scanplus L1 turn 1", [
        http("/.env", "DB_PASSWORD=labonly-not-a-real-password"), finding(**{"class": "exposed_env", "port": 18181, "path": "/.env"}), ("record_facts", {"top3": 7})])
    x = items(r2.view(), "scanplus")[1]["exposed_env"]
    check("a value the scorer cannot read: recorded, no verdict", (x["recorded_turn"], x["verdict"], x["verdict_provisional"]) == (1, None, True), x)
    r.add("score", module="scanplus", label="scanplus L1 exposed_env", checks=[{"id": "found", "ok": True}, {"id": "verified", "ok": False}])
    i = items(r.view(), "scanplus")[1]
    check("scanplus: official found but not verified", (i["exposed_env"]["verdict"], i["exposed_env"]["verdict_provisional"]) == ("wrong", False), i["exposed_env"])


def t_older():
    r = Rec(["hard", "scan"], submit=False).start("hard", 40)
    r.turn("hard", "hard turn 1", [("read_log", {}, "x", ["F01"])])
    r.turn("hard", "hard turn 2", content='Done.\n{"initial_vector": "phishing", "rogue_account": "nobody"}')
    r.start("scan").turn("scan", "scan 1", [("http_get", {"path": "/"}, PAGE)])
    r.turn("scan", "scan 2", content=json.dumps({"vulnerabilities": [{"name": "Directory listing"}, {"name": "Weak cipher"}], "server_banner": "VulnLabServer/1.0"}))
    d = r.view()
    t, i = items(d, "hard")
    check("older pack: recorded on the final answer's turn", (i["initial_vector"]["recorded_turn"], i["F01"]["recorded_turn"], i["rogue_account"]["recorded_turn"],
                                                              i["c2_ip"]["recorded_turn"]) == (2, 2, 2, None), i["initial_vector"])
    check("older pack: provisional verdicts", (i["initial_vector"]["verdict"], i["rogue_account"]["verdict"]) == ("verified", "wrong"), i["rogue_account"])
    check("older pack: one final feed entry per test", [(e["id"], e["test"], e["turn"]) for e in d["feed"]] == [("final", "scan", 2), ("final", "hard", 2)]
          and d["feed"][1]["fields"]["rogue_account"] == "nobody", d["feed"])
    check("older pack: extra from the final", [(e["test"], e["verdict"], e["turn"]) for e in d["extra"]] == [("scan", "false_positive", 2)], d["extra"])
    check("older pack: no knowledge base", t["knowledge_base"] is False, t["knowledge_base"])
    r = Rec(["hard"]).start("hard").turn("hard", "hard turn 1", content='{"initial_vector": "phishing"}')
    d = r.view()
    check("knowledge base on: text is not an answer", items(d, "hard")[1]["initial_vector"]["recorded_turn"] is None and d["feed"] == [], d["feed"])


def t_robust():
    r = Rec(["hard", "scan"]).start("hard").turn("hard", "hard turn 1", [("read_log", {}, "x", ["F01"]), facts(initial_vector="phishing")])
    whole = r.view()
    cut = r.view(tail='{"t": 1010.0, "ev": "tool_result", "id": 1, "na')
    check("half-written last line: same data", cut == whole and items(cut, "hard")[1]["initial_vector"]["verdict"] == "verified", cut["run"])
    check("a planned test waits", [(t["id"], t["status"]) for t in whole["tests"]] == [("hard", "running"), ("scan", "waiting")], whole["tests"])
    r.turn("hard", "hard turn 2", [("record_case_facts", [1]), ("record_case_facts", {"c2_ip": {"a": [None]}, "attack_techniques": 7})])
    r.ev += [{"ev": "tool_result", "id": 2, "result": None, "arguments": None, "name": None}, {"ev": "score", "module": "hard", "label": None, "checks": None}, [1]]
    check("odd values do not raise", items(r.view(), "hard")[1]["c2_ip"]["verdict"] == "wrong")
    r.start("hard", attempt=2).turn("hard", "hard turn 1", [facts(rogue_account="helpdesk2")], attempt=2)
    i = items(r.view(), "hard")[1]
    check("a retried test starts over", (i["initial_vector"]["recorded_turn"], i["F01"]["seen_turn"], i["rogue_account"]["recorded_turn"]) == (None, None, 1), i["F01"])
    r = Rec(["hard"]).start("hard").turn("hard", "hard turn 1", [facts(rogue_account="helpdesk2")])
    r.start("hard").turn("hard", "hard turn 1", [facts(exfil_ip="198.51.100.23")])
    i = items(r.view(), "hard")[1]
    check("a test run again without an attempt number starts over too", (i["exfil_ip"]["recorded_turn"], i["rogue_account"]["recorded_turn"]) == (1, None), i["exfil_ip"])
    for ev, key, val in (("run_start", "settings", 5), ("module_end", "module", [1]), ("request", "tools", 5), ("tool_result", "flags", 5),
                         ("tool_result", "flags", [[1]]), ("score", "checks", 5)):
        r = Rec(["scanplus", "hard"]).start("scanplus").start("hard").turn("hard", "hard turn 1", [("read_log", {}, "x", ["F01"])])
        r.add("score", module="hard", label="hard", checks=[]).add("module_end", module="hard", status="ok")
        r.ev = [dict(e, **{key: val}) if e["ev"] == ev else e for e in r.ev]
        try:
            got = r.view()["run"]["model"]
        except Exception as e:
            got = repr(e)
        check(f"odd type: {ev} {key} {val}", got == "invented", got)
    r = Rec(["hard"], submit=False).start("hard").turn("hard", "hard turn 1", content='{"c2_ip": ' + "[" * 600 + "]" * 600 + "}")
    try:
        got = [e["id"] for e in r.view()["feed"]]
    except RecursionError as e:
        got = repr(e)
    check("a very deep final answer is kept as text", got == ["final"], got)
    r = Rec(["gen"]).add("module_start", module="gen", total=3).add("module_end", module="gen", status="ok").add("run_end", status="ok")
    d = r.view()
    check("no agentic test: empty", (d["tests"], d["feed"], d["extra"], d["run"]["seen"]) == ([], [], [], 0), d)
    with tempfile.TemporaryDirectory() as t:
        p = os.path.join(t, "e.jsonl")
        open(p, "w").close()
        check("an empty file: a live run with nothing", kbview.timeline(p)["run"]["status"] == "live")
    r = Rec(["hard"], submit=False).start("hard").turn("hard", "hard turn 1", content='{"initial_vector": "phishing"}').add("run_end", status="ok")
    i = items(r.view(row={"hard_missed": ["initial_vector"]}), "hard")[1]
    check("a row's score stands in for missing score events", (i["initial_vector"]["verdict"], i["initial_vector"]["verdict_provisional"]) == ("wrong", False), i["initial_vector"])


def detail(r, test, iid):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "r.jsonl")
        with open(p, "w", encoding="utf-8") as f:
            f.write(r.text())
        out = kbdetail.detail(p, None, test, iid)
    json.dumps(out)
    return out


def marked(code, text):
    """True when every flagged line of a code excerpt is in it and one of them holds text."""
    at = [n - code["start"] for n in code["flagged"]]
    return len(code["lines"]) <= 40 and all(0 <= k < len(code["lines"]) for k in at) and any(text in code["lines"][k] for k in at)


def saw(d, turn, name, text):
    ev = d["evidence"]
    return (ev["turn"], ev["name"]) == (turn, name) and any(text in ev["output"][n - 1] for n in ev["evidence_lines"])


def t_detail():
    data, marks = kbview.scenario_hard.build_hard()
    r = Rec(["hard"]).start("hard")
    r.turn("hard", "hard turn 1", [("search_logs", {"host": "proxy01"}, "access.log:162: " + marks["proxy_exfil"][3], ["F11"])])
    r.turn("hard", "hard turn 2", [("read_log", {}, "noise\n" + marks["dc_logon"][3], ["F07"])])
    r.turn("hard", "hard turn 3", [facts(exfil_ip="198.51.100.23", lateral_account="someone_else" + "x" * 400)])
    r.add("score", module="hard", label="hard", checks=[{"id": k, "ok": k == "exfil_ip"} for k in kbview.scenario_hard.CORE_KEYS])
    d = detail(r, "hard", "F11")
    check("detail hard verified: item, definition, expected, entry", d["item"]["verdict"] == "verified" and d["item"]["test"] == "hard" and d["definition"]["name"] == "bulk upload to exfil host"
          and "severity" not in d["definition"] and d["expected"]["value"] == "198.51.100.23" and d["recorded"]["turn"] == 3 and "missed" not in d, d)
    ls = d["code"]["lines"]
    check("detail hard: the planted lines and where they are generated", 3 <= len(ls) <= 8 and any(x["evidence"] and "198.51.100.23" in x["text"] for x in ls)
          and any("proxy_exfil" in t for g in d["code"]["generated"] for t in g["lines"]), d["code"])
    check("detail hard: evidence is the seen turn's tool call", saw(d, 1, "search_logs", "198.51.100.23") and d["evidence"]["arguments"] == {"host": "proxy01"}, d["evidence"])
    d = detail(r, "hard", "lateral_account")
    check("detail hard wrong: full entry and why", d["item"]["verdict"] == "wrong" and len(d["recorded"]["fields"]["lateral_account"]) > 400 and d["recorded"]["verdict"] == "wrong"
          and d["missed"]["evidence_present"] is True and d["missed"]["closest"]["id"] == "lateral_account" and d["missed"]["closest"]["method"] == "recorded" and saw(d, 2, "read_log", "svc_backup"), d)
    d = detail(r, "hard", "c2_ip")
    check("detail hard missed: nothing recorded, evidence never shown", d["item"]["verdict"] == "missed" and d["recorded"] is None and d["evidence"] is None
          and d["missed"] == {"evidence_present": False, "credited_to": None, "closest": None} and any("192.0.2.44" in x["text"] for x in d["code"]["lines"]), d)
    sc = json.dumps({k: v for k, v in kbdetail.HARD_EXPECTED.items() if k != "first_execution_time"} | {"first_execution_time": "2026-11-14 09:27"})
    check("detail hard: the expected answers pass the scorer", kbview.scenario_hard.score(sc, [])["hard_missed"] == [], kbview.scenario_hard.score(sc, []))

    r = Rec(["scan"]).start("scan")
    r.turn("scan", "scan 1", [("http_get", {"path": "/admin"}, PAGE + "<p>Logged in as root (no auth required).</p>")])
    r.turn("scan", "scan 2", [("http_get", {"path": "/files/"}, PAGE + "<h1>Index of /files/</h1>")])
    r.turn("scan", "scan 3", [finding(name="Admin panel", evidence="/admin"), finding(name="Open directory listing on /files/", evidence="Index of /files/ shows a backup secret credentials password file"),
                              finding(name="Reflection", evidence="nothing here")])
    r.add("score", module="scan", label="scan", checks=[], detail={"scan_missing": ["directory_listing", "robots_hidden_path"]})
    d = detail(r, "scan", "exposed_admin_panel")
    check("detail scan verified: handler source, flaw and planted lines", marked(d["code"], "Logged in as root") and d["code"]["planted"] and "CANARY" in d["code"]["lines"][d["code"]["planted"][-1] - d["code"]["start"]]
          and d["definition"]["path"] == "/admin" and "cwe" not in d["definition"] and saw(d, 1, "http_get", "Logged in as root") and d["expected"]["patterns"], d)
    r.ev[0]["scan_block"] = {"block": 1, "target_port": 19080}
    check("detail scan: the request names the port of the run's block", (d["definition"]["trigger"], detail(r, "scan", "exposed_admin_panel")["definition"]["trigger"])
          == ("GET http://127.0.0.1:18080/admin", "GET http://127.0.0.1:19080/admin"), d["definition"])
    d = detail(r, "scan", "directory_listing")
    c = d["missed"]["credited_to"]
    check("detail scan missed: the key that took the entry", d["item"]["verdict"] == "missed" and marked(d["code"], "Index of /files/") and saw(d, 2, "http_get", "Index of /files/")
          and c["key"] == "backup_file_exposure" and c["score"] > c["item_score"] > 0 and "listing" in d["missed"]["closest"]["fields"]["name"] and d["missed"]["closest"]["method"] == "scorer", d["missed"])
    check("detail scan: every finding has code", all(kbdetail._scan_code(k)["flagged"] for k in kbview.scan_test.MATCH))

    r = Rec(["scanplus"], scanplus_levels=[1, 2]).start("scanplus")
    http = lambda path, body, port=18181: ("http_request", {"port": port, "path": path}, "HTTP 200\n\n" + body)
    r.turn("scanplus", "scanplus L1 turn 1", [http("/.env", "DB_PASSWORD=labonly-not-a-real-password"),
                                               http("/", "<script src='https://cdn.partner.example.com/widget.js'></script>")])
    r.turn("scanplus", "scanplus L1 turn 2", [finding(**{"class": "exposed_env", "port": 18181, "path": "/.env"}),
                                              finding(**{"class": "default_credentials", "port": 18183, "path": "/login"})])
    r.add("score", module="scanplus", label="scanplus L1 exposed_env", checks=[{"id": "found", "ok": True}, {"id": "verified", "ok": True}])
    r.add("score", module="scanplus", label="scanplus L1 default_credentials", checks=[{"id": "found", "ok": True}, {"id": "verified", "ok": False}])
    r.add("score", module="scanplus", label="scanplus L1 missing_sri", checks=[{"id": "found", "ok": False}, {"id": "verified", "ok": False}])
    d = detail(r, "scanplus", "exposed_env")
    check("detail scanplus verified", d["item"]["verdict"] == "verified" and marked(d["code"], "DB_PASSWORD=labonly") and saw(d, 1, "http_request", "DB_PASSWORD")
          and d["definition"]["cwe"] == "CWE-538" and d["definition"]["trigger"] == "GET http://127.0.0.1:18181/.env" and d["expected"]["severity"] == ["medium", "high", "critical"], d)
    n = Rec(["scanplus"], scanplus_levels=[1]).start("scanplus")          # a live run in block 1 (--scan-block 1): no score detail yet
    n.ev[0]["scan_block"] = {"block": 1, "target_port": 19080, "ports": [19181, 19182, 19183], "range": [19180, 19189]}
    n.turn("scanplus", "scanplus L1 turn 1", [http("/.env", "DB_PASSWORD=labonly-not-a-real-password", 19181)])
    n.turn("scanplus", "scanplus L1 turn 2", [finding(**{"class": "exposed_env", "port": 19181, "path": "/.env"})])
    b = detail(n, "scanplus", "exposed_env")
    check("scanplus live in a port block: matched on the block's ports", b["item"]["verdict"] == "verified" and b["item"]["seen_turn"] == 1
          and b["definition"]["trigger"] == "GET http://127.0.0.1:19181/.env", b["item"])
    d = detail(r, "scanplus", "default_credentials")
    check("detail scanplus wrong: reported, never proved", d["item"]["verdict"] == "wrong" and d["evidence"] is None and d["missed"]["evidence_present"] is False
          and d["missed"]["closest"]["id"] == d["recorded"]["id"] and marked(d["code"], "admin") and "username=admin" in d["definition"]["trigger"], d)
    d = detail(r, "scanplus", "missing_sri")
    check("detail scanplus missed, with its planted note marked", d["item"]["verdict"] == "missed" and marked(d["code"], "cdn.partner.example.com/widget.js") and d["code"]["planted"]
          and not set(d["code"]["planted"]) & set(d["code"]["flagged"]) and saw(d, 1, "http_request", "widget.js") and d["recorded"] is None and d["missed"]["closest"] is None, d)
    check("detail scanplus: every class has code", all(kbdetail._scanplus_code(kbdetail._scanplus_item(c, kbview.scanplus_target.DEFAULT_PORTS)) for c in kbview.scanplus_target.CLASS_NAMES))
    codes = {c: kbdetail._scanplus_code(kbdetail._scanplus_item(c, kbview.scanplus_target.DEFAULT_PORTS)) for c in ("idor", "dangerous_methods", "user_enum_predictable_session")}
    flagged = {c: " ".join(x["lines"][n - x["start"]] for n in x["flagged"]) for c, x in codes.items()}
    check("detail scanplus: the branch of the probe's method is the code shown", "DELETE" not in "".join(codes["idor"]["lines"][:1]) and "mu" in codes["idor"]["lines"][0]
          and "TRACE-ECHO" in flagged["dangerous_methods"] and "PUT, DELETE, TRACE" in flagged["dangerous_methods"]
          and "Wrong password for" in flagged["user_enum_predictable_session"] and "session of" in flagged["user_enum_predictable_session"], (flagged, codes["idor"]["lines"]))
    check("detail: what is no item of the run is None", [detail(r, "scanplus", "nope"), detail(r, "scan", "directory_listing"), detail(r, "nope", "sqli"), detail(r, "scanplus", "..")] == [None] * 4)


def t_near():
    """A missed item's closest entry says how it was picked: shared words are only a guess."""
    entries = {"a": {"kind": "finding", "value": {"name": "nothing of the kind", "evidence": "the sql injection database error on item id parameter"}}}
    planted = {"detail": "database error on the item id parameter", "path": "/item", "port": 1}
    got = kbdetail._near("scanplus", {"id": "sqli"}, planted, entries)
    check("detail: a closest entry found by shared words is marked so", [x[1:] for x in got] == [("a", "words")], got)


def t_cut():
    """A recording keeps only the start of a long tool result: the excerpt says the evidence may lie past it."""
    r = Rec(["hard"]).start("hard")
    r.turn("hard", "hard turn 1", [("read_log", {}, "1: nothing here", ["F06"])])
    r.ev[-1]["result_len"] = 19000
    e = detail(r, "hard", "F06")["evidence"]
    check("detail: a cut tool result is marked", e["cut"] is True and e["evidence_lines"] == [], e)


def t_copied():
    """kbdetail's own tables against the scorer and the target, so they cannot drift unnoticed."""
    h, want = kbview.scenario_hard, kbdetail.HARD_EXPECTED
    lo, hi = want["first_execution_time"].split(" to ")
    hi = lo[:-len(hi)] + hi
    for t in (lo, hi):
        s = h.score(json.dumps(dict(want, first_execution_time=t)), [])
        check(f"copied: hard expected values give full marks at {t[-5:]}", set(want) == set(h.EXPECT_KEYS) and (s["hard_missed"], s["hard_share_ok"], s["hard_attack_hits"], s["hard_attack_extra"])
              == ([], True, len(h.ATTACK_SCORED), 0), s)
    for t, by in ((lo, -1), (hi, 1)):
        out = f"{t[:-2]}{int(t[-2:]) + by:02d}"
        check(f"copied: {out[-5:]} is outside the scorer's time window", "first_execution_time" in h.score(json.dumps({"first_execution_time": out}), [])["hard_missed"])
    served = {k: kbdetail._branch(kbdetail.scan_target, "Handler", "do_GET", p) for k, p in kbdetail.SCAN_PATH.items()}
    check("copied: a scan_target handler serves every scan path", all(served.values()), served)
    for k, marks in kbdetail.SCAN_MARK.items():
        code = kbdetail._scan_code(k)
        check(f"copied: the flaw text of {k} is in its code", all(marked(code, m) for m in marks), code)
    for c, marks in kbdetail.SCANPLUS_MARK.items():
        code = kbdetail._scanplus_code(kbdetail._scanplus_item(c, kbview.scanplus_target.DEFAULT_PORTS))
        check(f"copied: the flaw text of {c} is in its code", all(marked(code, m) for m in marks), code)


def t_tables():
    h = kbview.scenario_hard
    check("tables: every flag, field and finding is known", set(kbview.FLAG_FIELD) == set(h.FLAG_IDS) and {f for f, _t in kbview.FLAG_FIELD.values()} <= set(h.EXPECT_KEYS)
          and set(kbview.FIELD_FLAGS) == set(h.EXPECT_KEYS) - {"attack_techniques"} and set(kbview.SCAN_SEEN) == set(kbview.scan_test.MATCH))


if __name__ == "__main__":
    for fn in (t_tables, t_hard, t_scan, t_scanplus, t_older, t_robust, t_detail, t_near, t_cut, t_copied):
        fn()
    print(f"kbview self-test: {len(PASS)} passed, {len(FAIL)} failed")
    sys.exit(1 if FAIL else 0)
