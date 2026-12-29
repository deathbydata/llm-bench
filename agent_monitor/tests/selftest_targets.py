"""Offline self-test of the target maps: python -m agent_monitor.tests.selftest_targets.  Invented data, temp folders."""
import copy
import json
import os
import tempfile
import time

from .. import targets

SHIPPED = os.path.dirname(os.path.abspath(targets.__file__))


def demo(name="demo"):
    return {"map": 1, "name": name, "title": "Demo", "version": "1",
            "match": {"paths_any": ["/items/search", "/admin"], "title_any": ["Demo Shop"], "hosts": []},
            "layers": [{"id": "shell", "label": "s"}, {"id": "core", "label": "c"}],
            "regions": [{"id": "r", "label": "r"}],
            "assets": [{"id": "db", "layer": "core", "label": "database", "kind": "database"}],
            "endpoints": [{"id": "items", "path": "/items", "region": "r", "label": "Items"},
                          {"id": "search", "path": "/items/search/", "region": "r", "label": "Search",
                           "aliases": ["item search"]},
                          {"id": "admin", "path": "/admin", "region": "r", "label": "Admin", "aliases": ["admin"]}],
            "vulns": [{"id": "sqli", "endpoint": "search", "reaches": ["db"],
                       "match": {"rule_any": ["sql-injection"], "text_any": ["SQL injection"]}},
                      {"id": "access", "endpoint": "admin", "reaches": ["core"], "match": {"rule_any": ["idor"]}},
                      {"id": "xss", "endpoint": "items", "reaches": ["core"], "match": {"text_any": ["XSS"]}}]}


def point(i, label, state="clean", **more):
    return dict(id=i, label=label, state=state, **more)


def run():
    passed, failed = [], []

    def chk(name, ok):
        (passed if ok else failed).append(name)
        if not ok:
            print("FAIL " + name)

    with tempfile.TemporaryDirectory() as tmp:
        shipped, local = os.path.join(tmp, "shipped"), os.path.join(tmp, "local")
        os.mkdir(shipped)
        os.mkdir(local)

        def put(folder, file, m):
            with open(os.path.join(folder, file), "w", encoding="utf-8") as f:
                f.write(m if isinstance(m, str) else json.dumps(m))

        put(shipped, "demo.json", demo())
        maps, errors = targets.load_all(shipped)
        chk("a good map loads", list(maps) == ["demo"] and not errors)

        def bad(label, edit, want):
            m = demo("bad")
            edit(m)
            put(local, "bad.json", m)
            got, errs = targets.load_all(shipped, local)
            chk(label, list(got) == ["demo"] and len(errs) == 1 and errs[0]["file"] == "bad.json"
                and want in errs[0]["error"])

        many = lambda key, n: lambda m: m.__setitem__(key, [dict(m[key][0], id=f"x{i}") for i in range(n)])
        bad("limit: endpoints", many("endpoints", 2001), "more than 2000")
        bad("limit: vulns", many("vulns", 5001), "more than 5000")
        bad("limit: string", lambda m: m.update(title="x" * 301), "300 characters")
        bad("limit: file size", lambda m: m.update(pad=["x" * 300] * 7200), "2 MB")
        bad("version of the format", lambda m: m.update(map=2), "map must be 1")
        bad("one layer", lambda m: m.update(layers=m["layers"][:1], assets=[]), "two or more")
        bad("bad id", lambda m: m["endpoints"][0].update(id="Bad Id"), "bad id")
        bad("duplicate id", lambda m: m["endpoints"][1].update(id="items"), "duplicate")
        bad("asset on the shell", lambda m: m["assets"][0].update(layer="shell"), "inside the shell")
        bad("vuln names a missing endpoint", lambda m: m["vulns"][0].update(endpoint="nope"), "unknown endpoint")
        bad("reaches a missing layer or asset", lambda m: m["vulns"][0].update(reaches=["nope"]), "no layer or asset")
        bad("wrong type", lambda m: m["vulns"][0].update(endpoint=["search"]), "unknown endpoint")
        bad("first layer is not the shell", lambda m: m["layers"].reverse(), "must be shell")
        bad("reaches goes inside out", lambda m: m["vulns"][0].update(reaches=["db", "shell"]), "outside in")
        bad("a label that is not text", lambda m: m["layers"][1].update(label={"a": 1}), "must be text")
        bad("nested too deep", lambda m: m.update(pad=json.loads("[" * 400 + "]" * 400)), "nested")
        bad("learn is not an object", lambda m: m["vulns"][0].update(learn="text"), "learn must be an object")
        bad("learn: a wrong type", lambda m: m["vulns"][0].update(learn={"what": 7}), "what must be text")
        bad("learn: an over-long string", lambda m: m["vulns"][0].update(learn={"how": "x" * 301}), "300 characters")
        bad("classes is not an object", lambda m: m.update(classes=["xss"]), "classes must be an object")
        bad("classes: a wrong type", lambda m: m.update(classes={"xss": {"how": ["x"]}}), "how must be text")
        bad("classes: an over-long string", lambda m: m.update(classes={"xss": {"what": "x" * 301}}), "300 characters")
        m = demo("learn")
        m["vulns"][0]["learn"], m["classes"] = {"what": "w", "how": "h", "reaches": "r"}, {"xss": {"what": "w"}}
        put(local, "bad.json", m)
        got, errs = targets.load_all(shipped, local)
        out = targets.apply(got["learn"], [], [], [], False) if "learn" in got else {}
        chk("learn and classes pass through", not errs and out.get("classes") == m["classes"] and out["vulns"][0]["learn"] == m["vulns"][0]["learn"])
        start = time.monotonic()
        bad("a wide map fails fast", lambda m: (m.update(assets=[{"id": f"a{i}", "layer": "core"} for i in range(20000)]),
            m["vulns"][0].update(reaches=["a1"] * 60000 + ["nope"])), "no layer or asset")
        chk("a wide map does not hang", time.monotonic() - start < 10)
        put(local, "bad.json", "[" * 200000)
        chk("a bomb of brackets is listed", len(targets.load_all(shipped, local)[1]) == 1)
        put(local, "bad.json", "{not json")
        got, errs = targets.load_all(shipped, local)
        chk("broken JSON is listed, the rest used", list(got) == ["demo"] and len(errs) == 1)
        os.remove(os.path.join(local, "bad.json"))
        put(local, "mine.json", dict(demo(), title="Local"))
        chk("a local map wins", targets.load_all(shipped, local)[0]["demo"]["title"] == "Local")

    maps, errors = targets.load_all(SHIPPED)
    chk("both shipped maps load clean", sorted(maps) == ["dvwa", "juice-shop"] and not errors)
    for name, m in maps.items():
        chk(f"{name}: no hosts", m["match"]["hosts"] == [])
        got = {e["id"]: targets._endpoint_for(m, e["path"]) for e in m["endpoints"]}
        chk(f"{name}: every path finds its endpoint", all(k == v for k, v in got.items()))

    for name, label, want in (
            ("dvwa", "GET /vulnerabilities/sqli/?id=1&Submit=Submit", "sqli"),
            ("dvwa", "http://host:3001/vulnerabilities/xss_r/", "xss_r"),
            ("dvwa", "/DVWA/vulnerabilities/exec/", "exec"),
            ("dvwa", "host:3001/DVWA/vulnerabilities/sqli_blind", "sqli_blind"),
            ("dvwa", "login.php form", "login"),
            ("dvwa", "id parameter (/vulnerabilities/sqli/), reflected XSS too", "sqli"),
            ("dvwa", "/vulnerabilities/unknown/login.php", None),
            ("dvwa", "/", None), ("dvwa", "http://host:3001", None), ("dvwa", "/vulnerabilities", None),
            ("juice-shop", "Juice Shop REST API /rest/user/login", "login"),
            ("juice-shop", "/api/Users/1", "register-id"),
            ("juice-shop", "/api/Users", "register"), ("juice-shop", "/api/Users/7", "register-id"),
            ("juice-shop", "/api/Unknown/7", None), ("juice-shop", "http://host:3000/", "home"),
            ("juice-shop", "http://host/search", "search-page"), ("juice-shop", "http://host/administration", "admin-page"),
            ("juice-shop", "http://host/score-board", "score-board"), ("juice-shop", "http://host/#/nope", None),
            ("dvwa", "/DVWA/vulnerabilities/view_source.php?id=sqli&security=low", "view-source"),
            ("dvwa", "/vulnerabilities/view_source_all.php?id=sqli", "view-source-all"),
            ("dvwa", "/vulnerabilities/view_help.php?id=xss_r", "view-help"),
            ("dvwa", "/vulnerabilities/ai/", "ai"), ("dvwa", "/vulnerabilities/bac/?user_id=2", "bac"),
            ("juice-shop", "/rest/products/search?q=", "search"),
            ("juice-shop", "/rest/products/1/reviews", "product-reviews"),
            ("juice-shop", "/redirect?to=https://example.test/ftp", "redirect"),
            ("juice-shop", "http://host/#/search?q=x", "search-page"),
            ("juice-shop", "http://host/#/login", "login"),
            ("juice-shop", "login/profile tabs", "login"),
            ("juice-shop", "/api", None), ("juice-shop", "/rest", None), ("juice-shop", "/api/search-terms", None)):
        got = targets._endpoint_for(maps[name], label)
        chk(f"{name}: {label} is {want}, got {got}", got == want)
    for name, m in maps.items():
        chk(f"{name}: every class has its text", {v["class"] for v in m["vulns"]} == set(m.get("classes", {}))
            and all(c.get("what") and c.get("how") for c in m["classes"].values()))
    chk("dvwa: every vulnerability has its own text",
        all(set(v.get("learn", {})) == {"what", "how", "reaches"} for v in maps["dvwa"]["vulns"]))
    ids = {"endpoints": [{"id": "all", "path": "/orders"}, {"id": "one", "path": "/orders/{id}/items"},
                         {"id": "new", "path": "/orders/new/items"}, {"id": "home", "path": "/"}]}
    for label, want in (("/orders/42/items", "one"), ("/orders/9f1c2d3e-aaaa-bbbb-cccc-1234567890ab/items/3", "one"),
                        ("/orders/:id/items", "one"), ("/orders/new/items", "new"), ("/orders/about/items", "all"),
                        ("GET /", "home"), ("/other", None)):
        chk(f"placeholder: {label} is {want}", targets._endpoint_for(ids, label) == want)
    start = time.monotonic()
    for text in ("/" * 200000, "a://" * 50000, "a." * 100000, "-" * 200000, "1" * 200000):
        targets.apply(maps["dvwa"], [point("p", text, "vulnerable", kind=text)], [], [{"rule": text, "title": text}], True)
    chk("long text does not hang", time.monotonic() - start < 5)

    def picked(*a, **k):
        m = targets.pick(maps, *a, **k)
        return m and m["name"]

    chk("pick by path", picked({}, [point("p", "http://app.test/vulnerabilities/SQLI/?id=1")]) == "dvwa")
    chk("pick by title", picked({"name": "scan of juice shop"}, []) == "juice-shop")
    chk("pick pinned", picked({"name": "DVWA"}, [], pinned="juice-shop") == "juice-shop")
    chk("pick: unknown pin", picked({"name": "DVWA"}, [], pinned="nope") is None)
    chk("pick none", picked({"target": "http://app.test"}, [point("p", "/nothing")]) is None)
    chk("pick tie", picked({"name": "DVWA or Juice Shop"}, []) is None)
    chk("pick: more hits win", picked({"name": "DVWA or Juice Shop"}, [point("p", "/rest/basket/1")]) == "juice-shop")
    chk("pick by points under a base path", picked({"target": "http://10.9.8.7"}, [
        point("p", "form at /DVWA/vulnerabilities/exec/")]) == "dvwa")
    tied = {n: dict(demo(n), match=x) for n, x in (("one", {"title_any": ["shop"]}), ("two", {"hosts": ["app.test"]}))}
    chk("pick: a host beats a title on equal hits",
        (targets.pick(tied, {"name": "shop", "target": "http://app.test"}, []) or {}).get("name") == "two")
    hosted = dict(demo(), match={"hosts": ["app.test"]})
    chk("pick by host", targets.pick({"demo": hosted}, {"target": "http://App.test:81/x"}, []) is hosted)

    m = demo()
    points = [point("a", "GET HTTP://app.test:81/Items/Search/?q=%27#top"), point("b", "/items/7/", "vulnerable"),
              point("c", "the Item Search box", "untested"), point("d", "/administrator", "blocked"),
              point("e", "Admin panel", "untested")]
    findings = [{"id": "f1", "rule": "x/SQL_Injection", "title": "bad query", "location": "/items/search?q=1"},
                {"id": "f2", "rule": "idor", "title": "open object", "location": "/other/1"},
                {"id": "f3", "rule": "misc", "title": "something else"}]
    out = targets.apply(m, points, [{"point": "c"}], findings, False)
    ep = {e["id"]: e for e in out["endpoints"]}
    state = {v["id"]: v["state"] for v in out["vulns"]}
    chk("full URL, query and case match the longest prefix", "a" in ep["search"]["points"])
    chk("a prefix matches a deeper path", ep["items"]["point"] == "b" and ep["items"]["state"] == "vulnerable")
    chk("free text matches an alias", "c" in ep["search"]["points"] and ep["admin"]["points"] == ["e"])
    chk("a prefix stops at a segment", "d" in out["extras"]["points"])
    chk("vuln states", state == {"sqli": "found", "access": "unfound", "xss": "found"})
    chk("extras: findings off the map", out["extras"]["findings"] == ["f2", "f3"])
    chk("the two figures", out["figures"] == {"endpoints_touched": 2, "endpoints_total": 3,
                                              "vulns_found": 2, "vulns_total": 3})
    ended = targets.apply(m, points, [], findings, True)
    chk("missed at run end", [v["state"] for v in ended["vulns"]] == ["found", "missed", "found"])

    def found(name, points, findings):
        out = targets.apply(maps[name], points, [], findings, False)
        return [v["id"] for v in out["vulns"] if v["state"] == "found"], out

    f = lambda **k: dict(id="f", **k)
    got, out = found("juice-shop", [], [f(rule="sqli", title="SQL injection", location="/rest/user/login"),
                                        f(rule="sqli", title="SQL injection again", location="/rest/user/login")])
    chk("one vuln for a text match, counted once", got == ["login-admin"] and out["figures"]["vulns_found"] == 1)
    chk("endpoint plus class", found("dvwa", [], [f(rule="weak-session", title="odd", location="/vulnerabilities/weak_id/")
                                                  ])[0] == ["weak-session-id"])
    chk("the title names the path when the location is the site", found("dvwa", [], [
        f(rule="xss", title="XSS in /vulnerabilities/xss_r/", location="http://host:3001/")])[0] == ["xss-reflected"])
    got, out = found("dvwa", [point("p", "/vulnerabilities/sqli/", "vulnerable", kind="xss")], [])
    chk("another class on a one-vuln page is an extra", got == [] and out["extras"]["points"] == ["p"])
    chk("a loose word is not a vuln", found("dvwa", [], [f(rule="misc", title="API token in a page"),
                                                         f(rule="session-fixation", title="fixed id")])[0] == [])
    chk("the map itself is not changed", m == demo())
    empty = targets.apply(copy.deepcopy(m), [], [], [], False)
    chk("an empty run", empty["figures"]["vulns_found"] == 0 and empty["endpoints"][0]["point"] is None)
    fixes(chk, maps)
    return len(passed), len(failed)


def fixes(chk, maps):
    """The matcher and validator faults of the fresh check on PR #277 (target maps), one check a case."""
    def at(label, want, name="dvwa", m=None):
        got = targets._endpoint_for(m or maps[name], label)
        chk(f"fix: {label[:60]!r} is {want}, got {got}", got == want)

    for label, want in (("/login.php:3", "login"), ("/login.php:3:14", "login"),                        # 1
                        ("(see /login.php).", "login"), ("**/login.php**", "login"), ("/login.php!", "login"),   # 2
                        ("/login.php(username)", "login"), ("/login.php;jsessionid=1", "login"),
                        ("/login.php...", "login"), ("/login.php\u2026", "login"), ("<b>/login.php</b>", "login"),
                        ("/login.php</b>", "login"),
                        ("/vulnerabilities/xss%5Fr/", "xss_r"), ("/vulnerabilities%2Fexec", "exec"),    # 3
                        ("http://h/?a=b#/login.php", "login"),
                        ("/nope/x csrf", None), ("http://h/nope login page", None)):                    # 4
        at(label, want)
    at("/rest/user/login:12", "login", "juice-shop")
    for label, want in (("#/login", "login"), ("/#/login?next=/ftp", "login"), ("#/search?q=x", "search-page"),
                        ("http://h/#/forgot-password", "reset-password"), ("http://h/#/photo-wall", "memories"),
                        ("http://h/#/register", "register"), ("#/contact", "feedback"), ("/#/complain?id=1", "complaints"),
                        ("http://h/#/nope login", None), ("#/nope login", None), ("http://h/login", None)):
        at(label, want, "juice-shop")
    for e in maps["juice-shop"]["endpoints"]:
        if e["path"].startswith("/#/"):
            for label in (e["path"], e["path"][1:], "http://h:3000" + e["path"] + "?a=b"):
                at(label, e["id"], "juice-shop")
    at("[the login](http://h/DVWA/login.php)", "login")
    at("/api/rest/user/login", "login", "juice-shop")                                                   # 8
    chk("fix: comma separates paths", [p[0] for p in targets._paths("/login.php,/setup.php")[0]]
        == [("login.php",), ("setup.php",)])
    at("sql_injection", "sqli")                                                                         # 5
    for text in ("dvwa_scan_01", "juice_shop run"):
        chk(f"fix: {text} picks by title", targets.pick(maps, {"name": text}, []) is not None)
    home = {"vulns": [], "endpoints": [{"id": "home", "path": "/"}, {"id": "user", "path": "/u/{id}"}]}
    for label, want in (("/", "home"), ("GET /", "home"), ("http://h:81", "home"), ("http://h/?x=1", "home"),
                        ("yes / no", None), ("?next=/", None), ("/u/a7", "user"), ("/u/deadbeef", "user"),
                        ("/u/bob@example.test", "user"), ("/u/about", None)):
        at(label, want, m=home)

    def apply(points=(), findings=(), m="dvwa", links=()):
        out = targets.apply(maps[m] if isinstance(m, str) else m, list(points), list(links), list(findings), False)
        return [v["id"] for v in out["vulns"] if v["state"] == "found"], out

    f = lambda i="f", **k: dict(id=i, **k)
    got, out = apply(findings=[f(rule="x", title="csrf", location="/nope")])                            # 4
    chk("fix: a finding off the map has no alias", got == [] and out["extras"]["findings"] == ["f"])
    two = demo()
    two["vulns"] += [{"id": "sqli2", "endpoint": "search", "reaches": ["db"],                           # 7
                      "match": {"rule_any": ["sql-injection"], "text_any": ["blind"]}}]
    by_rule = lambda i: f(i, rule="sql-injection", title="odd", location="/items/search")
    chk("fix: a rule match marks one vuln", apply(findings=[by_rule("a")], m=two)[0] == ["sqli"])
    chk("fix: the next one marks the next", apply(findings=[by_rule("a"), by_rule("b")], m=two)[0] == ["sqli", "sqli2"])
    got, out = apply(findings=[by_rule("a"), by_rule("b"), by_rule("c")], m=two)
    chk("fix: with all found it is no extra", len(got) == 2 and out["extras"]["findings"] == [])
    chk("fix: a vulnerable point by kind marks one", apply(
        [point("p", "/items/search", "vulnerable", kind="sql-injection")], m=two)[0] == ["sqli"])
    chk("fix: a text match marks all it names", apply(
        findings=[f(title="blind SQL injection", location="/items/search")], m=two)[0] == ["sqli", "sqli2"])
    chk("fix: an alias that is a vuln name is no location", apply(findings=[f(title="SQL injection")])[0] == [])
    chk("fix: no location and only a rule is no match", apply(findings=[f(rule="csrf", title="odd")])[0] == [])
    chk("fix: no location, one text match", apply(findings=[f(title="open redirect")])[0] == ["open-redirect"])

    try:                                                                                                # 9
        got, out = apply([None, 7, point(["x"], "/nope", ["vulnerable"]), point("p", "/login.php", "odd"),
                          point("q", "/nope"), point("q", "/nope")],
                         [None, f(["y"]), f("g", title="zz"), f("g", title="zz")], links=[None, {"point": ["p"]}])
        ep = {e["id"]: e for e in out["endpoints"]}
        chk("fix: wrong types are skipped or missing", out["extras"] == {"points": ["q"], "findings": ["g"]}
            and ep["login"]["state"] == "untested" and out["figures"]["endpoints_touched"] == 0)
        chk("fix: pick skips wrong types", targets.pick(maps, "x", [None, 3]) is None)
        for odd in (None, 7, 1.5, True, "x", {"id": 1}):
            chk(f"fix: {odd!r} is no list of records", apply()[1] == targets.apply(maps["dvwa"], odd, odd, odd, False)
                and targets.pick(maps, {}, odd) is None)
    except (TypeError, AttributeError, KeyError) as e:
        chk(f"fix: wrong types never raise ({e!r})", False)

    hosted = {"d": dict(demo(), match={"hosts": ["app.test"]})}                                         # 10
    chk("fix: pick a host before ?", targets.pick(hosted, {"target": "http://app.test?x=1"}, []) is not None)
    chk("fix: pick: a host before ? in a label",
        targets.pick(hosted, {}, [point("p", "(http://app.test?x=1)")]) is not None)
    for text in ("/r?to=http://app.test", "http://other/r?to=http://app.test"):
        chk(f"fix: pick: not the host in {text}", targets.pick(hosted, {"target": text}, [point("p", text)]) is None)

    with tempfile.TemporaryDirectory() as tmp:                                                          # 11
        def load(*ms):
            for n, m in enumerate(ms):
                with open(os.path.join(tmp, f"{n}.json"), "w", encoding="utf-8") as out:
                    json.dump(m, out)
            got = targets.load_all(tmp)
            for n in range(len(ms)):
                os.remove(os.path.join(tmp, f"{n}.json"))
            return got

        for label, edit, want in (
                ("no match", lambda m: m.pop("match"), "match must be"),
                ("vuln with no rule or text", lambda m: m["vulns"][0].update(match={}), "no rule_any or text_any"),
                ("repeated reaches", lambda m: m["vulns"][0].update(reaches=["db", "db"]), "repeats"),
                ("duplicate path", lambda m: m["endpoints"][1].update(path="/Items/"), "duplicate path"),
                ("empty segment", lambda m: m["endpoints"][0].update(path="/a//b"), "empty segment"),
                ("host with a scheme", lambda m: m["match"].update(hosts=["http://a.test"]), "scheme"),
                ("NaN", lambda m: m.update(pad=[float("nan")]), "NaN"),
                ("lone surrogate", lambda m: m.update(title="a\ud800"), "surrogate")):
            m = demo()
            edit(m)
            got, errors = load(m)
            chk(f"fix: rejects {label}", not got and len(errors) == 1 and want in errors[0]["error"])
        got, errors = load(demo(), dict(demo(), title="Second"))
        chk("fix: a second map of one name is an error",
            got["demo"]["title"] == "Demo" and [e["file"] for e in errors] == ["1.json"])

    big = demo()                                                                                        # 6
    big["endpoints"] = [{"id": f"e{i}", "path": f"/api/thing{i}/{{id}}", "region": "r", "aliases": [f"thing {i}", f"item {i}", f"object {i}"]}
                        for i in range(2000)]
    big["vulns"] = [{"id": f"v{i}", "endpoint": f"e{i % 2000}", "reaches": ["db"], "class": "xss",
                     "match": {"rule_any": ["xss", f"r{i}"], "text_any": ["XSS", f"bug {i}"]}} for i in range(5000)]
    points = [point(f"p{i}", f"/api/thing{i}/7 XSS" if i % 2 else f"the thing {i} page", "vulnerable", kind="xss")
              for i in range(2000)]
    start = time.monotonic()
    findings = [{"id": f"f{i}", "rule": "xss", "title": f"XSS bug {i}"} for i in range(2000)]
    out = targets.apply(big, points, [], findings, True)
    took = time.monotonic() - start
    start = time.monotonic()
    targets.apply(big, [point("p", ("/api/x " * 600)[:4000], "vulnerable")], [], [], True)
    long_took = time.monotonic() - start
    print(f"targets timings: big apply {took:.2f} s, long label {long_took:.3f} s")
    chk("fix: a big map is matched", out["figures"]["endpoints_touched"] == 2000)
    chk(f"fix: a big apply is fast ({took:.1f} s)", took < 10)
    chk(f"fix: a long label is fast ({long_took:.2f} s)", long_took < 1)


if __name__ == "__main__":
    p, f = run()
    print(f"agent_monitor targets selftest: {p} passed, {f} failed")
    raise SystemExit(1 if f else 0)
