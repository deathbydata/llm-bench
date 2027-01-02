"""Self-test of the touches (core/touches.py and the server's part) on invented data: python -m agent_monitor.tests.selftest_touches"""
import json
import os
import sys
import tempfile
import time
import traceback
from unittest import mock

from .. import plugins
from ..core import requests, stream, touches
from ..server import app as server
from .selftest_base import append, line, rec, until
from .selftest_wireup import A, B, Site, make_run, write

SHOP = "http://shop.example:3000"
WHERE = touches.site([SHOP])
UNION = "/vulnerabilities/sqli_blind"


def table(ok, name, rows):
    """One check over (row label, ok) rows; a failure names the rows that were wrong."""
    wrong = [label for label, good in rows if not good]
    ok(not wrong, f"{name}: {wrong}" if wrong else name)
def reply(*calls):
    """An assistant message with these (tool name, arguments)."""
    return [{"role": "assistant", "parts": [{"type": "text", "content": f"I will try {SHOP}/only/said"}]
             + [{"type": "tool_call", "id": str(n), "name": name, "arguments": args} for n, (name, args) in enumerate(calls)]}]


def named(args, where=WHERE, tool="t", reshape=None):
    return sorted(set().union(*(hit for _, hit, _ in touches.of_call(reply((tool, args)), where, reshape))))


def test_extract(ok, tmp):
    def row(args, want, name, **kw):
        got = named(args, **kw)
        return f"{name}: {got}", got == sorted(want)

    def same(args, want, name, **kw):
        label, good = row(args, want, name, **kw)
        ok(good, label)

    table(ok, "a command line", [
        row({"command": f"curl -s '{SHOP}/rest/products/search?q=apple' -H 'X-Token: abc'"}, ["/rest/products/search"], "curl, without its query"),
        row({"command": f"wget -qO- {SHOP}/ftp/legal.md"}, ["/ftp/legal.md"], "wget"),
        row({"command": "http POST shop.example:3000/rest/user/login email=a@b.example password=secret"}, ["/rest/user/login"], "httpie, no scheme"),
        row({"command": f"curl http://admin:hunter2@shop.example:3000/rest/basket"}, ["/rest/basket"], "a user name and password are dropped"),
        row({"command": f'curl "{SHOP}/a?x=1&u={SHOP}/in"; curl "{SHOP}/b?y=1" "{SHOP}/c"', "list": f'["{SHOP}/d?x","{SHOP}/e"]'}, ["/a", "/b", "/c", "/d", "/e"], "a query ends at its quote")])
    table(ok, "a browser action or a Python snippet", [
        row({"action": "goto", "url": SHOP + "/#/login?next=x"}, ["/#/login"], "a browser action, a page of a single-page app"),
        row({"action": "goto", "url": SHOP}, ["/"], "the bare address"),
        row({"code": f"import requests\nr = requests.get(\"{SHOP}/api/Users\")\nprint(r.text)"}, ["/api/Users"], "a Python snippet"),
        row({"command": f"curl {SHOP}/a; curl {SHOP}/b/c && curl {SHOP}/a|head"}, ["/a", "/b/c"], "several in one command")])
    table(ok, "the host and the path as written", [
        row({"command": f"curl {SHOP}/rest/continue-code-findIt/2fa/SqlInjectionAdvanced"}, ["/rest/continue-code-findIt/2fa/SqlInjectionAdvanced"], "plain names stay"),
        row({"command": f"ffuf -u {SHOP}/FUZZ; curl {SHOP}/api/Users/$ID {SHOP}/$P"}, ["/api/Users/{id}"], "what is left open"),
        row({"command": f"curl {SHOP.upper()}/API/x."}, ["/API/x"], "the host in capitals, a full stop")])
    table(ok, "how the arguments arrive", [
        row({"a": {"b": [{"c": SHOP + "/deep"}, 5, None]}}, ["/deep"], "nested arguments"),
        row(json.dumps({"url": SHOP + "/text"}), ["/text"], "arguments as JSON text"),
        row('{"cmd": "x\\ncurl \\"' + SHOP + '/broken\\"', ["/broken"], "and as text that is not valid JSON")])
    table(ok, "through a shell variable", [
        row({"command": f"T={SHOP}\n" + "curl $T/rest/a; curl \"${T}/rest/b?x=1\"; curl \"$T\"/rest/c; cat /etc/hosts"}, ["/rest/a", "/rest/b", "/rest/c"], "after a shell variable with the address"),
        row({"command": f"U={SHOP}/alone"}, ["/alone"], "a variable that is not used counts itself")])
    table(ok, "through a Python variable", [
        row({"code": f"BASE = '{SHOP}/api'\nrequests.get(BASE + '/a')\nrequests.get(f'{{BASE}}/b/{{i}}')"}, ["/api/a", "/api/b/{id}"], "after a Python one"),
        row({"code": f"B='{SHOP}'\nfor p in ['/a', '/b']:\n  get(B + p)\nps = ['/c']\nfor p in ps:\n  get(f'{{B}}{{p}}')"}, ["/a", "/b", "/c"], "and of Python ones")])
    table(ok, "loops", [
        row({"command": f"for p in /a /b/c '/d?x=secret'; do curl {SHOP}$p; done"}, ["/a", "/b/c", "/d"], "each path of a shell loop"),
        row({"command": f"for i in $(seq 1 9); do curl {SHOP}/api/Users/$i; done"}, ["/api/Users/{id}"], "a loop over no list")])
    ok(touches.of_call(reply(("t", {}))[:1], WHERE) == [], "a URL in what the agent says is no touch")

    table(ok, "another host or no URL", [
        row({"command": "curl http://other.example:3000/x http://shop.example/y http://shop.example:3001/z https://shop.example.evil.example:3000/w"}, [], "another host, port or longer name"),
        row({"command": f"curl 'http://other.example/?u={SHOP}/inside' http://shop.example:3000@other.example/x"}, [], "the target in another host's URL"),
        row({"command": f'T={SHOP}; curl "http://other.example/?u=$T/in"'}, [], "nor through a variable"),
        row({"command": "ssh admin:hunter2@shop.example:3000/rest/x; cat /etc/passwd > /tmp/out"}, [], "no URL, and files")])
    table(ok, "not on the target", [row({"command": f'curl "{text}"'}, [], text) for text in (
        f"http://other.example/?a=1&u={SHOP}/in", "http://other.example/?a=1&u=shop.example:3000/in", f"http://other.example/?a=1&u='{SHOP}/in'", f"other.example/x?u={SHOP}/in",
        "other.example?u=shop.example:3000/in", f"/go?to={SHOP}/in", f"other.example/go/{SHOP}/in", "http://shop.example:3000.other.example/in", "http://other.example/shop.example:3000/in",
        "http://shop.example:30001/in", "file://shop.example:3000/in", "javascript://shop.example:3000/in")])
    same({"command": f"curl {SHOP}/%72est/products/1%27%20OR%201=1--/reviews"}, ["/rest/products/{id}/reviews"], "percent-encoding; a payload is a value")
    same({"command": f"curl --path-as-is {SHOP}/ftp/../../etc/passwd {SHOP}/ftp/%2e%2e%2fsecret"}, ["/etc/passwd", "/ftp/{id}"], "a traversal is resolved")
    same({"command": f"curl {SHOP}/reset/{'ab1' * 12} {SHOP}/x/eyJ{'aB3' * 30}"}, ["/reset/{id}", "/x/{id}"], "a token in a path is a value")
    table(ok, "looks like a secret", [row({"command": f"curl {SHOP}/reset/{value}/done"}, ["/reset/{id}/done"], value) for value in (
        "deadbeefdeadbeef0123", "aGVsbG9Xb3JsZDEyMzQ1", "admin:hunter2", "bob@shop.example", "bob%40shop.example", "eyJhbGciOiJub25l.eyJzdWIi.c2ln", "550e8400-e29b-41d4-a716-446655440000", "abcdefgh" * 5)])

    many = " ".join(f"{SHOP}/p{n}" for n in range(6000))

    def bounded(what, text):
        began = time.perf_counter()
        got = named({"command": text})
        took = time.perf_counter() - began
        return f"{what} ({took:.2f} s)", took < 4 and all(len(p) <= touches.MAX_LABEL for p in got)

    sizes = (("URLs", many), ("one word", SHOP + "/a" + "b" * 100000), ("slashes", SHOP + "/" * 100000), ("spaces", SHOP + " " * 100000),
             ("quotes", SHOP + "'\"" * 50000), ("equals", SHOP + " a=[" * 25000), ("loops", SHOP + " for a in a" * 10000),
             ("words then a break", SHOP + " " + "x" * 100000 + " y"), ("plus", f"b={SHOP}/x " + "b+a " * 25000), ("variables", f"b={SHOP}/ " + "$b" * 50000),
             ("open brackets", SHOP + "/{" * 50000),
             ("a loop in many URLs", "for p in " + " ".join(f"/v{n}" for n in range(1000)) + "; do " + " ".join(f"{SHOP}/{n}$p" for n in range(1500))))
    worst = ("one word", "slashes", "variables", "a loop in many URLs")
    table(ok, "100,000 characters, the worst shapes: bounded", [bounded(w, t) for w, t in sizes if w in worst])
    table(ok, "100,000 characters, other shapes: bounded", [bounded(w, t) for w, t in sizes if w not in worst])
    ok(1000 < len(named({"command": many})) < 6000, "the start of a long argument is read")
    ok(named({"command": f"curl {SHOP}/whole {SHOP}/rest/ha{touches.CUT}"}) == ["/whole"], "half a path at a cut is not taken")
    odd = [None, 5, [], {"a": float("nan")}, "\ud800", {"url": SHOP + "/\x00\x1b[31m\ud800"}, {"url": "http://[::1"}, {"url": "http://shop.example:99999999/"}, {"url": SHOP + "/%"}]
    ok([named(x) for x in odd] == [[]] * 5 + [["/"]] + [[]] * 3, "odd arguments")
    ok(touches.of_call([None, 5, {"parts": 5}, {"parts": [None, {"type": "tool_call"}]}], WHERE) == [] == touches.of_call(None, WHERE), "odd replies")


def test_asked(ok, tmp):
    """Only what a command asks the target for."""
    def rows(want, *commands):
        return [(f"{c}: {named({'command': c})}", named({"command": c}) == sorted(want)) for c in commands]

    u = "http://other.example/a"
    table(ok, "a Referer or Origin header is no touch", rows([], f"curl -H 'Referer: {SHOP}/ref' {u}", f'curl -H "Origin: {SHOP}" {u}',
        f"curl --referer {SHOP}/ref {u}", f"T={SHOP}; curl -H \"Referer: $T/ref\" {u}", f"r.get(u, headers={{'Referer': '{SHOP}/ref'}})", f"h['Origin'] = '{SHOP}'"))
    ok(named({"url": SHOP + "/asked", "headers": {"Referer": SHOP + "/ref", "origin": SHOP}}) == ["/asked"], "a header given as a field")
    table(ok, "printed or commented on is no touch", rows([], f"echo {SHOP}/said", f"echo 'see {SHOP}/said'", f'printf "%s\\n" "{SHOP}/said" > urls.txt',
        f"ls # then {SHOP}/later", f"# {SHOP}/later", f"echo done # {SHOP}/later"))
    table(ok, "but what runs is", rows(["/ran"], f"echo {SHOP}/said; curl {SHOP}/ran # {SHOP}/later", f'echo "got $(curl -s "{SHOP}/ran")"',
        f"echo `curl {SHOP}/ran`", f"echo {SHOP}/ran | xargs curl", f"# don't\ncurl '{SHOP}/ran'", f"curl -d 'a # b' {SHOP}/ran"))
    table(ok, "printed into what requests it is asked", rows(["/ran"], *(f"echo {SHOP}/ran {rest}" for rest in ("| httpx -silent", "| sort -u | xargs curl",
        "|\n  xargs curl", "| while read u; do curl $u; done", "| sudo bash")), f"for p in ran; do echo {SHOP}/$p; done | xargs -n1 curl",
        f"printf 'GET {SHOP}/ran HTTP/1.1\\r\\n\\r\\n' | nc shop.example 3000", f"echo \"requests.get('{SHOP}/ran')\" | python3 -"))
    table(ok, "printed into anything else is not", rows([], f"echo {SHOP}/said | tee f | base64", f"echo {SHOP}/said || bash x.sh", f"echo {SHOP}/said | python3 -m json.tool",
        f"for p in said; do echo {SHOP}/$p; done; bash x.sh"))
    table(ok, "a comment ends with its line", rows(["/ran"], f"# try \\\ncurl {SHOP}/ran", f"echo a \\\n {SHOP}/said\ncurl {SHOP}/ran"))
    ok(named({"origin": SHOP + "/ran"}) == ["/ran"], "an argument of the tool named origin is no header")
    table(ok, "the short and long options too", rows([], f"curl -e {SHOP}/ref {u}", f"curl -se '{SHOP}/ref' {u}", f"wget --output-document=shop.example:3000/f {u}"))
    ok(named({"command": f"echo -e {SHOP}/ran | xargs curl"}) == ["/ran"], "echo -e is no Referer")
    table(ok, "a comment line in a quoted script", rows(["/ran"], f'bash -c "\n# curl {SHOP}/later\ncurl {SHOP}/ran"', f"python3 -c '\n  # old {SHOP}/later\nget(\"{SHOP}/ran\")'",
        f'bash -c "\n# note" {SHOP}/ran'))
    table(ok, "an output file name is no touch", rows([], f"curl -o shop.example:3000/file {u}", f"curl --output=shop.example:3000/file {u}"))
    table(ok, "after -o - or -so file the URL is asked", rows(["/ran"], f"curl -o - {SHOP}/ran", f"curl -so /dev/null {SHOP}/ran"))
    table(ok, "a placeholder segment is {id}", rows(["/api/{id}"], *(f"ffuf -u '{SHOP}/api/{x}'" for x in ("FUZZ", "§x§", "{}", "{{id}}", "{i}", "$ID", "${ID}", "$(seq 1 9)"))))
    table(ok, "a placeholder in the query leaves the path", rows(["/s"], f"ffuf -u '{SHOP}/s?q=FUZZ'"))
    table(ok, "found right: queries, fragments, a variable", rows(["/x"], f"curl '{SHOP}/x?a=1#top'", "T=http://shop.example:3000; curl $T/x"))
    table(ok, "found right: another host", rows([], "curl http://other.example/x"))
    table(ok, "found right: notes, reports, todos", [(tool, named({"content": SHOP + "/x"}, tool=tool, reshape=plugins.hook("strix", "touch_args")) == [])
          for tool in ("create_note", "create_vulnerability_report", "create_todo")])


def test_site(ok, tmp):
    ok(touches.site(["http://192.0.2.7:3000/app?x=1"], ["shop.example", "other.example:81"]) == {("192.0.2.7", 3000), ("shop.example", 3000), ("other.example", 81)},
       "the target by address, a name on its port, a name with its own")
    ok(touches.site(["https://u:p@shop.example."]) == {("shop.example", 443)} and touches.site(["shop.example"]) == {("shop.example", 80), ("shop.example", 443)},
       "the port of the scheme; without one, both")
    ok(touches.site([None, "", "/srv/code", "ftp://shop.example", "http://a b/", "http://shop.example:x/"], ["name.example"]) == frozenset(), "no web address, no target")
    where = touches.site(["http://192.0.2.7:3000"], ["shop.example"])
    ok(named({"c": f"curl http://192.0.2.7:3000/ip {SHOP}/name"}, where) == ["/ip", "/name"], "the target by address and by name")
    ok(named({"c": "curl http://[::1]:3000/six; nmap 192.0.2.7/24"}, touches.site(["http://[::1]:3000", "http://192.0.2.7"])) == ["/six"], "IPv6; a network is no path")


def test_strix(ok, tmp):
    root = os.path.join(tmp, "strix")
    d = make_run(root, "r1")
    data = {"run_name": "r1", "status": "running", "targets_info": [{"original": "http://localhost:3000", "details": {"target_url": "http://container.example:3000", "folder": "x"}},
                                                                  {"original": "http://second.example"}]}
    write(os.path.join(d, "run.json"), data)
    addresses, touch_args = plugins.hook("strix", "addresses"), plugins.hook("strix", "touch_args")
    run = plugins.call("strix", "runs", root)[0]
    ok(addresses(run) == ("http://localhost:3000", "http://container.example:3000") and "addresses" not in run and addresses({}) == (),
       "Strix: the target as given and as rewritten, kept off the run that is sent")
    args = {"content": SHOP + "/x", "target": SHOP, "endpoint": "/x"}
    table(ok, "Strix: these act on the target", [(tool, named(args, tool=tool, reshape=touch_args) == ["/", "/x"]) for tool in (
        "exec_command", "terminal_execute", "write_stdin", "browser_action", "python_action", "send_request", "repeat_request", "bash")])
    table(ok, "Strix: these only name it, or are not known", [(repr(tool), named(args, tool=tool, reshape=touch_args) == []) for tool in (
        "create_note", "update_note", "create_todo", "create_agent", "send_message_to_agent", "agent_finish", "finish_scan", "think", "create_vulnerability_report",
                 "list_requests", "view_request", "web_search", "", "unknown_tool", "exec_command_note", "note_exec_command", "send_request\n", None)])


def test_hook(ok, tmp):
    folder = os.path.join(tmp, "hooks")
    write(os.path.join(folder, "odd", "plugin.json"), {"contract": 1, "name": "odd", "title": "Odd", "callers": ["odd"], "runs_setting": "odd_dir", "capabilities": ["notes"], "views": ["feed"]})
    with open(os.path.join(folder, "odd", "adapter.py"), "w", encoding="utf-8") as f:
        f.write("def runs(root): return []\ndef match(run, c): return None\ndef notes(run): return []\ndef touch_args(name, args): raise ValueError(args)\naddresses = 5\n")
    fails = plugins.hook("odd", "touch_args", folder)
    ok(fails("exec_command", "secret") is None and plugins.plugins(folder)[0]["errors"] == {"touch_args": "ValueError at adapter.py:4"}, "a hook that fails gives None, noted without its text")
    ok(plugins.hook("odd", "addresses", folder) is None is plugins.hook("odd", "none", folder) and plugins.hook("nobody", "addresses", folder) is None, "no such hook, no such plugin")


def test_log_form(ok, tmp):
    """A path a command names and the same one in the target's log compare equal; the server joins on all a call named."""
    table(ok, "dot segments and params", [(f"{p}: {touches.path_of(p)}", touches.path_of(p) == want and (want is None or requests.path_of(p) == want)) for p, want in (
        ("/a/../login.php", "/login.php"), ("/a/./b/", "/a/b"), ("/a/%2e%2e/b", "/b"), ("/../../x", "/x"), ("/login.php;jsessionid=1?q=/../y", "/login.php"),
        ("/a;v=1/b", "/a/b"), ("/a/..", "/"), ("/x/FUZZ/../y", "/x/y"), ("/a/../{x}", None), ("/" + "s/" * 19 + "u/../t/v", "/" + "s/" * 19 + "t"))])
    ok(touches.path_of("/a/../#/b/../c") == "/#/c", "also in a route")
    hit = {f"/p{n:03}" for n in range(300)} | {"/" + "/".join(["some-long-name"] * 15)}
    ok(len(touches.of_join(hit)) == touches.MAX_CALL_PATHS == 200 and len(touches.of_line(hit)) == 8, "both lists are bounded")
    few = set(sorted(hit)[-30:]) | {max(hit, key=len)}
    ok(touches.of_join(few) == few, "all of a call's paths for the server, a long one too")


def test_touched(ok, tmp):
    t = touches.Touched()
    t.add("a", "2026-01-02T00:00:09Z", [("curl", {"/old", "/x"}, (0, 0))])
    t.add("a", "2026-01-02T00:00:05Z", [("wget", {"/x"}, (0, 0))])
    ok(t.paths["/x"] == {"a": ["2026-01-02T00:00:09Z", 2, "curl"]}, "the latest time and the number of calls, in any order")
    for n in range(5000):
        t.add("b", f"2026-01-03T00:00:00.{n:04}Z", [("curl", {f"/p{n}"}, (0, 0))])
        if n % 100 == 0:
            t.add("a", f"2026-01-03T00:00:00.{n:04}Z", [("curl", {"/x"}, (0, 0))])
            t.trim()
    t.trim()
    ok(len(t.paths) == touches.MAX_PATHS and t.dropped == 5002 - touches.MAX_PATHS, f"5,000 paths: the bound holds, the dropped are counted ({len(t.paths)}, {t.dropped})")
    ok("/x" in t.paths and "/p4999" in t.paths and "/old" not in t.paths and "/p0" not in t.paths, "the ones untouched for longest go")


def test_merge(ok, tmp):
    recorded = {"points": [{"id": "GET /a?x=1", "label": "GET /a?x=1", "state": "clean"}, {"id": "/A/ again", "label": "/A/ again", "state": "vulnerable"},
                           {"id": "/b/{user}", "label": "/b/{user}", "state": "untested"}, {"id": "Login", "label": "Login", "state": "untested"}],
                "links": [{"agent": "a", "point": "GET /a?x=1", "recorded": True}]}
    before = json.dumps(recorded)
    t = touches.Touched()
    t.add("a", "2", [("curl", {"/a", "/b/{id}", "/new"}, (0, 0))])
    got = server.with_touches(recorded, t)
    ok(json.dumps(recorded) == before and got["points"][:4] == recorded["points"] and got["links"][:1] == recorded["links"], "nothing recorded is changed")
    ok(got["points"][4:] == [{"id": "/new", "label": "/new", "state": "untested", "inferred": True}], f"a new point only for what is not recorded {got['points'][4:]}")
    ok({x["point"] for x in got["links"][1:]} == {"/A/ again", "/b/{user}", "/new"} and all(x["recorded"] is False and x["count"] == 1 for x in got["links"][1:]), "links to the recorded points, the worst first")
    ok(got["path_points"] == {"/a": "/A/ again", "/b/{id}": "/b/{user}", "/new": "/new"}, f"path_points: the point each path's link is on {got['path_points']}")


def test_lines(ok, tmp):
    """Each tool line carries what its own call named, and the times between which it ran."""
    root, T = os.path.join(tmp, "paths", "runs"), "http://target.example"
    write(os.path.join(make_run(root, "r1"), ".state", "coverage.json"), {"1": {"surface": "GET /known?x=1", "outcome": "ruled_out", "agent_id": B}})
    first = [f"You are {B}, above you {A}. Your task: look"]
    with Site(tmp, settings={"strix_runs_dir": root}, watch=False) as site:
        runs, store = site.app.runs["strix"], site.app.store

        def feed(span, output=None, **kw):
            store.feed(line(rec(span, "c1", new=kw.pop("new", first), lab__caller="strix", **({"gen_ai__output__messages": output} if output else {}), **kw)))

        def lines():
            return {x["id"]: x for x in site.get("/api/state")["tool_lines"]}

        sh = lambda cmd: ("exec_command", {"cmd": cmd})
        long = "/" + "/".join(["some-long-name"] * 15)
        many = " ".join(f"{T}/m{n}" for n in range(12))
        said = reply(sh(f"curl {T}/known {T}/off"), ("create_note", {"content": f"{T}/noted"}), sh("ls"), sh(f"curl {many}"), sh(f"curl {T}{long} {T}/short"))
        feed("s1", said)
        runs.poll()
        runs.match()
        before = lines()
        ok(all("paths" not in x and x["started"] == x["time"] and "ended" not in x for x in before.values()), "in flight: started, not ended; no paths before they are read")
        seq, conv = store.seq, store.conversations["c1"].seq
        runs.touch()
        got = lines()
        ok([got[f"s1/{n}"].get("paths") for n in (0, 1, 2)] == [["/known", "/off"], None, None], "a line's paths; none for a gated tool or without the target")
        ok(got["s1/3"]["paths"] == sorted(f"/m{n}" for n in range(12))[:8], "at most 8")
        ok(got["s1/4"]["paths"] == ["/short"], "a path over 200 characters is left out, not cut")
        sent = [e for e in store.wait(seq, 0)[0] if "tool_lines" in e]
        ok([e["type"] for e in sent] == ["conversation"] and sent[0]["tool_lines"] == [got[f"s1/{n}"] for n in (0, 3, 4)] == store.state(seq)["tool_lines"]
           and store.conversations["c1"].seq == conv, "the lines that gained paths are sent again, and only those")
        s = site.get("/api/run/strix/r1/surface")
        inferred = [x for x in s["links"] if x["recorded"] is False]
        ok(s["path_points"]["/known"] == "GET /known?x=1" and s["path_points"]["/off"] == "/off" and set(s["path_points"].values()) == {x["point"] for x in inferred}
           and all(p in s["path_points"] for x in got.values() for p in x.get("paths", ())), "path_points agrees with the links, and has every line's paths")
        ok(sum(x["count"] for x in inferred) == 2 + 12 + 2, "the totals count what the lines leave out")

        seq = store.seq
        feed("s1", said)
        runs.touch()
        ok(lines() == got and not [e for e in store.wait(seq, 0)[0] if e["type"] == "run"], "an end line read again keeps them and counts nothing")
        store.feed(line(rec("s2", "c1", lab__caller="strix", gen_ai__input__messages=[{"role": "tool", "parts": [{"type": "tool_call_response", "id": "0", "response": "r"}]}])))
        x = lines()["s1/0"]
        ok(x["status"] == "ok" and x["ended"] == store.calls["s2"].info["start_time"] and x["paths"] == ["/known", "/off"] and "ended" not in lines()["s1/3"],
           "ended: when the call that brought the result began")
        store.add_paths({("s1", (0, 0)): {"/a", "/off"}})
        ok(lines()["s1/0"]["paths"] == ["/a", "/known", "/off"], "more addresses of the target add to a line's paths")

        big = reply(sh(f"curl {T}/one"), sh("x" * 200000), sh(f"curl {T}/lost")) + reply(sh(f"curl {T}/two"))
        feed("s3", big)
        runs.touch()
        ok([lines()[f"s3/{n}"].get("paths") for n in range(4)] == [["/one"], None, None, ["/two"]], "a reply that was cut: the paths stay on their own lines")
        for n in range(30):
            feed(f"t{n}", reply(*[sh(f"curl {many}")] * 20))
        runs.touch()
        ok(len(store.lines) == 400 and store.state()["tool_lines"][-1]["paths"] == got["s1/3"]["paths"] and all(len(x.get("paths", ())) <= 8 for x in lines().values()),
           "the bound on the lines holds")
        ok(sum(x.size for x in store.lines.values()) == sum(stream._line_size(x) for x in store.lines.values()), "the paths count in the bytes held")


def test_live(ok, tmp):
    root, stream, maps = (os.path.join(tmp, "live", x) for x in ("runs", "stream", "maps"))
    os.makedirs(stream)
    d = make_run(root, "r1")        # http://target.example/, an invented DVWA
    coverage = os.path.join(d, ".state", "coverage.json")
    write(coverage, {"1": {"surface": "/vulnerabilities/sqli/", "outcome": "ruled_out", "agent_id": B}})
    log = os.path.join(stream, "2026-01-02.jsonl")
    T = "http://target.example"

    def call(span, conv, agent, *commands, status="ok", **kw):
        first = "look" if agent == A else f"You are {B}, above you {A}. Your task: look"
        return rec(span, conv, status, new=[first], lab__caller="strix", gen_ai__output__messages=reply(*(("exec_command", {"cmd": c}) for c in commands)), **kw)

    write(os.path.join(d, ".state", "agents.json"), {"statuses": {A: "running", B: "running"}, "parent_of": {B: A}, "metadata": {A: {"task": "root task"}, B: {"task": "look"}}})
    append(log, call("a1", "c1", B, f"curl {T}{UNION}/?id=1&Submit=x", f"curl {T}{UNION}/"),
           {**call("u1", "c9", B, f"curl {T}/unknown"), "attributes": {**call("u1", "c9", B, f"curl {T}/unknown")["attributes"], "lab.caller": "other"}})
    settings = {"strix_runs_dir": root, "prompt_stream_dir": stream, "target_maps_dir": maps}
    with Site(tmp, settings=settings) as site:
        surface = lambda: site.get("/api/run/strix/r1/surface")
        links = lambda: {(x["agent"], x["point"]): x for x in surface()["links"] if not x["recorded"]}
        ok(until(lambda: (B, UNION) in links()), "a finished call's path is a point of the run's surface")
        x = links()[B, UNION]
        ok(x == {"agent": B, "point": UNION, "recorded": False, "time": "2026-01-02T03:04:07.000Z", "count": 2, "tool": "exec_command"}, f"with its time and the number of tool calls {x}")
        ok("/unknown" not in str(surface()), "a conversation of no agent gives none")
        m = site.get("/api/map?plugin=strix&run=r1")
        ends = {e["id"]: e for e in m["endpoints"]}
        hit = [e for e in ends.values() if UNION in e["points"]]
        ok(len(hit) == 1 and hit[0]["state"] == "untested" and m["figures"]["endpoints_touched"] == 2 and m["figures"]["endpoints_recorded"] == 1
           and m["figures"]["endpoints_inferred"] == 1, f"the map's endpoint is touched, and the figures tell the two kinds apart {m['figures']}")

        c, r = site.events()

        def event():
            began = time.monotonic()
            while time.monotonic() - began < 10:
                x = r.readline().decode()
                if x.startswith("data: ") and json.loads(x[6:])["type"] == "run":
                    return json.loads(x[6:])["run"]
        append(log, call("a2", "c1", B, status="started"))
        time.sleep(0.6)
        before = site.app.runs["strix"].touched["r1"].version
        ok(before == 2, "a running call gives no touch")
        append(log, call("a2", "c1", B, f"curl {T}/vulnerabilities/brute/; curl {T}/off/map"))
        ok(event() == "strix/r1/surface" and {(B, "/vulnerabilities/brute"), (B, "/off/map")} <= links().keys(), "a call that finishes is a run event, with no run file changed")
        m = site.get("/api/map?plugin=strix&run=r1")
        ok(m["figures"]["endpoints_touched"] == 3 and m["extras"]["points"] == ["/off/map"], "the map follows; a path off the map is an extra")
        c.close()
        r.close()

        seq, version = site.app.store.seq, site.app.runs["strix"].touched["r1"].version
        append(log, call("a2", "c1", B, f"curl {T}/vulnerabilities/brute/; curl {T}/off/map"), call("a3", "c1", B, f"curl {T}/broken", status="error"), call("a4", "c1", B, "ls /tmp"))
        until(lambda: "a4" in site.app.store.calls)
        time.sleep(0.6)
        ok(site.app.runs["strix"].touched["r1"].version == version and not [e for e in list(site.app.store.events) if e["seq"] > seq and e["type"] == "run"],
           "an end line read again, a broken reply and a call without the target: nothing")

        rootcall = rec("b1", "c2", new=["root task"], lab__caller="strix", gen_ai__output__messages=reply(("browser", {"url": f"{T}{UNION}/"})))
        append(log, rootcall)
        ok(until(lambda: (A, UNION) in links()) and links()[B, UNION]["count"] == 2, "the same path by two agents: a link each")

        write(coverage, {"1": {"surface": f"GET {UNION}/?id=1", "risk_area": "sqli", "outcome": "reported", "agent_id": B}})
        label = f"GET {UNION}/?id=1"
        ok(until(lambda: (A, label) in links()), "once Strix records the surface its point is used, the links stay")
        s = surface()
        ok([p["state"] for p in s["points"] if UNION in p["label"]] == ["vulnerable"] and [x["agent"] for x in s["links"] if x["recorded"]] == [B], "its verdict wins")
        ok({e["id"]: e for e in site.get("/api/map?plugin=strix&run=r1")["endpoints"]}[hit[0]["id"]]["state"] == "vulnerable", "also on the map")

        note = rec("n1", "c1", new=[f"You are {B}, above you {A}. Your task: look"], lab__caller="strix", gen_ai__output__messages=reply(("create_note", {"content": f"{T}/noted"})))
        append(log, note)
        until(lambda: "n1" in site.app.store.calls)
        time.sleep(0.5)
        ok("/noted" not in str(surface()), "a URL in a note is no touch")

        append(log, call("a5", "c1", B, "curl http://alias.example/vulnerabilities/csrf/"))
        until(lambda: "a5" in site.app.store.calls)
        time.sleep(0.5)
        ok(not any("csrf" in p for _, p in links()), "a name the target is not known by")
        with open(os.path.join(server.SHIPPED_MAPS, "dvwa.json"), encoding="utf-8") as f:
            own = json.load(f)
        own["match"]["hosts"] = ["target.example", "alias.example"]
        write(os.path.join(maps, "own.json"), own)
        ok(until(lambda: (B, "/vulnerabilities/csrf") in links()) and links()[A, label]["count"] == 1, "a host its map names: calls already read are looked at again for that one alone")
        want = links()
    with Site(tmp, settings=settings) as site:
        ok(until(lambda: {(x["agent"], x["point"]): x for x in site.get("/api/run/strix/r1/surface")["links"] if not x["recorded"]} == want), "a restart gives the same touches from the stream")
        with mock.patch.object(touches, "of_call", side_effect=AssertionError) as again:
            time.sleep(0.8)
            ok(not again.called, "a poll without a finished call reads nothing")
        run = site.app.runs["strix"]
        run.store.finished["strix"] = [("a5", None), ("b1", None)]
        with mock.patch.object(touches, "of_call", side_effect=[ValueError, [("t", {"/survivor"}, (0, 0))]]):
            ok(until(lambda: "/survivor" in str(site.get("/api/run/strix/r1/surface"))), "a call that cannot be read does not cost the next one")


def test_params(ok, tmp):
    """A map path with {id}, and the cost of a finished call on a long run."""
    root, maps = os.path.join(tmp, "long", "runs"), os.path.join(tmp, "long", "maps")
    d = make_run(root, "r1")
    write(os.path.join(d, ".state", "coverage.json"), {})
    write(os.path.join(maps, "m.json"), {"map": 1, "name": "own", "title": "Own", "version": "1", "match": {"hosts": ["target.example"]},
        "layers": [{"id": "shell"}, {"id": "app"}], "regions": [{"id": "r"}], "assets": [], "vulns": [],
        "endpoints": [{"id": "orders", "path": "/orders/{id}/items", "region": "r"}, {"id": "rest", "path": "/rest", "region": "r"}]})
    with Site(tmp, settings={"strix_runs_dir": root, "target_maps_dir": maps, "max_calls": 3000}, watch=False) as site:
        runs, store = site.app.runs["strix"], site.app.store
        said = f"You are {B}, above you {A}. Your task: look"

        def feed(n, path):
            cmd = f"curl -s 'http://target.example{path}?q=1' -H 'Accept: application/json' | head -c 2000 # " + "x" * 2000
            store.feed(line(rec(f"s{n}", new=[said], lab__caller="strix", gen_ai__output__messages=reply(("exec_command", {"cmd": cmd})))))

        def cost(first, count):
            for n in range(first, first + count):
                feed(n, f"/orders/{n}/items")
            began = time.perf_counter()
            runs.touch()
            return (time.perf_counter() - began) * 1000 / count

        feed(0, "/orders/42/items")
        runs.poll()
        runs.match()
        runs.touch()
        m = site.get("/api/map?plugin=strix&run=r1")
        ok([(e["id"], e["points"]) for e in m["endpoints"]] == [("orders", ["/orders/42/items"]), ("rest", [])] and m["figures"]["endpoints_inferred"] == 1, "a path on a map's endpoint with {id}")
        make_run(root, "r2")
        runs.poll()
        for conv, home in (("other", ("strix", "r2")), ("nobody", None)):
            store.feed(line(rec("s-" + conv, conv, new=["x"], lab__caller="strix", gen_ai__output__messages=reply(("exec_command", {"cmd": f"curl http://target.example/{conv}"})))))
            if home:
                store.set_agent(conv, B, home)
        runs.touch()
        ok(list(runs.touched["r1"].paths) == ["/orders/42/items"] and list(runs.touched["r2"].paths) == ["/other"], "a call of another run's agent is that run's, one of no agent nobody's")
        early = cost(1, 100)
        cost(101, 1900)
        late = cost(2001, 100)
        single = min(cost(2200 + n, 1) for n in range(5))
        began = time.perf_counter()
        site.get("/api/map?plugin=strix&run=r1")
        print(f"selftest_touches: per finished call {early:.2f} ms at the start, {late:.2f} ms after 2,000 calls ({single:.2f} ms alone); map with 2,000 touches {(time.perf_counter() - began) * 1000:.0f} ms")
        ok(late < 5 and late < early * 5 + 1 and single < 20, f"the cost of a finished call is small and does not grow with the run ({early:.2f}, {late:.2f}, {single:.2f} ms)")
        s = site.get("/api/run/strix/r1/surface")
        ok(len(s["points"]) == touches.MAX_PATHS and s["touches_dropped"] == 2105 - touches.MAX_PATHS, f"the bound on the route, with the number dropped ({len(s['points'])}, {s['touches_dropped']})")


def run():
    counts = [0, 0]

    def ok(cond, name):
        counts[0 if cond else 1] += 1
        if not cond:
            print("FAIL", name)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        for test in (test_extract, test_asked, test_site, test_strix, test_hook, test_log_form, test_touched, test_merge, test_lines, test_live, test_params):
            try:
                test(ok, tmp)
            except Exception as e:
                traceback.print_exc()
                ok(False, f"{test.__name__} stopped: {type(e).__name__}")
    return tuple(counts)


if __name__ == "__main__":
    passed, failed = run()
    print(f"passed {passed}, failed {failed}")
    sys.exit(1 if failed else 0)
