"""The live transcript of the agent live monitor alone: a small page with made-up lines in ONE headless Edge, under the shared test lock.
--shots <folder> also saves two screenshots there (following, paused)."""
import base64, functools, http.server, json, os, re, shutil, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.dirname(HERE)
ROOT = os.path.dirname(APP)
sys.path[:0] = [ROOT, os.path.join(ROOT, "devtools"), os.path.join(ROOT, "devtools", "uitest")]
import select_tests, uihelp
from uitest import WS
from agent_monitor.tests import drop_lock, take_lock

EVIL = "<img src=x onerror=window.pwned=1>"
passed, failed = [], []

PAGE = """<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/static/base.css"><style>body{padding:20px}#root{width:720px;height:340px}</style><div id="root"></div><button id="away">away</button>
<script type="module">
import { transcript } from "/static/views/transcript.js";
window.store = {}; window.picks = []; window.feeds = []; window.heard = [];
const api = { select: s => picks.push(s), openFeed: a => feeds.push(a), pref: (k, v) => { if (v === undefined) return store[k] ?? null; store[k] = v; } };
let t;
window.remount = () => { t?.destroy(); heard.length = 0; t = transcript(document.getElementById("root"), api); window.off = t.onLine(l => heard.push(l.text + "/" + l.status)); };
window.show = m => t.update(m);
import * as M from "/static/model.js"; window.M = M;
import * as P from "/static/paths-model.js"; window.P = P;
window.$ = s => document.querySelector(s); window.$$ = s => [...document.querySelectorAll(s)];
window.bottom = () => { const s = $(".tr-scroll"); return s.scrollHeight - s.clientHeight - s.scrollTop < 2; };
window.texts = () => $$(".tr-row .al-what").map(e => e.textContent);
remount(); window.ready = 1;
</script>"""

AGENTS = [("root", None, "Coordinator"), ("a1", "root", "Recon"), ("a2", "root", "Login probe"), ("a3", "root", "Upload tester")]
WORK = [("a1", "shell", "command: list-routes --host shop.example --depth 3"), ("a2", "http_request", "method: POST, path: /login, body: name=demo"), ("a3", "browser", "action: open, url: http://shop.example/upload"),
        ("root", "plan", "action: add, title: check the upload form"), ("a1", "shell", "command: fetch http://shop.example/api/items?page=2 --headers --follow --timeout 30 --output items-page-2.json")]


def check(name, cond, detail=""):
    (passed if cond else failed).append(name)
    if not cond:
        print("FAIL:", name, detail)


def line(i, agent="a1", tool="shell", text=None, status="ok"):
    return {"time": f"2026-01-02T{3 + i // 3600:02}:{i // 60 % 60:02}:{i % 60:02}.000Z", "conversation": "c-" + str(agent), "agent": agent, "tool": tool, "text": f"n{i}" if text is None else text, "status": status}


def model(lines, selected=None, run="r", **more):
    return {"run": {"id": run, "status": "running"}, "plugin": {"name": "x"}, "live": True, "settled": True, "tool_lines": lines, "conversations": [],
            "agents": [{"id": i, "parent": p, "name": n, "status": "running"} for i, p, n in AGENTS], "branch": {"root": 0, "a1": 1, "a2": 2, "a3": 3},
            "selection": {"kind": "agent", "id": selected} if selected else None, **more}


def main():
    shots = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else None
    if not take_lock(1800):
        print("could not get the test lock; nothing was run")
        return 2
    tmp = tempfile.mkdtemp(prefix="am_transcript_")
    edge = srv = None
    try:
        shutil.copytree(os.path.join(APP, "static"), os.path.join(tmp, "static"))
        with open(os.path.join(tmp, "static", "model.js"), "r+", encoding="utf-8") as f:      # stand-ins until model.js has the two time helpers
            src = f.read()
            for name, body in (("zone", '() => "UTC"'), ("utc", 't => new Date(t).toISOString().slice(11, 19) + " UTC"')):
                if not re.search(rf"export (const|function) {name}\b", src):
                    f.write(f"\nexport const {name} = {body};\n")
        with open(os.path.join(tmp, "index.html"), "w", encoding="utf-8") as f:
            f.write(PAGE)

        class H(http.server.SimpleHTTPRequestHandler):
            extensions_map = {".html": "text/html", ".js": "text/javascript", ".css": "text/css"}

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(H, directory=tmp))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = uihelp.free_port()
        edge = uihelp.start_edge(tmp, port, "900,600")
        ws = uihelp.connect(WS, port)

        def ev(js):
            r = ws.call("Runtime.evaluate", expression=js, awaitPromise=True, returnByValue=True)
            if "exceptionDetails" in r:
                raise RuntimeError(json.dumps(r["exceptionDetails"])[:600])
            return r["result"].get("value")

        def until(js, secs=30):
            t0 = time.time()
            while time.time() - t0 < secs:
                if ev(js):
                    return True
                time.sleep(0.05)
            return False

        def show(m):
            ev(f"show({json.dumps(m)})")

        def key(name, code):
            for kind in ("rawKeyDown", "keyUp"):
                ws.call("Input.dispatchKeyEvent", type=kind, key=name, code=name, windowsVirtualKeyCode=code)

        def point(sel):
            x, y = ev(f"(() => {{ const r = $('{sel}').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; }})()")
            ws.call("Input.dispatchMouseEvent", type="mouseMoved", x=x, y=y)
            return x, y

        def wheel(dy):
            x, y = point(".tr-scroll")
            ws.call("Input.dispatchMouseEvent", type="mouseWheel", x=x, y=y, deltaX=0, deltaY=dy)

        def shot(name):
            if shots:
                os.makedirs(shots, exist_ok=True)
                with open(os.path.join(shots, name), "wb") as f:
                    f.write(base64.b64decode(ws.call("Page.captureScreenshot", format="png")["data"]))

        ws.call("Page.navigate", url=f"http://127.0.0.1:{srv.server_address[1]}/index.html")
        if not until("window.ready === 1 && $$('link[data-view-css]').length === 2 && $$('link[data-view-css]').every(e => e.sheet) && $('.tr').style.visibility === ''"):
            raise RuntimeError("the test page did not start")
        paused = "$('.tr').classList.contains('paused')"

        # ---- order, content, history
        first = [line(1, text="one"), line(2, "a2", "http", "two", "running"), line(3, None, "note", EVIL, "error")]
        check("nothing yet is said", ev("!$('.tr-empty').hidden && $('.tr-empty').textContent") == "no commands yet")
        show(model(first))
        check("rows are in order, newest last", ev("texts()") == ["one", "two", EVIL], ev("texts()"))
        check("a row has time, state, agent, tool and command", ev("$('.tr-row .tr-main').textContent") == ev("M.clock('2026-01-02T03:00:01.000Z')") + " [<-] Recon shell one", ev("$('.tr-row .tr-main').textContent"))
        check("the agent has its branch's colour", ev("$('.tr-row .al-who').style.color") == "var(--am-branch-1)")
        check("markup is text", ev("!$('#root img') && !window.pwned"))
        check("a running and an error line are marked", ev("$$('.tr-row').map(r => [r.classList.contains('running'), r.classList.contains('error')])") == [[False, False], [True, False], [False, True]])
        check("history is not told", ev("heard") == [], ev("heard"))
        ev("window.two = $$('.tr-row')[1]")
        first[1]["status"] = "ok"
        show(model(first))
        check("a line that ends keeps its row and loses the mark", ev("$$('.tr-row')[1] === two && !two.classList.contains('running') && two.querySelector('.al-glyph').textContent") == "[<-] ")
        check("an ok line says returned, not ok", ev("[two.querySelector('.al-glyph').textContent, two.querySelector('.al-glyph').title]") == ["[<-] ", "returned"])
        check("the head says the zone once", ev("$$('.tr-zone').map(e => e.textContent)") == [ev("M.zone()")])
        check("a time cell's title holds the UTC value", ev("two.querySelector('.al-time').title") == "03:00:02 UTC", ev("two.querySelector('.al-time').title"))
        check("the end of a line is told once", ev("heard") == ["two/ok"], ev("heard"))
        first += [line(4, text="four"), line(4, text="four")]
        show(model(first)); show(model(first)); show(model(first[::-1]))
        check("a new line is told once, also twins", ev("heard") == ["two/ok", "four/ok", "four/ok"], ev("heard"))
        check("a list with the newest first gives the same order", ev("texts()") == ["one", "two", EVIL, "four", "four"], ev("texts()"))
        ev("off()"); show(model(first + [line(5)]))
        check("a listener can leave", len(ev("heard")) == 3)
        ev("remount()"); show(model([], settled=False)); show(model(first, settled=False)); show(model(first)); show(model(first, run="other"))
        check("what loads late, or with another run, is history", ev("heard") == [], ev("heard"))
        ev("remount()"); show(model([dict(line(1, "a1"), agent=None, conversation="a2")], conversations=[{"id": "gone", "other_run": True}]))
        check("without an agent the conversation's own is used", ev("$('.al-who').textContent") == "Login probe ")
        show(model([dict(line(1), conversation="gone")], conversations=[{"id": "gone", "other_run": True}]))
        check("another run's lines are left out", ev("$$('.tr-row').length") == 0)
        ev("remount()"); show(model([dict(line(9, text="b", status="running"), id="s:0"), dict(line(9, text="c"), id="s:1", time=None)]))
        ev("window.two = $('.tr-row')"); show(model([dict(line(10, text="b2"), id="s:0"), dict(line(9, text="c"), id="s:1", time=None)]))
        check("a line with an id is known by it, one without a time keeps its place", ev("two === $('.tr-row') && texts()") == ["b2", "c"] and ev("heard") == ["b2/ok"], ev("[texts(), heard]"))
        ev("remount()"); m = model([line(1, status="running")]); m["agents"][1]["status"] = "stopped"; show(m)
        check("an open line of an agent that stopped is not live", ev("$('.al-glyph').textContent") == "[--] " and ev("$$('.tr-row.running').length") == 0 and ev("$('.tr-busy').textContent") == "")

        ev("remount()"); m = model([line(1, status="running")]); m["run"]["status"] = "interrupted"; show(m)
        check("an open line of a run that is not running reads unfinished", ev("$('.al-glyph').textContent") == "[--] " and ev("$$('.tr-row.running').length") == 0 and ev("$('.tr-busy').textContent") == "")

        # ---- limits and reuse
        ev("remount()")
        lines = [line(i) for i in range(20)]
        show(model(lines))
        ev("window.keep = $('.tr-row')")
        for i in range(20, 70):
            lines.append(line(i))
            show(model(lines))
        check("the first row survives 50 updates", ev("keep === $('.tr-row') && keep.isConnected && texts()[0]") == "n0" and ev("$$('.tr-row').length") == 70)
        ev("window.made = new Set($$('.tr-row'))")
        lines = [line(i) for i in range(1000)]
        show(model(lines))
        check("1,000 lines leave the newest 300 rows", ev("[$$('.tr-row').length, texts()[0], texts()[299]]") == [300, "n700", "n999"])
        check("rows of dropped lines are used again", ev("$$('.tr-row').filter(r => made.has(r)).length") == 70)

        # ---- follow, pause, resume
        check("it is at the bottom", ev("bottom()") and not ev(paused))
        lines.append(line(1000)); show(model(lines))
        check("it follows", ev("bottom()") and ev("texts().at(-1)") == "n1000")
        wheel(-400)
        check("a scroll up pauses", until("!bottom()", 5) and ev(paused))
        time.sleep(0.4)
        point("#away"); time.sleep(0.2)
        check("it stays paused when the pointer leaves", ev(paused))
        seen = "(() => { const t = $('.tr-scroll').getBoundingClientRect().top; const r = $$('.tr-row').find(r => r.getBoundingClientRect().bottom > t); return [r.textContent, Math.round(r.getBoundingClientRect().top - t)]; })()"
        before = ev(seen)
        lines += [line(i) for i in range(1001, 1013)]; show(model(lines))
        check("paused: what is read stays where it is", ev(seen) == before and ev("$$('.tr-row').length") == 300, (before, ev(seen)))
        check("paused: the new lines are counted", ev("$('.tr-count').textContent") == "12 new lines" and ev("!$('.tr-live').hidden"), ev("$('.tr-count').textContent"))
        ev("$('.tr-live').click()")
        check("live resumes", ev("bottom()") and not ev(paused) and ev("$('.tr-live').hidden && !$('.tr-prompt').hidden"))
        point(".tr-scroll")
        check("the pointer on the lines pauses", until(paused, 5))
        lines.append(line(1013)); show(model(lines))
        check("one line, one count", ev("$('.tr-count').textContent") == "1 new line" and not ev("bottom()"))
        point("#away")
        check("it goes on when the pointer leaves", until(f"!{paused} && bottom()", 5))
        ev("$('.tr-all').hidden && $('.tr-fold').focus()")
        key("Tab", 9)
        check("keyboard focus pauses", ev("document.activeElement === $('.tr-scroll')") and ev(paused))
        key("ArrowUp", 38); key("ArrowUp", 38)
        check("the arrows walk the rows", ev("document.activeElement.closest('.tr-row')?.querySelector('.al-what').textContent") == "n1012")
        ev("picks.length = 0")
        ws.call("Input.dispatchKeyEvent", type="keyDown", key="Enter", code="Enter", windowsVirtualKeyCode=13, text="\r")
        check("Enter selects the row's agent", ev("picks") == [{"kind": "agent", "id": "a1"}], ev("picks"))
        lines.append(line(1014)); show(model(lines))
        key("End", 35)
        check("End resumes", ev("bottom()") and not ev(paused))
        ev("document.activeElement.blur()")

        # ---- the agent filter, the clicks
        mixed = [line(i, ("a1", "a2")[i % 2]) for i in range(40)]
        show(model(mixed, run="mixed")); show(model(mixed, "a2", run="mixed"))
        check("a selected agent: its lines, and it says so", ev("$$('.tr-row .al-who').every(e => e.textContent === 'Login probe ') && $$('.tr-row').length") == 20 and ev("$('.tr-scope').textContent") == "only Login probe" and ev("bottom()"))
        mixed.append(line(40, "a1")); show(model(mixed, "a2", run="mixed"))
        check("filtered: a line of another agent is told, not shown", ev("heard.at(-1)") == "n40/ok" and ev("$$('.tr-row').length") == 20)
        ev("$('.tr-all').click()")
        check("show all", ev("$$('.tr-row').length") == 41 and ev("$('.tr-scope').textContent") == "all agents" and ev("$$('.tr-row.chosen').length") == 20)
        show(model(mixed, "a3", run="mixed"))
        check("another agent selected: filtered again, and empty is said", ev("$$('.tr-row').length") == 0 and ev("$('.tr-empty').textContent") == "no commands from Upload tester yet")
        show(model(mixed, run="mixed"))
        check("nothing selected: all agents", ev("$$('.tr-row').length") == 41 and ev("$('.tr-all').hidden"))
        ev("picks.length = 0; $$('.tr-main').at(-2).click(); $$('.tr-feed').at(-1).click()")
        check("a row selects its agent, its second control opens the Feed", ev("[picks, feeds]") == [[{"kind": "agent", "id": "a2"}], ["a1"]], ev("[picks, feeds]"))

        # ---- collapsed and hidden
        ev("heard.length = 0; $('.tr-fold').click()")
        check("collapsed: only the header is left, and it is remembered", ev("$('.tr').offsetHeight < 40 && store.transcript") == "closed")
        ev("window.moves = 0; new MutationObserver(l => moves += l.length).observe($('.tr-rows'), {childList: true, subtree: true, characterData: true})")
        mixed.append(line(41)); show(model(mixed, run="mixed")); time.sleep(0.1)
        check("collapsed: no row is touched, the line is told", ev("moves") == 0 and ev("heard") == ["n41/ok"], (ev("moves"), ev("heard")))
        ev("remount()"); show(model(mixed, run="mixed"))
        check("collapsed after a remount", ev("$('.tr-body').hidden") and ev("$('.tr-fold').getAttribute('aria-expanded')") == "false")
        ev("$('.tr-fold').click()")
        check("expanded: up to date, at the bottom", ev("texts().at(-1)") == "n41" and ev("bottom()"))
        ev("$('#root').style.display = 'none'"); time.sleep(0.1)
        mixed.append(line(42)); show(model(mixed, run="mixed"))
        check("hidden: no row is touched", ev("texts().at(-1)") == "n41")
        ev("$('#root').style.display = ''")
        check("shown again: up to date", until("texts().at(-1) === 'n42' && bottom()", 5))

        # ---- motion
        ws.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-reduced-motion", "value": "reduce"}])
        until("matchMedia('(prefers-reduced-motion: reduce)').matches", 5)
        ev("$('.tr').getAnimations({subtree: true}).forEach(a => a.cancel())")        # those of the lines before
        mixed.append(line(43, status="running")); show(model(mixed, run="mixed"))
        check("reduced motion: nothing moves", ev("$('.tr').getAnimations({subtree: true}).length") == 0 and ev("bottom()"))
        ws.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-reduced-motion", "value": "no-preference"}])
        until("!matchMedia('(prefers-reduced-motion: reduce)').matches", 5)
        mixed.append(line(44)); show(model(mixed, run="mixed"))
        check("a new line glides in and flashes once", ev("$('.tr-rows').getAnimations().length") == 1 and ev("$$('.tr-row').slice(-2).map(r => r.getAnimations().length)") == [0, 1], ev("$$('.tr-row').slice(-2).map(r => r.getAnimations().length)"))

        # ---- a busy run, for the screenshots
        busy = [line(i * 2, *WORK[i % 5], "error" if i % 11 == 6 else "running" if i > 36 else "ok") for i in range(40)]
        show(model(busy[:-1], run="busy")); show(model(busy, run="busy")); time.sleep(0.5)
        check("a long command stays on one line, inside the panel", ev("$$('.tr-row').every(r => r.offsetHeight === 22) && $('.tr-scroll').scrollWidth <= $('.tr-scroll').clientWidth"))
        shot("transcript-following.png")
        wheel(-160); until("!bottom()", 5); time.sleep(0.4)
        busy += [line(80 + i, *WORK[i % 5], "running") for i in range(7)]
        show(model(busy, run="busy")); time.sleep(0.2)
        check("busy: paused with the count", ev("$('.tr-count').textContent") == "7 new lines")
        shot("transcript-paused.png")

        # ---- call paths: the drawing, hover and pin, the filters, the minimised panel
        base = "http://shop.test:3001"
        surface = {"points": [{"id": "p-login", "label": "/login", "state": "vulnerable"}, {"id": "p-about", "label": "/about", "state": "untested"}], "links": [],
                   "path_points": {base + "/login": "p-login", base + "/about": "p-about"}}
        target = {"layers": [{"id": "shell"}, {"id": "data"}], "assets": [{"id": "db", "layer": "data"}], "endpoints": [{"id": "e", "path": "/login", "points": ["p-login"]}],
                  "vulns": [{"id": "v", "endpoint": "e", "state": "found", "title": "injection", "reaches": ["db"]}]}
        calls = [dict(line(i, a), id=f"l{i}", **({"paths": [base + p]} if p else {})) for i, a, p in ((1, "a2", None), (2, "a2", "/about"), (3, "a1", "/login"))]
        pm = model(calls, run="paths", surface=surface, map=target, findings=[])
        ev("remount(); picks.length = 0"); point("#away"); show(pm)
        glyphs = "$$('.tr-path').map(g => g.hasAttribute('hidden') ? null : [g.getAttribute('aria-label'), g.children.length])"
        check("a path drawing per reach", ev(glyphs) == [["no target", 1], ["hit an endpoint", 3], ["reached an asset", 4]], ev(glyphs))
        point(".tr-row:nth-child(2) .tr-main")
        check("hover is told", until("P.pathState.hover === 'l2'", 5))
        point("#away")
        check("and taken back", until("P.pathState.hover === null", 5))
        ev("$$('.tr-main')[1].click()")
        check("a click pins the call, the selection stays", ev("[P.pathState.pinned, P.pathState.follow, picks.length]") == ["l2", False, 0])
        check("the pinned row is marked", ev("$$('.tr-row').map(r => r.classList.contains('pinned'))") == [False, True, False])
        check("the footer says PINNED with the time and a way back", ev("[$('.tr-pause b').textContent, $('.tr-count').textContent, $('.tr-live').textContent, $('.tr-live').hidden]") == ["PINNED", ev("M.clock('2026-01-02T03:00:02.000Z')"), "follow live", False])
        shot("transcript-pinned.png")
        ev("$('.tr-live').click()")
        check("follow live lets go", ev("[P.pathState.pinned, P.pathState.follow]") == [None, True] and ev("!$('.tr').classList.contains('paused') && !$('.tr-row.pinned')"))
        ev("P.setPath({targetOnly: true})")
        check("target calls only filters the rows", ev("texts()") == ["n2", "n3"] and ev("$('.tr-scope').textContent") == "all agents · target calls only")
        ev("P.setPath({agents: ['a1']})")
        check("the agents filter too", ev("texts()") == ["n3"] and ev("$('.tr-scope').textContent") == "Recon · target calls only")
        ev("P.setPath({agents: [], targetOnly: false})")
        check("filters off: all rows", ev("texts()") == ["n1", "n2", "n3"])
        ev("$('.tr-fold').click()")
        check("minimised to a small tab", ev("P.pathState.transcript") == "min" and ev("$('.tr').classList.contains('min') && $('.tr-body').hidden && $('.tr').offsetWidth < 200 && $('.tr').offsetHeight < 40"), ev("[$('.tr').offsetWidth, $('.tr').offsetHeight]"))
        shot("transcript-min.png")
        ev("$('.tr-fold').click()")
        check("the tab opens it again", ev("P.pathState.transcript") == "open" and ev("!$('.tr').classList.contains('min') && !$('.tr-body').hidden && texts().length === 3"))
        gone, hit = {"kind": "miss"}, {"kind": "ok"}
        asked = [dict(calls[0]), dict(calls[1], requests=[gone, gone]), dict(calls[2], requests=[gone, hit])]
        show(model(asked, run="paths", surface=surface, map=target, findings=[]))
        check("all requests missed: the missed glyph, a mixed line keeps its path", ev("$$('.tr-path').map(g => g.getAttribute('aria-label'))") == ["no target", "missed", "reached an asset"], ev(glyphs))
        show(model(calls, run="paths", surface=surface, map=target, findings=[]))
        check("no missed glyph without the fields", ev(glyphs) == [["no target", 1], ["hit an endpoint", 3], ["reached an asset", 4]], ev(glyphs))
        show(model(calls, run="old"))
        check("without path data the rows are as before", ev(glyphs) == [None, None, None] and ev("!$('.tr').classList.contains('paths')"))

        ev("remount()")
        with open(os.path.join(APP, "static", "views", "transcript.js"), encoding="utf-8") as f:
            src = f.read()
        check("no innerHTML, no fetch, no storage", not any(s in src for s in ("innerHTML", "outerHTML", "insertAdjacentHTML", "fetch(", "localStorage")))
        check("destroy leaves nothing", ev("$$('.tr').length") == 1)
    finally:
        if edge:
            select_tests.kill_tree(edge)
        if srv:
            srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
        drop_lock()
    print(f"uitest_transcript: {len(passed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
