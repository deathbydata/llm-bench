"""The calls of a selected endpoint, on the whole page with a made-up run: the list, the CALL card's two links.
--shots <folder> also saves a screenshot there."""
import json, sys

from uitest_paths import BASE, run

# the page as served, with the store's model made up: app.js asks this stub for it
SCRIPT = """const page = await (await fetch('/static/index.html')).text();
document.body.style.padding = '0';
document.body.innerHTML = new DOMParser().parseFromString(page, 'text/html').body.innerHTML;
window.stub = render => {
  let m = null;
  return { get model() { return m; }, start() {}, again: render, setRun() {}, setPlugin() {}, runId: () => null, loadConversation: async () => {},
    select(selection) { m = { ...m, selection }; render(); }, put(next) { m = { ...next, selection: m ? m.selection : next.selection }; render(); } };
};
const src = (await (await fetch('/static/app.js')).text()).replace('createModel(() => render(), look.dress)', '(window.S = window.stub(() => render()))')
  .replace(/from "\\.\\//g, 'from "' + location.origin + '/static/').replace('import(`./', 'import(`' + location.origin + '/static/');
await import(URL.createObjectURL(new Blob([src], { type: 'text/javascript' })));"""


def call(i, agent, **more):
    t = f"2026-01-02T03:{i:02}:00.000Z"
    return {"id": f"l{i}", "agent": agent, "conversation": "c-" + agent, "tool": "shell", "text": f"request number {i}\nsecond line", "status": "ok",
            "time": t, "started": t, "ended": t, "paths": [BASE + "/vuln"], **more}


LINES = [call(i, "a1" if i < 15 else "a2") for i in range(23)]
LINES[22]["requests"] = [{"path": "/vuln", "status": 404, "kind": "miss", "method": "GET"}, {"path": "/vuln", "status": 200, "kind": "ok", "method": "GET"}]
MODEL = {
    "run": {"id": "r", "status": "running"}, "plugin": {"name": "x", "views": ["graph", "target"], "default_view": "graph", "capabilities": ["surface"]}, "live": True, "settled": True,
    "agents": [{"id": "a1", "name": "worker", "status": "running"}, {"id": "a2", "name": "planner", "status": "done"}], "branch": {"a1": 1, "a2": 2},
    "figures": {}, "sequence": {"steps": []}, "runs": [], "plugins": [], "look_notes": [], "plan": {"todos": [], "extras": []}, "usage": {}, "conversations": [], "flags": [], "notes": [], "findings": [], "tool_lines": LINES, "selection": {"kind": "endpoint", "id": "p-vuln"},
    "surface": {"points": [{"id": "p-vuln", "label": "/vuln", "state": "untested"}, {"id": "p-none", "label": "/none", "state": "untested"}],
                "links": [{"agent": a, "point": "p-vuln", "recorded": False, "count": n, "time": "2026-01-02T03:22:00.000Z"} for a, n in (("a1", 15), ("a2", 8))],
                "touches_dropped": 0, "path_points": {BASE + "/vuln": "p-vuln"}},
    "map": None,
}


def body(ev, check, shot, until):
    ev(f"S.put({json.dumps(MODEL)})")
    until("$$('.ec-call').length > 0 && !!$('.tr-rows')")
    ids = lambda: ev("$$('.ec-call').map(b => b.dataset.call)")
    heading = ev("$$('#drawer .lab').map(e => e.textContent).find(t => t.startsWith('CALLS'))")
    check("heading: calls and agents", heading == "CALLS · 23 by 2 agents", heading)
    check("20 rows at first, grouped, newest first", ids() == [f"l{i}" for i in (*range(22, 14, -1), *range(14, 2, -1))], ids())
    row = "$('.ec-call[data-call=l22]')"
    check("a row: time, glyph, tool, the first line, the miss", ev(f"[...{row}.children].map(e => e.textContent)") == ["03:22:00", "[ok]", "shell", "request number 22", "missed +1"], ev(f"{row}.textContent"))
    ev("$('.ec-more').click()")
    check("show all", len(ids()) == 23 and ev("!$('.ec-more')"))
    ev(f"S.put({json.dumps(dict(MODEL, tool_lines=LINES + [call(23, 'a1', status='running', ended=None)]))})")
    check("live: the new call, still all shown", len(ids()) == 24 and ev("$('.ec-call[data-call=l23] .ec-glyph').textContent") == "[>]")
    ev(f"{row}.click()")
    check("a row opens the CALL card for its call", ev("!$('.cp-card').hidden && $('.cp-cmd').textContent.startsWith('request number 22') && $('#drawer').hidden"))
    check("the card's links", ev("[$('.ec-back').textContent, $('.ec-hist').textContent]") == ["<- endpoint /vuln", "in planner's history ->"])
    shot("call.png")
    ev("$('.ec-back').click()")
    check("back to the endpoint's panel", ev("$('.cp-card').hidden && !$('#drawer').hidden && $$('.ec-call').length === 24"))
    check("the transcript is closed first", ev("$('.gv-log').hidden"))
    ev(f"{row}.click(); $('.ec-hist').click()")
    check("history: the agent is selected", until("S.model.selection.kind === 'agent' && S.model.selection.id === 'a2'"))
    check("history: the transcript is open, on that agent only", until("!$('.gv-log').hidden && !$('.tr-body').hidden && $$('.tr-rows > *').length === 8"), ev("$$('.tr-rows > *').length"))
    check("history: the call's line is marked and in sight", until("""(() => { const p = $$('.tr-rows > .pinned'); if (p.length !== 1 || !p[0].textContent.includes('request number 22')) return false;
        const a = p[0].getBoundingClientRect(), b = $('.tr-scroll').getBoundingClientRect(); return a.top >= b.top - 1 && a.bottom <= b.bottom + 1; })()"""))
    ev("$('[data-key=close]').click(); S.select({kind: 'endpoint', id: 'p-none'})")
    check("no touches: none yet", until("$('#drawer').textContent.includes('none yet') && !$('.ec-call')"), ev("$('#drawer').textContent"))
    # the Target view: what is anchored to its right edge moves clear of the panel
    ev("S.select(null); $('[data-view=target]').click()")
    until("!!$('.tv-dock') && !$('.tv-dock').hidden && !!$('#view-target canvas')")
    at = "(() => ({ dock: $('.tv-dock').getBoundingClientRect().right, tools: $('#view-target .al-tools').getBoundingClientRect().right, canvas: [$('#view-target canvas').clientWidth, $('#view-target canvas').clientHeight] }))()"
    still = lambda: until("!document.documentElement.getAnimations().length")
    still()
    shut = ev(at)
    ev("S.select({kind: 'endpoint', id: 'p-vuln'})")
    still()
    over, left = ev(at), ev("$('#drawer').getBoundingClientRect().left")
    check("panel open: the transcript and the controls are clear of it", over["dock"] <= left and over["tools"] <= left, (over, left))
    check("panel open: the canvas keeps its size", over["canvas"] == shut["canvas"], (shut, over))
    ev("S.select(null)")
    still()
    back = ev(at)
    check("panel closed: back where they were", abs(back["dock"] - shut["dock"]) <= 2 and abs(back["tools"] - shut["tools"]) <= 2, (shut, back))
    honest(ev, check, until)


def honest(ev, check, until):
    two = lambda i, paths, asked, **more: call(i, "a1", paths=[BASE + p for p in paths], requests=[{"path": p, "status": s, "kind": k, "method": "GET"} for p, s, k in asked], **more)
    lines = [two(1, ["/aaa", "/vuln"], [("/aaa", 404, "miss"), ("/vuln", 200, "ok")]), two(2, ["/vuln"], [("/aaa", 200, "ok")]),
             two(3, ["/vuln"], [], status="running", ended=None)]
    lines[0]["requests"][1]["ambiguous"] = True
    lines.append(two(4, ["/vuln"], [("/vuln", 200, "ok")]))
    lines[-1]["requests"][0]["guessed"] = True
    points = [{"id": "p-aaa", "label": "/aaa", "state": "untested"}, {"id": "p-vuln", "label": "/vuln", "state": "untested"}]
    surface = {"points": points, "links": [{"agent": "a1", "point": "p-vuln", "recorded": False, "count": 3, "time": "2026-01-02T03:03:00.000Z"}], "touches_dropped": 0,
               "path_points": {BASE + "/aaa": "p-aaa", BASE + "/vuln": "p-vuln", "/aaa": "p-aaa", "/vuln": "p-vuln"}}
    ev(f"S.put({json.dumps(dict(MODEL, run={'id': 'r', 'status': 'stopped'}, tool_lines=lines, surface=surface))})")
    ev("S.select({kind: 'endpoint', id: 'p-vuln'})")
    until("$$('.ec-call').length === 4")
    answer = lambda i: ev(f"$('.ec-call[data-call=l{i}] .ec-answer')?.textContent ?? ''")
    check("the answer is this endpoint's, not the call's first", answer(1) == "200", answer(1))
    check("no request to this endpoint: no answer", answer(2) == "", answer(2))
    check("the run is over: a call with no result is unfinished", ev("!!$('.ec-call[data-call=l3] .ec-unfinished')"))
    check("and says the word", ev("$('.ec-call[data-call=l3] .ec-word')?.textContent") == "unfinished")
    marks = ev("$$('.ec-call').map(b => b.dataset.call + ':' + [...b.querySelectorAll('.ec-amb, .ec-guess')].map(e => e.textContent).join())")
    check("an ambiguous row is tagged, a guessed one marked", sorted(marks) == ["l1:ambiguous", "l2:", "l3:", "l4:guessed"], marks)
    tag = ev("$('#drawer .tag').textContent")
    check("touched only: the tag reads as the scene's", tag == "touched, not judged", tag)
    ev("$('.ec-call[data-call=l1]').click()")
    hops = ev("$$('.cp-hp').map(e => e.textContent)")
    check("the card names the endpoint it was opened from", len(hops) > 1 and "/vuln" in hops[1] and "+1 more endpoint" in hops[1], hops)


if __name__ == "__main__":
    sys.exit(run("endpointcalls", SCRIPT, body, width="100%", size="1400,900"))
