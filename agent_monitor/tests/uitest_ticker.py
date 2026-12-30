"""The ticker's events as buttons, and the Feed showing the call one asks for: the two alone, with a made-up model."""
import json, sys

from uitest_paths import run

SCRIPT = """import { liveBar } from "/static/views/live.js";
import * as feed from "/static/views/feed.js";
window.bar = liveBar($("#root"), null); window.clicks = 0; window.loads = [];
bar.ticker.addEventListener("click", () => clicks++);
const api = { select() {}, openFeed() {}, pref: () => null, loadConversation: id => loads.push(id) };
window.open_feed = m => { const root = document.createElement("div"); root.id = "feed"; document.body.append(root); window.view = feed.mount(root, api); view.update(m); };"""


def call(i):
    t = f"2026-01-02T03:{i:02}:00.000Z"
    return {"span": f"s{i}", "start": t, "end": t, "state": "ok", "tool_names": ["shell"], "tool_args": f"n{i}", "lane": "A"}


calls = [call(i) for i in range(40)]
MODEL = {
    "run": {"id": "r", "status": "done"}, "plugin": {"name": "x", "callers": [], "capabilities": []}, "live": True, "selection": None, "details": {}, "figures": {},
    "agents": [{"id": "a1", "name": "worker", "status": "done"}], "branch": {"a1": 1},
    "conversations": [{"id": "c1", "agent": "a1", "caller": "main", "plugin": "x", "errors": 0, "calls": calls}],
    "events": [{"time": calls[2]["end"], "level": "note", "state": "ok", "agent": "a1", "who": "worker", "what": "shell n2", "text": "worker: shell n2"},
               {"time": "2026-01-02T03:05:30.000Z", "level": "critical", "state": "finding", "agent": "a1", "who": "sqli", "what": "/login", "text": "finding sqli /login"}],
}


def body(ev, check, shot, until):
    ev(f"bar.update({json.dumps(MODEL)})")
    check("every event is a button with a label", ev("$$('.al-ticker .al-event').map(b => [b.tagName, b.type, b.getAttribute('aria-label').startsWith('Open in Feed: ')])") == [["BUTTON", "button", True]] * 2)
    shot("ticker.png")
    check("the line reads as before", ev("$('.al-event').textContent") == "03:02:00 [ok] worker shell n2", ev("$('.al-event').textContent"))
    ev("$('.al-event').click()")
    check("a click asks for the Feed, and stays with the event", ev("[location.hash, clicks]") == ["#view=feed&sel=agent%3Aa1", 0], ev("[location.hash, clicks]"))
    ev(f"open_feed({json.dumps(MODEL)})")
    inview = "(() => { const r = $('#feed [data-span=%s]').getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight; })()"
    check("the Feed opens that call", ev("$('#feed [data-span=s2]').getAttribute('aria-expanded')") == "true" and ev("loads") == ["c1"])
    check("and scrolls it into view", until(inview % "s2", 5) and ev("scrollY > 0"))
    loaded = dict(MODEL, details={"c1": {"seq": 1, "calls": [{"span_id": "s2", "input": [], "output": []}]}})
    ev(f"scrollTo(0, 0); view.update({json.dumps(loaded)})")
    check("again when its messages have come", ev(inview % "s2"))
    ev(f"scrollTo(0, 0); view.update({json.dumps(dict(loaded, live=False))})")
    check("then no more", ev("scrollY") == 0)
    ev("view.destroy(); $('#feed').remove(); $$('.al-event')[1].click()")
    ev(f"open_feed({json.dumps(MODEL)})")
    check("a finding shows the agent's last call by then", ev("$('#feed [data-span=s5]').getAttribute('aria-expanded')") == "true" and until(inview % "s5", 5))


if __name__ == "__main__":
    sys.exit(run("ticker", SCRIPT, body, width="1100px", size="1160,600"))
