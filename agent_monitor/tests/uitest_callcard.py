"""The CALL card alone, with a made-up model.  --shots <folder> also saves a screenshot there."""
import json, sys

from uitest_paths import MODEL, line, run

SCRIPT = """import { callCard } from "/static/callcard.js";
import * as P from "/static/paths-model.js";
window.P = P; window.card = callCard($("#root"));"""

LONG = "request the login page with a very long made-up argument list " * 8


def body(ev, check, shot, until):
    model = dict(MODEL, tool_lines=MODEL["tool_lines"][:3] + [line(4, "a1", ["/login"], text=LONG)])
    ev(f"card.update({json.dumps(model)})")
    hidden = "getComputedStyle($('.cp-card')).display === 'none' && $('.cp-card').children.length === 0"
    until("$('.cp-card').style.visibility === ''")
    check("nothing without a pin", ev(hidden))
    text = lambda sel: ev(f"$$('{sel}').map(e => e.textContent)")
    off = "['prev', 'next'].map(k => $('[data-key=' + k + ']').getAttribute('aria-disabled') === 'true')"
    ev("P.setPath({pinned: 'l4'})")
    check("asset: the head and the facts", text(".cp-top .cp-grow, .cp-kv") == ["CALL 4 / 4shell", "agentworkertime03:04:00 UTCtoolshell"], text(".cp-top .cp-grow, .cp-kv"))
    check("asset: three hops", text(".cp-hp div") == ["workershell", "/logintouched 2 times", "databaseSQL injection · critical"], text(".cp-hp div"))
    check("the command is cut to three lines", ev("$('.cp-cmd').clientHeight < 62 && !$('.cp-more').hidden"))
    ev("$('.cp-more').click()")
    check("show all", ev("$('.cp-cmd').clientHeight > 62 && $('.cp-more').getAttribute('aria-expanded') === 'true'"))
    ev("$('.cp-more').click()")
    check("at the newest: next is off", ev(off) == [False, True])
    shot("card.png")
    ev("$('[data-key=prev]').click(); $('[data-key=prev]').click()")
    check("previous steps back", ev("P.pathState.pinned") == "l2")
    check("endpoint: two hops", text(".cp-hp div") == ["plannershell", "/abouttouched 1 time"], text(".cp-hp div"))
    ev("$('[data-key=prev]').click()")
    check("none: it says so", text(".cp-none") == ["did not act on the target"] and ev("!$('.cp-hops') && $('.cp-more').hidden"))
    check("at the oldest: previous is off", ev(off) == [True, False])
    ev("$('[data-key=prev]').click(); $('[data-key=next]').click()")
    check("an end does nothing, next steps on", ev("P.pathState.pinned") == "l2")
    ev("$('[data-key=only]').click()")
    check("only this agent", ev("P.pathState.agents") == ["a2"] and ev("$('[data-key=only]').getAttribute('aria-checked')") == "true")
    check("stepping keeps to what the filter leaves", ev(off) == [False, True])
    ev("$('[data-key=only]').click()")
    check("and off again", ev("P.pathState.agents") == [])
    check("follow live is off while pinned", ev("$('[data-key=follow]').getAttribute('aria-checked')") == "false")
    ev("$('[data-key=follow]').click()")
    check("follow live lets the pin go", ev("[P.pathState.follow, P.pathState.pinned]") == [True, None] and ev(hidden))
    ev("P.setPath({pinned: 'l3'}); $('[data-key=close]').click()")
    check("close follows live again", ev("[P.pathState.follow, P.pathState.pinned]") == [True, None] and ev(hidden))
    reqs = [{"path": p, "status": s, "kind": k, "method": "GET"} for p, s, k in (("/a", 200, "ok"), ("/b", 404, "miss"), ("/c", 302, "login"), ("/d", 403, "refused"), ("/e", 500, "error"))]
    ev("P.setPath({pinned: 'l4'})")
    check("no requests section without the fields", ev("!!$('.cp-card .cp-hops') && !$('.al-sec') && !$('.al-reqs')"))
    ev(f"card.update({json.dumps(dict(model, tool_lines=model['tool_lines'][:3] + [dict(model['tool_lines'][3], requests=reqs, requests_more=2)]))})")
    check("requests: chips by kind", ev("$$('.al-code').map(e => e.textContent + '|' + e.classList[1])") == ["200 ok|al-ok", "404 missed|al-miss", "302 login|al-login", "403 refused|al-login", "500 error|al-err"])
    check("requests: the rows after the hops and the total", text(".al-reqs li:first-child span") == ["200 ok", "GET", "/a"] and text(".al-total") == ["5 requests · 1 missed · +2 more"] and ev("$('.al-sec').previousElementSibling.querySelector('.cp-hops') !== null"))
    more = [{"path": "/r", "status": 301, "kind": "redirect", "method": "GET"}, {"path": "/m", "status": 200, "kind": "ok", "method": "GET", "ambiguous": True},
            {"path": "/g", "status": 200, "kind": "ok", "method": "GET", "guessed": True}]
    ev(f"card.update({json.dumps(dict(model, tool_lines=model['tool_lines'][:3] + [dict(model['tool_lines'][3], requests=more)]))})")
    check("a redirect has its chip and count", ev("$$('.al-code').map(e => e.textContent + '|' + e.classList[1])")[0] == "301 redirect|al-redir" and text(".al-total") == ["3 requests · 0 missed · 1 redirect"], text(".al-code, .al-total"))
    check("ambiguous and guessed rows carry the mark", ev("$$('.al-reqs li').map(e => e.querySelector('.al-amb')?.textContent ?? null)") == [None, "ambiguous", "guessed"])
    ev("card.destroy()")
    check("destroy leaves nothing", ev("!$('.cp-card')"))


if __name__ == "__main__":
    sys.exit(run("callcard", SCRIPT, body, width="384px", size="460,900"))
