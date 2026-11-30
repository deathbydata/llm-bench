"""Live monitor playback (playhead, transport bar, scrubber, keyboard) in ONE headless Edge instance on temp recordings.
Asserts on DOM text and attributes only.  Run: uv run --no-project python devtools/uitest/uitest_live.py"""
import json, os, re, shutil, subprocess, sys, tempfile, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))     # the worktree root: dashboard.py and friends
import dashboard
from uitest import WS, EDGE, ok, fails, passes, EVENTS


def free_port():
    import socket
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        if port not in (8080, 8090, 8765, 18080):
            return port


DBG = free_port()
FIN, ACT = "20260101-100000_alpha_4096", "20260102-100000_beta_4096"
FEED = "20260103-100000_gamma_4096"


def turn(rid, module, label, t, tool=False, dt=0.5, system=None):
    nm = [{"role": "system", "content": system}] if system else []
    ev = [{"t": t, "ev": "request", "id": rid, "module": module, "label": label, "n_messages": 2, "new_messages": nm, "max_tokens": 512},
          {"t": t + dt, "ev": "response", "id": rid, "content": None if tool else "answer " + label, "prompt_tokens": 400 + rid, "gen_tokens": 30 + rid, "tg_tps": 20.0 + rid, "pp_tps": 300.0,
           "wall_s": 1.5, "finish_reason": "tool_calls" if tool else "stop", "tool_calls": [{"name": "read_file", "arguments": "{}"}] if tool else []}]
    if tool:
        ev.append({"t": t + 2 * dt, "ev": "tool_result", "id": rid, "result": "file contents", "flags": []})
    return ev


def write(res, name, evs, mode="w"):
    with open(os.path.join(res, "live", name + ".jsonl"), mode) as f:
        f.write("".join(json.dumps(e) + "\n" for e in evs))


def finished(res):
    t0 = time.time() - 5000
    ev = [{"t": t0, "ev": "run_start", "v": 1, "model": "alpha", "ctx": 4096, "stamp": "s", "tests": ["alpha", "beta"], "plans": {"alpha": [8, "turns", False], "beta": [6, "turns", False]}}]
    t, rid = t0 + 1, 0
    for mod, n in (("alpha", 8), ("beta", 6)):
        ev.append({"t": t, "ev": "module_start", "module": mod, "total": n, "unit": "turns", "bounded": False}); t += 0.5
        for i in range(1, n + 1):
            rid += 1
            ev += turn(rid, mod, f"{mod} q{i:02d}", t, tool=i % 3 == 0, system="You are the alpha agent." if mod == "alpha" and i == 1 else None)
            t += 3.0 if rid == 6 else 1.6
            if mod == "alpha" and i == 5:
                ev.append({"t": t, "ev": "problem", "kind": "no-tool-call", "module": mod, "label": f"{mod} q{i:02d}", "text": "the model answered without calling a tool"}); t += 0.5
        ev.append({"t": t, "ev": "module_end", "module": mod, "status": "ok", "headline": "done", "seconds": 12.0}); t += 0.5
    ev.append({"t": t, "ev": "run_end", "status": "ok"})
    write(res, FIN, ev)
    return len(ev)


def feed_rec(res):
    """alpha (3 turns), gen (6 one-shot cases, one failing), beta listed in run_start but never started"""
    t0 = time.time() - 4000
    ev = [{"t": t0, "ev": "run_start", "v": 1, "model": "gamma", "ctx": 4096, "stamp": "s3", "tests": ["alpha", "gen", "beta"], "plans": {"alpha": [3, "turns", False], "gen": [6, "cases", True], "beta": [4, "turns", False]}}]
    t, rid, mid = t0 + 1, 0, None
    ev.append({"t": t, "ev": "module_start", "module": "alpha", "total": 3, "unit": "turns", "bounded": False}); t += 0.5
    for i in range(1, 4):
        rid += 1; ev += turn(rid, "alpha", f"alpha q{i:02d}", t); t += 1.6
    ev.append({"t": t, "ev": "final_reask", "module": "alpha", "n": 2}); t += 0.3
    ev.append({"t": t, "ev": "final_missed", "module": "alpha", "kind": "no_json"}); t += 0.3
    ev.append({"t": t, "ev": "module_end", "module": "alpha", "status": "ok", "headline": "alpha fine", "seconds": 5.0}); t += 0.5
    ev.append({"t": t, "ev": "module_start", "module": "gen", "total": 6, "unit": "cases", "bounded": True}); t += 0.5
    for i in range(1, 7):
        rid += 1; ev += turn(rid, "gen", f"gen c{i}", t); t += 1.0
        ev.append({"t": t, "ev": "score", "module": "gen", "label": f"gen c{i}", "checks": [{"id": "a", "name": "a", "ok": True}, {"id": "b", "name": "b", "ok": i != 4}], "detail": None}); t += 0.3
        if i == 3:
            mid = len(ev)
    ev.append({"t": t, "ev": "problem", "kind": "slow", "module": "gen", "label": "gen c6", "text": "case was slow"}); t += 0.3
    ev.append({"t": t, "ev": "module_end", "module": "gen", "status": "ok", "headline": "5 of 6 pass", "seconds": 9.0}); t += 0.5
    ev.append({"t": t, "ev": "run_end", "status": "ok"})
    write(res, FEED, ev)
    return len(ev), mid


def main():
    hard = threading.Timer(300, lambda: (print("HARD TIMEOUT 300 s"), os._exit(2))); hard.daemon = True; hard.start()
    tmp = tempfile.mkdtemp(prefix="dash-live-ui-")
    res = os.path.join(tmp, "res"); os.makedirs(os.path.join(res, "live"))
    nfin = finished(res)
    nfeed, midfeed = feed_rec(res)
    now = time.time()
    act_ev = [{"t": now - 20, "ev": "run_start", "v": 1, "model": "beta", "ctx": 4096, "stamp": "s2", "tests": ["alpha"], "plans": {"alpha": [20, "turns", False]}},
              {"t": now - 19, "ev": "module_start", "module": "alpha", "total": 20, "unit": "turns", "bounded": False}]
    for i in range(1, 4):
        act_ev += turn(i, "alpha", f"alpha q{i:02d}", now - 18 + 3 * i, tool=i == 2, dt=0.3)
    write(res, ACT, act_ev)
    ro = dashboard.Control(res, False, os.path.join(tmp, "none.json")); ro.port_busy = lambda port=dashboard.BENCH_PORT: False
    srv = dashboard.make_server(res, 0, ctl=ro)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    edge = subprocess.Popen([EDGE, "--headless=new", f"--remote-debugging-port={DBG}", "--user-data-dir=" + os.path.join(tmp, "edge"), "--window-size=1500,1100",
                             "--no-first-run", "--disable-gpu", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        target = None
        for _ in range(100):
            try:
                target = next(t for t in json.load(urllib.request.urlopen(f"http://127.0.0.1:{DBG}/json", timeout=2)) if t.get("type") == "page")
                break
            except Exception:
                time.sleep(0.2)
        ws = WS(target["webSocketDebuggerUrl"])
        ws.call("Runtime.enable"); ws.call("Page.enable")
        ws.call("Emulation.setDeviceMetricsOverride", width=1500, height=1100, deviceScaleFactor=1, mobile=False)

        def ev(js):
            r = ws.call("Runtime.evaluate", expression=js, awaitPromise=True, returnByValue=True)
            if "exceptionDetails" in r:
                raise RuntimeError(json.dumps(r["exceptionDetails"])[:600])
            return r["result"].get("value")

        def until(js, secs=15):
            t0 = time.time()
            while time.time() - t0 < secs:
                try:
                    if ev(js):
                        return True
                except RuntimeError:
                    pass
                time.sleep(0.2)
            return False

        def goto(url, wait):
            ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
            ws.call("Page.navigate", url=url)
            r = until(wait); time.sleep(1.5); r = until(wait)       # the app may re-render once after its data loads
            return r

        Q = lambda sel: f"document.querySelector('{sel}')"
        pos = lambda: ev(Q(".pb-pos") + ".textContent")
        state = lambda: ev(Q(".pb-state") + ".textContent")
        now_i = lambda: int(ev(Q(".pb-track") + ".getAttribute('aria-valuenow')"))
        max_i = lambda: int(ev(Q(".pb-track") + ".getAttribute('aria-valuemax')"))
        cards = lambda: ev("document.querySelectorAll('.col-main .card').length")
        reqs = lambda: ev("[...document.querySelectorAll('.stat')].find((e) => e.querySelector('.label').textContent === 'requests').querySelector('.v').textContent.trim()")
        elapsed = lambda: ev("[...document.querySelectorAll('.nums > div')].find((e) => e.querySelector('.label').textContent === 'elapsed').querySelector('b').textContent")
        act = lambda a: (ev(Q(f"[data-act={a}]") + ".click()"), time.sleep(0.25))
        key = lambda k, shift=False, target="document.body": (ev(f"{target}.dispatchEvent(new KeyboardEvent('keydown', {{ key: {json.dumps(k)}, shiftKey: {str(shift).lower()}, bubbles: true, cancelable: true }}))"), time.sleep(0.25))
        mouse = lambda typ, x, y: ws.call("Input.dispatchMouseEvent", type=typ, x=x, y=y, button="left", buttons=1 if typ != "mouseReleased" else 0, clickCount=1)
        box = lambda: ev("(() => { const r = document.querySelector('.pb-track').getBoundingClientRect(); return [r.left, r.top, r.width, r.height]; })()")
        turn_of = lambda: int(pos().split()[1])

        # ---------------- a finished recording
        ok(goto(base + f"/#tab=live&lf={FIN}", "!!document.querySelector('.pb-track') && /turn/.test(document.querySelector('.pb-pos').textContent)"), "finished: page loads with the transport bar")
        acts = ev("[...document.querySelectorAll('.pbar button[data-act]')].map((b) => b.dataset.act)")
        ok(acts == ["first", "prevturn", "back", "play", "fwd", "nextturn", "live"], f"bar: seven buttons in order: {acts}")
        ok(ev("[...document.querySelectorAll('.pbar button')].every((b) => b.tagName === 'BUTTON' && b.getAttribute('aria-label') && b.title)"), "bar: every button has an aria-label and a title")
        ok(ev("[...document.querySelectorAll('.pbar [data-speed]')].map((b) => b.textContent)") == ["1×", "2×", "4×", "8×"]
           and ev("document.querySelectorAll('.pbar [data-speed][aria-pressed=true]').length") == 1, "bar: speed 1x 2x 4x 8x, one pressed")
        ok(ev(Q("[data-act=prevturn]") + ".title").endswith("(Shift+Left)") and ev(Q("[data-act=play]") + ".title").startswith("Play"), "bar: titles name their shortcut")
        sl = ev("(() => { const s = document.querySelector('.pb-track'); return [s.getAttribute('role'), s.tabIndex, s.getAttribute('aria-valuemin'), s.getAttribute('aria-valuemax'), s.getAttribute('aria-valuenow'), s.getAttribute('aria-valuetext')]; })()")
        ok(sl[0] == "slider" and sl[1] == 0 and sl[2] == "0" and int(sl[3]) == nfin - 1 and int(sl[4]) == nfin - 1 and "turn 14 of 14" in sl[5], f"scrubber: slider role, one position per event, text value: {sl}")
        ok(state() == "ENDED" and pos().startswith("turn 14 of 14") and "into the run" in pos(), f"finished: opens as ENDED at the last turn: {state()} / {pos()}")
        ok(ev("document.querySelectorAll('.sys-strip').length") == 14 and ev("[...document.querySelectorAll('.sys-strip .label')].filter((e) => e.textContent === 'SYSTEM v1').length") == 8
           and ev("[...document.querySelectorAll('.sys-strip .label')].filter((e) => e.textContent === 'SYSTEM none').length") == 6, "finished: SYSTEM v1 strips (system message) and SYSTEM none strips (no system message), one per turn")
        ok(cards() == 14 and reqs().startswith("14"), f"finished: 14 cards and 14 requests at the end: {cards()} {reqs()}")
        ok(ev(Q("[data-act=live]") + ".disabled") is True and ev("document.querySelectorAll('.pb-past').length") == 0 and ev("document.querySelectorAll('.card.pb-cur').length") == 0, "finished: no past treatment at the end")
        end_el = elapsed(); end_hero = ev(Q(".hero") + ".innerText")
        # markers
        mk = ev("(() => { const c = (k) => [...document.querySelectorAll('.pb-mark.' + k)]; return { turn: c('turn').length, tool: c('tool').length, problem: c('problem').map((e) => e.title), mod: c('mod').map((e) => [e.title, e.textContent]),"
                " allTitled: [...document.querySelectorAll('.pb-mark')].every((e) => e.title) }; })()")
        ok(mk["turn"] == 14 and mk["tool"] == 4 and mk["allTitled"], f"markers: 14 turn ticks, 4 tool calls, all with titles: {mk['turn']} {mk['tool']}")
        ok(len(mk["problem"]) == 1 and "[!]" in mk["problem"][0] and "no-tool-call" in mk["problem"][0], f"markers: the problem marker has a title: {mk['problem']}")
        ok([m[1] for m in mk["mod"]] == ["alpha", "beta"] and all("module" in m[0] for m in mk["mod"]), f"markers: module boundaries labelled with the module name: {mk['mod']}")
        # buttons
        act("prevturn")
        ok(pos().startswith("turn 13 of 14") and state() == "REPLAY" and cards() == 13, f"prev turn: turn 13, REPLAY, 13 cards: {pos()} {state()} {cards()}")
        ok(ev("document.querySelectorAll('.pb-past').length") == 1 and ev("document.querySelectorAll('.card.pb-cur').length") == 1 and "REPLAY" in ev(Q(".hero") + ".innerText"),
           "replay: past treatment, current-turn outline and REPLAY in the hero")
        ok(ev("document.querySelector('.stats').classList.contains('nog')") is False, "replay: gauges shown for the playhead state")
        act("first")
        ok(pos().startswith("turn 0 of 14") and now_i() == 0 and cards() == 0 and ev(Q("[data-act=first]") + ".disabled") is True, f"first: position 0, no cards: {pos()}")
        act("nextturn")
        ok(pos().startswith("turn 1 of 14") and cards() == 1, f"next turn: turn 1: {pos()}")
        i0 = now_i(); act("fwd"); i1 = now_i(); act("fwd"); act("back")
        ok(i1 == i0 + 1 and now_i() == i0 + 1, f"step forward / back move one event: {i0} {i1} {now_i()}")
        act("live")
        ok(state() == "ENDED" and pos().startswith("turn 14 of 14") and now_i() == nfin - 1 and ev("document.querySelectorAll('.pb-past').length") == 0, f"go to end returns to ENDED: {state()} {pos()}")
        # scrubbing
        x, y, w, hh = box()
        mouse("mousePressed", x + w * 0.5, y + hh / 2); mouse("mouseReleased", x + w * 0.5, y + hh / 2); time.sleep(0.4)
        mid = now_i(); k = turn_of()
        ok(abs(mid - (nfin - 1) / 2) <= 3 and 0 < k < 14 and state() == "REPLAY", f"scrub: click in the middle lands mid-recording: event {mid} of {nfin - 1}, {pos()}")
        ok(0 < cards() < 14 and cards() == k and not reqs().startswith("14") and elapsed() != end_el and ev(Q(".hero") + ".innerText") != end_hero,
           f"scrub: fewer cards, other requests and elapsed than at the end: {cards()} {reqs()} {elapsed()} vs {end_el}")
        mouse("mousePressed", x + w * 0.2, y + hh / 2); mouse("mouseMoved", x + w * 0.45, y + hh / 2); mouse("mouseMoved", x + w * 0.7, y + hh / 2); mouse("mouseReleased", x + w * 0.7, y + hh / 2); time.sleep(0.5)
        ok(abs(now_i() - 0.7 * (nfin - 1)) <= 4 and state() == "REPLAY", f"scrub: dragging follows the pointer: {now_i()} of {nfin - 1}")
        # keyboard
        key("Home"); ok(now_i() == 0, "keys: Home goes to the first event")
        key("ArrowRight"); ok(now_i() == 1, "keys: right arrow steps one event")
        key("ArrowRight", shift=True); ok(pos().startswith("turn 1 of 14") and now_i() > 1, f"keys: shift+right goes to the next turn: {pos()}")
        key("ArrowLeft"); key("ArrowLeft", shift=True); ok(pos().startswith("turn 0 of 14") or now_i() == 0, f"keys: shift+left goes to the previous turn: {pos()}")
        key("3"); ok(ev(Q("[data-speed=\"4\"]") + ".getAttribute('aria-pressed')") == "true", "keys: 3 selects 4x")
        key("2"); ok(ev(Q("[data-speed=\"2\"]") + ".getAttribute('aria-pressed')") == "true", "keys: 2 selects 2x")
        i = now_i(); key(" ", target=Q("select")); ok(now_i() == i and ev(Q("[data-act=play]") + ".getAttribute('aria-label')") == "Play", "keys: ignored while focus is in a form field")
        key(" "); ok(ev(Q("[data-act=play]") + ".getAttribute('aria-label')") == "Pause", "keys: space starts playing")
        key(" "); ok(ev(Q("[data-act=play]") + ".getAttribute('aria-label')") == "Play", "keys: space pauses")
        key("End"); ok(state() == "ENDED", "keys: End goes to the end")
        key("Home"); key("L"); ok(state() == "ENDED" and now_i() == nfin - 1, "keys: L goes live")
        # play at 8x
        key("Home"); key("4"); i = now_i()
        ev(Q("[data-act=play]") + ".click()")
        ok(until(f"+document.querySelector('.pb-track').getAttribute('aria-valuenow') > {i + 3}", 5) and state() == "REPLAY", "play 8x: the playhead advances")
        ok(ev(Q("[data-act=play]") + ".getAttribute('aria-label')") == "Pause", "play: the button turns into pause")
        ok(until("document.querySelector('.pb-state').textContent === 'ENDED'", 40) and ev(Q("[data-act=play]") + ".getAttribute('aria-label')") == "Play" and pos().startswith("turn 14 of 14"),
           f"play 8x: stops at the end as ENDED: {state()} {pos()}")
        ev(Q("[data-act=play]") + ".click()")                       # play again from the end: replays from the start
        ok(until("+document.querySelector('.pb-track').getAttribute('aria-valuenow') < 40", 5) and state() == "REPLAY", "play at the end replays from the start")
        act("live")

        # ---------------- the feed: a header per test, one-shot rows, waiting tests
        ok(goto(base + f"/#tab=live&lf={FEED}", "document.querySelectorAll('.col-main .feed-sec').length === 3"), "feed: page loads with three test headers")
        sec = lambda n: ev(f"(() => {{ const e = document.querySelector('.feed-sec[data-test={n}]'); return e ? [e.textContent, e.className] : null; }})()")
        a_, g_, b_ = sec("alpha"), sec("gen"), sec("beta")
        ok("3 / 3 turns" in a_[0] and "alpha fine" in a_[0] and "0:05" in a_[0], f"feed: alpha header progress, time and headline: {a_}")
        ok("6 / 6 cases" in g_[0] and "5 of 6 pass" in g_[0] and "0:09" in g_[0] and "show 6 cases" in g_[0], f"feed: gen header progress, headline and toggle: {g_}")
        ok("0 / 4 turns" in b_[0] and "waiting" in b_[0] and "fs-waiting" in b_[1], f"feed: the test that never started is a dim waiting header: {b_}")
        order = ev("[...document.querySelectorAll('.col-main .feed-sec')].map((e) => e.dataset.test)")
        ok(order == ["gen", "alpha", "beta"], f"feed: started tests newest first, waiting last: {order}")
        fl = ev("[...document.querySelectorAll('.col-main .feed-row[data-final]')].map((e) => e.textContent)")
        ok(fl == ["No final answer: no_json", "Re-asking for the final answer (2)"], f"feed: final_reask and final_missed events render as feed lines: {fl}")
        ok(ev("document.querySelectorAll('.col-main .feed-row:not(.prob)').length") == 0 and cards() == 3, f"feed: finished one-shot test is collapsed, turn cards stay: {cards()}")
        ev("document.querySelector('.feed-sec[data-test=gen] button').click()"); time.sleep(0.4)
        rows = ev("[...document.querySelectorAll('.col-main .feed-row:not(.prob)')].map((e) => [e.dataset.case, e.querySelector('.fr-mark').textContent, e.className])")
        ok(len(rows) == 6 and sum(1 for r in rows if "bad" in r[2]) == 1 and sum(1 for r in rows if "good" in r[2]) == 5 and any(r[0] == "gen c4" and r[1] == "fail 1/2" for r in rows)
           and any(r[0] == "gen c1" and r[1] == "pass 2/2" for r in rows), f"feed: six case rows with pass / fail marks: {rows}")
        ok(ev("document.querySelectorAll('.col-main .feed-row.prob:not([data-final])').length") == 1 and "show" not in sec("gen")[0] and "hide 6" in sec("gen")[0] or "hide cases" in sec("gen")[0], "feed: toggle shows the rows and the problem row")
        ev("document.querySelector('.feed-row button').click()"); time.sleep(0.4)
        ok(cards() == 4, f"feed: a row expands into its card: {cards()}")
        ev("document.querySelector('.feed-row button').click()"); ev("document.querySelector('.feed-sec[data-test=gen] button').click()"); time.sleep(0.4)
        ok(ev("document.querySelectorAll('.col-main .feed-row:not(.prob)').length") == 0 and "show 6 cases" in sec("gen")[0] and cards() == 3, "feed: toggle collapses again")
        x, y, w, hh = box()
        mouse("mousePressed", x + w * (midfeed / (nfeed - 1)), y + hh / 2); mouse("mouseReleased", x + w * (midfeed / (nfeed - 1)), y + hh / 2); time.sleep(0.5)
        g_ = sec("gen")
        nrows = ev("document.querySelectorAll('.col-main .feed-row:not(.prob)').length")
        ok(bool(re.search(r"[1-5] / 6 cases", g_[0])) and "5 of 6 pass" not in g_[0] and "fs-running" in g_[1] and 1 <= nrows <= 5 and "0 / 4 turns" in sec("beta")[0], f"feed: scrubbing to the middle shows the earlier progress, running test expanded: {g_} rows={nrows}")

        # ---------------- an active recording that grows while the page is open
        ok(goto(base + f"/#tab=live&lf={ACT}", "/turn/.test((document.querySelector('.pb-pos') || {}).textContent || '')"), "active: page loads")
        ok(state() == "LIVE" and pos().startswith("turn 3 of 3") and cards() == 3 and ev(Q("[data-act=live]") + ".disabled") is True, f"active: LIVE at the tail: {state()} {pos()} {cards()}")
        ok(ev(Q("[data-act=play]") + ".title") == "Pause the view (the run itself keeps going) (Space)", f"active: pause says the run keeps going: {ev(Q('[data-act=play]') + '.title')}")
        n0 = max_i()
        write(res, ACT, turn(4, "alpha", "alpha q04", time.time(), dt=0.2), "a")
        ok(until("/turn 4 of 4/.test(document.querySelector('.pb-pos').textContent)", 10) and state() == "LIVE" and cards() == 4 and max_i() > n0, f"active: an appended turn appears while LIVE: {pos()} {cards()}")
        ev(Q("[data-act=play]") + ".click()"); time.sleep(0.3)             # pause the view
        el0, p0 = elapsed(), pos()
        ok(state() == "REPLAY" and ev(Q("[data-act=play]") + ".getAttribute('aria-label')") == "Play" and ev("document.querySelectorAll('.col-main .spin').length") == 0, f"pause: view held, REPLAY, no spinners: {state()}")
        n1 = max_i()
        write(res, ACT, turn(5, "alpha", "alpha q05", time.time(), tool=True, dt=0.2) + turn(6, "alpha", "alpha q06", time.time() + 1, dt=0.2), "a")
        ok(until("/2 turns behind/.test(document.querySelector('[data-act=live]').textContent)", 10), f"pause: the behind count grows: {ev(Q('[data-act=live]') + '.textContent')!r}")
        ok(max_i() > n1 and pos().startswith("turn 4 of 6") and p0.startswith("turn 4 of") and cards() == 4 and elapsed() == el0 and state() == "REPLAY", f"pause: scrubber keeps growing, view and elapsed do not move: {pos()} {cards()} {elapsed()} vs {el0}")
        act("live")
        ok(state() == "LIVE" and pos().startswith("turn 6 of 6") and cards() == 6 and ev(Q("[data-act=live]") + ".textContent").strip() == "▶|", f"go live catches up: {state()} {pos()} {cards()}")
        key(" "); ok(state() == "REPLAY", "keys: space pauses the view of an active run")
        key("End"); ok(state() == "LIVE", "keys: End returns to live")

        errs = [json.dumps(e)[:300] for e in EVENTS if e.get("method") == "Runtime.exceptionThrown" or (e.get("params", {}).get("type") == "error")]
        ok(not errs, f"no uncaught JS exceptions or console errors: {errs[:3]}")
    finally:
        edge.terminate()
        srv.shutdown(); srv.server_close()
        time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nLIVE UI TEST {'FAILED (%d)' % len(fails) if fails else 'OK'}  ({passes[0]} passed)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
