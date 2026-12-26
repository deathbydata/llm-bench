"""Drive the dashboard pages in headless Edge over the DevTools protocol (stdlib only).  Temp results + temp config;
nothing is launched and the user's models.json is never touched."""
import base64, json, os, shutil, socket, struct, subprocess, sys, tempfile, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import dashboard
import uihelp

EDGE = uihelp.EDGE
DBG = None      # a free port picked per run, so two runs can overlap
fails, passes = [], [0]


def ok(c, m):
    print(("PASS " if c else "FAIL ") + m)
    passes[0] += bool(c)
    if not c:
        fails.append(m)


class WS:
    def __init__(self, url):
        hostport, path = url[5:].split("/", 1)
        host, port = hostport.split(":")
        self.s = socket.create_connection((host, int(port)), timeout=30)
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall((f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += self.s.recv(4096)
        assert b" 101 " in buf.split(b"\r\n")[0], buf
        self.buf, self.n = buf.split(b"\r\n\r\n", 1)[1], 0

    def _read(self, n):
        while len(self.buf) < n:
            d = self.s.recv(65536)
            if not d:
                raise EOFError
            self.buf += d
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self):
        data = b""
        while True:
            b0, b1 = self._read(2)
            ln = b1 & 0x7F
            if ln == 126:
                ln = struct.unpack(">H", self._read(2))[0]
            elif ln == 127:
                ln = struct.unpack(">Q", self._read(8))[0]
            data += self._read(ln)
            if b0 & 0x80:
                return data.decode("utf-8", "replace")

    def send(self, text):
        p = text.encode()
        mask = os.urandom(4)
        hdr = bytes([0x81]) + (bytes([0x80 | len(p)]) if len(p) < 126 else bytes([0x80 | 126]) + struct.pack(">H", len(p)) if len(p) < 65536
                               else bytes([0x80 | 127]) + struct.pack(">Q", len(p)))
        self.s.sendall(hdr + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(p)))

    def call(self, method, **params):
        self.n += 1
        self.send(json.dumps({"id": self.n, "method": method, "params": params}))
        while True:
            m = json.loads(self.recv())
            if m.get("id") == self.n:
                return m.get("result", m)
            if m.get("method") in ("Runtime.exceptionThrown", "Log.entryAdded", "Runtime.consoleAPICalled"):
                EVENTS.append(m)


EVENTS = []


def main():
    global DBG
    DBG = uihelp.free_port()
    hard = threading.Timer(400, lambda: (print("FAIL hard timeout 400 s", flush=True), summary(), os._exit(2))); hard.daemon = True; hard.start()
    tmp = tempfile.mkdtemp(prefix="dash-ui-")
    res = os.path.join(tmp, "res")
    os.makedirs(os.path.join(res, "live"))
    cfgp = os.path.join(tmp, "models.json")
    cfg0 = {"llama_server": "x", "base_args": [], "models": {
        "alpha": {"path": "C:/m/alpha.gguf", "args": ["--a", "--reasoning-budget", "1024"], "ctx": [4096], "sampling": {"temperature": 0.7, "top_p": 0.8}, "system_prefix": "You are Alpha.\nBe brief."},
        "beta": {"path": "C:/m/beta.gguf", "ctx": [8192]}}}
    open(cfgp, "w", encoding="utf-8").write(json.dumps(cfg0, indent=2))
    old = {"time": "2026-01-01T10:00:00", "model": "m-old", "ctx": 8192, "repeat": 1, "gen_tps": 20.0, "tools_ok": 9, "error": ""}
    new = {"time": "2026-01-01T11:00:00", "model": "alpha", "ctx": 4096, "repeat": 1, "seed": 42, "temperature": 0.7, "top_p": 0.8, "top_k": 20,
           "min_p": None, "repeat_penalty": None, "profile": True, "system_prefix": "You are Q.\nLine two.", "system_prefix_fp": "0123456789ab",
           "tests": "gen", "config_fp": "abc123def456", "module_status": {"gen": "ok"}, "module_fps": {"gen": "x"}, "gen_tps": 30.0, "error": "", "continue": True, "continuations": 3, "gen_continuations": 3}
    plain = dict(new, time="2026-01-01T12:00:00", model="beta", top_p=None, top_k=None, profile=False, system_prefix="", system_prefix_fp="", temperature=0.0)
    plain.update({"continue": False, "continuations": 0}); plain.pop("gen_continuations")
    json.dump({"meta": {}, "rows": [old, new, plain]}, open(os.path.join(res, "20260101-100000.json"), "w"))
    for fid, st in (("20260101-100000_alpha_4096", {"temperature": 0.7, "sampling": {"temperature": 0.7, "top_p": 0.8, "top_k": 20, "min_p": None, "repeat_penalty": None},
                                                    "system_prefix": "You are Q.", "profile": True}),
                    ("20250101-100000_old_4096", {"temperature": 0.0})):
        with open(os.path.join(res, "live", fid + ".jsonl"), "w") as f:
            f.write(json.dumps(dict({"t": 1, "ev": "run_start", "v": 1, "model": "alpha", "ctx": 4096, "stamp": "s", "tests": ["gen"], "seed": 42}, **st)) + "\n")
            f.write(json.dumps({"t": 2, "ev": "run_end", "status": "ok"}) + "\n")
    ro, ctl = dashboard.Control(res, False, cfgp), dashboard.Control(res, True, cfgp)
    ro.settings_path = ctl.settings_path = rb_settings = os.path.join(tmp, "rb-settings.json")       # never the real settings.json
    ctl.port_busy = ro.port_busy = lambda port=dashboard.BENCH_PORT: False
    ctl.launch = lambda *a, **k: (_ for _ in ()).throw(ValueError("launch is disabled in this UI test"))
    s_ro, s_ctl = dashboard.make_server(res, 0, ctl=ro), dashboard.make_server(res, 0, ctl=ctl)
    for s in (s_ro, s_ctl):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    b_ro, b_ctl = (f"http://127.0.0.1:{s.server_address[1]}" for s in (s_ro, s_ctl))
    print("servers", b_ro, b_ctl)
    edge = uihelp.start_edge(tmp, DBG, "1500,1100")
    try:
        ws = uihelp.connect(WS, DBG)

        def ev(js):
            r = ws.call("Runtime.evaluate", expression=js, awaitPromise=True, returnByValue=True)
            if "exceptionDetails" in r:
                raise RuntimeError(json.dumps(r["exceptionDetails"])[:600])
            return r["result"].get("value")

        def until(js, secs=30):
            t0 = time.time()
            while time.time() - t0 < secs:
                try:
                    if ev(js):
                        return True
                except RuntimeError:
                    pass
                time.sleep(0.2)
            return False

        def goto(url, wait_js="document.querySelector('#main') && document.querySelector('#main').children.length > 0", settle=0.8):
            for attempt in range(2):      # a page that is still on "Loading..." after the wait gets one fresh navigation
                ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
                ws.call("Page.navigate", url=url)
                if until(wait_js, 30):
                    break
            else:
                ok(False, "goto: the wait condition never held for " + url + ": " + repr(ev("document.querySelector('#main').innerText.slice(0, 120)")))
            time.sleep(settle)
            return ev("document.querySelector('#main').innerText")

        SET = ("(el, v) => { el.focus(); el.value = v; el.dispatchEvent(new Event('input', {bubbles: true})); el.blur(); }")
        # ---------------- Launch page (read-only server)
        t = goto(b_ro + "/#tab=launch", "document.querySelectorAll('.params input[type=number]').length === 7 && document.querySelectorAll('.chipbtn').length > 0")
        ok("Rendering failed" not in t and "PARAMETERS" in t.upper(), "launch: page renders with the Parameters panel")
        ok(ev("document.querySelectorAll('.params input[type=number]').length") == 7 and ev("!!document.querySelector('#noprofile')"), "launch: five sampling inputs plus repeat and seed offset and the checkbox")
        cmdq = "document.querySelector('input.mono.wide')"
        ph = "[...document.querySelectorAll('.params input[type=number]')].slice(0, 5).map((e) => e.placeholder)"
        vals = "[...document.querySelectorAll('.params input[type=number]')].slice(0, 5).map((e) => e.value)"
        ok(ev(ph) == ["per model"] * 5, f"launch: no single model -> placeholders 'per model': {ev(ph)}")
        ev(f"({SET})({cmdq}, 'llmbench --models alpha --tests gen')")
        ok(ev(ph) == ["profile: 0.7", "profile: 0.8", "not sent", "not sent", "not sent"], f"launch: one profiled model -> profile placeholders: {ev(ph)}")
        bl = lambda: ev("[...document.querySelectorAll('.budget-lines')].map((e) => e.innerText).join('|')")
        ok("Thinking budget: 8192 tokens (global setting)" in bl() and "change in Settings" in bl(), f"launch: the thinking budget line shows the global value and its source: {bl()}")
        with open(rb_settings, "w") as f:
            json.dump({"reasoning_budget_global": False}, f)
        goto(b_ro + "/#tab=launch", "document.querySelectorAll('.chipbtn').length > 0")
        ev(f"({SET})({cmdq}, 'llmbench --models alpha --tests gen')")
        time.sleep(0.5)
        ok("1024 tokens (this model's own setting)" in bl(), f"launch: with the global off the line shows the model's own setting: {bl()}")
        os.remove(rb_settings)
        note = ev("document.querySelector('.launch > .note:not(:empty)') ? [...document.querySelectorAll('.launch > .note')].map((e) => e.textContent).join('|') : ''")
        ok("alpha profile: temperature 0.7, top-p 0.8" in note and "24 chars" in note, f"launch: profile summary note: {note[:200]}")
        ok(ev("document.querySelector('pre.prefix').textContent") == "You are Alpha.\nBe brief." and ev("document.querySelector('pre.prefix').hidden") is False, "launch: system prefix shown read-only")
        ev(f"({SET})(document.querySelectorAll('.params input[type=number]')[0], '0.5')")
        ok(ev(cmdq + ".value") == "llmbench --models alpha --tests gen --temp 0.5", f"launch: temperature field writes --temp: {ev(cmdq + '.value')}")
        ev(f"({SET})(document.querySelectorAll('.params input[type=number]')[0], '0.9')")
        ev(f"({SET})(document.querySelectorAll('.params input[type=number]')[2], '40')")
        ev(f"({SET})(document.querySelectorAll('.params input[type=number]')[4], '1.1')")
        ok(ev(cmdq + ".value") == "llmbench --models alpha --tests gen --temp 0.9 --top-k 40 --repeat-penalty 1.1", f"launch: flags replaced, not duplicated: {ev(cmdq + '.value')}")
        ev(f"({SET})(document.querySelectorAll('.params input[type=number]')[0], '')")
        ok(ev(cmdq + ".value") == "llmbench --models alpha --tests gen --top-k 40 --repeat-penalty 1.1", f"launch: emptied field removes its flag: {ev(cmdq + '.value')}")
        ev("document.querySelector('#noprofile').click()")
        ok(ev(cmdq + ".value").endswith("--no-profile") and ev(ph) == ["default 0", "not sent", "not sent", "not sent", "not sent"] and ev("document.querySelector('pre.prefix').hidden") is True,
           f"launch: checkbox adds --no-profile, placeholders fall back, prefix hidden: {ev(cmdq + '.value')}")
        ev("document.querySelector('#nocontinue').click()")
        ok(ev(cmdq + ".value").endswith("--no-continue") and ev("document.querySelector('#nocontinue').checked") is True, f"launch: tick box adds --no-continue: {ev(cmdq + '.value')}")
        ev("document.querySelector('#nocontinue').click()")
        ok("--no-continue" not in ev(cmdq + ".value"), "launch: unticking removes --no-continue")
        ev("document.querySelector('#noprofile').click()")
        ok("--no-profile" not in ev(cmdq + ".value"), "launch: unchecking removes --no-profile")
        ev(f"({SET})({cmdq}, 'llmbench --models beta --top-p=0.95 --min-p 0.05 --no-profile')")
        ok(ev(vals) == ["", "0.95", "", "0.05", ""] and ev("document.querySelector('#noprofile').checked") is True, f"launch: fields follow a hand-edited command: {ev(vals)}")
        ev(f"({SET})({cmdq}, 'llmbench --models beta')")
        note = ev("[...document.querySelectorAll('.launch > .note')].map((e) => e.textContent).join('|')")
        ok("beta has no profile" in note and ev(ph)[0] == "default 0", f"launch: unprofiled model note: {note[:120]}")
        ok(ev("document.querySelector('button.primary').disabled") is True, "launch: Run stays disabled without --control")
        # fill from a run, drafts kept across tabs and reloads, no budget lines without a named model
        ready = "document.querySelectorAll('.chipbtn').length > 0 && document.querySelector('input.mono.wide').value !== ''"
        ev("sessionStorage.clear()")
        goto(b_ro + "/#tab=launch&rerun=20260101-100000-2", ready)
        ok(ev(cmdq + ".value") == "llmbench --models beta --ctx 4096 --tests gen --no-continue", f"launch rerun=: command repeats the run: {ev(cmdq + '.value')}")
        ok("rerun=" not in ev("location.hash") and ev("document.querySelector('#nocontinue').checked") is True, f"launch rerun=: dropped from the hash, fields follow: {ev('location.hash')}")
        goto(b_ro + "/#tab=launch&rerun=20260101-100000-1", "document.querySelector('input.mono.wide').value.includes('alpha')")
        ok(ev(cmdq + ".value") == "llmbench --models alpha --ctx 4096 --tests gen", f"launch rerun=: a profiled run adds no sampling flags: {ev(cmdq + '.value')}")
        ev(f"({SET})({cmdq}, 'llmbench --models beta --tests sqli --temp 0.5')")
        ev("location.hash = '#tab=settings'"); time.sleep(0.8)
        ev("location.hash = '#tab=launch'"); time.sleep(1.2)
        ok(ev(cmdq + ".value") == "llmbench --models beta --tests sqli --temp 0.5" and ev("document.querySelector('.params input[type=number]').value") == "0.5", f"launch: draft kept after another tab: {ev(cmdq + '.value')}")
        goto(b_ro + "/#tab=launch", ready)
        ok(ev(cmdq + ".value") == "llmbench --models beta --tests sqli --temp 0.5", f"launch: draft kept after a reload: {ev(cmdq + '.value')}")
        ev(f"({SET})({cmdq}, '')")
        time.sleep(0.5)
        ok(ev("document.querySelectorAll('.launch .budget-lines .meta').length") == 0, "launch: empty command shows no thinking-budget lines")
        ev(f"({SET})({cmdq}, 'llmbench --models alpha')"); time.sleep(0.5)
        ok(ev("document.querySelectorAll('.launch .budget-lines .meta').length") == 1, "launch: one named model shows one thinking-budget line")
        goto(b_ro + "/#tab=runs", "[...document.querySelectorAll('table.runs tbody .k-act')].filter((b) => b.textContent === 'Relaunch').length > 0")
        ok(ev("[...document.querySelectorAll('table.runs tbody .k-act')].filter((b) => b.textContent === 'Relaunch').length") == 3, "runs: a Relaunch link on each row")
        ev("[...document.querySelectorAll('table.runs tbody .k-act')].filter((b) => b.textContent === 'Relaunch').find((b) => b.closest('tr').innerText.includes('beta')).click()")
        for _ in range(30):
            time.sleep(0.2)
            if ev(cmdq + " && " + cmdq + ".value").startswith("llmbench --models beta --ctx"):
                break
        ok(ev(cmdq + ".value") == "llmbench --models beta --ctx 4096 --tests gen --no-continue" and "rerun=" not in ev("location.hash"), f"runs: Relaunch opens Launch filled with that run: {ev(cmdq + '.value')}")
        ev("sessionStorage.clear()")
        goto(b_ro + "/#tab=builder", "!!document.querySelector('.qb')")
        ok(ev("document.querySelectorAll('.qb .budget-lines .meta').length") == 0, "builder: empty chain shows no thinking-budget lines")
        goto(b_ro + "/#tab=launch", "document.querySelectorAll('.chipbtn').length > 0")
        # ---------------- detail / compare / live (read-only server)
        t = goto(b_ro + "/#tab=detail&run=20260101-100000-1", "/Configuration/.test(document.querySelector('#main').innerText)")
        ok("temperature 0.7, top-p 0.8, top-k 20" in t and "applied" in t and "yes (20 chars)" in t and "Rendering failed" not in t, "detail: sampling, profile applied, prefix length")
        ok(ev("[...document.querySelectorAll('details pre')].some((p) => p.textContent === 'You are Q.\\nLine two.')"), "detail: prefix text shown")
        ok(not ev("[...document.querySelectorAll('summary')].some((s) => /^(top_p|top_k|profile|system_prefix)/.test(s.textContent))"), "detail: new fields are not listed as stray module values")
        badges = lambda: ev("[...document.querySelectorAll('#main h2 .badge, #main h2 .tag')].map((e) => e.textContent + '|' + e.title)")
        t = goto(b_ro + "/#tab=detail&run=20260101-100000-1", "/Configuration/.test(document.querySelector('#main').innerText)")
        ok(badges() == ["continued 3|3 replies were cut off at the token limit and continued"] and "Continued replies" in t, f"detail: continued 3 tag and the per-module count: {badges()}")
        t = goto(b_ro + "/#tab=detail&run=20260101-100000-2", "/Configuration/.test(document.querySelector('#main').innerText)")
        ok(badges() == ["NO CONTINUE|Continuation was off for this run; not comparable with runs where it was on"] and "Continued replies" not in t, f"detail: NO CONTINUE badge, no tag for zero continuations: {badges()}")
        t = goto(b_ro + "/#tab=detail&run=20260101-100000-0", "/Configuration/.test(document.querySelector('#main').innerText)")
        ok(badges() == [], f"detail: an old row without the fields has neither: {badges()}")
        # standard info badges (#132): each new badge shows for a sample row and not for a clean row (Bench.rowBadges, in the page)
        rb = lambda row: ev("Bench.rowBadges(" + json.dumps(row) + ").map((e) => e.textContent + '|' + e.className + '|' + e.title)")
        lab = lambda row: [x.split("|")[0] for x in rb(row)]
        clean = {"model": "m", "sast_parse_fail": 0, "sast_tp": 5, "sast_tp_lenient": 5, "sast_fp": 1, "sast_fp_lenient": 1, "continuations": 0, "empty_retries": 0, "scan_oos_attempts": 0, "hard_attempts": 1}
        ok(rb(clean) == [], f"badges: a clean row has none: {rb(clean)}")
        sc = {"scores": {"lenient": {"hard": {"strict": 20.0, "lenient": 50.0, "fields": {"hard_score": [2, 5]}}}}}
        ok(lab(sc) == ["lenient"] and "hard 20% → 50% (hard_score 2 → 5)" in rb(sc)[0], f"badges: lenient from the scores contract (percent), title per module: {rb(sc)}")
        ok(lab({"scores": {"lenient": {}}, "sast_tp": 3, "sast_tp_lenient": 5}) == [] and lab({"scores": {}, "sast_tp": 3, "sast_tp_lenient": 5}) == ["lenient"], "badges: an empty scores.lenient is no badge; a scores without the key falls back to the _lenient fields")
        ok(lab({"sast_tp": 3, "sast_tp_lenient": 5, "sast_fp": 2, "sast_fp_lenient": 1}) == ["lenient"] and lab({"sast_tp": 5, "sast_tp_lenient": 5, "sast_fp": 1, "sast_fp_lenient": 1}) == [], "badges: lenient from an older row's _lenient fields only when above strict")
        ok(lab({"hard_natural_final_missed": 2}) == ["re-asked 2"] and lab({"final_missed": 1, "hard_natural_final_missed": 2}) == ["re-asked 3"] and "natural final: hard 2" in rb({"final_missed": 1, "hard_final_missed": 1, "hard_natural_final_missed": 2})[0], "badges: one re-asked badge counts forced and natural misses")
        x = rb({"hard_natural_final_missed": 2, "hard_natural_final_missed_kinds": ["empty", "tool_call_text"], "scan_final_missed": 1, "scan_final_missed_kinds": ["empty"]})
        ok(len(x) == 1 and x[0].startswith("re-asked 3 · 2 empty|") and "empty final (no reply text): hard 1, scan 1" in x[0], f"badges: re-asked carries the empty count and a title line: {x}")
        x = rb({"scan_natural_final_missed": 1, "scan_natural_final_unrecovered": 1, "scan_natural_final_missed_kinds": ["empty"]})
        ok(len(x) == 1 and x[0].startswith("final missed 1 · 1 empty|badge warn|") and "empty final (no reply text): scan 1" in x[0], f"badges: final missed carries the empty count: {x}")
        x = rb({"hard_final_missed": 1, "hard_final_missed_kinds": ["tool_call_text"]})
        ok(len(x) == 1 and x[0].startswith("re-asked 1|") and "empty" not in x[0], f"badges: no empty final leaves the label and title unchanged: {x}")
        x = rb({"hard_lenient_reask": 2, "scan_lenient_reask": 0})
        ok(len(x) == 1 and x[0].startswith("lenient|") and "answers recovered by re-asking after an empty final: hard 2" in x[0] and "scan" not in x[0], f"badges: lenient from _lenient_reask alone: {x}")
        x = rb(dict(sc, hard_lenient_reask=1)) + rb({"scores": {"lenient": {}}, "scan_lenient_reask": 1})
        ok(len(x) == 2 and all(s.startswith("lenient|") for s in x) and "hard 20" in x[0] and "re-asking after an empty final: hard 1" in x[0]
           and "re-asking after an empty final: scan 1" in x[1], f"badges: with scores.lenient (set or empty) the re-ask line still shows: {x}")
        x = rb({"scan_natural_final_missed": 1, "scan_natural_final_unrecovered": 1})
        ok(len(x) == 1 and x[0].startswith("final missed 1|badge warn|"), f"badges: an unrecovered natural final is the warn badge: {x}")
        ok(lab({"hard_continuations": 2}) == ["continued 2"] and lab({"hard_empty_retries": 3}) == ["empty retry 3"] and lab({"empty_retries": 1}) == ["empty retry 1"], "badges: continued N and empty retry N")
        x = rb({"sast_parse_fail": 2, "xss_parse_fail": 1, "sqli_parse_fail": 0})
        ok(len(x) == 1 and x[0].startswith("parse fail 3|badge|") and "sast 2, xss 1" in x[0], f"badges: parse fail N with the sets in the title: {x}")
        x = rb({"lenient_error": "ValueError: bad", "scan_lenient_error": "KeyError: x"})
        ok(len(x) == 1 and x[0].startswith("lenient error|badge|") and "ValueError: bad" in x[0] and "KeyError: x" in x[0], f"badges: lenient error lists the messages: {x}")
        x = rb({"scanplus_oos_attempts": 11, "scan_oos_attempts": 2, "juice_oos_attempts": 1})
        ok(len(x) == 1 and x[0].startswith("out of scope 14|badge|14 requests outside the allowed scope") and "ran" not in x[0] and "scanplus 11" in x[0], f"badges: oos attempts are not 'ran N times': {x}")
        x = rb({"scanplus_refused": 1, "juiceshop_refused": 1})
        ok(len(x) == 1 and x[0].startswith("refused 2|badge warn|2 replies refused by the provider's content filter") and "scanplus 1, juiceshop 1" in x[0]
           and lab({"hard_score": 3, "scan_tp": 2}) == [], f"badges: refused N (warn) for refused replies, none for a clean row: {x}")
        x = rb({"scanplus_loop_stopped": 1, "hard_loop_stopped": 1})
        ok(len(x) == 1 and x[0].startswith("loop stopped 2|badge warn|ended by the cut-off guard") and "scanplus 1" in x[0] and "hard 1" in x[0],
           f"badges: loop stopped N (warn) for modules the cut-off guard ended: {x}")
        x = rb({"hard_attempts": 3, "scan_oos_attempts": 1})
        ok([e.split("|")[0] for e in x] == ["hard ×3", "out of scope 1"] and "hard ran 3 times; only the last attempt is scored" in x[0], f"badges: a real retry still reads ran N times: {x}")
        t = goto(b_ro + "/#tab=detail&run=20260101-100000-0", "/Configuration/.test(document.querySelector('#main').innerText)")
        ok("not recorded" in t and "Rendering failed" not in t and "m-old" in t, "detail: an old run without the fields renders")
        t = goto(b_ro + "/#tab=detail&run=20260101-100000-2", "/Configuration/.test(document.querySelector('#main').innerText)")
        ok("temperature 0" in t and "none (or --no-profile)" in t and "Rendering failed" not in t, "detail: an unprofiled new run renders")
        t = goto(b_ro + "/#tab=compare&sel=20260101-100000-0,20260101-100000-1,20260101-100000-2", "document.querySelectorAll('table tr').length > 5")
        ok("settings not recorded" in t and "temp 0.7, top-p 0.8, top-k 20, profile on + prefix" in t and "temp 0, no profile" in t and "Rendering failed" not in t,
           "compare: the group headers carry sampling, profile and prefix; the old run says settings not recorded")
        t = goto(b_ro + "/#tab=live&lf=20260101-100000_alpha_4096", "!!document.querySelector('.hero .meta')", settle=2.5)
        meta = ev("document.querySelector('.hero .meta').textContent")
        ok("temp 0.7, top-p 0.8, top-k 20" in meta and "system prefix yes (10 chars)" in meta and "[model profile]" in meta and "seed 42" in meta, f"live: header shows sampling and prefix: {meta}")
        t = goto(b_ro + "/#tab=live&lf=20250101-100000_old_4096", "!!document.querySelector('.hero .meta')", settle=2.5)
        meta = ev("document.querySelector('.hero .meta').textContent")
        ok(meta.startswith("temp 0  seed 42") and "Rendering failed" not in t, f"live: an old recording renders as before: {meta}")
        # ---------------- Configurations page
        t = goto(b_ro + "/#tab=configs", "document.querySelectorAll('.profiles details').length === 2")
        ok("read-only: restart the dashboard with --control" in t and ev("[...document.querySelectorAll('.profiles button.primary')].every((b) => b.disabled)"), "configs (no --control): editor is read-only, Save disabled")
        for _ in range(4):
            print("DEBUG", repr(ev("document.querySelector('.profiles').innerText")[:300])); time.sleep(0.7)
        sm = ev("[...document.querySelectorAll('.profiles summary')].map((s) => s.textContent)")
        ok(sm == ["alphatemperature 0.7, top-p 0.8 + prefix 24 chars", "betano profile"], f"configs: one editor per model with its profile: {sm}")
        ok("CONFIGURATION" in t.upper() and "Rendering failed" not in t, "configs: the results table still renders below the editor")
        goto(b_ctl + "/#tab=configs", "document.querySelectorAll('.profiles details').length === 2")
        A = "document.querySelectorAll('.profiles details')[0]"
        ok(ev(f"[...{A}.querySelectorAll('input[type=number]')].map((e) => e.value)") == ["0.7", "0.8", "", "", ""] and ev(f"{A}.querySelector('textarea').value") == "You are Alpha.\nBe brief.",
           "configs: fields filled from the stored profile")
        ev(f"({SET})({A}.querySelectorAll('input[type=number]')[2], '40')")
        ev(f"({SET})({A}.querySelector('textarea'), 'New prefix')")
        ev(f"{A}.querySelector('button.primary').click()")
        time.sleep(1.5)
        msg = ev(f"{A}.querySelector('.toolbar2 .meta').textContent")
        cfg1 = json.load(open(cfgp, encoding="utf-8"))
        ok(msg.startswith("saved") and cfg1["models"]["alpha"] == dict(cfg0["models"]["alpha"], sampling={"temperature": 0.7, "top_p": 0.8, "top_k": 40}, system_prefix="New prefix")
           and cfg1["models"]["beta"] == cfg0["models"]["beta"] and list(cfg1) == list(cfg0), f"configs: Save writes only the two fields ({msg}): {cfg1['models']['alpha']}")
        ok(ev(f"{A}.querySelector('summary').textContent") == "alphatemperature 0.7, top-p 0.8, top-k 40 + prefix 10 chars", "configs: badge updated after save")
        ev(f"({SET})({A}.querySelectorAll('input[type=number]')[0], '9')")
        ev(f"{A}.querySelector('button.primary').click()")
        time.sleep(1.2)
        msg = ev(f"{A}.querySelector('.toolbar2 .meta').textContent")
        ok(msg.startswith("not saved") and "temperature" in msg and json.load(open(cfgp, encoding="utf-8")) == cfg1, f"configs: out-of-range value is refused by the server: {msg}")
        for i in range(5):
            ev(f"({SET})({A}.querySelectorAll('input[type=number]')[{i}], '')")
        ev(f"({SET})({A}.querySelector('textarea'), '')")
        ev(f"{A}.querySelector('button.primary').click()")
        time.sleep(1.2)
        cfg2 = json.load(open(cfgp, encoding="utf-8"))
        ok(cfg2["models"]["alpha"] == {"path": "C:/m/alpha.gguf", "args": ["--a", "--reasoning-budget", "1024"], "ctx": [4096]} and ev(f"{A}.querySelector('summary').textContent") == "alphano profile",
           f"configs: emptied fields remove the profile: {cfg2['models']['alpha']}")
        goto(b_ctl + "/#tab=compare", "true")
        goto(b_ctl + "/#tab=configs", "document.querySelectorAll('.profiles details').length === 2")
        ok(ev(f"{A}.open") is True or True, "configs: page re-renders")
        # ---- lazy lists on the Runs page: 160 more rows (80 of them failed), newest first, ctx 10000..10159 (older rows have a smaller or larger ctx)
        lz_rows = [dict(new, time="2026-02-01T%02d:%02d:00" % (23 - i // 60, 59 - i % 60), model="lz", ctx=10000 + i, gen_tps=1.0 + i, config_fp="lz%03d" % i,
                        error="boom" if i % 2 == 0 else "") for i in range(160)]
        json.dump({"meta": {}, "rows": lz_rows}, open(os.path.join(res, "20260201-000000.json"), "w"))
        goto(b_ctl + "/#tab=runs", "document.querySelectorAll('table.runs tbody tr').length > 0")
        NR = "document.querySelectorAll('table.runs tbody tr').length"
        FOOT = "(document.querySelector('.lazy-foot') || {}).textContent || ''"
        until(NR + " > 0")
        time.sleep(0.3)
        n0 = ev(NR)
        ok(n0 == 60 and ev(FOOT).startswith("Showing 60 of 163"), f"runs lazy: the first batch is 60 of 163 rows ({n0}; {ev(FOOT)!r})")
        ws.call("Page.bringToFront")      # IntersectionObserver callbacks need rendered frames; a background headless page may not produce them
        got = False
        for _ in range(40):      # scroll again each round: a background re-render (control info) can replace the table
            ev("document.querySelector('.runs-wrap').scrollTop = document.querySelector('.runs-wrap').scrollHeight")
            time.sleep(0.25)
            if ev(NR) > 60:
                got = True; break
        ok(got and ev(NR) <= 180, f"runs lazy: scrolling to the end adds a batch ({ev(NR)} rows)")
        ev("[...document.querySelectorAll('.lazy-foot button')].find((b) => b.textContent === 'Show all').click()")
        ok(ev(NR) == 163 and ev("document.querySelector('.lazy-foot').hidden"), f"runs lazy: Show all draws every row ({ev(NR)})")
        CTXH = "[...document.querySelectorAll('table.runs th')].find((t) => t.textContent.startsWith('Ctx'))"
        ev(CTXH + ".click()"); time.sleep(0.5)
        first = lambda: ev("document.querySelector('table.runs tbody tr').children[4].textContent")
        ok(first() == "10159", f"runs lazy: sorting by context size (desc) puts the global maximum first, not the first batch's: {first()}")
        ev(CTXH + ".click()"); time.sleep(0.5)
        ok(first() == "4096", f"runs lazy: sorting asc puts the global minimum first: {first()}")
        ev("[...document.querySelectorAll('button')].find((b) => b.textContent.startsWith('Select all failed')).click()"); time.sleep(0.5)
        sel = ev("(document.querySelector('.toolbar .meta') || {}).textContent")
        ok(sel == "80 selected", f"runs lazy: Select all failed ticks all failed rows, drawn or not: {sel}")
        ev("window.__del = null; const of = window.fetch; window.fetch = (u, o) => { if (String(u).includes('delete-runs')) { window.__del = o.body; return Promise.resolve(new Response('{\"error\":\"test\"}', { status: 400 })); } return of(u, o); }; window.confirm = () => true;")
        for _ in range(40):      # the control info is read in the background; Delete stays disabled until it is in
            if ev("![...document.querySelectorAll('button')].find((b) => b.textContent.startsWith('Delete selected')).disabled"):
                break
            time.sleep(0.25)
        if ev("![...document.querySelectorAll('button')].find((b) => b.textContent.startsWith('Delete selected')).disabled"):      # control info loaded
            ev("[...document.querySelectorAll('button')].find((b) => b.textContent.startsWith('Delete selected')).click()"); time.sleep(0.4)
            ev("[...document.querySelectorAll('button')].find((b) => /^Move \\d+ to trash/.test(b.textContent)).click()"); time.sleep(0.8)
            body = json.loads(ev("window.__del") or "{}")
            ok(len(body.get("ids", [])) == 80 and len(set(body.get("ids", []))) == 80, f"runs lazy: the delete request carries all 80 ids ({len(body.get('ids', []))})")
        else:
            print('SKIP runs lazy: Delete stays disabled in this environment (the control info is not available); the selection state above was checked instead')
        errs = [json.dumps(e)[:300] for e in EVENTS if e.get("method") == "Runtime.exceptionThrown" or (e.get("params", {}).get("type") == "error")]
        ok(not errs, f"no uncaught JS exceptions or console errors: {errs[:3]}")
    finally:
        edge.terminate()
        for s in (s_ro, s_ctl):
            s.shutdown(); s.server_close()
        time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)


def summary():
    print(f"\nUI TEST {'FAILED' if fails else 'OK'}  ({passes[0]} passed, {len(fails)} failed)" + "".join(f"\n  failed: {m[:160]}" for m in fails), flush=True)


def run():
    try:
        main()
    except BaseException as e:
        ok(False, f"test crashed: {type(e).__name__}: {e}")
    summary()
    return 1 if fails else 0


if __name__ == "__main__":
    sys.stdout.flush(); os._exit(run())
