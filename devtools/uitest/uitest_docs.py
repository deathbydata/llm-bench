"""Docs page, in ONE headless Edge instance against a TEMP results folder and a temp docs root.
Run: uv run --no-project python devtools/uitest/uitest_docs.py"""
import json, os, shutil, socket, subprocess, sys, tempfile, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import dashboard
from uitest import WS, EDGE, ok, fails, passes, EVENTS


def free_port():
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        if port not in (8080, 8090, 8765, 18080) and not 18180 <= port <= 18189:
            return port


DBG = free_port()


def main():
    hard = threading.Timer(250, lambda: (print("HARD TIMEOUT 250 s"), os._exit(2))); hard.daemon = True; hard.start()
    tmp = tempfile.mkdtemp(prefix="dash-docs-ui-")
    res = os.path.join(tmp, "res"); os.makedirs(res)
    root = os.path.join(tmp, "root"); os.makedirs(os.path.join(root, "docs"))
    open(os.path.join(root, "README.md"), "w", encoding="utf-8").write(
        "# Fixture readme\n\nSee the [guide](docs/guide.md#second-part) and [web](https://example.com/) and [bad](javascript:alert(1)).\n\n## First\n\n- one\n- two\n\n## Second\n\n```\ncode here\n```\n\n| a | b |\n|---|---|\n| 1 | 2 |\n")
    open(os.path.join(root, "docs", "guide.md"), "w", encoding="utf-8").write("# Guide title\n\ntext\n\n## First part\n\nx\n\n## Second part\n\n[back](../README.md)\n")
    dashboard.HERE = root     # the docs routes read from HERE
    srv = dashboard.make_server(res, 0)
    srv.ctl.port_busy = lambda port=dashboard.BENCH_PORT: False
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    edge = subprocess.Popen([EDGE, "--headless=new", f"--remote-debugging-port={DBG}", "--user-data-dir=" + os.path.join(tmp, "edge"), "--window-size=1300,900",
                             "--no-first-run", "--disable-gpu", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ws = None
        for _ in range(8):
            try:
                target = next(t for t in json.load(urllib.request.urlopen(f"http://127.0.0.1:{DBG}/json", timeout=2)) if t.get("type") == "page")
                ws = WS(target["webSocketDebuggerUrl"]); ws.call("Runtime.enable"); ws.call("Page.enable")
                break
            except Exception:
                ws = None; time.sleep(1.5)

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
                time.sleep(0.25)
            return False

        BTN = lambda label: f"[...document.querySelectorAll('button')].find((b) => b.textContent === {json.dumps(label)})"
        ws.call("Page.navigate", url=base + "/"); until("!!document.getElementById('docsbtn')")
        ok(ev("!!document.getElementById('docsbtn')"), "Docs button exists in the sidebar footer")
        ev("document.getElementById('docsbtn').click()")
        ok(until("document.querySelectorAll('.docs-md h1').length > 0"), "Docs button opens the page; README renders with a heading")
        ok(ev("document.querySelector('.docs-md h1').textContent") == "Fixture readme", "README title rendered")
        ok(ev("document.querySelectorAll('.docs-item').length") == 2, "list has README and the guide")
        ok(ev("document.querySelector('.docs-md .dtable table') !== null && document.querySelector('.docs-md pre code').textContent === 'code here'"), "table and code block rendered")
        ok(ev("document.querySelector('a[target=_blank]').rel") == "noopener noreferrer", "http link opens in a new tab safely")
        ok(not ev("[...document.querySelectorAll('.docs-md a')].some((a) => (a.getAttribute('href') || '').startsWith('javascript'))"), "javascript: link is not a link")
        ev(BTN("Raw") + ".click()")
        ok(until("!!document.querySelector('.docs-raw')") and ev("document.querySelector('.docs-raw').textContent.startsWith('# Fixture readme')"), "Raw shows the file text")
        ok(ev("getComputedStyle(document.querySelector('.docs-raw')).whiteSpace") == "pre", "raw does not wrap")
        ev(BTN("Rendered") + ".click()")
        ev("[...document.querySelectorAll('.docs-md a')].find((a) => a.textContent === 'guide').click()")
        ok(until("document.querySelector('.docs-md h1') && document.querySelector('.docs-md h1').textContent === 'Guide title'"), "relative link switches to the other doc")
        ok("doc=guide" in ev("location.hash"), "hash carries the doc")
        ev(BTN("Raw") + ".click()"); time.sleep(0.3)
        ws.call("Page.reload"); time.sleep(1.0)
        ok(until("!!document.querySelector('.docs-raw') && document.querySelector('.docs-raw').textContent.startsWith('# Guide title')"), "reload keeps doc and mode")
        ev(BTN("Rendered") + ".click()")
        ev("[...document.querySelectorAll('.docs-md a')].find((a) => a.textContent === 'back').click()")
        ok(until("document.querySelector('.docs-md h1') && document.querySelector('.docs-md h1').textContent === 'Fixture readme'"), "../README.md link goes back")
        errs = [json.dumps(e)[:300] for e in EVENTS if e.get("method") == "Runtime.exceptionThrown" or (e.get("params", {}).get("type") == "error")]
        ok(not errs, f"no uncaught JS exceptions or console errors: {errs[:3]}")
    finally:
        edge.terminate(); srv.shutdown(); srv.server_close(); time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nDOCS UI TEST {'FAILED (%d)' % len(fails) if fails else 'OK'}  ({passes[0]} passed)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
