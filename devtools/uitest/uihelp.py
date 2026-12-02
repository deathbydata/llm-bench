"""Small shared helpers for the headless-Edge UI tests: a free debug port, an Edge launch that is not throttled, and a connect that waits for the browser."""
import json, os, socket, subprocess, time, urllib.request

EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"


def free_port():
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        if port not in (8080, 8090, 8765, 18080) and not 18180 <= port <= 18189:
            return port


def start_edge(tmp, port, size="1500,1100"):
    return subprocess.Popen([EDGE, "--headless=new", f"--remote-debugging-port={port}", "--user-data-dir=" + os.path.join(tmp, "edge"), "--window-size=" + size,
                             "--no-first-run", "--disable-gpu", "--disable-background-timer-throttling", "--disable-renderer-backgrounding",
                             "--disable-backgrounding-occluded-windows", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def connect(WS, port, secs=90):
    """Wait for the page target (a cold first start can take far longer than 20 s), open the socket, enable domains, un-hide the page."""
    t0, last = time.time(), None
    while time.time() - t0 < secs:
        try:
            target = next(t for t in json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=2)) if t.get("type") == "page")
            ws = WS(target["webSocketDebuggerUrl"])
            ws.call("Runtime.enable"); ws.call("Page.enable")
            ws.call("Emulation.setFocusEmulationEnabled", enabled=True)   # a headless page reports visibilityState hidden; keep its timers unthrottled
            return ws
        except Exception as e:
            last = e; time.sleep(0.5)
    raise RuntimeError(f"Edge page target not reachable on port {port} within {secs} s: {last!r}")
