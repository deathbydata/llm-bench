"""Small shared helpers for the headless-Edge UI tests: a free debug port, an Edge launch that is not throttled, and a connect that waits for the browser."""
import glob, json, re, os, shutil, socket, subprocess, sys, time, urllib.request

WIN_EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"


def browser():
    """First browser that exists: UITEST_BROWSER, the Windows Edge path, msedge/chromium/chrome on PATH, then the newest Playwright chromium."""
    env = os.environ.get("UITEST_BROWSER")
    if env:
        if os.path.exists(env):
            return env
        raise RuntimeError("UITEST_BROWSER is set to %r but that file does not exist; point UITEST_BROWSER at an Edge or Chromium executable" % env)
    if os.path.exists(WIN_EDGE):
        return WIN_EDGE
    for name in ("msedge", "chromium", "chromium-browser", "google-chrome"):
        found = shutil.which(name)
        if found:
            return found
    pw = sorted(glob.glob("/opt/pw-browsers/chromium-*/chrome-linux*/chrome"), key=lambda p: [int(x) if x.isdigit() else 0 for x in re.split(r"(\d+)", p)])
    if pw:
        return pw[-1]
    raise RuntimeError("no Edge or Chromium found; install one or set UITEST_BROWSER to its executable path")


def browser_args():
    """Extra launch args: --no-sandbox when running as root off Windows. Raises the browser lookup error, so a launch fails clearly."""
    if _EDGE_ERR:
        raise _EDGE_ERR
    return ["--no-sandbox"] if sys.platform != "win32" and hasattr(os, "geteuid") and os.geteuid() == 0 else []


try:
    EDGE, _EDGE_ERR = browser(), None
except RuntimeError as e:      # import must not fail; every launch calls browser_args(), which raises this
    EDGE, _EDGE_ERR = WIN_EDGE, e


def free_port():
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        if port not in (8080, 8090, 8765, 18080) and not 18180 <= port <= 18189:
            return port


def start_edge(tmp, port, size="1500,1100"):
    return subprocess.Popen([EDGE, *browser_args(), "--headless=new", f"--remote-debugging-port={port}", "--user-data-dir=" + os.path.join(tmp, "edge"), "--window-size=" + size,
                             "--no-first-run", "--disable-extensions", "--disable-gpu", "--disable-background-timer-throttling", "--disable-renderer-backgrounding",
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
