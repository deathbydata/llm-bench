"""The monitor's web server: loopback only, read only (docs/agent-monitor.md)."""
import argparse
import http.server
import json
import os
import re
import select
import socket
import socketserver
import sys
import threading
import time
import urllib.parse

from .. import __version__
from ..core.stream import Store, Tail, clean

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))     # agent_monitor/
STATIC = os.path.join(HERE, "static")
SETTINGS = os.path.join(HERE, "settings.json")
DEFAULTS = {"port": 8791, "prompt_stream_dir": "", "tail_mb": 8, "max_conversations": 400, "max_calls": 300, "max_mb": 256}
FORBIDDEN_PORTS = {3000, 3001, 4000, 8080, 8081, 8082, 8083, 8090, 8765, 18080, 18181, 18182, 18183}
TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".json": "application/json", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2"}
MAX_CLIENTS = 8
PING_S = 15
STALL_S = 300
POLL_S = 1


def load_settings(path=None):
    """(settings with the defaults filled in, the keys the file holds).  ValueError says what is wrong, never a value."""
    raw = {}
    if path or os.path.exists(SETTINGS):
        try:
            with open(path or SETTINGS, encoding="utf-8-sig") as f:
                raw = json.load(f)
        except OSError as e:
            raise ValueError(f"the settings file cannot be read ({type(e).__name__})") from None
        except (ValueError, RecursionError):
            raise ValueError("the settings file is not valid JSON") from None
        if not isinstance(raw, dict):
            raise ValueError("the settings file is not a JSON object")
    s = {**DEFAULTS, **raw}
    check_port(s["port"])
    for k in ("max_conversations", "max_calls"):
        if type(s[k]) is not int or s[k] < 1:
            raise ValueError(f"{k} must be a whole number from 1")
    for k, top in (("tail_mb", 1024), ("max_mb", 65536)):
        if type(s[k]) not in (int, float) or not 0 < s[k] <= top:
            raise ValueError(f"{k} must be a number above 0, at most {top}")
    d = s["prompt_stream_dir"]
    if not isinstance(d, str) or (d and not os.path.isabs(os.path.expanduser(d))):
        raise ValueError("prompt_stream_dir must be an absolute path")
    s["prompt_stream_dir"] = os.path.expanduser(d)
    return s, sorted(raw)


def check_port(port):
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be a whole number from 1 to 65535")
    if port in FORBIDDEN_PORTS:
        raise ValueError(f"port {port} belongs to another service: choose another")


def json_bytes(obj):
    return json.dumps(clean(obj), ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")


def static_path(name, root=STATIC):
    """The file of static/ with this name, or None: no hidden names, no other extensions, nothing outside the folder."""
    if not all(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*", p) for p in name.split("/")) or os.path.splitext(name)[1] not in TYPES:
        return None
    root = os.path.realpath(root)
    path = os.path.realpath(os.path.join(root, *name.split("/")))
    return path if path.startswith(root + os.sep) and os.path.isfile(path) else None


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "agent-monitor"
    sys_version = ""
    timeout = 30

    def log_message(self, *args):       # paths hold conversation ids: nothing is logged
        pass

    def __getattr__(self, name):        # every method comes here, so that an unknown one gets the same checks
        if name.startswith("do_"):
            return self._handle
        raise AttributeError(name)

    def _head(self, code, ctype, length=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if length is not None:
            self.send_header("Content-Length", str(length))
        if code == 405:
            self.send_header("Allow", "GET, HEAD")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _send(self, code, body, ctype="application/json"):
        body = body if isinstance(body, bytes) else json_bytes(body)
        self._head(code, ctype, len(body))
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_error(self, code, message=None, explain=None):     # http.server's own refusals of a malformed request
        self.close_connection = True
        self._send(int(code), {"error": "bad request"})

    def _host_ok(self):
        hosts = self.headers.get_all("Host") or []
        port = self.server.server_address[1]
        return len(hosts) == 1 and hosts[0].strip().lower() in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _refuse(self, code, text):
        try:                            # an unread body would reset the connection before the reply is read
            self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1 << 20) if self.headers.get("Content-Length", "0").isdecimal() else 0)
        except (OSError, ValueError):
            pass
        self._send(code, {"error": text})

    def _handle(self):
        if self.request_version == "HTTP/0.9":      # it has no headers, in the request or the reply
            self.request_version = "HTTP/1.0"
            return self.send_error(400)
        try:
            if not self._host_ok():
                return self._refuse(403, "wrong Host")
            if self.command not in ("GET", "HEAD"):
                return self._refuse(405, "GET and HEAD only")
            self._route()
        except OSError:                 # the client went away
            self.close_connection = True

    def _route(self):
        path, _, query = self.path.partition("?")
        app = self.server.app
        if path == "/" or path.startswith("/static/"):
            f = static_path("index.html" if path == "/" else urllib.parse.unquote(path[len("/static/"):]), app.static)
            if f:
                with open(f, "rb") as h:
                    return self._send(200, h.read(), TYPES[os.path.splitext(f)[1]])
        elif path == "/api/info":
            return self._send(200, {"version": __version__, "settings": app.keys, "stream": app.stream_state(), "bad_lines": app.store.bad})
        elif path == "/api/state":
            after = urllib.parse.parse_qs(query).get("after", ["0"])[-1]
            if not re.fullmatch(r"[0-9]{1,16}", after):
                return self._send(400, {"error": "after must be a sequence number"})
            return self._send(200, app.store.state(int(after)))
        elif path.startswith("/api/conversation/"):
            c = app.store.conversation(urllib.parse.unquote(path[len("/api/conversation/"):]))
            if c is not None:
                return self._send(200, c)
        elif path == "/api/events":
            return self._events(app)
        self._send(404, {"error": "not found"})

    def _events(self, app):
        if self.command == "HEAD":
            return self._head(200, "text/event-stream; charset=utf-8")
        if not app.clients.acquire(blocking=False):
            return self._send(503, {"error": "too many event clients"})
        try:
            last = (self.headers.get("Last-Event-ID") or "").strip()
            after = int(last) if re.fullmatch(r"[0-9]{1,16}", last) else app.store.seq
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)      # so that a client that stopped reading shows soon
            self.connection.settimeout(app.stall_s)     # a write that waits this long: the client is not reading
            self._head(200, "text/event-stream; charset=utf-8")
            self.close_connection = True
            wrote = time.monotonic()
            while not app.stopping.is_set() and not self._gone():
                events, reset, seq = app.store.wait(after, min(1, app.ping_s))
                if reset:               # the changes since `after` are no longer all held: load /api/state again
                    out, after = f"event: reset\nid: {seq}\ndata: {{\"seq\":{seq}}}\n\n".encode(), seq
                elif events:
                    out = b"".join(b"id: %d\ndata: %s\n\n" % (e["seq"], json_bytes(e)) for e in events)
                    after = events[-1]["seq"]
                elif time.monotonic() - wrote >= app.ping_s:
                    out = b": ping\n\n"
                else:
                    continue
                self.wfile.write(out)
                wrote = time.monotonic()
        finally:
            app.clients.release()

    def _gone(self):
        """The client closed its end.  Without this a reloaded page would hold its slot until the next ping."""
        try:
            return bool(select.select([self.connection], [], [], 0)[0]) and self.connection.recv(1, socket.MSG_PEEK) == b""
        except (OSError, ValueError):
            return True


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = os.name != "nt"       # on Windows it would let two programs share the port
    allow_reuse_port = False

    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        socketserver.TCPServer.server_bind(self)        # http.server's own looks the host name up
        self.server_name, self.server_port = self.server_address

    def handle_error(self, request, client_address):
        print(f"agent_monitor: a request failed ({type(sys.exc_info()[1]).__name__})", file=sys.stderr)


class App:
    """One store, its watcher thread and its server on 127.0.0.1."""

    def __init__(self, settings, keys=(), static=STATIC, ping_s=PING_S, stall_s=STALL_S, poll_s=POLL_S):
        check_port(settings["port"])
        self.keys, self.static, self.ping_s, self.stall_s, self.poll_s = list(keys), static, ping_s, stall_s, poll_s
        self.store = Store(settings["max_conversations"], settings["max_calls"], max_bytes=int(settings["max_mb"] * 1024 * 1024))
        d = settings["prompt_stream_dir"]
        self.tail = Tail(d, settings["tail_mb"]) if d else None
        self.clients = threading.BoundedSemaphore(MAX_CLIENTS)
        self.stopping = threading.Event()
        self.server = Server(("127.0.0.1", settings["port"]), Handler)
        self.server.app = self

    def stream_state(self):
        return "not set" if self.tail is None else "ok" if self.tail.ok else "folder not found"

    def watch(self):
        failed = None
        while not self.stopping.is_set():
            try:
                for line in self.tail.poll() if self.tail else ():
                    self.store.feed(line, *self.tail.at)
                    if self.stopping.is_set():
                        return
                self.store.sweep()
            except Exception as e:      # the watcher must outlive any one line; its text is not printed
                if failed != type(e):
                    failed = type(e)
                    print(f"agent_monitor: reading the stream failed ({failed.__name__})", file=sys.stderr)
            self.stopping.wait(self.poll_s)

    def start_watch(self):
        threading.Thread(target=self.watch, daemon=True, name="watcher").start()

    def close(self):
        self.stopping.set()
        self.server.shutdown()
        self.server.server_close()


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m agent_monitor", description="Agent live monitor, on 127.0.0.1 only")
    p.add_argument("--settings", metavar="PATH", help="settings file (default: agent_monitor/settings.json)")
    p.add_argument("--selftest", action="store_true", help="run the offline self-test")
    args = p.parse_args(argv)
    if args.selftest:
        from ..tests.run import run_selftests
        return 1 if run_selftests()[1] else 0
    try:
        settings, keys = load_settings(args.settings)
        app = App(settings, keys)
    except ValueError as e:
        print(f"agent_monitor: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"agent_monitor: port {settings['port']} cannot be opened ({type(e).__name__})", file=sys.stderr)
        return 2
    print(f"agent monitor on http://127.0.0.1:{settings['port']}/ (prompt stream: {'set' if app.tail else 'not set'})", flush=True)
    app.start_watch()
    try:
        app.server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.stopping.set()
        app.server.server_close()
    return 0
