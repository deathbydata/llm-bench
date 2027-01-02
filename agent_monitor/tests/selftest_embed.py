"""Self-test of the monitor inside another program: python -m agent_monitor.tests.selftest_embed"""
import ast
import contextlib
import http.client
import os
import socket
import sys
import tempfile
import traceback

from .. import embed
from ..server import app as server
from .selftest_base import again, refused

PARENT = "http://127.0.0.1:50000"
CSP = "default-src 'self'"


def get(port, path="/"):
    def ask():
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        with contextlib.closing(c):
            c.request("GET", path)
            r = c.getresponse()
            return r.status, r.getheader("Content-Security-Policy"), r.read()
    return again(ask)


def opens(port):
    with socket.socket() as s:
        if os.name == "nt":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
        return True


def test_serves(ok, tmp):
    h = embed.start({"port": 0, "prompt_stream_dir": tmp, "host": "0.0.0.0"}, allow_parent=PARENT)
    try:
        code, csp, body = get(h.port)
        ok(h.port > 0 and h.running and code == 200 and b"<html" in body, "started on a free port: the page answers")
        ok(csp == f"{CSP}; frame-ancestors {PARENT}" == get(h.port, "/static/app.js")[1], "allow_parent: page and files may be framed by that origin only")
        ok(h._app.server.server_address[0] == "127.0.0.1", "a host among the settings changes nothing: 127.0.0.1")
        ok(not opens(h.port), "the port is held while it runs")
        try:
            embed.start({"port": h.port}).close()
            ok(False, "a taken port is an OSError")
        except OSError:
            ok(True, "a taken port is an OSError")
    finally:
        h.close()
    ok(not h.running and opens(h.port), "close ends the thread and frees the port")
    h.close()
    ok(not h.running, "a second close does nothing")


def test_no_parent(ok, tmp):
    h = embed.start({"grafana_panel_urls": ["http://grafana.example:3000/d"]})
    try:
        ok(get(h.port)[1] == f"{CSP}; frame-src http://grafana.example:3000; frame-ancestors 'none'", "no allow_parent: nobody may frame it")
    finally:
        h.close()


def test_two_parents(ok, tmp):
    h = embed.start({}, allow_parent=(PARENT, "http://localhost:50000"))
    try:
        ok(get(h.port)[1] == f"{CSP}; frame-ancestors {PARENT} http://localhost:50000", "two origins: exactly those two may frame it")
    finally:
        h.close()


def test_refused(ok, tmp):
    for bad in ("*", "", "http://a.example/x", "http://a.example; script-src *", "http://a.example\n", "'self'", 5, (), (PARENT, "*"), (PARENT, 5)):
        ok(refused(embed.start, {}, bad), f"allow_parent {bad!r} is refused")
    for bad in ({"port": 8765}, {"port": True}, {"port": -1}, {"max_calls": 0}, {"prompt_stream_dir": "relative"}):
        ok(refused(embed.start, bad), f"settings {bad} are refused")
    said = refused(embed.start, {"prompt_stream_dir": os.path.join(tmp, "gone")})
    ok("prompt_stream_dir" in said and "gone" not in said, "a missing folder is refused, without its path")
    ok(refused(server.check_settings, {"port": 0}), "port 0 is still refused in the settings file")
    for host in ("0.0.0.0", "", "::"):
        ok(refused(server.Server, (host, 0), server.Handler), f"a bind to {host!r} is refused")


def test_imports(ok, tmp):
    with open(embed.__file__, encoding="utf-8") as f:
        tree = ast.parse(f.read())
    names = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    names |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and not n.level}
    ok(names <= sys.stdlib_module_names, "embed.py imports only the standard library and the monitor")


def run():
    counts = [0, 0]

    def ok(cond, name):
        counts[0 if cond else 1] += 1
        if not cond:
            print("FAIL", name)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        for test in (test_serves, test_no_parent, test_two_parents, test_refused, test_imports):
            try:
                test(ok, tmp)
            except Exception as e:
                traceback.print_exc()
                ok(False, f"{test.__name__} stopped: {type(e).__name__}")
    return tuple(counts)


if __name__ == "__main__":
    passed, failed = run()
    print(f"passed {passed}, failed {failed}")
    sys.exit(1 if failed else 0)
