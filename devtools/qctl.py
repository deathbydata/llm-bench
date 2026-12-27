"""Command-line client for the dashboard run queue (standard library only).

Usage: qctl.py [--base URL] list|add|move|edit|remove|pause|resume|cancel|wait-idle|wait ...
       qctl.py --selftest
It talks to the running dashboard over HTTP; it never imports dashboard.py.
"""
import argparse
import json
import sys
import threading
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8765"
ACTIVE = ("waiting", "starting", "running")


class QErr(Exception):
    pass


def _open(req, timeout):
    for attempt in (0, 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read()).get("error") or f"HTTP {e.code}"
            except Exception:
                msg = f"HTTP {e.code}"
            raise QErr(msg)
        except (urllib.error.URLError, ConnectionError, TimeoutError, OSError) as e:
            if attempt:
                raise QErr(f"cannot reach {req.full_url}: {getattr(e, 'reason', e)}")
            time.sleep(1)


def get(base, path):
    return _open(urllib.request.Request(base + path), 20)


def token(base):
    t = get(base, "/api/control/info").get("token")   # only the token is kept
    if not t:
        raise QErr("dashboard gave no control token (is --control on?)")
    return t


def post(base, op, body):
    h = {"Content-Type": "application/json", "X-Bench-Token": token(base)}
    req = urllib.request.Request(base + "/api/control/queue/" + op, data=json.dumps(body).encode(), headers=h, method="POST")
    return _open(req, 60)


def resolve(base, ident):
    ids = [str(i["id"]) for i in get(base, "/api/queue").get("items", [])]
    if ident in ids:
        return ident
    m = [i for i in ids if i.startswith(ident) or i.endswith(ident)]
    if not m:
        raise QErr(f"no queue item matches '{ident}'")
    if len(m) > 1:
        raise QErr(f"'{ident}' is ambiguous: " + ", ".join(m[:6]))
    return m[0]


def line(it):
    s = f"{it.get('state', '?'):9} {it.get('id')} {it.get('time_limit_min', '-')}m {' '.join(map(str, it.get('args') or []))}"
    if it.get("error"):
        s += f"  ERROR: {it['error']}"
    return s


def cmd_list(base, a):
    q = get(base, "/api/queue")
    items = q.get("items", [])
    waiting = sum(1 for i in items if i.get("state") == "waiting")
    running = sum(1 for i in items if i.get("state") in ("running", "starting"))
    print(("paused" if q.get("paused") else "running") + f", {waiting} waiting" + (f", {running} running" if running > 1 else ""))
    for it in (items[-30:] if a.all else [i for i in items if i.get("state") in ACTIVE]):
        print(line(it))


def cmd_add(base, a):
    if not a.args:
        raise QErr("add needs bench arguments after --")
    specs = [x.strip() for x in a.suite.split(",") if x.strip()] if a.suite is not None else [None]
    if a.suite is not None and not specs:
        raise QErr("--suite names no suite: give a,b (e.g. baseline,agentic:1.1)")
    if a.suite and any(x == "--suite" or x.startswith("--suite=") for x in a.args):
        raise QErr("--suite given twice: use qctl's --suite or put it in the bench arguments, not both")
    for sp in (reversed(specs) if a.front else specs):     # --front: reversed, so the entries end up in the given order
        args = a.args + (["--suite", sp] if sp not in (None, "baseline", "baseline:1") else [])
        body = {"args": args, "note": a.note or "", "front": a.front, "added_by": a.by}
        if a.limit is not None:
            body["time_limit_min"] = a.limit
        if a.ram is not None:
            body["min_free_ram_gb"] = a.ram
        r = post(base, "add", body)
        print(r.get("id") or (r.get("item") or {}).get("id") or json.dumps(r)[:100])


def cmd_edit(base, a):
    body = {"id": resolve(base, a.id)}
    if a.limit is not None:
        body["time_limit_min"] = a.limit
    if a.note is not None:
        body["note"] = a.note
    if a.ram is not None:
        body["min_free_ram_gb"] = a.ram
    if a.args:
        body["args"] = a.args
    post(base, "edit", body)
    print("edited", body["id"])


def cmd_move(base, a):
    i = resolve(base, a.id)
    post(base, "move", {"id": i, "position": a.position})
    print("moved", i, a.position)


def cmd_remove(base, a):
    i = resolve(base, a.id)
    post(base, "remove", {"id": i})
    print("removed", i)


def cmd_pause(base, a):
    post(base, "pause", {})
    print("paused")


def cmd_resume(base, a):
    post(base, "resume", {})
    print("resumed")


def cmd_cancel(base, a):
    body = {"by": a.by}
    if a.id is not None:
        if not a.id.strip():     # an unset shell variable must not cancel the only running item
            raise QErr("empty item id")
        body["id"] = resolve(base, a.id)
    post(base, "cancel", body)
    print("cancelled", body["id"]) if "id" in body else print("cancelled")


def cmd_wait(base, a):
    end = time.time() + a.timeout if a.timeout else None
    while True:
        q = get(base, "/api/queue")
        if not any(i.get("state") in ("running", "starting") for i in q.get("items", [])):
            print("idle")
            return 0
        if end and time.time() >= end:
            print("timeout: still running")
            return 2
        time.sleep(min(30, max(0.05, end - time.time())) if end else 30)


def cmd_wait_item(base, a):
    ident = resolve(base, a.id)
    end = time.time() + a.timeout if a.timeout else None
    while True:
        it = next((i for i in get(base, "/api/queue").get("items", []) if str(i.get("id")) == ident), None)
        if it is None:
            raise QErr(f"queue item '{ident}' is gone")
        if it.get("state") not in ACTIVE:
            print(line(it))
            return 0 if it.get("state") == "ok" else 1
        if end and time.time() >= end:
            print(f"timeout: still {it.get('state')}")
            return 2
        time.sleep(min(30, max(0.05, end - time.time())) if end else 30)


def parser():
    p = argparse.ArgumentParser(prog="qctl", description="Dashboard run-queue client")
    p.add_argument("--base", default=BASE)
    s = p.add_subparsers(dest="cmd", required=True)
    x = s.add_parser("list")
    x.add_argument("--all", action="store_true")
    x.set_defaults(f=cmd_list)
    x = s.add_parser("add")
    x.add_argument("--front", action="store_true")
    x.add_argument("--limit", type=int)
    x.add_argument("--ram", type=float)
    x.add_argument("--note")
    x.add_argument("--by", choices=("agent", "user"), default="agent")
    x.add_argument("--suite", help="a,b: one entry per suite, in order (e.g. baseline,agentic:1.1)")
    x.add_argument("args", nargs="*")
    x.set_defaults(f=cmd_add)
    x = s.add_parser("move")
    x.add_argument("id")
    x.add_argument("position", choices=("top", "front", "bottom", "back", "up", "down"))
    x.set_defaults(f=cmd_move)
    x = s.add_parser("remove")
    x.add_argument("id")
    x.set_defaults(f=cmd_remove)
    x = s.add_parser("edit")
    x.add_argument("id")
    x.add_argument("--limit", type=int)
    x.add_argument("--note")
    x.add_argument("--ram", type=float)
    x.add_argument("args", nargs="*")
    x.set_defaults(f=cmd_edit)
    s.add_parser("pause").set_defaults(f=cmd_pause)
    s.add_parser("resume").set_defaults(f=cmd_resume)
    x = s.add_parser("cancel")
    x.add_argument("id", nargs="?")
    x.add_argument("--by", choices=("agent", "user"), default="agent")
    x.set_defaults(f=cmd_cancel)
    x = s.add_parser("wait-idle")
    x.add_argument("--timeout", type=float)
    x.set_defaults(f=cmd_wait)
    x = s.add_parser("wait", help="wait until queue item <id> has finished; exit 0 ok, 1 other end state, 2 timeout")
    x.add_argument("id")
    x.add_argument("--timeout", type=float)
    x.set_defaults(f=cmd_wait_item)
    return p


def main(argv=None):
    a = parser().parse_args(list(sys.argv[1:] if argv is None else argv))
    try:
        return a.f(a.base.rstrip("/"), a) or 0
    except QErr as e:
        print("error:", e)
        return 1


def selftest():
    import contextlib
    import io
    from http.server import BaseHTTPRequestHandler, HTTPServer
    rows = (("aa11", "ok", ""), ("bb22", "failed", "boom"), ("cc33", "running", ""), ("dd44", "waiting", ""), ("dd55", "waiting", ""))
    st = {"paused": False, "items": [{"id": "q-" + n, "state": s, "args": ["--x", n], "time_limit_min": 30, "error": e} for n, s, e in rows]}
    seen = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send(self, code, obj):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            if self.path == "/api/queue":
                return self.send(200, {**st, "current": None, "settings": {}})
            if self.path == "/api/control/info":
                return self.send(200, {"token": "tok1", "models": [{"name": "SECRETMODEL"}], "other": "SECRETFIELD"})
            self.send(404, {"error": "nope"})

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            seen.append((self.path, self.headers.get("X-Bench-Token"), body))
            if self.headers.get("X-Bench-Token") != "tok1":
                return self.send(403, {"error": "bad token"})
            if body.get("args") == ["bad"]:
                return self.send(400, {"error": "bad args"})
            if self.path.endswith("/cancel") and "id" not in body and st.get("several"):
                return self.send(400, {"error": "several items are running: give an id"})
            self.send(200, {"id": "q-new1", "ok": True})

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    b = f"http://127.0.0.1:{srv.server_address[1]}"
    n = [0, 0]

    def ok(c, m):
        n[0] += 1
        if not c:
            n[1] += 1
            print("FAIL", m)

    def run(*args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["--base", b, *args])
        return rc, buf.getvalue()

    rc, o = run("list")
    ok(rc == 0 and o.splitlines()[0] == "running, 2 waiting", "list header")
    ok("cc33" in o and "dd44" in o and "aa11" not in o and "bb22" not in o, "list hides finished")
    rc, o2 = run("list", "--all")
    ok("aa11" in o2 and "ERROR: boom" in o2, "list --all shows finished and error")
    ok("SECRET" not in o + o2, "info fields never printed")
    rc, o = run("add", "--limit", "20", "--note", "n", "--", "--model", "m")
    ok(rc == 0 and o.strip() == "q-new1", "add prints id")
    p, t, body = seen[-1]
    ok(p.endswith("/queue/add") and t == "tok1", "add sends token header")
    ok(body["front"] is False and body["added_by"] == "agent" and body["time_limit_min"] == 20 and body["args"] == ["--model", "m"], "add body")
    run("add", "--front", "--by", "user", "--", "--a")
    ok(seen[-1][2]["front"] is True and seen[-1][2]["added_by"] == "user", "add --front")
    rc, o = run("add", "--suite", "baseline,agentic:1.1", "--", "--models", "m")
    ok(rc == 0 and [b["args"] for _p, _t, b in seen[-2:]] == [["--models", "m"], ["--models", "m", "--suite", "agentic:1.1"]], "add --suite: one entry per suite, in order; baseline adds nothing")
    nseen = len(seen)
    rc, o = run("add", "--suite", "agentic:1.1", "--", "--suite", "x:1")
    ok(rc == 1 and "--suite" in o and len(seen) == nseen, "add --suite with --suite already in the args is refused")
    nseen = len(seen)
    rc, o = run("add", "--front", "--suite", "baseline,agentic:1.1", "--", "--models", "m")
    ok(rc == 0 and [b["args"] for _p, _t, b in seen[nseen:]] == [["--models", "m", "--suite", "agentic:1.1"], ["--models", "m"]] and all(b["front"] for _p, _t, b in seen[nseen:]),
       "add --front --suite: posted last suite first, so the entries sit at the front in the given order")
    nseen = len(seen)
    rc, o = run("add", "--suite", " , ", "--", "--models", "m")
    ok(rc == 1 and "--suite" in o and len(seen) == nseen, "add --suite naming no suite is refused")
    rc, o = run("add", "--", "bad")
    ok(rc == 1 and "bad args" in o, "400 error printed, exit 1")
    rc, o = run("remove", "cc33")
    ok(rc == 0 and seen[-1][2] == {"id": "q-cc33"}, "suffix match resolves full id")
    rc, o = run("move", "q-dd", "top")
    ok(rc == 1 and "ambiguous" in o, "ambiguous id")
    rc, o = run("move", "zzz", "top")
    ok(rc == 1 and "no queue item" in o, "missing id")
    rc, o = run("move", "dd44", "top")
    ok(rc == 0 and seen[-1][2] == {"id": "q-dd44", "position": "top"}, "move unique")
    run("edit", "bb22", "--limit", "5", "--", "--z")
    ok(seen[-1][2] == {"id": "q-bb22", "time_limit_min": 5.0, "args": ["--z"]}, "edit body")
    run("pause")
    ok(seen[-1][0].endswith("/pause"), "pause")
    run("resume")
    ok(seen[-1][0].endswith("/resume"), "resume")
    rc, o = run("cancel")
    ok(rc == 0 and seen[-1][0].endswith("/queue/cancel") and seen[-1][2] == {"by": "agent"}, "cancel (by agent by default)")
    run("cancel", "--by", "user")
    ok(seen[-1][2] == {"by": "user"}, "cancel --by user")
    rc, o = run("cancel", "cc33")
    ok(rc == 0 and seen[-1][2] == {"by": "agent", "id": "q-cc33"} and o.strip() == "cancelled q-cc33", "cancel <id>: resolved and sent")
    st["several"] = True
    rc, o = run("cancel")
    ok(rc == 1 and o.strip() == "error: several items are running: give an id" and "id" not in seen[-1][2], "cancel without id: the server's error is shown")
    st["several"] = False
    sent = len(seen)
    ok(run("cancel", "")[0] == 1 and len(seen) == sent, "cancel with an empty id: refused, nothing sent")
    ok(run("wait-idle", "--timeout", "0.2")[0] == 2, "wait-idle times out while running")
    st["items"][2]["state"] = "ok"
    ok(run("wait-idle", "--timeout", "1")[0] == 0, "wait-idle returns when idle")
    rc, o = run("wait", "aa11", "--timeout", "1")
    ok(rc == 0 and "q-aa11" in o and o.startswith("ok"), "wait: ok item exits 0 and prints its line")
    rc, o = run("wait", "bb22", "--timeout", "1")
    ok(rc == 1 and "ERROR: boom" in o, "wait: failed item exits 1")
    rc, o = run("wait", "dd44", "--timeout", "0.2")
    ok(rc == 2 and o.strip() == "timeout: still waiting", "wait: waiting item times out with exit 2")
    st["items"][2]["state"] = "running"
    rc, o = run("wait", "cc33", "--timeout", "0.2")
    ok(rc == 2 and o.strip() == "timeout: still running", "wait: running item times out with exit 2")
    rc, o = run("wait", "zzz", "--timeout", "0.2")
    ok(rc == 1 and "no queue item" in o, "wait: unknown id exits 1")
    srv.shutdown()
    print(f"qctl selftest: {n[0] - n[1]}/{n[0]} checks passed")
    return 1 if n[1] else 0


if __name__ == "__main__":
    if "--selftest" in sys.argv[1:]:
        sys.exit(selftest())
    sys.exit(main())
