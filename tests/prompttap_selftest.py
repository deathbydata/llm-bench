"""Offline self-test of prompttap.py (docs/contracts/prompttap-log.md): a tap in front of a fake upstream, both on 127.0.0.1 port 0.
Run: uv run --no-project python tests/prompttap_selftest.py"""
import contextlib
import http.client
import http.server
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import prompttap

PASS, FAIL = [], []
KEY, COOKIE, QUERY = "sk-invented-key-0123456789", "invented-cookie-value", "invented-query-secret"


def check(name, ok, got=""):
    (PASS if ok else FAIL).append(name)
    if not ok:
        print(f"FAIL {name}: {got}")


def sse(*chunks, end=b"data: [DONE]\n\n"):
    return [b"data: " + json.dumps(c).encode() + b"\n\n" for c in chunks] + ([end] if end else [])


def delta(finish=None, **d):
    return {"choices": [{"index": 0, "delta": d, "finish_reason": finish}]}


STREAM = sse(delta(role="assistant", content=""), delta(reasoning_content="hm "), delta(reasoning_content="ok"), delta(content="Hel"), delta(content="lo \u00e9"),
             delta(tool_calls=[{"index": 0, "id": "c1", "function": {"name": "scan", "arguments": '{"ho'}}]),
             delta(tool_calls=[{"index": 0, "function": {"arguments": 'st": "a"}'}}]),
             delta(tool_calls=[{"index": 1, "id": "c2", "function": {"name": "stop", "arguments": "{}"}}]),
             delta("tool_calls"), {"choices": [], "usage": {"prompt_tokens": 11, "completion_tokens": 7}, "timings": {"predicted_ms": 5}})


class Up(http.server.BaseHTTPRequestHandler):
    """The fake upstream: the path says what it does."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def piece(self, b):
        self.wfile.write(b"%X\r\n%s\r\n" % (len(b), b))

    def stream(self, *headers):
        self.send_response(200)
        for k, v in (("Content-Type", "text/event-stream"), ("Transfer-Encoding", "chunked"), *headers):
            self.send_header(k, v)
        self.end_headers()

    def do_POST(self):
        srv = self.server
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        srv.got.append((self.command, self.path, dict(self.headers.items()), body))
        path = self.path.split("?")[0]
        if path.endswith("/stream") or path.endswith("/hold"):
            self.stream(("Set-Cookie", "s=" + COOKIE))
            self.piece(STREAM[0])
            if path.endswith("/hold"):
                srv.go.wait(20)
            for b in STREAM[1:]:
                self.piece(b[:9])           # chunk borders inside a line
                self.piece(b[9:])
            self.wfile.write(b"0\r\n\r\n")
        elif path.endswith("/silent") or path.endswith("/stall"):       # sends nothing (more) until the tap hangs up
            if path.endswith("/stall"):
                self.stream()
                self.piece(STREAM[3])
            self.connection.settimeout(20)
            try:
                srv.hung_up.append(self.connection.recv(1) == b"")
            except ConnectionError:
                srv.hung_up.append(True)
            except OSError:
                srv.hung_up.append(False)
            self.close_connection = True
        elif path.endswith("/broken"):
            self.stream()
            self.piece(STREAM[3])
            self.close_connection = True
        elif path.endswith("/hangup"):
            self.close_connection = True
        elif path.endswith("/close"):       # HTTP/1.0 style: the end of the connection ends the body
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nuntil the end")
            self.close_connection = True
        else:
            code, out = 200, {"choices": [{"index": 0, "finish_reason": "stop", "message": {"content": "plain", "tool_calls": [{"id": "x", "function": {"name": "a", "arguments": "{}"}}, {"id": "y", "function": {"name": "b", "arguments": "{}"}}]}}],
                              "usage": {"prompt_tokens": 3}}
            if path.endswith("/repeat"):        # an endpoint that repeats the request in its error
                code, out = 400, {"error": {"message": f"bad request: {self.path} {body.decode()} {dict(self.headers.items())}"}}
            if path.endswith("/refuse"):
                code, out = 429, {"error": {"message": f"bad key {KEY}"}}
            out = json.dumps(out).encode()
            self.send_response(code, "Invented Reason")
            for k, v in (("Content-Type", "application/json"), ("Content-Length", str(len(out))), ("X-Odd", "kept"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")):
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(out)

    do_GET = do_HEAD = do_PATCH = do_POST


class Lab:
    """A fake upstream, a tap in front of it and its log."""
    def __init__(self, base="", **kw):
        self.dir = tempfile.mkdtemp(prefix="prompttap-")
        self.up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Up)
        self.up.got, self.up.go, self.up.hung_up = [], threading.Event(), []
        self.tap = prompttap.Tap(f"http://127.0.0.1:{self.up.server_address[1]}{base}", 0, folder=self.dir, name="lab", **kw)
        for s in (self.up, self.tap):
            threading.Thread(target=s.serve_forever, args=(0.05,), daemon=True, name="serve").start()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.up.go.set()
        for s in (self.tap, self.up):
            s.shutdown()
            s.server_close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def ask(self, path, body=None, method="POST", headers=None, read=True):
        c = http.client.HTTPConnection("127.0.0.1", self.tap.server_address[1], timeout=20)
        c.request(method, path, body if body is None or isinstance(body, bytes) else json.dumps(body).encode(), headers or {})
        r = c.getresponse()
        if not read:
            return c, r
        out = r.status, r.reason, r.getheaders(), r.read()
        c.close()
        return out

    def raw(self):
        with open(self.tap.log.path, "rb") as f:
            return f.read()

    def events(self, ev=None, n=0):
        """The log's events; waits until `n` of the kind are there, as a reply is logged just after it was sent."""
        t0 = time.time()
        while True:
            es = [e for e in map(json.loads, self.raw().splitlines()) if ev in (None, e["ev"])]
            if len(es) >= n or time.time() - t0 > 10:
                return es
            time.sleep(0.02)


CHAT = {"model": "invented", "temperature": 0.2, "max_tokens": 50, "stream": True, "api_key": "in-body", "messages": [{"role": "system", "content": "SYSTEM PROMPT"}, {"role": "user", "content": "go"}],
        "tools": [{"type": "function", "function": {"name": "scan", "parameters": {}}}]}


def t_stream():
    with Lab() as lab:
        c, r = lab.ask("/v1/hold", CHAT, read=False)
        first = r.read1(65536)
        check("stream: the first chunk arrives while the upstream still holds the rest", first == STREAM[0] and not lab.up.go.is_set(), first)
        t0 = time.time()
        out = lab.ask("/v1/plain", CHAT)
        check("overlap: a second request completes while the first is streaming", out[0] == 200 and b"plain" in out[3] and time.time() - t0 < 5 and not lab.up.go.is_set(), out)
        lab.up.go.set()
        rest = r.read()
        check("stream: the reply is byte-identical", first + rest == b"".join(STREAM), first + rest)
        check("stream: type and cookie headers reach the client", r.getheader("Content-Type") == "text/event-stream" and r.getheader("Set-Cookie") == "s=" + COOKIE, r.getheaders())
        c.request("POST", "/v1/plain", b"{}")
        check("stream: the client's connection can be used again", c.getresponse().status == 200)
        c.close()
        got = {e["id"]: e for e in lab.events("response", 3)}
        e = got.get(1, {})
        check("log: a stream is put together", (e.get("content"), e.get("reasoning"), e.get("finish_reason"), e.get("usage"), e.get("timings")) == ("Hello \u00e9", "hm ok", "tool_calls", {"prompt_tokens": 11, "completion_tokens": 7}, {"predicted_ms": 5}), e)
        check("log: tool calls are put together", e.get("tool_calls") == [{"id": "c1", "name": "scan", "arguments": '{"host": "a"}'}, {"id": "c2", "name": "stop", "arguments": "{}"}], e.get("tool_calls"))
        check("log: times are there and the first byte came before the end", 0 <= e.get("ttfb_ms", -1) <= e.get("ms", -1) and "partial" not in e, e)
        check("log: a whole reply is read, both of its calls apart", got.get(2, {}).get("content") == "plain" and [c["name"] for c in got[2]["tool_calls"]] == ["a", "b"], got.get(2))


def t_pass():
    with Lab() as lab:
        for path, code in (("/v1/plain", 200), ("/v1/refuse", 429)):
            port, body = lab.up.server_address[1], json.dumps(CHAT).encode()
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
            c.request("POST", path, body)
            r = c.getresponse()
            want = r.status, r.reason, [h for h in r.getheaders() if h[0] != "Date"], r.read()
            c.close()
            got = lab.ask(path, body)
            check(f"pass: {path} is unchanged", (got[0], got[1], [h for h in got[2] if h[0] != "Date"], got[3]) == want and got[0] == code, (got, want))
        check("pass: the request body is unchanged", lab.up.got[-1][3] == body, lab.up.got[-1])
        got = lab.ask("/v1/models", method="HEAD")
        check("pass: HEAD has headers and no body", got[0] == 200 and got[3] == b"" and int(dict(got[2])["Content-Length"]) > 0, got)
        got = lab.ask("/v1/x", b"\xff\x00raw", method="PATCH")
        check("pass: any method and body goes through", got[0] == 200 and lab.up.got[-1][0] == "PATCH" and lab.up.got[-1][3] == b"\xff\x00raw", lab.up.got[-1])
        check("log: a body that is not JSON has its length only", {k: v for k, v in lab.events("request")[-1].items() if k != "t"} == {"ev": "request", "id": 4, "method": "PATCH", "path": "/v1/x", "bytes": 5}, lab.events("request")[-1])
        check("pass: a reply without a length", lab.ask("/v1/close")[3] == b"until the end")
        with socket.create_connection(("127.0.0.1", lab.tap.server_address[1]), 20) as s:
            s.sendall(b"POST /v1/stream HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}")
            out = b"".join(iter(lambda: s.recv(65536), b""))
        check("pass: an HTTP/1.0 client gets the stream unframed", out.partition(b"\r\n\r\n")[2] == b"".join(STREAM), out)
        with socket.create_connection(("127.0.0.1", lab.tap.server_address[1]), 20) as s:
            s.sendall(b"POST http://elsewhere.invalid/v1/plain HTTP/1.1\r\nHost: x\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n")
            out = b"".join(iter(lambda: s.recv(65536), b""))
        check("pass: a chunked request body arrives whole, and only at the upstream", b" 200 " in out[:20] and lab.up.got[-1][1] == "/v1/plain" and lab.up.got[-1][3] == b"abcde", (out, lab.up.got[-1]))
        for bad in (b"Content-Length: -5\r\n\r\n", b"Transfer-Encoding: chunked\r\n\r\nzz\r\n"):
            with socket.create_connection(("127.0.0.1", lab.tap.server_address[1]), 20) as s:
                s.sendall(b"POST /v1/plain HTTP/1.1\r\n" + bad)
                check(f"pass: a malformed body is a 400 ({bad[:14]})", b" 400 " in s.recv(65536)[:20])
    with Lab("/v1") as lab:
        for p in ("/v1/plain", "/plain"):
            lab.ask(p, CHAT)
        check("pass: the base path is added once", [g[1] for g in lab.up.got] == ["/v1/plain", "/v1/plain"], [g[1] for g in lab.up.got])


def t_dead():
    err = io.StringIO()
    with contextlib.redirect_stderr(err), Lab() as lab:
        # no real connection to a closed port: Windows can drop it instead of refusing, and the test would wait for the timeout
        def refused():
            c = connect()
            def dead():
                raise ConnectionRefusedError(10061, "refused")
            c.connect = dead
            return c
        connect, lab.tap.connection = lab.tap.connection, refused
        got = lab.ask(f"/v1/plain?k={QUERY}", CHAT)
        lab.tap.connection = connect
        d = json.loads(got[3])
        check("dead: 502 with a short JSON error", got[0] == 502 and set(d) == {"error"} and len(got[3]) < 200, got)
        check("dead: no traceback, path or query", not any(x in got[3].decode() + err.getvalue() for x in ("Traceback", ".py", lab.dir, HERE, QUERY)), (got[3], err.getvalue()))
        check("dead: an upstream that hangs up without an answer is a 502 too", lab.ask("/v1/hangup", CHAT)[0] == 502)
        e = lab.events("error", 2)
        check("dead: both are logged as upstream errors", [(x["id"], x["kind"]) for x in e] == [(1, "upstream"), (2, "upstream")] and QUERY.encode() not in lab.raw(), e)
        c, r = lab.ask("/v1/broken", CHAT, read=False)
        try:
            r.read()
            cut = False
        except http.client.IncompleteRead:
            cut = True
        c.close()
        e = lab.events("error", 3)
        check("dead: a reply that breaks off is broken off for the client too, and logged", cut and len(e) == 3 and e[2]["kind"] == "upstream" and lab.events("response")[-1].get("partial") is True, (cut, e))


def t_secret():
    with Lab() as lab:
        h = {"Authorization": "Bearer " + KEY, "Cookie": f"sessionid={COOKIE}; x=1", "Proxy-Authorization": "Basic cHJveHktc2VjcmV0", "api-key": "azure-invented-key", "X-Api-Key": "other-invented-key"}
        body = dict(CHAT, messages=CHAT["messages"] + [{"role": "user", "content": f"echo {KEY}, the sessionid"}])
        for path in ("/v1/stream", "/v1/refuse", "/v1/plain"):
            lab.ask(f"{path}?key={QUERY}", body, headers=h)
        got = lab.up.got[0]
        check("secret: the key, cookie and query reach the upstream untouched", got[2].get("Authorization") == "Bearer " + KEY and got[2].get("Cookie") == h["Cookie"] and got[1].endswith("?key=" + QUERY), got)
        lab.events("response", 3)
        raw = lab.raw()
        found = [s for s in (KEY, COOKIE, QUERY, "cHJveHktc2VjcmV0", "azure-invented-key", "other-invented-key", "in-body") if s.encode() in raw]
        check("secret: none of them is in the log, also not when prompt or endpoint repeats the key", not found and b"bad key [redacted]" in raw and b"the sessionid" in raw, found)
        lab.ask(f"/v1/repeat?key={QUERY}%2Fx", {"model": "invented", "api_key": "invented-body-key", "messages": []}, headers=h)
        e, raw = lab.events("response", 4)[-1], lab.raw()
        found = [s for s in (KEY, COOKIE, QUERY, "cHJveHktc2VjcmV0", "azure-invented-key", "other-invented-key", "invented-body-key") if s.encode() in raw]
        check("secret: no key header, cookie, query value or api_key field that the endpoint repeats is in the log", not found and "bad request: /v1/repeat?[redacted]" in e.get("error", ""), (found, e.get("error")))


def t_log():
    with Lab() as lab:
        lab.ask("/v1/stream", CHAT)
        lab.ask("/v1/stream", dict(CHAT, messages=CHAT["messages"] + [{"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "function": {"name": "scan", "arguments": "{}"}}]}, {"role": "tool", "tool_call_id": "c1", "content": "r"}]))
        lab.ask("/v1/stream", dict(CHAT, messages=[CHAT["messages"][0], {"role": "user", "content": "another agent \ud800"}], top_p=float("nan")))
        lab.events("response", 3)
        es = lab.events()
        check("log: it starts with tap_start", es[0]["ev"] == "tap_start" and es[0]["upstream"] == f"127.0.0.1:{lab.up.server_address[1]}" and es[0]["port"] == lab.tap.server_address[1] and set(es[0]) == {"ev", "t", "upstream", "bind", "port", "name", "version"}, es[0])
        blobs, reqs = [e for e in es if e["ev"] == "blob"], [e for e in es if e["ev"] == "request"]
        check("log: one blob per hash, before its first request", [b["kind"] for b in blobs] == ["system", "tools"] and [e["ev"] for e in es[1:4]] == ["blob", "blob", "request"] and blobs[0]["text"] == "SYSTEM PROMPT" and json.loads(blobs[1]["text"]) == CHAT["tools"], blobs)
        r = reqs[0]
        check("log: the request's fields", (r["model"], r["system"], r["tools"], r["params"]) == ("invented", {"hash": blobs[0]["hash"], "chars": 13}, {"hash": blobs[1]["hash"], "names": ["scan"]}, {"temperature": 0.2, "max_tokens": 50, "stream": True}), r)
        check("log: messages, the system prompt as a reference", r["messages"] == [{"role": "system", "hash": blobs[0]["hash"], "chars": 13}, {"role": "user", "content": "go"}] and reqs[1]["messages"][3] == {"role": "tool", "content": "r", "tool_call_id": "c1"}, reqs[1]["messages"])
        check("log: a session is one agent's turns", reqs[0]["session"] == reqs[1]["session"] != reqs[2]["session"], [x["session"] for x in reqs])
        check("log: NaN is text and half a surrogate pair is replaced", reqs[2]["params"]["top_p"] == "nan" and reqs[2]["messages"][1]["content"] == "another agent ?", reqs[2])
        big, order = lab.tap.log, []
        write, in_blob = big.write, threading.Event()

        def slow(ev, *a, **kw):         # the first request is still writing its blob when the second one names it
            if ev == "blob":
                in_blob.set()
                time.sleep(0.3)
            write(ev, *a, **kw)
            order.append(ev)
        big.write = slow
        one = threading.Thread(target=big.blob, args=("system", "shared prompt"), daemon=True)
        one.start()
        in_blob.wait(10)
        big.blob("system", "shared prompt")
        order.append("second")
        one.join(10)
        big.write = write
        check("log: a blob is written before an overlapping request can name it", order == ["blob", "second"], order)
        big.write("request", id=9, messages=[{"content": "\u00e9" * 1_500_000}])
        e = lab.events()[-1]
        check("log: a string is cut at 2 MB with a mark", e.get("truncated") is True and len(e["messages"][0]["content"].encode()) < 2_000_100 and e["messages"][0]["content"].endswith("[truncated]"), len(e["messages"][0]["content"]))
        path, big.path = big.path, os.path.join(lab.dir, "none", "x.jsonl")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            got = lab.ask("/v1/plain", CHAT)
        big.path = path
        check("log: a log that cannot be written does not stop a request", got[0] == 200 and err.getvalue().count("could not write") == 1, (got, err.getvalue()))


def t_refuse():
    tmp = tempfile.mkdtemp(prefix="prompttap-")

    def start(**kw):
        try:
            t = prompttap.Tap(**{"upstream": "http://127.0.0.1:1", "port": 0, "folder": tmp, **kw})
            t.server_close()
            return True
        except prompttap.Refused:
            return False
        except OSError:         # it got as far as binding
            return True
    bind, tried = prompttap.Tap.server_bind, []

    def guarded(tap):           # a broken port check must not make this test take a port that is in use on this machine
        if tap.server_address[1]:
            tried.append(tap.server_address[1])
            raise OSError("not bound by the self-test")
        bind(tap)
    prompttap.Tap.server_bind = guarded
    try:
        check("refuse: every reserved port", not any(start(port=p) for p in (8080, 8090, 8765, 18080, 18181, 18182, 18183)))
        check("refuse: a public or open address, a name", not any(start(bind=b) for b in ("0.0.0.0", "::", "8.8.8.8", "::ffff:0.0.0.0", "2001:4860::1", "255.255.255.255", "example.com", "")))
        check("refuse: labels with path characters", not any(start(name=n) for n in ("../x", "a/b", "a\\b", "c:x", "a b", "", "x\n", "a" * 61)))
        check("refuse: upstreams that are not plain http(s) URLs", not any(start(upstream=u) for u in ("file:///etc", "127.0.0.1:80", "http://", "http://u:p@h", "http://h?k=1", "http://h:x")))
        check("start: this machine, by address or name", start() and start(bind="localhost"))
        check("start: the open address with the extra flag", prompttap.check_bind("0.0.0.0", True).is_unspecified and "EVERY network" in prompttap.bound_to(prompttap.check_bind("0.0.0.0", True)))
        check("start: private and link-local addresses need no flag", all(prompttap.check_bind(b, False) for b in ("172.20.0.1", "192.168.1.2", "10.1.1.1", "169.254.1.1", "fe80::1")))
        n = len(os.listdir(tmp))
        check("start: each tap has its own file, a refused one has none", n == 2, os.listdir(tmp))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = prompttap.main(["--upstream", "http://127.0.0.1:1", "--port", "8080", "--dir", tmp])
        check("start: the command line says why and returns 2", code == 2 and not tried and "8080" in err.getvalue() and "Traceback" not in err.getvalue(), (code, err.getvalue()))
    finally:
        prompttap.Tap.server_bind = bind
        shutil.rmtree(tmp, ignore_errors=True)


def t_gone():
    busy = lambda: [t.name for t in threading.enumerate() if "process_request_thread" in t.name or t.name == "prompttap-watch"]
    with Lab() as lab:
        for i, path in enumerate(("/v1/stall", "/v1/silent"), 1):      # in the middle of the stream, and before the first byte
            c = http.client.HTTPConnection("127.0.0.1", lab.tap.server_address[1], timeout=20)
            c.request("POST", path, json.dumps(CHAT).encode())
            if path == "/v1/stall":
                r = c.getresponse()
                r.read1(100)
                r.close()
            else:
                time.sleep(0.4)
            c.close()
            e = lab.events("error", i)
            check(f"gone: {path} leaves a client_gone event", len(e) == i and e[-1]["kind"] == "client_gone" and e[-1]["id"] == i, e)
            t0 = time.time()
            while (busy() or len(lab.up.hung_up) < i) and time.time() - t0 < 10:
                time.sleep(0.05)
            check(f"gone: {path} closes the upstream connection and leaves no thread", lab.up.hung_up == [True] * i and not busy(), (lab.up.hung_up, busy()))
        e = lab.events("response")
        check("gone: what had arrived is logged as partial", len(e) == 1 and e[0].get("partial") is True and e[0]["content"] == "Hel", e)


def t_render():
    with Lab() as lab:
        two = CHAT["messages"] + [{"role": "assistant", "content": "Hello \u00e9", "tool_calls": [{"id": "c1", "function": {"name": "scan", "arguments": '{"host": "a"}'}}, {"id": "c2", "function": {"name": "stop", "arguments": "{}"}}]},
                                  {"role": "tool", "tool_call_id": "c1", "content": "port 80 \x1b[2J open"}, {"role": "user", "content": "Note.\nYou have 5 turns left."}]
        lab.ask("/v1/stream", CHAT)
        lab.events("response", 1)
        lab.ask("/v1/stream", dict(CHAT, messages=two))
        lab.events("response", 2)
        lines = list(prompttap.render_events(prompttap.read_log(lab.tap.log.path)))
        text = "\n".join(lines)
        h = lab.events("blob")[0]["hash"]
        check("render: the system prompt is folded, once", text.count(f"system {h[:8]} 13 chars") == 1 and "SYSTEM PROMPT" not in text, text)
        check("render: a tool call with its arguments", '#1 calls scan {"host": "a"}' in text, text)
        check("render: only new messages, and not the reply again", text.count("user: go") == 1 and "assistant" not in text and "tool: port 80" in text, text)
        check("render: a budget notice is marked, nothing else is", [s.strip() for s in lines if "[BUDGET]" in s] == ["[BUDGET] You have 5 turns left."], text)
        check("render: finish reason, tokens and time", "finish tool_calls, tokens 11 in 7 out, 0." in text, text)
        check("render: no control character unless --color", "\x1b" not in text and "\x1b[" in "\n".join(prompttap.render_events(lab.events(), color=True)))
        with open(lab.tap.log.path, "ab") as f:
            f.write(b'{"ev": "error", "id": 9')
        it, out = prompttap.read_log(lab.tap.log.path, follow=True, wait=0.02), []
        t = threading.Thread(target=lambda: out.extend(next(it) for _ in range(len(lab_events) + 1)), daemon=True)
        lab_events = lab.raw().splitlines()[:-1]
        t.start()
        time.sleep(0.2)
        with open(lab.tap.log.path, "ab") as f:
            f.write(b', "kind": "parse"}\n')
        t.join(10)
        check("render: follow waits for the end of a half-written line", not t.is_alive() and out[-1].get("kind") == "parse", out[-1:])


HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":
    for fn in (t_stream, t_pass, t_dead, t_secret, t_log, t_refuse, t_gone, t_render):
        try:
            fn()
        except Exception as e:
            check(f"{fn.__name__} ran to its end", False, f"{type(e).__name__}: {e}")
    print(f"prompttap self-test: {len(PASS)} passed, {len(FAIL)} failed")
    sys.exit(1 if FAIL else 0)
