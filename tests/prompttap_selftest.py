"""Offline self-test of prompttap.py and devtools/tapconvert.py (docs/contracts/prompt-stream.md): a tap in front of a fake upstream, both on 127.0.0.1 port 0.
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
from devtools import tapconvert

PASS, FAIL = [], []
KEY, COOKIE, QUERY = "sk-invented-key-0123456789", "invented-cookie-value", "invented-query-secret"


def check(name, ok, got=""):
    (PASS if ok else FAIL).append(name)
    if not ok:
        print(f"FAIL {name}: {got}")


def last_lines(records):
    """The last line of every call, in the order the calls began: what a reader keeps."""
    out = {}
    for r in records:
        out[r["span_id"]] = r
    return list(out.values())


def rebuild(records):
    """The contract's rule.  -> the full message list of every chat call, in order"""
    chats, out = {}, []
    for r in last_lines(records):
        a = r["attributes"]
        if "lab.messages.base" in a:
            conv = a.get("gen_ai.conversation.id")
            chats[conv] = chats.get(conv, [])[:a["lab.messages.base"]] + a["gen_ai.input.messages"]
            out.append(chats[conv])
    return out


def shape(messages):
    """What the harness sent, in the contract's shape: written apart from prompttap's own code."""
    def args(s):
        try:
            return json.loads(s)
        except ValueError:
            return s

    def parts(c):
        if isinstance(c, str):
            return [{"type": "text", "content": c}]
        return [{"type": "text", "content": p["text"]} if p["type"] == "text" else {"type": "uri", "modality": "image", "uri": p["image_url"]["url"]} for p in c or []]
    out = []
    for m in messages:
        if m["role"] == "tool":
            ps = [{"type": "tool_call_response", "id": m["tool_call_id"], "response": m["content"]}]
        else:
            ps = [{"type": "reasoning", "content": m["reasoning_content"]}] if m.get("reasoning_content") else []
            ps += parts(m["content"])
            ps += [{"type": "tool_call", "id": c["id"], "name": c["function"]["name"], "arguments": args(c["function"]["arguments"])} for c in m.get("tool_calls", [])]
        out.append({"role": m["role"], "parts": ps})
    return out


def said(r):
    """(text, reasoning, tool calls) of a record's reply."""
    ps = r["attributes"].get("gen_ai.output.messages", [{"parts": []}])[0]["parts"]
    of = lambda kind: "".join(p["content"] for p in ps if p["type"] == kind)
    return of("text"), of("reasoning"), [{k: p[k] for k in ("id", "name", "arguments")} for p in ps if p["type"] == "tool_call"]


def sse(*chunks, end=b"data: [DONE]\n\n"):
    return [b"data: " + json.dumps(c).encode() + b"\n\n" for c in chunks] + ([end] if end else [])


def delta(finish=None, **d):
    return {"choices": [{"index": 0, "delta": d, "finish_reason": finish}]}


STREAM = sse(dict(delta(role="assistant", content=""), id="chatcmpl-9", model="real-model"), delta(reasoning_content="hm "), delta(reasoning_content="ok"), delta(content="Hel"), delta(content="lo \u00e9"),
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
        if srv.canned:                      # (content type, body) set by the test
            ctype, out = srv.canned
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
        elif path.endswith("/stream") or path.endswith("/hold"):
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
        self.up.got, self.up.go, self.up.hung_up, self.up.canned = [], threading.Event(), [], None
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

    def lines(self):
        return [json.loads(x) for x in self.raw().splitlines()]

    def calls(self, n=0):
        """The last line of every call; waits until `n` have ended, as a reply is logged just after it was sent."""
        t0 = time.time()
        while True:
            rs = last_lines(self.lines())
            if sum(r["status"] != "started" for r in rs) >= n or time.time() - t0 > 10:
                return rs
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
        got = lab.calls(3)
        a = got[0]["attributes"]
        check("log: a stream is put together", (*said(got[0])[:2], a.get("gen_ai.response.finish_reasons"), a.get("gen_ai.usage.input_tokens"), a.get("gen_ai.usage.output_tokens"), a.get("lab.timings"), a["gen_ai.output.messages"][0]["finish_reason"]) == ("Hello \u00e9", "hm ok", ["tool_calls"], 11, 7, {"predicted_ms": 5}, "tool_call"), a)
        check("log: the server's own model name and id", (a["gen_ai.request.model"], a.get("gen_ai.response.model"), a.get("gen_ai.response.id")) == ("invented", "real-model", "chatcmpl-9"), a)
        check("log: tool calls are put together", said(got[0])[2] == [{"id": "c1", "name": "scan", "arguments": {"host": "a"}}, {"id": "c2", "name": "stop", "arguments": {}}], said(got[0]))
        check("log: times are there and the first byte came before the end", 0 <= a.get("lab.ttft_ms", -1) <= a.get("lab.duration_ms", -1) and "lab.partial" not in a and got[0]["start_time"] <= got[0]["end_time"], got[0])
        check("log: a whole reply is read, both of its calls apart, no first-byte time", said(got[1])[0] == "plain" and [c["name"] for c in said(got[1])[2]] == ["a", "b"] and "lab.ttft_ms" not in got[1]["attributes"], got[1])
        lines = lab.lines()
        starts = [r for r in lines if r["status"] == "started"]
        ends = {r["span_id"]: r for r in lines if r["status"] != "started"}
        check("log: a start line, then an end line with the same ids that repeats it", len(starts) == len(ends) == 3 and all(
            lines.index(s) < lines.index(ends[s["span_id"]]) and "end_time" not in s and s["trace_id"] == ends[s["span_id"]]["trace_id"] and s["start_time"] == ends[s["span_id"]]["start_time"]
            and s["attributes"].items() <= ends[s["span_id"]]["attributes"].items() for s in starts), lines)
        check("log: the overlapping call ended first", lines[1]["span_id"] == starts[1]["span_id"] and lines[2]["span_id"] == starts[1]["span_id"] and lines[2]["status"] == "ok", lines[:3])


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
        a = lab.calls(4)[-1]["attributes"]
        check("log: a body that is not JSON has its operation and sizes only", (a["gen_ai.operation.name"], a["http.request.method"], a["url.path"], a["lab.request.bytes"]) == ("x", "PATCH", "/v1/x", 5) and a["lab.response.bytes"] > 0 and a["http.response.status_code"] == 200 and not [k for k in a if "messages" in k or "conversation" in k], a)
        for p, op in (("/v1/completions", "text_completion"), ("/v1/embeddings", "embeddings"), ("/v1/messages", "messages")):
            lab.ask(p, dict(CHAT, prompt="PRIVATE"))
            r = lab.calls(1)[-1] if op != "messages" else lab.calls(7)[-1]
            check(f"log: {p} with a `messages` body is a chat record, the other style marked", r["attributes"]["gen_ai.operation.name"] == "chat" and r["attributes"].get("lab.api.style") == ("messages" if op == "messages" else None), r)
        lab.ask("/v1/completions", {"model": "invented", "prompt": "PRIVATE"})
        r = lab.calls(8)[-1]
        check("log: a text completion has its name and model, not its text", r["attributes"]["gen_ai.operation.name"] == "text_completion" and r["attributes"]["gen_ai.request.model"] == "invented" and b"PRIVATE" not in lab.raw(), r)
        for bad in (b"no json", b"{}"):
            lab.ask("/v1/chat/completions", bad)
        ops = [r["attributes"]["gen_ai.operation.name"] for r in lab.calls(10)[-2:]]
        check("log: a chat path without messages is not called a chat", ops == ["chat_completions"] * 2, ops)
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
        e = lab.calls(2)
        check("dead: both are logged as errors with their class", [(x["status"], x["attributes"]["error.type"]) for x in e] == [("error", "ConnectionRefusedError"), ("error", "RemoteDisconnected")] and all(x["error_message"].startswith(x["attributes"]["error.type"]) and "gen_ai.output.messages" not in x["attributes"] for x in e) and QUERY.encode() not in lab.raw(), e)
        def odd():
            c = connect()
            def boom():
                raise RuntimeError("PRIVATE")
            c.getresponse = boom
            return c
        lab.tap.connection = odd
        got = lab.ask("/v1/plain", CHAT)
        lab.tap.connection = connect
        e = lab.calls(3)
        check("dead: an exception nobody expected is a 502 and still has its end line", got[0] == 502 and len(e) == 3 and (e[2]["status"], e[2]["attributes"].get("error.type")) == ("error", "RuntimeError") and b"PRIVATE" not in lab.raw(), (got, e))
        c, r = lab.ask("/v1/broken", CHAT, read=False)
        try:
            r.read()
            cut = False
        except http.client.IncompleteRead:
            cut = True
        c.close()
        e = lab.calls(4)
        check("dead: a reply that breaks off is broken off for the client too, and logged", cut and len(e) == 4 and e[3]["status"] == "error" and e[3]["attributes"]["error.type"] == "IncompleteRead" and e[3]["attributes"].get("lab.partial") is True and said(e[3])[0] == "Hel", (cut, e))


def t_secret():
    with Lab() as lab:
        h = {"Authorization": "Bearer " + KEY, "Cookie": f"sessionid={COOKIE}; x=1", "Proxy-Authorization": "Basic cHJveHktc2VjcmV0", "api-key": "azure-invented-key", "X-Api-Key": "other-invented-key"}
        body = dict(CHAT, messages=CHAT["messages"] + [{"role": "user", "content": f"echo {KEY}, the sessionid"}])
        for path in ("/v1/stream", "/v1/refuse", "/v1/plain"):
            lab.ask(f"{path}?key={QUERY}", body, headers=h)
        got = lab.up.got[0]
        check("secret: the key, cookie and query reach the upstream untouched", got[2].get("Authorization") == "Bearer " + KEY and got[2].get("Cookie") == h["Cookie"] and got[1].endswith("?key=" + QUERY), got)
        rs = lab.calls(3)
        raw = lab.raw()
        found = [s for s in (KEY, COOKIE, QUERY, "cHJveHktc2VjcmV0", "azure-invented-key", "other-invented-key", "in-body") if s.encode() in raw]
        check("secret: none of them is in the log, also not when prompt or endpoint repeats the key", not found and b"bad key [redacted]" in raw and b"the sessionid" in raw, found)
        check("secret: a refused call is an error with the code and the endpoint's text", (rs[1]["status"], rs[1]["attributes"]["error.type"], rs[1]["error_message"], rs[1]["attributes"]["http.response.status_code"]) == ("error", "429", "bad key [redacted]", 429), rs[1])
        lab.ask(f"/v1/repeat?key={QUERY}%2Fx", {"model": "invented", "api_key": "invented-body-key", "messages": []}, headers=h)
        e, raw = lab.calls(4)[-1], lab.raw()
        found = [s for s in (KEY, COOKIE, QUERY, "cHJveHktc2VjcmV0", "azure-invented-key", "other-invented-key", "invented-body-key") if s.encode() in raw]
        check("secret: no key header, cookie, query value or api_key field that the endpoint repeats is in the log", not found and "bad request: /v1/repeat?[redacted]" in e.get("error_message", ""), (found, e))
        nested = {"number": 1234567890, "k-invented-key-field": {"1234567890": "x"}}
        lab.ask("/v1/plain?n=1234567890&x=k-invented-key-field&y=response&z=assistant", {"model": "invented", "messages": [{"role": "user", "content": "sk-another-invented-key-000"}, {"role": "assistant", "content": None, "tool_calls": [{"id": "1", "function": {"name": "f", "arguments": json.dumps(nested)}}]}, {"role": "tool", "tool_call_id": "1", "content": "ok"}],
                 "tools": [{"type": "function", "function": {"name": "f", "parameters": nested}}], "chat_template_kwargs": nested})
        r = lab.calls(5)[-1]
        check("secret: nor in keys and numbers of arguments, tools and settings; key-like text is masked", not any(s in json.dumps(r["attributes"]) for s in ("1234567890", "k-invented-key-field", "another-invented")), r)
        check("secret: a query value that is a word of the format breaks no record", [m["role"] for m in r["attributes"]["gen_ai.input.messages"]] == ["user", "assistant", "tool"] and r["attributes"]["gen_ai.input.messages"][2]["parts"] == [{"type": "tool_call_response", "id": "1", "response": "ok"}], r)


def t_log():
    with Lab() as lab:
        up = lab.up.server_address[1]
        again = CHAT["messages"] + [{"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "function": {"name": "scan", "arguments": '{"n": NaN}'}}]}, {"role": "tool", "tool_call_id": "c1", "content": "r"}]
        for body in (CHAT, dict(CHAT, messages=again), dict(CHAT, messages=[CHAT["messages"][0], {"role": "user", "content": "another agent \ud800"}], top_p=float("nan"), top_k=5)):
            lab.ask("/v1/stream", body)
        rs = lab.calls(3)
        a, b, c = (r["attributes"] for r in rs)
        check("log: every record has its version, ids and where it came from", all(set(r) == {"v", "trace_id", "span_id", "start_time", "end_time", "status", "attributes"} and r["v"] == 1 and len(r["trace_id"]) == 32 and len(r["span_id"]) == 16 and r["start_time"][-5] == "." and r["start_time"].endswith("Z") for r in rs)
              and (a["lab.source"], a["lab.tap.name"], a["server.address"], a["server.port"], a["gen_ai.provider.name"]) == ("prompttap", "lab", "127.0.0.1", up, "openai"), rs[0])
        check("log: the request's fields", (a["gen_ai.operation.name"], a["gen_ai.request.model"], a["gen_ai.request.temperature"], a["gen_ai.request.max_tokens"], a["gen_ai.request.stream"], a["lab.stream"]) == ("chat", "invented", 0.2, 50, True, True) and "lab.params" not in a, a)
        check("log: the system prompt and the tools", a["gen_ai.system_instructions"] == [{"type": "text", "content": "SYSTEM PROMPT"}] and a["gen_ai.tool.definitions"] == [{"type": "function", "name": "scan", "parameters": {}}] and len(a["lab.system.hash"]) == len(a["lab.tools.hash"]) == 16, a)
        check("log: a conversation is one agent's turns", a["gen_ai.conversation.id"] == b["gen_ai.conversation.id"] != c["gen_ai.conversation.id"], (a, b, c))
        check("log: arguments that are not JSON stay text", b["gen_ai.input.messages"][0]["parts"][0]["arguments"] == '{"n": NaN}', b)
        check("log: NaN is text, other settings are kept and half a surrogate pair is replaced", c["lab.params"] == {"top_p": "nan", "top_k": 5} and "gen_ai.request.top_p" not in c and c["gen_ai.input.messages"][1]["parts"][0]["content"] == "another agent ?", c)
        big = lab.tap.log
        media = [{"type": "image_url", "image_url": {"url": "data:image/png;base64,QUJD"}}, {"type": "input_audio", "input_audio": {"data": "QUJD", "format": "wav"}}, {"type": "file", "file": {"file_data": "QUJD"}}, {"type": "text", "text": "\u00e9" * 1_500_000}]
        lab.ask("/v1/plain", dict(CHAT, messages=[{"role": "user", "content": media}]))
        r = lab.calls(4)[-1]["attributes"]
        parts = r["gen_ai.input.messages"][0]["parts"]
        check("log: inline media is noted, not stored", parts[:3] == [{"type": "blob", "modality": "image", "mime_type": "image/png", "lab.omitted_chars": 26}, {"type": "blob", "modality": "audio", "mime_type": "audio/wav", "lab.omitted_chars": 4}, {"type": "_OTHER", "type_original": "file"}] and b"QUJD" not in lab.raw(), parts[:3])
        check("log: a string is cut at 2 MB with a mark", r.get("lab.truncated") is True and len(parts[3]["content"].encode()) < 2_000_100 and parts[3]["content"].endswith("[truncated]"), len(parts[3]["content"]))
        chat = big.calls._chat
        def broken(*a):
            raise KeyError("PRIVATE")
        big.calls._chat = broken
        got = lab.ask("/v1/plain", CHAT)
        big.calls._chat = chat
        r = lab.calls(5)[-1]
        check("log: a request that cannot be recorded is forwarded, with a note in its record", got[0] == 200 and r["status"] == "ok" and r["attributes"].get("lab.record_error") == "request not recorded: KeyError" and b"PRIVATE" not in lab.raw(), (got[0], r))
        result = prompttap.Reply.result
        prompttap.Reply.result = broken
        got = lab.ask("/v1/plain", CHAT)
        r = lab.calls(6)[-1]
        prompttap.Reply.result = result
        check("log: so is a reply that cannot", got[0] == 200 and r["status"] == "error" and r["attributes"].get("lab.record_error") == "reply not recorded: KeyError", (got[0], r))
        path, big.path = big.path, os.path.join(lab.dir, "none", "x.jsonl")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            got = lab.ask("/v1/plain", CHAT)
        big.path = path
        check("log: a log that cannot be written does not stop a request", got[0] == 200 and err.getvalue().count("could not write") == 1, (got, err.getvalue()))
        lab.ask("/v1/plain", dict(CHAT, messages=[{"role": "user", "content": "lost?"}]))
        with contextlib.redirect_stderr(io.StringIO()):
            big.path = os.path.join(lab.dir, "none", "x.jsonl")
            lab.ask("/v1/plain", dict(CHAT, messages=[{"role": "user", "content": "lost?"}, {"role": "user", "content": "this one was"}]))
            time.sleep(0.2)
        big.path = path
        n = len(lab.calls())
        lab.ask("/v1/plain", dict(CHAT, messages=[{"role": "user", "content": "lost?"}, {"role": "user", "content": "this one was"}, {"role": "user", "content": "this one is not"}]))
        a = lab.calls(n + 1)[-1]["attributes"]
        check("log: messages whose line could not be written are recorded with the next call", a["lab.messages.base"] == 1 and len(a["gen_ai.input.messages"]) == 2, a)


def t_delta():
    call = {"role": "assistant", "content": None, "reasoning_content": "look first", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "scan", "arguments": '{"host": "a"}'}}, {"id": "c2", "type": "function", "function": {"name": "stop", "arguments": "not json"}}]}
    first = CHAT["messages"]
    second = first + [call, {"role": "tool", "tool_call_id": "c1", "content": "port 80"}, {"role": "tool", "tool_call_id": "c2", "content": "no"}]
    other = [{"role": "system", "content": "OTHER"}, {"role": "user", "content": [{"type": "text", "text": "see"}, {"type": "image_url", "image_url": {"url": "https://img.invalid/a.png"}}]}]
    third = first + [{"role": "user", "content": "a summary"}]
    more_tools = CHAT["tools"] + [{"type": "function", "function": {"name": "stop", "description": "End"}}]
    late_system = third + [{"role": "system", "content": "NEW RULE"}]
    sent = [(first, CHAT["tools"]), (second, CHAT["tools"]), (other, CHAT["tools"]), (second, CHAT["tools"]), (third, CHAT["tools"]), (third + [call], more_tools), (late_system, more_tools), (first, [])]
    with Lab() as lab:
        for i, (messages, tools) in enumerate(sent, 1):
            lab.ask("/v1/plain", dict(CHAT, messages=messages, tools=tools))
            lab.calls(i)
        rs = [r["attributes"] for r in lab.calls(len(sent))]
        got = [(a["lab.call_index"], a["lab.messages.total"], a["lab.messages.base"], a["lab.messages.rewritten"], len(a["gen_ai.input.messages"])) for a in rs]
        check("delta: only new messages; all of them on first sight and when the history changed", got == [(1, 2, 0, False, 2), (2, 5, 2, False, 3), (1, 2, 0, False, 2), (3, 5, 5, False, 0), (4, 3, 0, True, 3), (5, 4, 3, False, 1), (6, 4, 0, True, 4), (7, 2, 0, True, 2)], got)
        check("delta: the system prompt again only when it changed", [i for i, a in enumerate(rs) if "gen_ai.system_instructions" in a] == [0, 2, 6, 7] and all("lab.system.hash" in a for a in rs) and [p["content"] for p in rs[6]["gen_ai.system_instructions"]] == ["SYSTEM PROMPT", "NEW RULE"], [sorted(a) for a in rs])
        check("delta: the tools again only when they changed, no hash without tools", [i for i, a in enumerate(rs) if "gen_ai.tool.definitions" in a] == [0, 2, 5] and ["lab.tools.hash" in a for a in rs] == [True] * 7 + [False], [sorted(a) for a in rs])
        check("delta: the records rebuild to exactly what the harness sent", rebuild(lab.lines()) == [shape(m) for m, _ in sent], rebuild(lab.lines()))
        check("delta: so do the start lines alone", rebuild([r for r in lab.lines() if r["status"] == "started"]) == [shape(m) for m, _ in sent])
    calls, s = prompttap.Calls("x", "h", 1), prompttap.Scrub()

    def add(t, text):
        rec, commit = calls.begin(t, "POST", "/v1/chat/completions", 1, {"messages": [{"role": "user", "content": text}]}, s)
        commit()
        return rec["attributes"]["lab.call_index"], rec["attributes"]["lab.messages.base"]
    check("delta: a conversation is forgotten after 2 idle hours", [add(0, "a"), add(7200, "a"), add(14401, "a")] == [(1, 0), (2, 1), (1, 0)])
    for i in range(500):
        add(14402, f"agent {i}")
    check("delta: 500 conversations are remembered, the one idle longest goes", len(calls.known) == 500 and add(14403, "agent 0") == (2, 1) and add(14403, "a") == (1, 0))


def t_end():
    calls, s = prompttap.Calls("x", "h", 1), prompttap.Scrub()
    rec, _ = calls.begin(0, "POST", "/v1/chat/completions", 1, {"messages": [{"role": "user", "content": "a"}]}, s)
    r = prompttap.Reply("text/event-stream", False)
    for b in sse(delta("stop", content="Hel"), {"error": {"message": "out of memory"}}):
        r.feed(b)
    out = r.result()
    e = calls.end(rec, 1, 1, s, 200, out, 1)
    a = e["attributes"]
    check("end: an error in the middle of a stream: what arrived is partial, without a finish reason", (e["status"], e["error_message"], a.get("lab.partial"), said(e)[0], a["gen_ai.output.messages"][0]["finish_reason"]) == ("error", "out of memory", True, "Hel", None), e)
    a = calls.end(rec, 1, 1, s, 200, dict(out, error=None), 1, ("upstream", "the reply broke off before its end"))["attributes"]
    check("end: a reply shorter than its length has an exception class as error type", a["error.type"] == "IncompleteRead", a)


def events(*evs):
    return ("text/event-stream", b"".join(b"event: %s\ndata: %s\n\n" % (e["type"].encode(), json.dumps(e).encode()) for e in evs))


def whole(obj):
    return ("application/json", json.dumps(obj).encode())


DATA = "aW52ZW50ZWQtaW1hZ2U=" * 3
M_USAGE = {"input_tokens": 5, "cache_read_input_tokens": 100, "cache_creation_input_tokens": 20, "output_tokens": 1}
M_BLOCKS = [{"type": "thinking", "thinking": "hm", "signature": "SIG"}, {"type": "text", "text": "Hello"}, {"type": "tool_use", "id": "t1", "name": "scan", "input": {"host": "a"}}]
M_WHOLE = whole({"type": "message", "id": "msg_1", "model": "real", "content": M_BLOCKS, "stop_reason": "tool_use", "usage": dict(M_USAGE, output_tokens=7)})
M_STREAM = events({"type": "message_start", "message": {"type": "message", "id": "msg_1", "model": "real", "content": [], "usage": M_USAGE}},
                  {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}},
                  {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "hm"}},
                  {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "SIG"}},
                  {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}},
                  {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Hello"}},
                  {"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "t1", "name": "scan", "input": {}}},
                  {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": '{"ho'}},
                  {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": 'st": "a"}'}},
                  {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 7}},
                  {"type": "message_stop"})
R_OUTPUT = [{"type": "reasoning", "summary": [{"type": "summary_text", "text": "hm"}]}, {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Hello"}]},
            {"type": "function_call", "id": "fc_item", "call_id": "t1", "name": "scan", "arguments": '{"host": "a"}'}]
R_DONE = {"id": "resp_1", "model": "real", "status": "completed", "output": R_OUTPUT, "usage": {"input_tokens": 125, "output_tokens": 7, "input_tokens_details": {"cached_tokens": 100}}}
R_WHOLE = whole(R_DONE)
R_DELTAS = ({"type": "response.created", "response": {"id": "resp_1", "model": "real"}},
            {"type": "response.reasoning_summary_text.delta", "delta": "hm"},
            {"type": "response.output_text.delta", "delta": "Hel"},
            {"type": "response.output_item.added", "output_index": 2, "item": {"type": "function_call", "id": "fc_item", "call_id": "t1", "name": "scan", "arguments": ""}},
            {"type": "response.function_call_arguments.delta", "output_index": 2, "delta": '{"host": "a"}'})
R_STREAM = events(*R_DELTAS, {"type": "response.completed", "response": R_DONE})


def turns(style, n):
    """The request of turn `n` (1 to 3): a tool round trip, then another question.  The cache mark moves with the last message."""
    img = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": DATA}}
    mark = {"cache_control": {"type": "ephemeral"}}
    if style == "messages":
        msgs = [{"role": "user", "content": [{"type": "text", "text": "look " + KEY}, img]},
                {"role": "assistant", "content": M_BLOCKS}, {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "port 80"}]}]},
                {"role": "assistant", "content": "ok"}, {"role": "user", "content": "more"}][:2 * n - 1]
        last = msgs[-1]["content"]
        msgs[-1] = dict(msgs[-1], content=[dict(b, **mark) for b in last] if isinstance(last, list) else [dict({"type": "text", "text": last}, **mark)])
        return {"model": "invented", "max_tokens": 50, "top_k": 5, "stop_sequences": ["END"], "system": [dict({"type": "text", "text": "SYSTEM PROMPT"}, **(mark if n == 1 else {}))],
                "messages": msgs, "tools": [dict({"name": "scan", "input_schema": {"type": "object"}}, **mark)]}
    items = [{"role": "user", "content": [{"type": "input_text", "text": "look " + KEY}, {"type": "input_image", "image_url": "data:image/png;base64," + DATA}]},
             {"type": "reasoning", "summary": [{"type": "summary_text", "text": "hm"}], "encrypted_content": "SECRETBLOB"},
             {"type": "function_call", "id": "fc_item", "call_id": "t1", "name": "scan", "arguments": '{"host": "a"}'},
             {"type": "function_call_output", "call_id": "t1", "output": "port 80"},
             {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]}, {"role": "user", "content": "more"}]
    return {"model": "invented", "max_output_tokens": 50, "instructions": "SYSTEM PROMPT", "input": items[:(1, 4, 6)[n - 1]], "tools": [{"type": "function", "name": "scan", "parameters": {"type": "object"}}]}


def t_styles():
    for style, stream, reply in (("messages", False, M_WHOLE), ("messages", True, M_STREAM), ("responses", False, R_WHOLE), ("responses", True, R_STREAM)):
        name, path = f"{style} {'stream' if stream else 'whole'}", "/v1/" + style + "?beta=true"
        with Lab() as lab:
            lab.up.canned = reply
            out = []
            for n in (1, 2, 3):
                out.append(lab.ask(path, dict(turns(style, n), stream=stream))[3])
                lab.calls(n)
            rs = [r["attributes"] for r in lab.calls(3)]
            a, r = rs[0], lab.calls(3)[0]
            check(f"{name}: the bytes to the client are unchanged", out == [reply[1]] * 3, out[0])
            check(f"{name}: a chat record with its style and limits", (a["gen_ai.operation.name"], a.get("lab.api.style"), a.get("gen_ai.request.max_tokens"), r["status"]) == ("chat", style, 50, "ok")
                  and (style != "messages" or a["lab.params"] == {"top_k": 5, "stop": ["END"]}), a)
            check(f"{name}: the reply by parts", said(r) == ("Hello", "hm", [{"id": "t1", "name": "scan", "arguments": {"host": "a"}}]), said(r))
            reason = "tool_use" if style == "messages" else "tool_calls"
            check(f"{name}: finish reason, names and usage with cache reads", (a.get("gen_ai.response.finish_reasons"), a["gen_ai.output.messages"][0]["finish_reason"], a.get("gen_ai.response.model"),
                  a.get("gen_ai.usage.input_tokens"), a.get("gen_ai.usage.output_tokens"), a.get("gen_ai.usage.cache_read.input_tokens")) == ([reason], "tool_call", "real", 125, 7, 100), a)
            got = [(x["lab.messages.total"], x["lab.messages.base"], x["lab.messages.rewritten"]) for x in rs]
            want = [(1, 0, False), (3, 1, False), (5, 3, False)] if style == "messages" else [(1, 0, False), (4, 1, False), (6, 4, False)]
            check(f"{name}: only new messages over three turns, a moved cache mark is no rewrite", got == want and len({x["gen_ai.conversation.id"] for x in rs}) == 1
                  and ["gen_ai.system_instructions" in x for x in rs] == ["gen_ai.tool.definitions" in x for x in rs] == [True, False, False], got)
            msgs = rebuild(lab.lines())[-1]
            kinds = [(m["role"], [p["type"] for p in m["parts"]]) for m in msgs[:3 if style == "messages" else 4]]
            want = ([("user", ["text", "blob"]), ("assistant", ["reasoning", "text", "tool_call"]), ("user", ["tool_call_response"])] if style == "messages"
                    else [("user", ["text", "blob"]), ("assistant", ["reasoning"]), ("assistant", ["tool_call"]), ("tool", ["tool_call_response"])])
            parts = [p for m in msgs for p in m["parts"]]
            check(f"{name}: request parts by type and a tool round trip", kinds == want and [(p["id"], p.get("response")) for p in parts if p["type"].startswith("tool_call")] == [("t1", None), ("t1", "port 80")], msgs)
            check(f"{name}: system and tools", a["gen_ai.system_instructions"] == [{"type": "text", "content": "SYSTEM PROMPT"}] and a["gen_ai.tool.definitions"] == [{"type": "function", "name": "scan", "parameters": {"type": "object"}}], a)
            raw = lab.raw()
            check(f"{name}: no inline data, mark or signature in the log, the key masked", not [x for x in (DATA, KEY, "cache_control", "SIG", "SECRETBLOB") if x.encode() in raw] and b"sk-[redacted]" in raw, raw[:300])

    with Lab() as lab:
        lab.up.canned = R_WHOLE
        lab.ask("/v1/responses", turns("responses", 2))
        lab.calls(1)
        lab.ask("/v1/responses", dict(turns("responses", 2), previous_response_id="resp_1"))
        a = lab.calls(2)[-1]["attributes"]
        check("responses: with previous_response_id only what was sent, base 0", (a["lab.messages.base"], a["lab.messages.rewritten"], len(a["gen_ai.input.messages"]), a.get("lab.previous_response_id")) == (0, False, 4, "resp_1"), a)
        for i, p in enumerate(("/v1/messages/count_tokens", "/v1/responses/resp_1", "/v1/responses/resp_1/cancel", "/v1/messages/batches"), 3):
            lab.ask(p, dict(turns("messages", 1), input="PRIVATE"))
            a = lab.calls(i)[-1]["attributes"]
            check(f"styles: {p} stays a plain record", a["gen_ai.operation.name"] != "chat" and "lab.api.style" not in a and "gen_ai.input.messages" not in a, a)

    # endings: (style, reply, status, finish reason, text)
    stop = events({"type": "message_start", "message": {"id": "m"}}, {"type": "error", "error": {"type": "overloaded_error", "message": "overloaded"}})
    cut = events(*R_DELTAS)
    failed = events(*R_DELTAS, {"type": "response.failed", "response": {"status": "failed", "output": [], "error": {"message": "boom"}}})
    short = events({"type": "response.incomplete", "response": {"status": "incomplete", "incomplete_details": {"reason": "max_output_tokens"}, "output": R_OUTPUT[1:2]}})
    bad = (M_STREAM[0], b"data: {not json\n\n" + M_STREAM[1])
    for name, style, reply, status, reason, text in (("an error event", "messages", stop, "error", None, ""), ("a stream without its last event is broken off and keeps its deltas", "responses", cut, "error", None, "Hel"),
                                                     ("a failed response", "responses", failed, "error", None, "Hel"), ("an incomplete response", "responses", short, "ok", ["max_output_tokens"], "Hello"),
                                                     ("a malformed event", "messages", bad, "ok", ["tool_use"], "Hello")):
        with Lab() as lab:
            lab.up.canned = reply
            out = lab.ask("/v1/" + style, turns(style, 1))[3]
            r = lab.calls(1)[-1]
            check(f"styles: {name}", out == reply[1] and (r["status"], r["attributes"].get("gen_ai.response.finish_reasons"), said(r)[0]) == (status, reason, text), r)
    for style, reply in (("messages", M_STREAM), ("responses", R_STREAM)):
        r = prompttap.Reply(reply[0], False, style)
        r.feed(reply[1])
        check(f"{style}: the terminal event ends the reply without [DONE]", r.done, r.result())

    # inline data in shapes other clients and servers use
    odd = {"image_url": {"url": "data:image/png;base64," + DATA}}
    img = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": DATA}}
    for name, path, body in (("an image_url object", "/v1/responses", {"input": [{"role": "user", "content": [dict(odd, type="input_image")]}]}),
                             ("a tool output that is one block", "/v1/responses", {"input": [{"type": "function_call_output", "call_id": "t", "output": dict(odd, type="input_image")}]}),
                             ("a tool result that is one block", "/v1/messages", {"messages": [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": img}]}]})):
        rec, _ = prompttap.Calls("tap", "", 0).begin(0, "POST", path, 1, body, prompttap.Scrub())
        text = json.dumps(rec)
        check(f"styles: {name} is noted without its data", DATA not in text and '"blob"' in text and '"image/png"' in text, text)

    pic = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": DATA}}
    rules = (("base64 without its data: prefix", [[{"type": "input_image", "image_url": DATA}], [{"type": "input_image", "image_url": {"url": DATA}}], [{"type": "input_image", "image_url": "data:" + DATA}],
                                                  [{"type": "input_file", "file_url": DATA}], [{"type": "input_file", "file_data": DATA}], [{"type": "image", "source": {"type": "url", "url": DATA}}]]),
             ("a list in a content list", [[[pic]], [[[{"type": "input_image", "image_url": "data:image/png;base64," + DATA}]]]]),
             ("a dict without a type", [{"image_url": DATA}, {"data": DATA}, {"file_data": DATA}, {"source": pic["source"]}]))
    for style, field, result in (("messages", "messages", lambda c: {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": c}]}),
                                 ("responses", "input", lambda c: {"type": "function_call_output", "call_id": "t", "output": c})):
        def mapped(item, path="/v1/" + style, field=field):
            return prompttap.Calls("tap", "", 0).begin(0, "POST", path, 1, {field: [item]}, prompttap.Scrub())[0]
        for name, shapes in rules:
            texts = [json.dumps(mapped(item)) for c in shapes for item in ({"role": "user", "content": c}, result(c))]
            check(f"{style}: {name} leaves no data in the log", not [t for t in texts if DATA in t], next((t for t in texts if DATA in t), ""))
        got = mapped({"role": "user", "content": [{"type": "text" if style == "messages" else "input_text", "text": "hi"}, pic if style == "messages" else {"type": "input_image", "image_url": "data:image/png;base64," + DATA},
                                                  {"type": "image", "source": {"type": "url", "url": "http://pic.example/a.png"}} if style == "messages" else {"type": "input_image", "image_url": "http://pic.example/a.png"}]})
        parts = got["attributes"]["gen_ai.input.messages"][0]["parts"]
        size = len(DATA) if style == "messages" else len("data:image/png;base64," + DATA)
        check(f"{style}: well-formed text, image and URL image keep their parts", parts == [{"type": "text", "content": "hi"}, {"type": "blob", "modality": "image", "mime_type": "image/png", "lab.omitted_chars": size},
                                                                                           {"type": "uri", "modality": "image", "uri": "http://pic.example/a.png"}], parts)

    def chat(content):
        return prompttap.Calls("tap", "", 0).begin(0, "POST", "/v1/chat/completions", 1, {"messages": [{"role": "user", "content": content}]}, prompttap.Scrub())[0]

    def image(url):
        return {"type": "image_url", "image_url": url}
    note = {"type": "blob", "modality": "image", "mime_type": "", "lab.omitted_chars": len(DATA)}
    for name, url in (("text", DATA), ("an object", {"url": DATA})):
        rec = chat([image(url)])
        parts = rec["attributes"]["gen_ai.input.messages"][0]["parts"]
        check(f"chat: bare base64 as {name} is noted by its length", DATA not in json.dumps(rec) and parts == [note], rec)
    for name, content in (("a list in a content list", [[image(DATA)]]), ("one part without its list", image(DATA)),
                          ("a list as a part's text", [{"type": "text", "text": [image(DATA)]}]), ("an object as a part's text", [{"type": "text", "text": {"data": DATA}}])):
        text = json.dumps(chat(content))
        check(f"chat: {name} leaves no data in the log", DATA not in text, text)
    tool = prompttap.Calls("tap", "", 0).begin(0, "POST", "/v1/chat/completions", 1, {"messages": [{"role": "tool", "tool_call_id": "t", "content": image(DATA)}]}, prompttap.Scrub())[0]
    check("chat: a lone-object tool reply leaves no data in the log", DATA not in json.dumps(tool), tool)
    parts = chat([image({"url": "https://img.invalid/a.png"}), image("data:image/png;base64," + DATA)])["attributes"]["gen_ai.input.messages"][0]["parts"]
    check("chat: an address and a data: image are recorded as before", parts == [{"type": "uri", "modality": "image", "uri": "https://img.invalid/a.png"},
          {"type": "blob", "modality": "image", "mime_type": "image/png", "lab.omitted_chars": len("data:image/png;base64," + DATA)}], parts)

    calls, got = prompttap.Calls("tap", "", 0), []
    for n in (1, 3):            # a developer item in the middle, as Codex sends them
        items = [{"role": "user", "content": "go"}, {"role": "developer", "content": "new rule"}, {"role": "user", "content": "more"}][:n]
        rec, commit = calls.begin(0, "POST", "/v1/responses", 1, {"input": items}, prompttap.Scrub())
        commit()
        got.append(rec["attributes"])
    check("responses: a later developer item does not start a new conversation", got[0]["gen_ai.conversation.id"] == got[1]["gen_ai.conversation.id"] and got[1]["lab.messages.base"] == 1, got)

    for style in ("messages", "responses"):
        for d in ({"error": {"code": 500, "message": "out of memory"}}, {"code": 500, "message": "out of memory", "type": "server_error"}):
            r = prompttap.Reply("text/event-stream", False, style)
            r.feed(b"event: error\ndata: " + json.dumps(d).encode() + b"\n\n")
            check(f"{style}: an error event without the type `error` is an error", r.done and r.result().get("error") == "out of memory", r.result())

    for style, reply in (("messages", M_STREAM), ("responses", R_STREAM)):
        for name, data, want in (("cut", reply[1][:reply[1].rindex(b"event: ")], ("error", True, "IncompleteRead")), ("without its last blank line", reply[1].rstrip(), ("ok", None, None))):
            with Lab() as lab:
                lab.up.canned = (reply[0], data)
                lab.ask("/v1/" + style, turns(style, 1))
                r = lab.calls(1)[-1]
                check(f"{style}: a stream {name}", (r["status"], r["attributes"].get("lab.partial"), r["attributes"].get("error.type")) == want, r)


def t_convert_messages():
    body = {"params": {}, "model": "invented", "messages": [{"role": "user", "content": "go"}], "system": None}
    rec, _ = prompttap.Calls("tap", "", 0).begin(0, "POST", "/v1/messages", 1, tapconvert.body_of(body, {}), prompttap.Scrub(), "s1")
    a = rec["attributes"]
    check("convert: an old /v1/messages call becomes a chat", (a["gen_ai.operation.name"], a.get("lab.api.style"), a["gen_ai.input.messages"]) == ("chat", "messages", [{"role": "user", "parts": [{"type": "text", "content": "go"}]}]), a)


def t_convert():
    tmp = tempfile.mkdtemp(prefix="prompttap-")
    try:
        old, new = os.path.join(tmp, "old.jsonl"), os.path.join(tmp, "old.v1.jsonl")
        shutil.copy(os.path.join(HERE, "tests", "data", "prompttap_v0_sample.jsonl"), old)
        with open(old, "ab") as f:
            f.write(b'{"ev": "request", "t": 17')     # the tap was killed here
        with open(old, "rb") as f:
            before = f.read()

        def run(*argv):
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                return tapconvert.main(list(argv)), out.getvalue() + err.getvalue()

        def read(path):
            with open(path, "rb") as f:
                return f.read()
        code, text = run(old)
        lines = [json.loads(x) for x in read(new).splitlines()]
        rs, call = last_lines(lines), {"role": "assistant", "content": None, "reasoning_content": "look first", "tool_calls": [{"id": "c1", "function": {"name": "scan", "arguments": '{"host": "a"}'}}, {"id": "c2", "function": {"name": "stop", "arguments": "not json"}}]}
        m, user = CHAT["messages"], lambda text: {"role": "user", "content": text}
        want = [m, m + [call, {"role": "tool", "tool_call_id": "c1", "content": "port 80"}, {"role": "tool", "tool_call_id": "c2", "content": "no"}], m + [user("summary of the above")],
                [{"role": "system", "content": [{"type": "text", "text": "PART PROMPT"}]}, {"role": "user", "content": [{"type": "text", "text": "see"}, {"type": "image_url", "image_url": {"url": "https://img.invalid/a.png"}}]}],
                m, m + [user("again")], m, m + [user("still running")]]
        check("convert: the records rebuild to the same conversations", code == 0 and rebuild(lines) == [shape(x) for x in want], (text, rebuild(lines)))
        check("convert: the delta rule is applied", [r["attributes"].get("lab.messages.base") for r in rs] == [0, 2, 0, 0, 0, None, 2, 0, 2], [r["attributes"].get("lab.messages.base") for r in rs])
        check("convert: a start and an end line per call, a running one starts only", [r["status"] for r in rs] == ["ok"] * 4 + ["error", "ok", "error", "error", "started"] and len(lines) == 17 and [r["attributes"].get("error.type") for r in rs if r["status"] == "error"] == ["429", "RemoteDisconnected", "IncompleteRead"], [r["status"] for r in rs])
        a = rs[0]["attributes"]
        check("convert: reply, times, tap and tools", said(rs[0])[:2] == ("Hello \u00e9", "hm ok") and (a["lab.ttft_ms"], a["lab.duration_ms"], a["lab.tap.name"], a["server.address"], a["gen_ai.usage.input_tokens"], a["gen_ai.tool.definitions"]) == (2, 3, "lab", "127.0.0.1", 11, [{"type": "function", "name": "scan", "parameters": {}}]) and rs[7]["attributes"]["lab.partial"] is True, a)
        check("convert: the old log is untouched", read(old) == before)
        made = read(new)
        check("convert: a new-format file is refused and untouched", run(new)[0] == 2 and "already in the new format" in run(new)[1] and read(new) == made and sorted(os.listdir(tmp)) == ["old.jsonl", "old.v1.jsonl"], (run(new), os.listdir(tmp)))
        check("convert: no file is overwritten, the old log neither", run(old)[0] == 2 and run(old, "-o", old)[0] == 2 and read(old) == before and read(new) == made)
        with open(os.path.join(tmp, "e.jsonl"), "w") as f:
            f.write('{"a": 1}\n')
        check("convert: a file that is no tap log is refused", run(os.path.join(tmp, "e.jsonl"))[0] == 2 and not os.path.exists(os.path.join(tmp, "e.v1.jsonl")))
        odd = os.path.join(tmp, "odd.jsonl")
        with open(odd, "w") as f:
            f.write('{"ev": "error", "t": 1, "id": 1, "kind": "client_gone", "message": "gone"}\n')
        code, made = run(odd)[0], json.loads(read(os.path.join(tmp, "odd.v1.jsonl")))
        check("convert: what the old log does not say is left out", code == 0 and not {"http.request.method", "url.path", "lab.request.bytes"} & set(made["attributes"]), made)
        os.remove(os.path.join(tmp, "odd.v1.jsonl"))
        with open(odd, "a") as f:
            f.write('{"ev": "request", "t": 1e300, "id": 2}\n')
        check("convert: a damaged log is one line of error and leaves no file", run(odd)[0] == 2 and not os.path.exists(os.path.join(tmp, "odd.v1.jsonl")))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = prompttap.main(["--render", old])
        check("convert: --render refuses an old log in one line that names the converter", code == 2 and "devtools/tapconvert.py" in err.getvalue() and err.getvalue().count("\n") == 1, (code, err.getvalue()))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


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
            e = lab.calls(i)
            check(f"gone: {path} leaves a client_gone record", len(e) == i and e[-1]["status"] == "error" and e[-1]["attributes"]["error.type"] == "client_gone", e)
            t0 = time.time()
            while (busy() or len(lab.up.hung_up) < i) and time.time() - t0 < 10:
                time.sleep(0.05)
            check(f"gone: {path} closes the upstream connection and leaves no thread", lab.up.hung_up == [True] * i and not busy(), (lab.up.hung_up, busy()))
        check("gone: what had arrived is logged as partial", e[0]["attributes"].get("lab.partial") is True and said(e[0])[0] == "Hel" and "gen_ai.output.messages" not in e[1]["attributes"], e)
        with socket.create_connection(("127.0.0.1", lab.tap.server_address[1]), 20) as s:
            s.sendall(b"POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 50\r\n\r\n{")
        e = lab.calls(3)
        check("gone: a client that leaves inside its request has one line", len(e) == 3 and e[-1]["attributes"].get("error.type") == "client_gone" and sum(r["span_id"] == e[-1]["span_id"] for r in lab.lines()) == 1, e[-1])


def t_reasoning():
    usage = {"prompt_tokens": 3, "completion_tokens": 9}
    chat = {"choices": [{"message": {"role": "assistant", "content": "x"}, "finish_reason": "stop"}]}
    for name, path, body, reply, want in (
            ("chat", "/v1/chat/completions", CHAT, whole(dict(chat, usage=dict(usage, completion_tokens_details={"reasoning_tokens": 4}))), 4),
            ("responses", "/v1/responses", turns("responses", 1), whole(dict(R_DONE, usage=dict(R_DONE["usage"], output_tokens_details={"reasoning_tokens": 4}))), 4),
            ("chat without", "/v1/chat/completions", CHAT, whole(dict(chat, usage=usage)), None),
            ("responses without", "/v1/responses", turns("responses", 1), R_WHOLE, None)):
        with Lab() as lab:
            lab.up.canned = reply
            lab.ask(path, body)
            a = lab.calls(1)[-1]["attributes"]
            check(f"reasoning tokens: {name}", a.get("gen_ai.usage.reasoning.output_tokens") == want and ("gen_ai.usage.reasoning.output_tokens" in a) == (want is not None), a)


def t_render():
    with Lab() as lab:
        two = CHAT["messages"] + [{"role": "assistant", "content": "Hello \u00e9", "tool_calls": [{"id": "c1", "function": {"name": "scan", "arguments": '{"host": "a"}'}}, {"id": "c2", "function": {"name": "stop", "arguments": "{}"}}]},
                                  {"role": "tool", "tool_call_id": "c1", "content": "port 80 \x1b[2J open"}, {"role": "user", "content": "Note.\nYou have 5 turns left."}]
        lab.ask("/v1/stream", CHAT)
        lab.calls(1)
        lab.ask("/v1/stream", dict(CHAT, messages=two))
        lab.calls(2)
        lines = list(prompttap.render_events(prompttap.read_log(lab.tap.log.path)))
        text = "\n".join(lines)
        h = lab.lines()[0]["attributes"]["lab.system.hash"]
        check("render: the system prompt is folded, once", text.count(f"system {h[:8]} 13 chars") == 1 and "SYSTEM PROMPT" not in text, text)
        check("render: a tool call with its arguments", '#1 calls scan {"host": "a"}' in text, text)
        check("render: only new messages, and not the reply again", text.count("user: go") == 1 and "assistant" not in text and "tool: port 80" in text, text)
        check("render: a budget notice is marked, nothing else is", [s.strip() for s in lines if "[BUDGET]" in s] == ["[BUDGET] You have 5 turns left."], text)
        check("render: finish reason, tokens and time", "finish tool_calls, tokens 11 in 7 out, 0." in text, text)
        check("render: no control character unless --color", "\x1b" not in text and "\x1b[" in "\n".join(prompttap.render_events(lab.lines(), color=True)))
        end = lab.lines()[1]
        start = dict(end, status="started", attributes={k: v for k, v in end["attributes"].items() if k not in ("gen_ai.input.messages", "gen_ai.system_instructions", "gen_ai.tool.definitions")})
        bare = "\n".join(prompttap.render_events([start, end]))
        check("render: a bare start line and its end line print the request", bare.count("user: go") == 1 and bare.count("#1 POST") == 1 and "#1 POST" in "\n".join(prompttap.render_events([start])), bare)
        with open(lab.tap.log.path, "ab") as f:
            f.write(b'{"v": 1, "span_id": "9"')
        it, out = prompttap.read_log(lab.tap.log.path, follow=True, wait=0.02), []
        t = threading.Thread(target=lambda: out.extend(next(it) for _ in range(len(lab_events) + 1)), daemon=True)
        lab_events = lab.raw().splitlines()[:-1]
        t.start()
        time.sleep(0.2)
        with open(lab.tap.log.path, "ab") as f:
            f.write(b', "status": "ok"}\n')
        t.join(10)
        check("render: follow waits for the end of a half-written line", not t.is_alive() and out[-1].get("status") == "ok", out[-1:])


HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":
    for fn in (t_stream, t_pass, t_dead, t_secret, t_log, t_delta, t_end, t_styles, t_convert, t_convert_messages, t_refuse, t_gone, t_reasoning, t_render):
        try:
            fn()
        except Exception as e:
            check(f"{fn.__name__} ran to its end", False, f"{type(e).__name__}: {e}")
    print(f"prompttap self-test: {len(PASS)} passed, {len(FAIL)} failed")
    sys.exit(1 if FAIL else 0)
