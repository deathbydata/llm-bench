"""prompttap: a logging proxy between a harness and a model endpoint, observe only (docs/prompttap.md, docs/contracts/prompttap-log.md).

  uv run --no-project python prompttap.py --upstream http://127.0.0.1:8080/v1 [--port 18200] [--bind ADDR] [--name LABEL] [--dir FOLDER]
  uv run --no-project python prompttap.py --render taps/<log>.jsonl [--follow] [--color]

Every request goes to the upstream and every reply comes back unchanged, piece by piece as it arrives.  Prompts and replies are
written to one .jsonl file per session; keys, cookies and query strings never are.  Standard library only."""
import argparse, hashlib, http.client, http.server, ipaddress, json, math, os, re, select, socket, socketserver, sys, threading, time
import urllib.parse

VERSION = "1"
HERE = os.path.dirname(os.path.abspath(__file__))
TAPS_DIR = os.path.join(HERE, "taps")
DEFAULT_PORT = 18200
RESERVED_PORTS = {8080, 8090, 8765, 18080, 18181, 18182, 18183}
PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]
LABEL_RE = re.compile(r"[A-Za-z0-9._-]{1,60}")
HOP = {"connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"}
SECRET_HEADERS = ("authorization", "proxy-authorization", "api-key", "x-api-key", "cookie")
SECRET_FIELD_RE = re.compile(rb'"(?:api[_-]?key|access_token|auth_token|password|client_secret)"\s*:\s*"([^"\\]{8,})"', re.I)      # in a JSON body
FIELDS = ("temperature", "top_p", "top_k", "min_p", "max_tokens", "max_completion_tokens", "stream", "seed", "stop", "tool_choice",
          "presence_penalty", "frequency_penalty", "repeat_penalty", "reasoning", "reasoning_effort", "reasoning_format",
          "reasoning_budget_tokens", "thinking", "thinking_budget_tokens", "chat_template_kwargs")
MESSAGE_FIELDS = ("name", "tool_call_id", "tool_calls", "reasoning_content", "reasoning")
MAX_STR = 2_000_000             # bytes of UTF-8 kept of one logged string
MAX_REPLY = 32_000_000          # bytes of one reply held for the log; the reply itself is always forwarded whole
CONNECT_S, READ_S = 15, 3600    # a long prompt can take many minutes before the first byte
WATCH_S = 0.25                  # how often a waiting request looks whether its client is still there


class Refused(ValueError):
    """A setting the tap does not start with; the text is for the user."""


# ---- the log

def _hash(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def _text(v):
    return v if isinstance(v, str) else "" if v is None else json.dumps(v, ensure_ascii=False, sort_keys=True)


def _loads(raw):
    """The JSON value of `raw` bytes, or None when it is not JSON."""
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


class Log:
    """One .jsonl file; a line is one event, written whole under a lock.  A failing disk never stops the forwarding."""

    def __init__(self, folder, label):
        os.makedirs(folder, exist_ok=True)
        stamp, n = time.strftime("%Y%m%d-%H%M%S"), 1
        while True:             # two taps started in one second get two files
            self.path = os.path.join(folder, f"{stamp}_{label}{'' if n == 1 else f'-{n}'}.jsonl")
            try:
                open(self.path, "x").close()
                break
            except FileExistsError:
                n += 1
        self._lock, self._blobs, self._warned = threading.RLock(), set(), False

    def write(self, ev, secrets=(), **fields):
        cut = []

        def clean(v):
            if isinstance(v, str):
                for s in secrets:
                    v = v.replace(s, "[redacted]")
                if len(v) * 4 > MAX_STR:
                    b = v.encode("utf-8", "replace")
                    if len(b) > MAX_STR:
                        cut.append(1)
                        return b[:MAX_STR].decode("utf-8", "ignore") + " [truncated]"
                return v
            if isinstance(v, dict):
                return {str(k): clean(x) for k, x in v.items()}
            if isinstance(v, (list, tuple)):
                return [clean(x) for x in v]
            return str(v) if isinstance(v, float) and not math.isfinite(v) else v
        try:
            e = {"ev": ev, "t": round(time.time(), 3), **clean(fields)}
            if cut:
                e["truncated"] = True
            line = json.dumps(e, ensure_ascii=False).encode("utf-8", "replace") + b"\n"
            with self._lock, open(self.path, "ab") as f:    # opened per line: readers see the size and time at once
                f.write(line)
        except (OSError, ValueError, RecursionError) as e:
            if not self._warned:
                self._warned = True
                print(f"prompttap: could not write the log ({type(e).__name__}); requests are still forwarded", file=sys.stderr, flush=True)

    def blob(self, kind, text, secrets=()):
        """The hash of `text`; the text itself is written the first time it is seen."""
        h = _hash(text)
        with self._lock:
            new = (kind, h) not in self._blobs
            self._blobs.add((kind, h))
            if new:             # still under the lock: an overlapping request must not name it before it is written
                self.write("blob", secrets, hash=h, kind=kind, text=text)
        return h

    def request(self, rid, method, path, raw, secrets):
        body = _loads(raw) if raw else None
        out = {"id": rid, "method": method, "path": path, "bytes": len(raw)}
        if isinstance(body, dict):
            out["model"] = body.get("model")
            msgs = [m for m in body["messages"] if isinstance(m, dict)] if isinstance(body.get("messages"), list) else []
            system, logged = body.get("system") or body.get("instructions"), []
            for i, m in enumerate(msgs):
                d = {"role": m.get("role")}
                if i == 0 and m.get("role") in ("system", "developer"):     # the system prompt: a reference, its text is a blob
                    system = m.get("content")
                    d.update(hash=_hash(_text(system)), chars=len(_text(system)))
                else:
                    d["content"] = m.get("content")
                d.update({k: m[k] for k in MESSAGE_FIELDS if m.get(k) is not None})
                logged.append(d)
            out["messages"] = logged
            if system:
                out["system"] = {"hash": self.blob("system", _text(system), secrets), "chars": len(_text(system))}
            if isinstance(body.get("tools"), list) and body["tools"]:
                names = [(t.get("function") if isinstance(t.get("function"), dict) else t).get("name") for t in body["tools"] if isinstance(t, dict)]
                out["tools"] = {"hash": self.blob("tools", _text(body["tools"]), secrets), "names": names}
            out["params"] = {k: body[k] for k in FIELDS if k in body}
            first = next((m.get("content") for m in msgs if m.get("role") == "user"), None)
            out["session"] = _hash(_text(system) + "\0" + _text(first))[:8] if msgs else None
        self.write("request", secrets, **out)


class Reply:
    """Reads a copy of the reply for the log: a JSON body, or a chat completion put together again from its SSE chunks."""

    def __init__(self, ctype, encoded):
        self.sse, self.keep = ctype.startswith("text/event-stream"), not encoded
        self.size, self.done, self.bad, self.buf, self.data = 0, False, False, bytearray(), []
        self.content, self.reasoning, self.calls, self.other = [], [], [], {}

    def feed(self, piece):
        self.size += len(piece)
        if not self.keep:
            return
        if len(self.buf) + len(piece) > MAX_REPLY or (self.sse and self.size > MAX_REPLY):
            self.keep, self.bad = False, True
            self.buf.clear()
            return
        self.buf += piece
        if self.sse and b"\n" in piece:
            *lines, rest = bytes(self.buf).split(b"\n")
            self.buf = bytearray(rest)
            for line in lines:
                self._line(line.rstrip(b"\r"))

    def _line(self, line):
        if line.startswith(b"data:"):
            self.data.append(line[5:].strip())
        elif not line and self.data:
            raw, self.data = b"\n".join(self.data), []
            if raw == b"[DONE]":
                self.done = True
                return
            d = _loads(raw)
            if isinstance(d, dict):
                self._take(d, "delta")
            else:
                self.bad = True

    def _take(self, d, part):
        """One chunk (`delta`) or one whole reply (`message`)."""
        for k in ("usage", "timings"):
            if isinstance(d.get(k), dict):
                self.other[k] = d[k]
        if d.get("error"):
            e = d["error"]
            self.other["error"] = _text(e.get("message") or e) if isinstance(e, dict) else _text(e)
        for c in d["choices"] if isinstance(d.get("choices"), list) else []:
            if not isinstance(c, dict) or c.get("index", 0) not in (0, None):       # only the first choice is logged
                continue
            if c.get("finish_reason"):
                self.other["finish_reason"] = c["finish_reason"]
            m = c.get(part) if isinstance(c.get(part), dict) else {}
            for out, v in ((self.content, m.get("content") or c.get("text")), (self.reasoning, m.get("reasoning_content") or m.get("reasoning"))):
                if v:
                    out.append(_text(v))
            for t in m["tool_calls"] if isinstance(m.get("tool_calls"), list) else []:
                self._call(t if isinstance(t, dict) else {}, part == "message")

    def _call(self, t, whole):
        f = t.get("function") if isinstance(t.get("function"), dict) else {}
        key = t.get("index")
        if whole or (key is None and t.get("id")):
            key = object()      # a call of its own
        cur = next((c for c in self.calls if c["key"] == key), None) if key is not None else (self.calls[-1] if self.calls else None)
        if cur is None:
            cur = {"key": key, "id": None, "name": "", "arguments": []}
            self.calls.append(cur)
        cur["id"] = cur["id"] or t.get("id")
        cur["name"] = cur["name"] or _text(f.get("name"))
        cur["arguments"].append(_text(f.get("arguments")))

    def result(self):
        if self.keep and self.sse:
            for line in (bytes(self.buf), b""):         # a last chunk without its blank line
                self._line(line.rstrip(b"\r"))
        elif self.keep and self.buf:
            d = _loads(bytes(self.buf))
            if isinstance(d, dict):
                self._take(d, "message")
        return {"bytes": self.size, "content": "".join(self.content), "reasoning": "".join(self.reasoning),
                "tool_calls": [{"id": c["id"], "name": c["name"], "arguments": "".join(c["arguments"])} for c in self.calls],
                "finish_reason": None, "usage": None, **self.other}


# ---- the proxy

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    timeout = READ_S

    def __getattr__(self, name):        # any method; CONNECT would ask for a tunnel to somewhere else
        if name.startswith("do_") and name != "do_CONNECT":
            return self.relay
        raise AttributeError(name)

    def log_message(self, *a):
        pass

    def fail(self, code, text):
        body = json.dumps({"error": {"message": "prompttap: " + text, "type": "prompttap_error", "code": code}}).encode()
        self.close_connection = True
        try:
            self.send_response(code)
            for k, v in (("Content-Type", "application/json"), ("Content-Length", str(len(body))), ("Connection", "close")):
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except OSError:
            pass

    def body(self):
        """The request body.  ValueError: malformed.  OSError: the client went away."""
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            out = bytearray()
            while True:
                size = int(self.rfile.readline(1000).split(b";")[0].strip(), 16)
                if size < 0:
                    raise ValueError("size")
                if not size:
                    while self.rfile.readline(65536).strip():
                        pass
                    return bytes(out)
                out += self._exact(size)
                self.rfile.readline(10)
        n = self.headers.get("Content-Length") or "0"
        if not re.fullmatch(r"[0-9]{1,12}", n):
            raise ValueError("length")
        return self._exact(int(n))

    def _exact(self, n):
        b = self.rfile.read(n) if n else b""
        if len(b) < n:
            raise ConnectionError("short body")
        return b

    def target(self):
        """The path and query for the upstream.  A base path both sides name (/v1) is not doubled."""
        p = self.path
        if not p.startswith("/"):           # absolute form: only its path counts, the tap talks to one upstream
            u = urllib.parse.urlsplit(p)
            p = (u.path or "/") + ("?" + u.query if u.query else "")
        base = self.server.base
        bare = re.split(r"[?#]", p)[0]
        return p if not base or bare == base or bare.startswith(base + "/") else base + (p if p.startswith("/") else "/" + p)

    def secrets(self, raw=b""):
        """Values of the key and cookie headers, the query and key fields of the body: removed from every logged string, since an endpoint can repeat them in an error."""
        out = {m.decode("utf-8", "replace") for m in SECRET_FIELD_RE.findall(raw)}
        query = re.split(r"[?#]", self.path, maxsplit=1)[1:]
        for q in query:
            values = [x.partition("=")[2] for x in re.split(r"[&#]", q)]
            out.update([q, *values, *map(urllib.parse.unquote_plus, values)])
        for h in SECRET_HEADERS:
            for v in self.headers.get_all(h) or []:
                out.update([v] + ([c.partition("=")[2].strip() for c in v.split(";")] if h == "cookie" else v.split()))
        return sorted((s for s in out if len(s) >= 8), key=len, reverse=True)

    def watch(self, sock, state):
        """While the request runs: a client that hangs up closes the upstream connection, also before the first byte."""
        while not state["over"].wait(0):
            try:
                if not select.select([self.connection], [], [], WATCH_S)[0]:
                    continue
                gone = not self.connection.recv(1, socket.MSG_PEEK)
            except (OSError, ValueError):
                gone = True
            if not gone:                    # its next request is already waiting
                state["over"].wait(WATCH_S)
                continue
            if not state["over"].is_set():
                state["gone"] = True
                try:
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)      # the plain socket's: wakes the reader, also under TLS
                except OSError:
                    pass
            return

    def relay(self):
        srv = self.server
        rid, secrets = srv.next_id(), self.secrets()
        path = re.split(r"[?#]", self.path)[0]
        try:
            raw = self.body()
        except ValueError:
            return self.fail(400, "malformed request body")
        except OSError:
            self.close_connection = True
            return srv.log.write("error", secrets, id=rid, kind="client_gone", message="the client went away while sending its request")
        try:
            secrets = self.secrets(raw)
            srv.log.request(rid, self.command, urllib.parse.urlsplit(path).path, raw, secrets)
        except Exception as e:              # the log never decides whether a request is forwarded
            srv.log.write("error", secrets, id=rid, kind="parse", message=f"request not logged: {type(e).__name__}")
        t0 = time.monotonic()
        state = {"over": threading.Event(), "gone": False, "sent": False}
        conn = srv.connection()
        reply, status, first, problem = None, None, None, None
        try:
            conn.connect()
            conn.sock.settimeout(READ_S)
            threading.Thread(target=self.watch, args=(conn.sock, state), daemon=True, name="prompttap-watch").start()
            drop = HOP | {"host", "content-length", "accept-encoding"} | {x.strip().lower() for x in (self.headers.get("Connection") or "").split(",")}
            conn.putrequest(self.command, self.target(), skip_accept_encoding=True)
            for k, v in self.headers.items():
                if k.lower() not in drop:
                    conn.putheader(k, v.encode("latin-1", "replace"))
            conn.putheader("Accept-Encoding", "identity")       # a compressed reply could not be logged
            conn.putheader("Connection", "close")
            if raw or self.headers.get("Content-Length") or self.headers.get("Transfer-Encoding"):
                conn.putheader("Content-Length", str(len(raw)))
            conn.endheaders(raw or None)
            r = conn.getresponse()
            status = r.status
            reply = Reply((r.getheader("Content-Type") or "").lower(), (r.getheader("Content-Encoding") or "identity").lower() != "identity")
            first, problem = self.answer(r, reply, state, t0)
        except (OSError, http.client.HTTPException, ValueError) as e:
            # never str(e): it can hold the path with its query
            problem = ("upstream", f"{type(e).__name__}{': ' + e.strerror if isinstance(e, OSError) and e.strerror else ''}")
        finally:
            state["over"].set()
            conn.close()
        if state["gone"] and problem:
            problem = ("client_gone", "the client closed the connection")
        if problem:
            self.close_connection = True
            if not state["sent"] and problem[0] == "upstream":
                self.fail(502, "the upstream did not answer")
        if problem and reply is not None and reply.done:        # it stopped reading after [DONE]: nothing was lost
            problem = None
        if reply is not None:
            ms = round((time.monotonic() - t0) * 1000)
            try:
                srv.log.write("response", secrets, id=rid, status=status, **reply.result(), ttfb_ms=first, ms=ms, **({"partial": True} if problem else {}))
            except Exception:
                reply.bad = True
            if reply.bad:
                srv.log.write("error", secrets, id=rid, kind="parse", message="part of the reply could not be read for the log")
        if problem:
            srv.log.write("error", secrets, id=rid, kind=problem[0], message=problem[1])

    def answer(self, r, reply, state, t0):
        """Forward the reply.  -> (ms to the first byte, None or the (kind, message) of what broke it off)"""
        has_body = self.command != "HEAD" and r.status >= 200 and r.status not in (204, 304)
        length = r.length if has_body else None
        chunked = has_body and length is None and self.request_version != "HTTP/1.0"
        drop = HOP | {x.strip().lower() for x in (r.getheader("Connection") or "").split(",")} | ({"content-length"} if chunked else set())
        self.send_response_only(r.status, r.reason)
        for k, v in r.getheaders():
            if k.lower() not in drop:
                self.send_header(k, re.sub(r"[\r\n]+\s*", " ", v))
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        elif has_body and length is None:
            self.close_connection = True
        if self.close_connection:
            self.send_header("Connection", "close")
        first, got = None, 0
        try:
            state["sent"] = True
            self.end_headers()
        except OSError:
            return first, ("client_gone", "the client closed the connection")
        while has_body and (length is None or got < length):
            try:
                piece = r.read1(65536)
            except (OSError, http.client.HTTPException, ValueError) as e:
                return first, ("upstream", f"the reply broke off: {type(e).__name__}")
            if first is None:
                first = round((time.monotonic() - t0) * 1000)
            if not piece:
                if length is not None or state["gone"]:
                    return first, ("upstream", "the reply broke off before its end")
                break
            got += len(piece)
            try:
                self.wfile.write(b"%X\r\n%s\r\n" % (len(piece), piece) if chunked else piece)
            except OSError:
                return first, ("client_gone", "the client closed the connection")
            finally:
                try:
                    reply.feed(piece)
                except Exception:       # a strange reply must not stop the forwarding
                    reply.keep, reply.bad = False, True
        if chunked:
            try:
                self.wfile.write(b"0\r\n\r\n")
            except OSError:
                return first, ("client_gone", "the client closed the connection")
        return (first if first is not None else round((time.monotonic() - t0) * 1000)), None


class Tap(http.server.ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"       # on Windows it would let two programs share one port
    request_queue_size = 64

    def __init__(self, upstream, port=DEFAULT_PORT, bind="127.0.0.1", name="tap", folder=TAPS_DIR, allow_public=False):
        self.scheme, self.up_host, self.up_port, self.base = check_upstream(upstream)
        ip = check_bind(bind, allow_public)
        if port in RESERVED_PORTS or not 0 <= port <= 65535:
            raise Refused(f"port {port} is reserved on this machine or not a port; the default is {DEFAULT_PORT}")
        if not LABEL_RE.fullmatch(name):
            raise Refused("--name takes 1 to 60 letters, digits, dots, dashes and underscores")
        if port and port == self.up_port and self.up_host in (str(ip), "localhost", "127.0.0.1", "::1"):
            raise Refused("the upstream is the tap itself")
        self.address_family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        self._id, self._id_lock = 0, threading.Lock()
        super().__init__((str(ip), port), Handler)
        try:
            self.log = Log(folder, name)
        except OSError:
            self.server_close()
            raise
        up = f"{'[' + self.up_host + ']' if ':' in self.up_host else self.up_host}:{self.up_port}{self.base}"
        self.log.write("tap_start", upstream=up, bind=str(ip), port=self.server_address[1], name=name, version=VERSION)

    def server_bind(self):          # HTTPServer's own looks the host name up, which can take seconds
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client_address):
        print(f"prompttap: a connection ended with {type(sys.exc_info()[1]).__name__}", file=sys.stderr, flush=True)

    def next_id(self):
        with self._id_lock:
            self._id += 1
            return self._id

    def connection(self):
        return (http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection)(self.up_host, self.up_port, timeout=CONNECT_S)


def check_upstream(url):
    try:
        u = urllib.parse.urlsplit(url)
        port = u.port
    except ValueError:
        raise Refused("--upstream is not a valid URL") from None
    if u.scheme not in ("http", "https") or not u.hostname:
        raise Refused("--upstream must be an http:// or https:// URL")
    if u.username is not None or u.password is not None or u.query or u.fragment:
        raise Refused("--upstream takes no user, password or query: the harness sends its own key")
    return u.scheme, u.hostname, port or (443 if u.scheme == "https" else 80), u.path.rstrip("/")


def check_bind(bind, allow_public):
    try:
        ip = ipaddress.ip_address("127.0.0.1" if bind == "localhost" else bind)
    except ValueError:
        raise Refused("--bind takes an IP address of this machine") from None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if not allow_public and not any(ip.version == n.version and ip in n for n in PRIVATE_NETS):
        raise Refused(f"--bind {ip} can be reached from outside a private network; add --allow-public-bind if that is meant")
    return ip


def bound_to(ip):
    return ("this machine only" if ip.is_loopback else "EVERY network this machine is on" if ip.is_unspecified
            else "other machines on that private network can reach it" if any(ip.version == n.version and ip in n for n in PRIVATE_NETS)
            else "a PUBLIC address: anyone who can reach it can use the upstream")


# ---- the renderer

BUDGET_RE = re.compile(r"\b(turns?|steps?|iterations?|tokens?|budget)\b.*\b(left|remaining|remain|used|limit|budget|of)\b"
                       r"|\b(left|remaining|remain|used|limit|budget)\b.*\b(turns?|steps?|iterations?|tokens?)\b", re.I)
COLORS = {"head": "1", "system": "90", "user": "36", "assistant": "32", "tool": "33", "call": "35", "budget": "1;31", "error": "31"}


def is_budget(line):
    return len(line) < 400 and bool(re.search(r"\d", line)) and bool(BUDGET_RE.search(line))


def _plain(v, limit=None):
    """Text that is safe on a terminal: control characters from a model could move the cursor or worse."""
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "?", _text(v).replace("\r\n", "\n"))
    return s if limit is None or len(s) <= limit else s[:limit] + f"... (+{len(s) - limit} chars)"


def _content(v):
    """The text of a message's content; an image or file part is only named."""
    if not isinstance(v, list):
        return _text(v)
    return "\n".join(_text(p.get("text")) if isinstance(p, dict) and "text" in p else f"[{_text(p.get('type')) if isinstance(p, dict) else 'part'}]" for p in v)


def _calls(v):
    """(name, arguments) of tool calls, in the shape of a message or of a `response` event."""
    out = []
    for c in v if isinstance(v, list) else []:
        f = c.get("function") if isinstance(c, dict) and isinstance(c.get("function"), dict) else c if isinstance(c, dict) else {}
        out.append((_text(f.get("name")), _text(f.get("arguments"))))
    return out


def render_events(events, color=False, limit=2000):
    """Lines of plain text for the events of one log (dicts, in file order)."""
    paint = (lambda kind, s: f"\x1b[{COLORS[kind]}m{s}\x1b[0m") if color else (lambda kind, s: s)
    seen, blobs, last, replies, session_of = set(), {}, {}, {}, {}

    def block(kind, head, text, cut=limit, budget=False):
        lines = _plain(text, cut).split("\n")
        for i, s in enumerate(lines):
            mark = budget and is_budget(s)
            yield paint("budget" if mark else kind, f"  {head + ' ' if i == 0 else '    '}{'[BUDGET] ' if mark else ''}{s}")

    for e in events:
        if not isinstance(e, dict):
            continue
        ev, rid = e.get("ev"), _plain(e.get("id"))
        if ev == "tap_start":
            yield paint("head", f"tap {_plain(e.get('name'))} -> {_plain(e.get('upstream'))} (bound to {_plain(e.get('bind'))}:{_plain(e.get('port'))})")
        elif ev == "blob":
            blobs[_text(e.get("hash"))] = _text(e.get("text"))
        elif ev == "request":
            ses, msgs = _text(e.get("session")), [m for m in e.get("messages") or [] if isinstance(m, dict)]
            session_of[rid] = ses
            yield ""
            yield paint("head", f"#{rid} {_plain(e.get('method'))} {_plain(e.get('path'))} {_plain(e.get('model') or '')}" + (f" session {_plain(ses)}, {len(msgs)} messages" if msgs else ""))
            for kind in ("system", "tools"):
                d = e.get(kind)
                h = _text(d.get("hash")) if isinstance(d, dict) else ""
                if not h or (kind, h) in seen:
                    continue
                seen.add((kind, h))
                if kind == "tools":
                    yield paint("system", f"  tools {_plain(h[:8])} {_plain(', '.join(_text(n) for n in d.get('names') or []), 600)}")
                    continue
                yield paint("system", f"  system {_plain(h[:8])} {_plain(d.get('chars'))} chars")
                for s in _plain(blobs.get(h, "")).split("\n"):
                    if is_budget(s):
                        yield paint("budget", f"    [BUDGET] {s.strip()}")
            keys, old = [_hash(_text(m)) for m in msgs], last.get(ses, [])
            same = next((i for i, (a, b) in enumerate(zip(old, keys)) if a != b), min(len(old), len(keys)))
            if same < len(old):
                yield paint("system", f"  (the harness changed the history from message {same + 1})")
            last[ses] = keys
            for i, m in enumerate(msgs[same:], same):
                role, calls = _text(m.get("role")), _calls(m.get("tool_calls"))
                if "hash" in m and "content" not in m:
                    continue
                text = _content(m.get("content"))
                if role == "assistant" and i == same and replies.pop(ses, None) == (text.strip(), calls):
                    continue            # the reply shown a moment ago, sent back
                kind = role if role in COLORS else "user"
                if text or not calls:
                    yield from block(kind, _plain(role) + ":", text, budget=role in ("user", "system", "developer"))
                for name, args in calls:
                    yield from block("call", f"{_plain(role)} calls {_plain(name)}", args, 300)
        elif ev == "response":
            calls, text = _calls(e.get("tool_calls")), _text(e.get("content"))
            if rid in session_of:
                replies[session_of.pop(rid)] = (text.strip(), calls)
            u = e.get("usage") if isinstance(e.get("usage"), dict) else {}
            if e.get("reasoning"):
                yield from block("system", f"#{rid} reasoning:", e["reasoning"], 600)
            if text:
                yield from block("assistant", f"#{rid} reply:", text)
            for name, args in calls:
                yield from block("call", f"#{rid} calls {_plain(name)}", args, 300)
            if e.get("error"):
                yield from block("error", f"#{rid} error:", e["error"], 600)
            ms = e.get("ms") if isinstance(e.get("ms"), (int, float)) else 0
            yield paint("head", f"  #{rid} status {_plain(e.get('status'))}, finish {_plain(e.get('finish_reason') or '-')}, "
                                f"tokens {_plain(u.get('prompt_tokens', '?'))} in {_plain(u.get('completion_tokens', '?'))} out, {ms / 1000:.1f} s" + (", cut off" if e.get("partial") else ""))
        elif ev == "error":
            yield paint("error", f"  #{rid} {_plain(e.get('kind'))}: {_plain(e.get('message'), 300)}")


def read_log(path, follow=False, wait=0.5):
    """The events of a log; a half-written last line waits for its end.  With follow it never ends."""
    with open(path, "rb") as f:
        part = b""
        while True:
            line = f.readline()
            if not line:
                if not follow:
                    return
                time.sleep(wait)
                continue
            part += line
            if part.endswith(b"\n"):
                e, part = _loads(part), b""
                if isinstance(e, dict):
                    yield e


def main(argv=None):
    ap = argparse.ArgumentParser(prog="prompttap.py", description="Logging proxy between a harness and a model endpoint (docs/prompttap.md).")
    ap.add_argument("--upstream", help="the model endpoint's base URL, as the harness would use it")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--bind", default="127.0.0.1", help="address to listen on; default this machine only")
    ap.add_argument("--allow-public-bind", action="store_true", help="allow --bind 0.0.0.0, :: or a public address")
    ap.add_argument("--name", default="tap", help="label in the log's file name")
    ap.add_argument("--dir", default=TAPS_DIR, help="folder for the logs; the dashboard reads only the default one")
    ap.add_argument("--render", metavar="LOG", help="print a log as text instead of starting a tap")
    ap.add_argument("--follow", action="store_true", help="with --render: keep printing what is added")
    ap.add_argument("--color", action="store_true", help="with --render: colour codes")
    a = ap.parse_args(argv)
    if a.render:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        try:
            for line in render_events(read_log(a.render, a.follow), a.color):
                print(line, flush=a.follow)
        except KeyboardInterrupt:
            pass
        except OSError as e:
            print(f"prompttap: could not read the log: {e.strerror}", file=sys.stderr)
            return 2
        return 0
    if not a.upstream:
        ap.error("--upstream or --render is needed")
    try:
        tap = Tap(a.upstream, a.port, a.bind, a.name, a.dir, a.allow_public_bind)
    except Refused as e:
        print(f"prompttap: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"prompttap: could not start on {a.bind} port {a.port}: {e.strerror}", file=sys.stderr)
        return 2
    ip = ipaddress.ip_address(tap.server_address[0])
    print(f"prompttap: bound to {ip} port {tap.server_port} ({bound_to(ip)}), forwarding to {tap.scheme}://{tap.up_host}:{tap.up_port}{tap.base}\n"
          f"prompttap: log {tap.log.path}", flush=True)
    try:
        tap.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        tap.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
