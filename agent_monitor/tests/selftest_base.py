"""Offline self-test: python -m agent_monitor --selftest.  Invented lines in temp folders, a free port, no fixed one."""
import contextlib
import http.client
import io
import itertools
import json
import os
import random
import shutil
import socket
import tempfile
import threading
import time
import traceback
from unittest import mock

from .. import plugins
from ..core import stream
from ..server import app as server
from .selftest_plugins import B, make_run, write

T0 = 1767323045.0       # 2026-01-02T03:04:05Z


class Clock:
    def __init__(self):
        self.now = T0

    def __call__(self):
        return self.now


def rec(span, conv="c1", status="ok", base=0, new=(), reply=None, start="2026-01-02T03:04:05.000Z", **attrs):
    a = {"gen_ai.operation.name": "chat", "gen_ai.request.model": "demo-model", "lab.lane": "demo-lane", "lab.route": "demo",
         "lab.caller": "tool-x", "lab.messages.base": base}
    if conv is not None:
        a["gen_ai.conversation.id"] = conv
    e = {"v": 1, "trace_id": "0" * 32, "span_id": span, "start_time": start, "status": status, "attributes": a}
    if status != "started":
        e["end_time"] = "2026-01-02T03:04:07.000Z"
        a["gen_ai.input.messages"] = [msg(t) for t in new]
        a.update({"gen_ai.usage.input_tokens": 10, "gen_ai.usage.output_tokens": 2, "lab.duration_ms": 1500, "lab.ttft_ms": 400})
        if reply:
            a["gen_ai.output.messages"] = [msg(reply, "assistant")]
    a.update({k.replace("__", "."): v for k, v in attrs.items()})
    return e


def msg(text, role="user"):
    return {"role": role, "parts": [{"type": "text", "content": text}]}


def line(e):
    return json.dumps(e).encode() + b"\n"


def texts(messages):
    return [m["parts"][0]["content"] for m in messages]


def spans(lines):
    return [json.loads(x)["span_id"] for x in lines]


def append(path, *chunks):
    with open(path, "ab") as f:
        for c in chunks:
            f.write(c if isinstance(c, bytes) else line(c))


def free_port():
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            if s.getsockname()[1] not in server.FORBIDDEN_PORTS:
                return s.getsockname()[1]


def refused(f, *a):
    try:
        f(*a)
    except ValueError as e:
        return str(e)
    return ""


def until(f, seconds=5):
    end = time.monotonic() + seconds
    while not f():
        if time.monotonic() > end:
            return False
        time.sleep(0.02)
    return True


def held(s):
    """What s.bytes must be: the calls with their tool calls, the prefixes, the defs and the tool lines the store holds."""
    size = lambda c: 2048 + stream._weight(c.input) + stream._weight(c.output) + (0 if c.tail is None else stream._size(c.tail)) + sum(map(stream._made_size, c.made))
    return (sum(map(size, s.calls.values())) + sum(stream._weight(c.prefix[1]) for c in s.conversations.values())
            + sum(stream._size(v) for d in s.defs.values() for v in d.values()) + sum(map(stream._line_size, s.lines.values())))


def dial(port, rcvbuf=None):
    """A loopback connection, tried for up to 10 s: a busy machine can let one connect time out."""
    end = time.monotonic() + 10
    while True:
        s = socket.socket()
        try:
            if rcvbuf:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
            s.settimeout(2)
            s.connect(("127.0.0.1", port))
            s.settimeout(10)
            return s
        except OSError:
            s.close()
            if time.monotonic() > end:
                raise
            time.sleep(0.1)


def again(f):
    """f(), tried up to six times: Windows loopback at times loses a reply for over 10 s, also between plain sockets.
    A server that never answers still fails."""
    for n in range(6):
        try:
            return f()
        except (OSError, http.client.HTTPException):
            if n == 5:
                raise


def test_store(ok):
    clock = Clock()
    s = stream.Store(clock=clock)
    s.feed(line(rec("a1", status="started")))
    c = s.state()["calls"][0]
    ok(c["status"] == "started" and s.state()["conversations"][0]["running"] == 1, "a start line gives a running call")
    s.feed(line(rec("a1", new=["one"], reply="r1")))
    st = s.state()
    c = st["calls"][0]
    ok(len(st["calls"]) == 1 and c["status"] == "ok" and st["conversations"][0]["running"] == 0, "the end line is paired by span_id")
    ok((c["lane"], c["route"], c["caller"], c["model"], c["input_tokens"], c["output_tokens"], c["duration_ms"], c["ttft_ms"])
       == ("demo-lane", "demo", "tool-x", "demo-model", 10, 2, 1500, 400), "the call keeps lane, route, caller, model, tokens and times")
    s.feed(line(rec("b1", "c2", "error", new=["x"], error__type="429")))
    b = [x for x in s.state()["calls"] if x["span_id"] == "b1"]
    ok(b and b[0]["status"] == "error" and b[0]["error_type"] == "429", "an end line with no start line is a call")
    ok(not s.feed(line(rec("a1", status="started"))) and s.calls["a1"].info["status"] == "ok", "a start line read again does not reopen a call")
    s.feed(line(rec("b1", "c2", new=["x"])))
    ok(s.calls["b1"].info["status"] == "ok", "a second end line (a retry) replaces the first")

    # the 30-minute rule
    s.feed(line(rec("d1", "c3", "started")), "day1")
    clock.now += 1799
    s.feed(line(rec("d2", "c7", new=["x"])), "day1")       # another conversation: its end says nothing about d1
    clock.now += 1799
    s.sweep()
    before = s.calls["d1"].info["status"]
    clock.now += 2
    s.feed(line(rec("d3", "c6", new=["x"])), "day2")
    seq = s.seq
    s.sweep()
    ok(before == "started" and s.calls["d1"].info["status"] == "unfinished", "unfinished once its own log had no new line for 30 minutes, not before")
    ok([x["span_id"] for x in s.state(seq)["calls"]] == ["d1"], "the unfinished mark is a change")
    s.feed(line(rec("d1", "c3", new=["late"])))
    ok(s.calls["d1"].info["status"] == "ok", "a late end line replaces the mark")
    s.feed(line(rec("d4", "c3", "started")), "day3", clock.now - 1801)
    s.sweep()
    ok(s.calls["d4"].info["status"] == "unfinished", "a log that was already quiet when it was read: unfinished at once")

    # records nobody expected
    n = s.bad
    for bad in (b"{half\n", b"[]\n", b"null\n", b'{"v":1}\n', b'{"span_id":5}\n', b"\xff\xfe\n", b"[" * 100000 + b"\n"):
        s.feed(bad)
    ok(s.bad == n + 7, "lines that are not records are counted and skipped")
    s.feed(line({"span_id": "w1", "status": 7, "start_time": 5, "attributes": {k: {"x": [1]} for k in rec("q", new=["x"])["attributes"]}}))
    s.feed(line({"span_id": "w2", "attributes": "no"}))
    s.feed(line(rec("w3", "c4", "paused", new=["x"], lab__new_field=[1])))
    ok({"w1", "w2", "w3"} <= set(s.calls) and s.calls["w3"].info["status"] == "paused", "wrong types, unknown fields and unknown statuses do not fail")
    s.feed(b'{"span_id":"n1","status":"ok","attributes":{"gen_ai.conversation.id":"c5","lab.duration_ms":NaN,'
           b'"gen_ai.input.messages":[{"role":"user","parts":[{"type":"text","content":"x\\ud800y","n":Infinity}]}]}}\n')
    ok(json.loads(server.json_bytes(s.conversation("c5")))["messages"][0]["parts"][0] == {"type": "text", "content": "x?y", "n": None},
       "NaN, Infinity and lone surrogates are cleaned")
    ok(server.json_bytes({"a": float("nan"), "b": "\ud800"}) == b'{"a":null,"b":"?"}', "the JSON writer cleans too")

    # a start line that does not name its conversation
    s = stream.Store(clock=clock)
    s.feed(line(rec("m1", None, "started")))
    seq = s.seq
    s.feed(line(rec("m1", "c9", new=["x"])))
    ok(list(s.conversations) == ["c9"] and s.state(seq)["removed_conversations"] == [stream.NO_CONVERSATION], "a call moves to the conversation its end line names")


def test_rebuild(ok):
    s = stream.Store()
    s.feed(line(rec("a1", new=["sys", "u1"], reply="r1")))
    s.feed(line(rec("a2", base=2, new=["r1", "t1"], reply="r2")))
    c = s.conversation("c1")
    ok(texts(c["messages"]) == ["sys", "u1", "r1", "t1"] and not c["conversation"]["earlier_missing"], "messages[:base] + input")
    ok(texts(c["calls"][1]["input"]) == ["r1", "t1"] and texts(c["calls"][1]["output"]) == ["r2"], "each call has its new messages and its reply")
    s.feed(line(rec("a3", base=1, new=["u2"])))
    ok(texts(s.conversation("c1")["messages"]) == ["sys", "u2"], "a smaller base cuts the list")
    s.feed(line(rec("a4", base=0, new=["new"], lab__messages__rewritten=True)))
    ok(texts(s.conversation("c1")["messages"]) == ["new"], "base 0 replaces the list")

    # order: that of the first lines, whatever ends first
    s = stream.Store()
    s.feed(line(rec("a1", status="started")))
    s.feed(line(rec("a2", status="started", base=1)))
    s.feed(line(rec("a2", base=1, new=["two"])))
    early = s.conversation("c1")["conversation"]["earlier_missing"]
    s.feed(line(rec("a1", new=["one"])))
    c = s.conversation("c1")
    ok(early and texts(c["messages"]) == ["one", "two"] and not c["conversation"]["earlier_missing"], "calls that end out of order are rebuilt in start order")

    s = stream.Store()
    s.feed(line(rec("a5", base=10, new=["k", "l"])))
    s.feed(line(rec("a6", base=12, new=["m"])))
    c = s.conversation("c1")
    ok(c["conversation"]["earlier_missing"] and s.state()["conversations"][0]["earlier_missing"] and c["messages_missing"] == 10
       and texts(c["messages"]) == ["k", "l", "m"], "fewer than base messages: earlier turns not loaded")
    s.feed(line(rec("a7", base=1, new=["z"])))
    ok(s.conversation("c1")["conversation"]["earlier_missing"], "a base inside the missing part stays marked")
    s.feed(line(rec("a8", new=["all"])))
    c = s.conversation("c1")
    ok(not c["conversation"]["earlier_missing"] and texts(c["messages"]) == ["all"], "the next base of 0 clears the marker")

    s = stream.Store()
    sysm, tools = [{"type": "text", "content": "S" * 100000}], [{"type": "function", "name": "ls"}]
    s.feed(line(rec("h1", new=["x"], lab__system__hash="aa", gen_ai__system_instructions=sysm, lab__tools__hash="bb", gen_ai__tool__definitions=tools)))
    s.feed(line(rec("h2", "c2", new=["y"], lab__system__hash="aa", lab__tools__hash="bb")))
    s.feed(line(rec("h3", "c3", new=["y"], lab__system__hash="aa", gen_ai__system_instructions=[{"type": "text", "content": "other"}])))
    c = s.conversation("c2")
    ok(c["system"] == {"aa": sysm} and c["tools"] == {"bb": tools}, "a call that sends only the hashes gets the first full copy, uncut")
    ok(s.conversation("c3")["system"]["aa"] == sysm, "the first copy of a hash is kept")


def test_limits(ok):
    s = stream.Store(max_conversations=3, max_calls=4)
    for i in range(7):
        s.feed(line(rec(f"a{i}", base=i, new=[f"m{i}"])))
    c = s.conversation("c1")
    ok(len(c["calls"]) == 4 and c["conversation"]["calls_dropped"] == 3 and len(s.calls) == 4, "max_calls: the oldest calls are dropped")
    ok(texts(c["messages"]) == [f"m{i}" for i in range(7)] and not c["conversation"]["earlier_missing"], "dropped calls leave their messages to the rebuild")
    ok(not s.feed(line(rec("a0", new=["m0"]))) and "a0" not in s.calls, "a late line does not bring a dropped call back")
    seq = s.seq
    for i in range(3):
        s.feed(line(rec(f"b{i}", f"d{i}", new=["x"], lab__system__hash=f"h{i}", gen_ai__system_instructions=["x"])))
    ok(list(s.conversations) == ["d0", "d1", "d2"] and set(s.calls) == {"b0", "b1", "b2"} and s.state(seq)["removed_conversations"] == ["c1"],
       "max_conversations: the oldest is dropped and reported")
    for i in range(50):
        s.feed(line(rec(f"e{i}", f"e{i}", new=["x"], lab__system__hash=f"g{i}", gen_ai__system_instructions=["x"])))
    ok(len(s.defs["system"]) <= 7 and "g49" in s.defs["system"], "system prompts nobody uses any more are dropped")
    with s.changed:
        for _ in range(stream.MAX_EVENTS + 10):
            s._event("conversation", "e49")
    ok(len(s.events) == stream.MAX_EVENTS and s.state(seq)["reset"] and s.wait(seq, 0)[1] and not s.state(s.seq)["reset"], "the event list is bounded; an older number gives a reset")
    ok(s.state(s.seq + 1)["reset"], "a number from the future gives a reset")

    s = stream.Store(max_bytes=1000000)
    for i in range(60):
        s.feed(line(rec(f"a{i}", f"c{i // 3}", new=["x" * 50000], lab__system__hash=f"h{i}", gen_ai__system_instructions=["y" * 20000])))
    ok(s.bytes == held(s) <= 1000000 and list(s.conversations) == [f"c{i}" for i in range(20 - len(s.conversations), 20)] and len(s.conversations) > 2,
       "max_bytes: the oldest conversations are dropped first")
    s = stream.Store(max_bytes=1000000)
    for i in range(40):
        s.feed(line(rec(f"a{i}", new=["x" * 50000, f"m{i}"])))
    c = s.conversation("c1")
    ok(s.bytes == held(s) <= 1000000 and len(c["calls"]) > 5 and c["messages"][1] == msg("m39") and not c["conversation"]["earlier_missing"],
       "max_bytes: a conversation alone loses its oldest calls")
    s = stream.Store(max_bytes=1000000)
    for i in range(40):
        s.feed(line(rec(f"a{i}", base=i, new=[f"{i} " + "x" * 50000])))
    c = s.conversation("c1")
    ok(s.bytes == held(s) <= 1000000 and c["conversation"]["earlier_missing"] and c["conversation"]["messages"] == 40 and texts(c["messages"])[-1].startswith("39 "),
       "max_bytes: a list too long to hold loses its oldest messages, marked as not loaded")

    s = stream.Store()
    s.feed(line(rec("a1", new=["x" * 500], reply="r" * 500)))
    s.feed(line(rec("a1", new=["y"])))
    ok(s.bytes == held(s), "a replaced call's bytes are given back")

    s = stream.Store(max_conversations=1, max_calls=1)
    for i, (base, new) in enumerate(((0, ["a", "b"]), (1, ["c" * 100]), (2, ["d"]), (9, ["e"]), (0, ["f" * 300]), (1, ["g"]))):
        s.feed(line(rec(f"a{i}", base=base, new=new)))
        s.feed(line(rec(f"s{i}", base=1, status="started")))
        s.feed(line(rec(f"s{i}", base=1, new=["h" * i])))
        ok(s.bytes == held(s) and s.conversations["c1"].prefix_size == stream._weight(s.conversations["c1"].prefix[1]),
           f"the prefix size follows each dropped call ({i})")
    had = s.conversations["c1"].prefix_size
    s.feed(line(rec("z", "c2", new=["x"])))
    ok(had > 0 and list(s.conversations) == ["c2"] and s.bytes == held(s), "a dropped conversation's prefix gives its bytes back")

    # a running call is not dropped by max_calls
    clock = Clock()
    s = stream.Store(max_calls=2, clock=clock)
    s.feed(line(rec("r1", status="started")))
    for i in range(3):
        s.feed(line(rec(f"a{i}", base=i + 1, new=[f"m{i}"])))
    kept = "r1" in s.calls
    s.feed(line(rec("r1", new=["first"])))
    c = s.conversation("c1")
    ok(kept and texts(c["messages"]) == ["first", "m0", "m1", "m2"] and len(c["calls"]) == 2 and s.bytes == held(s),
       "a running call keeps its messages until it ends, then max_calls applies")
    s.feed(line(rec("r2", status="started", base=4)), "quiet")
    for i in range(3):
        s.feed(line(rec(f"b{i}", base=4, new=["n"])), "quiet")
    clock.now += 1801
    s.sweep()
    ok(len(s.conversations["c1"].calls) == 2 and s.bytes == held(s), "max_calls applies when a running call is marked unfinished")
    s.feed(line(rec("r3", status="started")))
    for i in range(3):
        s.feed(line(rec(f"d{i}", new=["n"])))
    s.feed(line(rec("r3", "c2", new=["x"])))
    ok(len(s.conversations["c1"].calls) == 2 and s.bytes == held(s), "max_calls applies when the running call leaves the conversation")
    s = stream.Store(max_calls=2)
    s.feed(line(rec("r1", status="started")))
    for i in range(4):
        s.feed(line(rec(f"a{i}", new=["n"])))
    s.max_bytes = s.bytes + 1200        # the next call is over it by less than r1 holds
    s.feed(line(rec("a4", new=["n"])))
    ok("r1" not in s.calls and len(s.calls) == 2 and s.bytes == held(s), "max_calls applies when max_bytes drops the running call")

    # a call that moved, in a conversation dropped before the next poll
    s = stream.Store(max_conversations=2)
    s.feed(line(rec("k1", None, new=["x"])))
    s.feed(line(rec("m1", None, "started")))
    seq = s.seq
    s.feed(line(rec("m1", "c9", new=["x"])))
    s.feed(line(rec("k2", None, new=["x"])))
    s.feed(line(rec("z", "c2", new=["x"])))
    ok("c9" not in s.conversations and "m1" in s.state(seq)["removed_calls"] and s.bytes == held(s),
       "a moved call whose new conversation is dropped between two polls is reported removed")
    s.feed(line(rec("m1", "c9", new=["x"])))
    ok("m1" in s.calls and "m1" not in s.state(seq)["removed_calls"], "a call that came back is not reported removed")

    # the end of a cut first user message
    s = stream.Store(max_calls=2)
    tail = lambda span: s.calls[span].tail
    s.feed(line(rec("t1", status="started")))
    s.feed(line(rec("t1", new=["x" * 100000 + "é" * 20000 + " the end"])))
    ok(tail("t1").endswith("é the end") and stream.MAX_TAIL - 2 < len(tail("t1").encode()) <= stream.MAX_TAIL and s.bytes == held(s), "a cut first user message keeps its last 32 KB, counted")
    s.feed(line(rec("t2", new=["y" * 100000])))
    s.feed(line(rec("t3", base=1, new=["y" * 100000])))
    ok(tail("t2") == "" and tail("t3") is None and s.bytes == held(s), "only the conversation's first call keeps it")
    ok("t1" not in s.calls and s.conversations["c1"].prefix_size == stream._weight(s.conversations["c1"].prefix[1]), "a dropped call gives its bytes back, the prefix has no end")
    s.feed(line(rec("t4", "c2", new=["z" * 100000])))
    s.feed(line(rec("t4", "c3", new=["short"])))
    ok(tail("t4") is None and s.bytes == held(s), "a replaced call's end is given back")
    s.feed(line({**rec("t5", "c4"), "attributes": {"gen_ai.conversation.id": "c4", "gen_ai.input.messages": [
        msg("s" * 100000, "system"), {"role": "user", "parts": [{"type": "text", "content": "x" * 100000}, {"type": "blob"}]}]}}))
    s.feed(line({**rec("t6", "c5"), "attributes": {"gen_ai.conversation.id": "c5", "gen_ai.input.messages": [
        msg("s" * 100000, "system"), {"role": "user", "content": "short"}, msg("u" * 100000)]}}))
    ok(tail("t5") == "" and tail("t6") is None and s.bytes == held(s), "no end when it holds more than text, or was not cut itself")
    s.max_bytes = 1
    s.feed(line(rec("t7", "c6", new=["w" * 100000])))
    ok(list(s.calls) == ["t7"] and len(tail("t7")) == stream.MAX_TAIL and s.bytes == held(s), "max_bytes drops the calls with their ends")

    big = stream.cut_message(msg("é" * 200000))
    ok(big["parts"][0]["content"].endswith(stream.CUT) and stream._size(big) < stream.MAX_BODY + 200, "a message over 64 KB is cut with a marker")
    ok(stream.cut_message(msg("x" * 60000)) == msg("x" * 60000), "a message under 64 KB is kept whole")
    odd = stream.cut_message({"role": "tool", "parts": [{"type": "tool_call_response", "response": list(range(50000))}]})
    ok(odd["role"] == "tool" and stream._size(odd) < stream.MAX_BODY + 200, "a message whose bulk is not text is cut too")


def tools(*calls):
    """The reply that makes these (id, name, arguments) tool calls."""
    return {"gen_ai__output__messages": [{"role": "assistant", "parts": [
        {"type": "text", "content": "x"}, *({"type": "tool_call", "id": i, "name": n, "arguments": a} for i, n, a in calls)]}]}


def results(*ids, **more):
    return {"gen_ai__input__messages": [{"role": "tool", "parts": [{"type": "tool_call_response", "id": i, "response": "out", **more}]} for i in ids]}


def test_tool_lines(ok):
    s = stream.Store()
    lines = lambda: s.state()["tool_lines"]
    seq = s.seq
    s.feed(line(rec("a1", **tools(("t1", "shell", {"command": "ls  -l\n/demo", "timeout": 30, "deep": {"a": [1, None, True]}, "none": None}), ("t2", "look", '{"at": 1.0}')))))
    got = lines()
    ok([(x["id"], x["tool"], x["text"], x["status"]) for x in got] == [
        ("a1/0", "shell", 'command: ls -l /demo, timeout: 30, deep: {"a":[1,null,true]}, none: ', "running"), ("a1/1", "look", "at: 1", "running")],
       "a call with two tool calls gives two lines in order, flattened as the page does")
    ok(set(got[0]) == {"id", "span_id", "time", "conversation", "agent", "tool", "text", "status"} and got[0]["agent"] is None
       and (got[0]["span_id"], got[0]["conversation"], got[0]["time"]) == ("a1", "c1", "2026-01-02T03:04:07.000Z"), "a line has its call, conversation and time")
    events = s.wait(seq, 0)[0]
    ok(len(events) == 1 and events[0]["type"] == "call" and events[0]["tool_lines"] == got, "the call's event carries them")

    seq = s.seq
    s.feed(line(rec("a2", status="started")))
    ok(lines() == got and s.state(seq)["tool_lines"] == [] and "tool_lines" not in s.wait(seq, 0)[0][0], "running while the call that will answer is open")
    s.feed(line(rec("a2", **results("t1"))))
    ok([x["status"] for x in lines()] == ["ok", "running"], "ok when its result is seen; one whose result is not seen stays")
    ok([x["id"] for x in s.state(seq)["tool_lines"]] == ["a1/0"] and s.wait(seq, 0)[0][-1]["tool_lines"] == [lines()[0]], "only the changed line is sent again")
    s.feed(line(rec("a3", **results("t2", is_error=True))))
    ok([x["status"] for x in lines()] == ["ok", "error"], "error when the result is marked as one")
    s.feed(line(rec("b1", "c2", **tools(("t1", "shell", "again")))))
    s.feed(line(rec("a4", **results("t1"))))
    ok(lines()[-1]["status"] == "running", "a result closes no line of another conversation")
    s.feed(line(rec("b2", "c2", **tools(("t1", "shell", "more")))))
    s.feed(line(rec("b3", "c2", **results("t1"))))
    ok([x["status"] for x in lines()[-2:]] == ["running", "ok"], "an id used again: the newest line gets the newest result")

    s.feed(line(rec("a1", **tools(("t1", "shell", "other")))))
    ok([(x["id"], x["status"]) for x in lines() if x["span_id"] == "a1"] == [("a1/0", "running")] and s.bytes == held(s), "a replaced call's lines are replaced")
    s.feed(line(rec("a1", status="error", **tools(("t1", "shell", "other")))))
    ok(not [x for x in lines() if x["span_id"] == "a1"] and s.bytes == held(s), "the tool calls of a broken reply give no lines")

    s = stream.Store()
    s.feed(line(rec("l1", **tools(("1", "a", {"command": "x" * 5000}), ("2", "b\nc", "one\r\n\x00\x1b[31m\u0085\u2028two\tthree"), ("3", "c", {"k\n": {"in\x7f": "a"}}),
                                  ("4", "d", " " * 5000 + "end"), ("5", "e", "{broken"), ("6", "f", None), (7, 8, [1, "z"])))))
    got = [x["text"] for x in lines()]
    ok(got[0] == "command: " + "x" * 1991, "a 5,000-character argument gives 2,000 characters on one line")
    ok(got[1:3] == ["one [31m two three", 'k : {"in ":"a"}'] and lines()[1]["tool"] == "b c" and all(c.isprintable() for x in lines() for c in x["text"] + x["tool"]),
       "control characters and line breaks do not survive")
    ok(got[3:] == [" end", "{broken", "", '[1,"z"]'] and lines()[-1]["tool"] == "", "long white space, text that is not JSON, none, a list, wrong types")
    s.feed(line({"span_id": "l2", "status": "ok", "attributes": {"gen_ai.output.messages": {"parts": 5}, "gen_ai.input.messages": [{"parts": [5, {"type": "tool_call_response", "id": []}]}, 7]}}))
    ok("l2" in s.calls and len(lines()) == 7, "messages of a wrong shape give no lines")

    got = [stream.arg_text("a" * n) for n in (1500, 3000)]
    s.feed(line(rec("l3", **tools(("1", "n" * 500, "a")))))
    ok(got == ["a" * 1500, "a" * 2000] and lines()[-1]["tool"] == "n" * 200, "a command comes whole up to 2,000 characters; a tool name is still cut at 200")

    hidden = "\u202e\u2066\u200b\u200d\u2060\u00ad\u061c\u180e\u3164\ufeff\U000e0041"
    ok(stream.arg_text({"command": "a" + "b".join(hidden) + "z"}) == "command: a" + " b" * (len(hidden) - 1) + " z", "nor do bidi and zero-width characters")

    big = "x" * (4 << 20)
    began = time.perf_counter()
    got = [stream.arg_text(v) for v in ({str(i): i for i in range(300_000)}, {"a": list(range(500_000))}, json.dumps(list(range(500_000))),
                                        " " * 5000 + "a " * (2 << 20), {"a": [big, {big: 1.0}]}, {"a": {"b": [1.0, True, None, "é\""]}})]
    took = time.perf_counter() - began
    ok(took < 0.2 and all(len(t) == 2000 for t in got[:4]) and len(got[4]) == 2000 and got[5] == 'a: {"b":[1,true,null,"é\\""]}', f"only the start of huge arguments is read ({took:.2f} s)")

    s = stream.Store()
    for span in ("o1", "o2", "o1"):
        s.feed(line(rec(span, **tools(("1", "n", span)))))
    ok([x["id"] for x in lines()] == ["o2/0", "o1/0"] and s.bytes == held(s), "a call sent again has its lines last, as in the copy a page keeps")

    s = stream.Store()
    s.feed(line(rec("n1", **tools((None, "n", "a"), (None, "n", "b"), ("i" * 300, "n", "c"), (None, "n", "d")))))
    s.feed(line(rec("n2", **results("i" * 300, None))))
    ok([x["status"] for x in lines()] == ["running", "running", "ok", "ok"], "a long id finds its line; a result without an id is that of the newest call without one")

    s = stream.Store()
    s.feed(line(rec("m1", **tools(*((str(i), "n", str(i)) for i in range(stream.MAX_LINES + 50))))))
    ok(len(s.lines) == 400 and lines()[0]["text"] == "50" and s.bytes == held(s), "the ring holds the newest 400, also of one reply")
    s.feed(line(rec("m2", **tools(("x", "n", "last")))))
    ok(len(s.lines) == 400 and (lines()[0]["text"], lines()[-1]["text"]) == ("51", "last") and s.bytes == held(s), "the oldest line goes first")

    rnd, s, most = random.Random(7), stream.Store(max_conversations=6, max_calls=5), 0
    for i in range(300):
        span, conv, ids = f"r{rnd.randrange(200)}", rnd.choice(["c1", "c2", "c3", "c4", "c5", "c6", "c7", None]), [str(rnd.randrange(9)) for _ in range(rnd.randrange(60))]
        s.feed(line(rec(span, conv, rnd.choice(["ok", "ok", "ok", "error", "started"]), rnd.randrange(4), **{
            **results(*ids[:3]), **tools(*((t, "n", "é" * rnd.randrange(300)) for t in ids))})))
        most = max(most, len(s.lines))
    ok(most == 400 and s.bytes == held(s) and {x.conversation for x in s.lines.values()} <= set(s.conversations), f"bytes matches a recount after 300 random feeds ({most} lines at most)")

    s = stream.Store(max_conversations=1)
    s.feed(line(rec("d1", **tools(("1", "a", "x")))))
    s.feed(line(rec("d2", "c2", new=["x"])))
    ok(lines() == [] and s.bytes == held(s), "lines go with their conversation")


def test_segments(ok):
    """A stream id whose calls begin again at the opening: one conversation per run."""
    again_ = {"lab__messages__rewritten": True}
    task = "t" * 100000 + " the end"

    def play(*recs, **limits):
        s = stream.Store(**limits)
        for r in recs:
            s.feed(line(r))
        return s

    def where(s):
        return {cid: [c.info["span_id"] for c in v.calls] for cid, v in s.conversations.items()}

    def run(n, day, **more):
        return [rec(f"{n}1", new=[task, "go"], start=f"2026-01-0{day}T00:00:00Z", **more, **tools(("t1", "shell", n))),
                rec(f"{n}2", base=2, new=["r1" + n, "o1" + n], **tools(("t2", "shell", n))), rec(f"{n}3", base=4, new=["r2" + n])]

    two = {"c1": ["a1", "a2", "a3"], "c1~b1": ["b1", "b2", "b3"]}
    for name, more in (("", {}), (", marked rewritten by a writer that knew the first run", again_)):
        lines = run("a", 2) + run("b", 3, **more)
        s = play(*lines)
        ok(where(s) == two, f"segments: a second run under one stream id is its own conversation{name} ({where(s)})")
        if where(s) != two:
            return
        b = s.conversation("c1~b1")
        ok(b["conversation"]["first_time"] == "2026-01-03T00:00:00Z" and s.calls["b1"].tail.endswith(" the end") and b["messages"][2] == msg("r1b")
           and s.conversation("c1")["conversation"]["first_time"] == "2026-01-02T00:00:00Z" and s.calls["a1"].tail == s.calls["b1"].tail, f"segments: each has its own first time, tail and messages{name}")
        ok({x["id"]: x["conversation"] for x in s.state()["tool_lines"]} == {"a1/0": "c1", "a2/0": "c1", "b1/0": "c1~b1", "b2/0": "c1~b1"}, f"segments: the tool lines carry their own{name}")
        ok(where(play(*lines)) == two and s.bytes == held(s), f"segments: the same lines give the same ids{name}")
    s.feed(line(run("b", 3)[0]))
    ok(where(s) == two, "segments: a second end line of the first call stays where it was")
    s = play(*lines, *run("c", 4))
    ok(list(where(s)) == ["c1", "c1~b1", "c1~c1"], "segments: a third run is a third one")

    a = run("a", 2)
    for name, more in (("a retry of the first call", [rec("x", new=[task, "go"], start="2026-01-02T00:05:00Z")]), ("a rewritten retry of it", [rec("x", new=[task, "go"], start="2026-01-02T00:05:00Z", **again_)])):
        ok(list(where(play(a[0], *more, a[1]))) == ["c1"], f"segments: {name} does not split")
    for name, x in (("a compaction", rec("x", new=[task, "a summary"], **again_)), ("a compaction that keeps the first message", rec("x", new=[task, "go", "a summary"], **again_)),
                    ("the full list again", rec("x", new=[task, "go", "r1a", "o1a", "r2a", "new"])), ("another first message", rec("x", new=["sys", "other"])),
                    ("a call whose history is at the server", rec("x", new=[task, "go"], lab__previous_response_id="p"))):
        ok(list(where(play(*a, x))) == ["c1"], f"segments: {name} does not split")
    late = rec("x", new=[task, "go"], start="2026-01-02T00:05:00Z")
    ok(list(where(play(a[0], rec("x", status="started"), *a[1:], late))) == ["c1"], "segments: a retry that ends after the conversation went on does not split")

    for name, conv in (("without a conversation id", None), ("without messages", "c1")):
        b = run("b", 3)
        s = play(*a, rec("b1", conv, "started"), *b)
        ok(where(s) == two and s.bytes == held(s), f"segments: a start line {name} ends in the right one ({where(s)})")
    s = play(*a, *run("b", 3)[:2], rec("b3", None, "started"), run("b", 3)[2])
    ok(where(s) == two, "segments: so does one of a later call")

    # two runs at once: the base continues the newest call, a switch gives the full list
    more = [rec("a4", new=[task, "go", "r1a", "o1a", "r2a", "o2a"], **again_), rec("a5", base=6, new=["r3a"])]
    ok(where(play(*a, *run("b", 3)[:2], *more)) == {"c1": ["a1", "a2", "a3", "a4", "a5"], "c1~b1": ["b1", "b2"]}, "segments: two runs at once keep their calls apart")

    s = play(*lines, rec("z", "c2", new=["x"]), max_conversations=2)
    ok(list(s.conversations) == ["c1~b1", "c2"] and where(s)["c1~b1"] == two["c1~b1"] and s.bytes == held(s) and {x.conversation for x in s.lines.values()} == {"c1~b1"},
       "segments: dropping the older one leaves the newer")
    s.feed(line(rec("b4", base=5, new=["r3b"])))
    ok(where(s)["c1~b1"][-1] == "b4" and "c1" not in s.conversations, "segments: a later call still joins it")
    s.feed(line(rec("y", "c2", new=["x"])))
    s.feed(line(rec("w", "c3", new=["x"])))
    ok(set(s.conversations) == {"c2", "c3"} == set(s.segments), "segments: dropped ones leave nothing behind")
    s = play(*a, *run("b", 3), max_calls=1)
    ok(where(s) == {"c1": ["a3"], "c1~b1": ["b3"]} and s.bytes == held(s), f"segments: a restart is seen when max_calls dropped the opening ({where(s)})")
    for limits in ({}, {"max_calls": 2}):
        s = play(*a[1:], *lines[3:], *run("c", 4, **again_), **limits)
        ok(list(where(s)) == ["c1", "c1~c1"] and where(s)["c1~c1"][-1] == "c3", f"segments: when the first opening was not read, the next one counts {limits} ({where(s)})")
    ok(list(where(play(a[1], a[2], a[0], rec("x", new=[task, "go"], start="2026-01-02T00:05:00Z", **again_)))) == ["c1"], "segments: a retry of that one does not split")
    s = play(*a, rec("b1", status="started"), *run("b", 3), max_calls=1)
    ok(where(s) == {"c1": [], "c1~b1": ["b3"]} and s.bytes == held(s), f"segments: so is one whose start line was the only call left ({where(s)})")
    s = play(rec("n", None, "started"), *a, rec("m", status="started"), rec("m", "c2", new=["x"]), max_calls=1)
    s.feed(line(rec("n", new=[task, "go"])))
    ok(where(s) == {"c1": ["n"], "c2": ["m"]} and s.bytes == held(s), f"segments: a call may join a conversation that has only dropped ones ({where(s)})")


def test_reruns(ok):
    """The opening again when the conversation never went past it: a new run a minute after an error or after ten minutes, else a retry."""
    def ids(*recs, **limits):
        s = stream.Store(**limits)
        for r in recs:
            s.feed(line(r))
        return list(s.conversations)

    def first(span, minute, status="ok", new=("task", "go"), second=0, **more):
        return rec(span, status=status, new=new, start=f"2026-01-02T03:{minute:02}:{second:02}Z", **more)

    ok(ids(first("a", 0), first("b", 11)) == ["c1", "c1~b"], "rerun: the opening again after more than ten minutes is a new run")
    ok(ids(first("a", 0, "error"), first("b", 1)) == ["c1", "c1~b"], "rerun: so it is a minute after the only call began, when that ended in an error")
    ok(ids(first("a", 0, "error"), first("b", 0, second=59)) == ["c1"], "rerun: a retry of a failed first call within a minute does not split")
    ok(ids(first("a", 0, "error"), first("b", 0, "error", second=5), first("c", 0, "error", second=15), first("d", 2)) == ["c1"], "rerun: nor do several of them")
    ok(ids(first("a", 0, "error"), first("k", 0, conv="k"), first("b", 0, second=59), max_conversations=1) == ["c1"]
       and ids(first("a", 0, "error"), first("k", 0, conv="k"), first("b", 1), max_conversations=1) == ["c1~b"], "rerun: the same when the failed call was let go")
    ok(ids(first("a", 0), first("b", 11, lab__messages__rewritten=True)) == ["c1", "c1~b"], "rerun: also marked rewritten")
    ok(ids(first("a", 0), rec("b", status="started", start="2026-01-02T03:11:00Z"), first("b", 11)) == ["c1", "c1~b"], "rerun: a bare start line first changes nothing")
    ok(ids(first("a", 0), first("b", 10)) == ["c1"], "rerun: a retry within ten minutes does not split")
    ok(ids(first("a", 0), first("b", 8), first("c", 16)) == ["c1"], "rerun: retries one after the other do not split")
    ok(ids(first("a", 0), first("b", 1, "error"), first("c", 2)) == ["c1"], "rerun: an error that is not of the only call does not split")
    ok(ids(first("a", 0), first("b", 11, new=("task", "other", "more"))) == ["c1"], "rerun: another list does not split")
    ok(ids(first("a", 0), first("b", 1), first("c", 12), max_calls=1) == ["c1", "c1~c"], "rerun: the start of a call let go counts")


def test_overtaken(ok):
    """A lost end line in a log that goes on."""
    clock = Clock()
    s = stream.Store(max_calls=2, clock=clock)
    status = lambda span: s.calls[span].info["status"] if span in s.calls else None

    def feed(*a, **kw):
        s.feed(line(rec(*a, **kw)), "day")

    feed("lost", status="started")
    feed("n1", None, "started")
    feed("n2", None)
    for i in range(3):
        feed(f"a{i}", base=1, new=[f"m{i}"])
    feed("busy", status="started", base=2)
    clock.now += 299
    feed("z", "c2", new=["x"])
    s.sweep()
    ok(status("lost") == "started" and len(s.conversations["c1"].calls) == 5, "overtaken: a running call waits for five minutes after a later one ended")
    clock.now += 1
    feed("z2", "c2", base=1, new=["x"])
    s.sweep()
    ok(status("lost") is None and [c.info["span_id"] for c in s.conversations["c1"].calls] == ["a2", "busy"], "overtaken: then it is unfinished and no longer holds back max_calls")
    ok(status("busy") == "started" and status("n1") == "started", "overtaken: not the latest call, nor one without a conversation")
    s = stream.Store(clock=clock)
    feed("lost", status="started")
    feed("a", base=1, new=["m"])
    clock.now += 200
    feed("a", base=1, new=["m"])
    clock.now += 100
    s.sweep()
    ok(status("lost") == "unfinished", "overtaken: an end line read again does not start the time again")
    feed("lost", new=["x"])
    ok(status("lost") == "ok" and s.state()["conversations"][0]["unfinished"] == 0, "overtaken: a late end line still replaces the mark")


def test_totals(ok):
    """total_*: over all calls, whatever was dropped."""
    keys = ("total_input_tokens", "total_output_tokens", "total_cache_read_tokens", "total_errors")
    more = {"gen_ai__usage__cache_read__input_tokens": 5}

    def total(s):
        c = {c["id"]: c for c in s.state()["conversations"]}["c1"]
        return tuple(c.get(k) for k in keys), c["calls"] + c["calls_dropped"]

    s = stream.Store(max_conversations=2, max_calls=2)
    lines = [x for i in range(5) for x in (rec(f"a{i}", status="started", base=i), rec(f"a{i}", base=i, new=["x"], status="error" if i == 1 else "ok", **more))]
    for x in lines:
        s.feed(line(x))
    want = (50, 10, 25, 1), 5
    ok(total(s) == want and s.state()["conversations"][0]["input_tokens"] == 20, f"totals: calls let go still count, the held-only sum stays beside them ({total(s)})")
    s.feed(line(rec("a4", base=4, new=["x"], **more)))
    s.feed(line(rec("a4", base=4, new=["x"], **more)))
    ok(total(s) == want, "totals: a second end line counts once")
    for x in lines:
        s.feed(line(x))
    ok(total(s) == want and s.bytes == held(s), f"totals: a log read again counts nothing twice ({total(s)})")
    s.feed(line(rec("r", base=5, new=["x"], status="error", gen_ai__usage__input_tokens=None, gen_ai__usage__output_tokens=None)))
    s.feed(line(rec("r", base=5, new=["x"], **more)))
    want = (60, 12, 30, 1), 6
    ok(total(s) == want, f"totals: a retry that worked replaces its failed attempt ({total(s)})")
    s.feed(line(rec("y", "c2", new=["x"])))
    s.feed(line(rec("z", "c3", new=["x"])))
    gone = "c1" not in s.conversations
    s.feed(line(rec("b", base=6, new=["x"], **more)))
    want = (70, 14, 35, 1), 7
    ok(gone and total(s) == want, f"totals: they survive the conversation being dropped whole ({total(s)})")
    for x in lines + [rec("r", status="started", base=5), rec("r", base=5, new=["x"], **more)]:
        s.feed(line(x))
        if total(s) != want:
            break
    ok(total(s) == want and list(s.conversations)[-1] == "c1" and s.bytes == held(s), f"totals: and a log read again after that ({total(s)})")
    ok(sum(c["id"].startswith("c1") for c in s.state()["conversations"]) == 1, "totals: its first call read again is no new run")

    clock = Clock()
    s = stream.Store(max_calls=1, clock=clock)
    s.feed(line(rec("slow", status="started")))
    s.feed(line(rec("f", new=["x"], status="error", gen_ai__usage__input_tokens=None, gen_ai__usage__output_tokens=None)))
    s.feed(line(rec("g", base=1, new=["x"], **more)))
    clock.now += 300
    s.sweep()
    seq = s.seq
    before = total(s), list(s.calls)
    for _ in range(2):
        s.feed(line(rec("slow", new=["x"], **more)))
        s.feed(line(rec("f", new=["x"], **more)))
    ok(before == (((10, 2, 5, 1), 3), ["g"]) and total(s) == ((30, 6, 15, 0), 3) and list(s.calls) == ["g"] and s.bytes == held(s),
       f"totals: a late end line and a retry of calls let go by max_calls still count, once ({before}, {total(s)})")
    ok([c["id"] for c in s.state(seq)["conversations"]] == ["c1"] and s.seq == seq + 2, "totals: the conversation is sent again only when they change")


def test_returned(ok):
    """A conversation dropped whole keeps its place, and says that it was away."""
    s = server.LiveStore(max_conversations=2)

    def feed(span, conv, **kw):
        s.feed(line(rec(span, conv, **{"new": ["x"], **kw})))

    def shown(cid):
        return {c["id"]: c for c in s.state()["conversations"]}.get(cid)

    feed("a1", "root")
    feed("a2", "root", base=1)
    s.set_agent("root", "agent-0", ("strix", "r1"))
    ok(s.state().get("conversations_dropped") == 0 and shown("root").get("returned") is False, "returned: nothing dropped yet")
    feed("b", "k1")
    feed("c", "k2")
    s.unmatched()       # it forgets the agents of conversations that are gone
    ok(shown("root") is None and s.state().get("conversations_dropped") == 1 and "root" not in s.agents, "returned: a dropped conversation is counted")
    seq = s.seq
    feed("a3", "root", base=2)
    c = shown("root")
    ok((c["agent"], c["run"]) == ("agent-0", {"plugin": "strix", "id": "r1"}) and "root" not in [u[0] for u in s.unmatched()], f"returned: it is placed again without matching ({c['agent']})")
    ok(c.get("returned") is True and c["earlier_missing"] and c["messages"] == 3 and c["calls_dropped"] == 2 and s.bytes == held(s), "returned: it says so, with the calls and messages that are gone")
    ok("root" in [x["id"] for x in s.state(seq)["conversations"]] and s.state()["conversations_dropped"] == 1, "returned: it is off the count, the one that made room is on it")

    s = server.LiveStore(max_conversations=2)
    feed("a1", "root")
    s.set_agent("root", "agent-0", ("strix", "r1"))
    feed("a2", "root", base=1, status="started")
    feed("b", "k1")
    feed("c", "k2")
    ok(list(s.conversations) == ["root", "k2"], f"returned: one with a running call is dropped last ({list(s.conversations)})")
    feed("d", "k3", status="started")
    feed("e", "k4")
    ok(list(s.conversations) == ["k3", "k4"], f"returned: when all others run, the oldest goes, never the newest ({list(s.conversations)})")
    feed("a2", "root", base=1)
    c = shown("root")
    ok(c["agent"] == "agent-0" and c["calls"] + c["calls_dropped"] == 2, "returned: the end line of a call that ran brings it back, counted once")

    # segments: the later run is the one that goes on, and a new run gets no old place
    s = server.LiveStore(max_conversations=2)
    for n in "ab":
        feed(f"{n}1", "id", new=["task"], start=f"2026-01-0{2 if n == 'a' else 3}T00:00:00Z")
        feed(f"{n}2", "id", base=1)
        s.set_agent("id" if n == "a" else "id~b1", n, ("strix", n))
    feed("k", "k1")
    feed("l", "k2")
    feed("b3", "id", base=2)
    ok(shown("id~b1") and shown("id~b1")["agent"] == "b" and shown("id") is None, "returned: a call joins the later run of its stream id")
    feed("c1", "id", new=["task"], start="2026-01-04T00:00:00Z")
    ok(shown("id~c1") and shown("id~c1")["agent"] is None and "id~c1" in [u[0] for u in s.unmatched()], "returned: a new run is matched for itself")

    with mock.patch.object(stream, "MAX_PAST", 3, create=True):
        s = server.LiveStore(max_conversations=1)
        for i in range(8):
            feed(f"p{i}", f"p{i}")
            s.set_agent(f"p{i}", "x", ("strix", "r1"))
        ok(list(s.past) == ["p4", "p5", "p6"] == list(s.past_segments) and s.state()["conversations_dropped"] == 7, "returned: the map is bounded, the oldest is forgotten first")
        feed("q", "p0", base=1)
        ok(shown("p0")["agent"] is None and shown("p0")["returned"] is False, "returned: a forgotten one starts anew")

    with mock.patch.object(stream, "MAX_GONE", 3):
        s = server.LiveStore(max_conversations=1)
        for i in range(8):
            feed(f"p{i}", f"p{i}", reply="r")
            s.set_agent(f"p{i}", "x", ("strix", "r1"))
        kept = [span for v in s.past.values() for span in v.counted]
        ok(list(s.evicted) == kept == ["p4", "p5", "p6"], f"returned: a forgotten call leaves no span id behind ({kept})")


def test_health(ok, tmp):
    """/api/state says whether the stream is alive."""
    d = os.path.join(tmp, "health")
    os.mkdir(d)
    log = os.path.join(d, "2026-01-02.jsonl")
    append(log, rec("a1", new=["x"]), b"{bad\n")
    os.utime(log, (T0, T0))
    port = free_port()
    app = server.App({**server.DEFAULTS, "port": port, "prompt_stream_dir": d})
    app.store.clock = clock = Clock()
    clock.now += 90
    threading.Thread(target=app.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def health():
        def ask():
            c = http.client.HTTPConnection("127.0.0.1", port)
            try:
                c.sock = dial(port)
                c.request("GET", "/api/state")
                return json.loads(c.getresponse().read()).get("stream")
            finally:
                c.close()
        return again(ask)

    try:
        before = health()
        app._read_stream()
        ok(before == {"state": "folder not found", "readable": False, "last_line_age_s": None, "bad_lines": 0}, f"health: before the first read ({before})")
        ok(health() == {"state": "ok", "readable": True, "last_line_age_s": 90, "bad_lines": 1}, "health: the age is that of the log's last line, not of the reading")
        os.rename(d, d + "-away")
        clock.now += 60
        app._read_stream()
        ok(health() == {"state": "folder not found", "readable": False, "last_line_age_s": 150, "bad_lines": 1}, "health: the folder is gone, the age goes on")
    finally:
        app.close()


def test_tail(ok, tmp):
    def fresh(name, **kw):
        d = os.path.join(tmp, name)
        os.mkdir(d)
        return d, stream.Tail(d, **kw)

    d, t = fresh("t1")
    ok(list(stream.Tail(os.path.join(tmp, "none")).poll()) == [] and list(t.poll()) == [], "a missing or empty folder gives nothing")
    p1, p2 = os.path.join(d, "2026-01-02.jsonl"), os.path.join(d, "2026-01-03.jsonl")
    append(p1, rec("a1"))
    append(os.path.join(d, "notes.jsonl"), rec("no"))
    ok(spans(t.poll()) == ["a1"] and list(t.poll()) == [], "a day file is read once, other names never")
    whole = line(rec("a2"))
    append(p1, whole[:40])
    half = list(t.poll())
    append(p1, whole[40:])
    ok(half == [] and spans(t.poll()) == ["a2"], "a half-written last line waits for its newline")
    append(p1, rec("a3"))
    append(p2, rec("b1"))
    ok(spans(t.poll()) == ["a3", "b1"], "a new day: the old file is finished, then the new one read")
    append(p1, rec("a4"))
    append(p2, rec("b2"))
    os.utime(p1, (T0, T0))
    got = [(json.loads(x)["span_id"], *t.at) for x in t.poll()]
    ok([x[0] for x in got] == ["a4", "b2"], "a late line in the old file is still read")
    ok(got[0][1:] == ("2026-01-02.jsonl", T0) and got[1][1] == "2026-01-03.jsonl", "a line comes with its log's name and time")
    with open(p2, "wb") as f:
        f.write(line(rec("c1")))
    ok(spans(t.poll()) == ["c1"], "a truncated file is read from its start")
    with open(p2, "wb") as f:
        f.write(line(rec("e1")) + line(rec("e2")) + line(rec("e3")))
    ok(spans(t.poll()) == ["e1", "e2", "e3"], "a file rewritten to a larger size is read from its start")
    new = os.path.join(d, "new.tmp")
    append(new, *[rec(f"f{i}") for i in range(5)])
    os.replace(new, p2)
    ok(spans(t.poll()) == [f"f{i}" for i in range(5)], "a replaced file is read from its start")

    keep, stream.MAX_LINE = stream.MAX_LINE, 2000
    try:
        append(p2, b'"' + b"x" * 5000)
        got = list(t.poll())
        append(p2, b'x"\n', rec("g1"))
        later = spans(t.poll())
        ok(later == ["g1"], "a line over MAX_LINE is skipped, also when it comes in pieces")
        s = stream.Store()
        for x in got:
            s.feed(x)
        ok(got == [stream.TOO_LONG] and s.bad == 1, "a line over MAX_LINE counts once in bad_lines")
    finally:
        stream.MAX_LINE = keep

    d, t = fresh("t2", tail_mb=0.001)
    append(os.path.join(d, "2026-01-01.jsonl"), rec("old"))
    append(os.path.join(d, "2026-01-02.jsonl"), *[rec(f"n{i:03}") for i in range(100)])
    got = spans(t.poll())
    ok(got and got[-1] == "n099" and len(got) * len(line(rec("n000"))) <= 1049, "the first load reads whole lines of the newest file's last tail_mb only")
    append(os.path.join(d, "2026-01-01.jsonl"), rec("old2"))
    ok(spans(t.poll()) == ["old2"], "the file before the newest is followed from its end")
    test_first_load(ok, fresh)


def test_first_load(ok, fresh):
    days = [f"2026-01-0{n}.jsonl" for n in (1, 2, 3)]

    d, t = fresh("m1")
    append(os.path.join(d, days[0]), rec("a1", new=["first"]))
    append(os.path.join(d, days[1]), rec("a2", base=1, new=["second"]))
    s = stream.Store()
    for x in t.poll():
        s.feed(x)
    got = s.conversation("c1")
    ok(texts(got["messages"]) == ["first", "second"] and not got["conversation"]["earlier_missing"],
       "a conversation that began in the file before is complete and carries its first message")

    size = len(line(rec("a00")))
    d, t = fresh("m3", tail_mb=(25 * size + size // 2) / 1048576)     # two whole files, five lines and half a line
    for day, name in zip("abc", days):
        append(os.path.join(d, name), *[rec(f"{day}{i:02}") for i in range(10)])
    got = spans(t.poll())                                             # also fails if a cut line is delivered
    ok(got[:5] == [f"a{i:02}" for i in range(5, 10)] and len(got) == 25,
       "the budget goes over three files and a cut inside a line drops that line")
    ok(got == [f"a{i:02}" for i in range(5, 10)] + [f"{d_}{i:02}" for d_ in "bc" for i in range(10)],
       "the first load delivers the oldest file first")
    append(os.path.join(d, days[0]), rec("a10"))
    append(os.path.join(d, days[2]), rec("c10"))
    append(os.path.join(d, "2026-01-04.jsonl"), rec("d00"))
    ok(spans(t.poll()) == ["a10", "c10", "d00"], "after a first load of three files, new lines and a new day file are followed")

    d, t = fresh("m0")
    append(os.path.join(d, days[0]), rec("x1"))
    append(os.path.join(d, days[1]), rec("y1"))
    append(os.path.join(d, days[2]))
    ok(spans(t.poll()) == ["x1", "y1"], "an empty newest file leaves the budget to the files before it")

    d, t = fresh("m2", tail_mb=15 * size / 1048576)
    append(os.path.join(d, days[0]), *[rec(f"a{i:02}") for i in range(10)])
    append(os.path.join(d, days[1]), *[rec(f"b{i:02}") for i in range(10)])
    poll = t.poll()
    got = [next(poll)]
    append(os.path.join(d, days[1]), *[rec(f"b{i}") for i in range(10, 20)])
    ok(spans(got + list(poll)) == [f"a{i:02}" for i in range(5, 10)] + [f"b{i:02}" for i in range(20)],
       "lines added to the newest file while the one before it is read do not push its first lines out")

    s = stream.Store()
    s.feed(line(rec("r1", status="started", base=4)))
    got = s.conversation("c1")
    ok(got["conversation"]["earlier_missing"] and got["calls"][0]["earlier_missing"],
       "a start line without input, after messages never read, says they are missing")

    def missing(*recs):
        s = stream.Store()
        for r in recs:
            s.feed(line(r))
        got = s.conversation("c1")
        return [c["earlier_missing"] for c in got["calls"]] + [got["conversation"]["earlier_missing"]]

    ok(missing(rec("r1", status="started"), rec("r2", status="started", base=1)) == [False, False, False],
       "start lines without input from the first message on: nothing is missing")
    ok(missing(rec("r1", new=["first"]), rec("r2", status="started", base=5)) == [False, True, True],
       "a start line without input that skips messages after loaded ones says they are missing")
    ok(missing(rec("r1", base=3, new=["fourth"]), rec("r2")) == [True, False, False], "an empty full list clears earlier_missing")


def test_settings(ok, tmp):
    p = os.path.join(tmp, "s.json")

    def load(obj):
        with open(p, "w", encoding="utf-8") as f:
            f.write(obj if isinstance(obj, str) else json.dumps(obj))
        return server.load_settings(p)

    s, keys = load({"port": 9000, "later": {"a": 1}})
    ok(s["later"] == {"a": 1} and s["tail_mb"] == 32 and keys == ["later", "port"], "unknown keys are kept, absent ones get the default")
    ports = (3000, 3001, 4000, 8080, 8081, 8082, 8083, 8090, 8765, 18080, 18181, 18182, 18183)
    ok(all("another service" in refused(load, {"port": n}) for n in ports), "forbidden ports are refused")
    err = io.StringIO()
    with open(p, "w", encoding="utf-8") as f:
        f.write('{"port": 8090}')
    with contextlib.redirect_stderr(err):
        code = server.main(["--settings", p])
    ok(code == 2 and "8090" in err.getvalue(), "the program does not start on a forbidden port")
    bad = ({"port": 0}, {"port": "1"}, {"port": True}, {"tail_mb": 0}, {"max_mb": 0}, {"max_mb": "1"}, {"max_calls": 0}, {"max_conversations": 1.5}, {"prompt_stream_dir": "rel"}, [], "{")
    ok(all(refused(load, b) for b in bad) and refused(server.load_settings, os.path.join(tmp, "none.json")), "wrong settings are refused")
    with open(os.path.join(server.HERE, "settings.example.json"), encoding="utf-8") as f:
        ok(set(json.load(f)) == set(server.DEFAULTS), "the example holds every key")


def test_app(ok, tmp):
    d = os.path.join(tmp, "app")
    os.mkdir(d)
    log = os.path.join(d, "2026-01-02.jsonl")
    append(log, rec("a1", status="started"))
    os.utime(log, (T0, T0))
    app = server.App({**server.DEFAULTS, "port": free_port(), "prompt_stream_dir": d, "max_mb": 2}, poll_s=0.05)
    try:
        ok(app.store.max_bytes == 2 << 20, "max_mb from the settings reaches the store")
        app.start_watch()
        ok(until(lambda: [c.info["status"] for c in list(app.store.calls.values())] == ["unfinished"]) and list(app.store.heard) == ["2026-01-02.jsonl"],
           "the watcher feeds each line with its log's name and time")
    finally:
        app.stopping.set()
        app.server.server_close()       # shutdown() would wait for a serve_forever that never ran


def test_first_usage(ok, tmp):
    """The first call's token counts in the record an adapter's match gets."""
    root = os.path.join(tmp, "usage")
    make_run(root, "r1")
    store = server.LiveStore()
    runs = server.Runs(store, {"strix_runs_dir": root}, None, "strix")
    runs.poll()

    def asked(*recs, answer=None):
        """The records match is given after these lines."""
        for r in recs:
            store.feed(line(r))
        with mock.patch.object(plugins, "call", return_value=answer) as call:
            runs.match()
        return [c.args[3] for c in call.call_args_list]

    def call(span, conv, text="hello", **kw):
        return rec(span, conv, lab__caller="strix", gen_ai__input__messages=[msg(text)], **kw)

    got = asked(call("u1", "given"))
    ok(len(got) == 1 and got[0]["first_usage"] == {"input_tokens": 10, "output_tokens": 2}, "first_usage: the first call's counts")
    ok(set(got[0]) == {"id", "caller", "first_record", "first_time", "first_usage"}, "first_usage: nothing else in the record changed")
    ok(asked(call("u2", "given", base=1, gen_ai__usage__input_tokens=99)) == [], "first_usage: a later call's counts ask nothing")
    for name, more in (("none", {"gen_ai__usage__input_tokens": None, "gen_ai__usage__output_tokens": None}), ("one", {"gen_ai__usage__output_tokens": None}), ("text", {"gen_ai__usage__input_tokens": "10"})):
        got = asked(call("u-" + name, name, **more))
        ok(len(got) == 1 and "first_usage" not in got[0], f"first_usage: absent when a count is missing or no number ({name})")
    got = asked(call("u-zero", "zero", gen_ai__usage__output_tokens=0))
    ok(len(got) == 1 and got[0]["first_usage"] == {"input_tokens": 10, "output_tokens": 0}, "first_usage: a zero of the stream is kept")

    failed = {"status": "error", "gen_ai__usage__input_tokens": 0, "gen_ai__usage__output_tokens": 0}
    asked(call("w1", "failed", **failed))
    got = asked(call("w2", "failed", base=1, status="started"))
    ok(got == [], "first_usage: a second call still running asks nothing")
    got = asked(call("w2", "failed", base=1, start="2026-01-02T03:04:30Z"))
    ok([(c["first_usage"], c["first_usage_time"], c["first_time"]) for c in got] == [({"input_tokens": 10, "output_tokens": 2}, "2026-01-02T03:04:30Z", "2026-01-02T03:04:05.000Z")],
       f"first_usage: the second call's counts and time when the first failed ({got})")

    got = asked(call("u3", "late", status="started"))
    ok(len(got) == 1 and "first_usage" not in got[0], "first_usage: absent while the first call runs")
    ok(asked() == [], "first_usage: not asked again when nothing changed")
    got = asked(call("u3", "late"), answer="a1")
    ok([(c["id"], c.get("first_usage")) for c in got] == [("late", {"input_tokens": 10, "output_tokens": 2})], "first_usage: asked again at once when the counts arrive late")
    ok(store.agents == {"late": "a1"} and asked() == [], "first_usage: the late answer is taken, and a matched conversation is not asked about")

    asked(call("v1", "root", start="2026-01-02T03:04:05Z"), call("v2", "root", base=1), answer="old")
    got = asked(call("v3", "root", start="2026-01-03T03:04:05Z"), answer="new")
    ok([(c["id"], c["first_time"]) for c in got] == [("root~v3", "2026-01-03T03:04:05Z")] and (store.agents.pop("root"), store.agents.pop("root~v3")) == ("old", "new"),
       f"segments: match is offered the restarted conversation with its own first time ({got})")

    text = f"you are agent {B}, look"
    for e in (call("s1", "with", text, start="2026-01-02T03:04:05Z"), call("s2", "without", text, start="2026-01-02T03:04:05Z", gen_ai__usage__input_tokens=None)):
        store.feed(line(e))
    runs.match()
    ok(store.agents == {"late": "a1", "with": B, "without": B}, f"first_usage: Strix matches the same with and without it ({store.agents})")


def test_resting_runs(ok, tmp):
    """A folder at rest is not looked into at every poll, and what changes in it is still seen."""
    root = os.path.join(tmp, "rest")
    long_ago = time.time() - 3600

    def age(folder, at=long_ago):
        for path, _, names in os.walk(folder, topdown=False):
            for n in names:
                os.utime(os.path.join(path, n), (at, at))
            os.utime(path, (at, at))

    def over(rid, into=root):
        return make_run(into, rid, status="completed", end="2026-01-02T03:10:00+00:00")

    rested = [f"r{n:02}" for n in range(20)]
    for rid in rested:
        age(over(rid))
    make_run(root, "live")
    store = server.LiveStore()
    runs = server.Runs(store, {"strix_runs_dir": root}, None, "strix")
    clock, files = [1000.0], server._files
    status = lambda rid: next((r["status"] for r in runs.runs["strix"] if r["id"] == rid), None)

    def poll(later=1):
        """The folders looked into and the run.json opened by a poll this much later."""
        clock[0] += later
        real, opened = open, []

        def watch(path, *a, **kw):
            if str(path).endswith("run.json"):
                opened.append(os.path.basename(os.path.dirname(str(path))))
            return real(path, *a, **kw)

        with mock.patch.object(server, "_files", side_effect=files) as looked, mock.patch("builtins.open", watch):
            runs.poll()
        return {os.path.basename(c.args[0]) for c in looked.call_args_list}, set(opened)

    with mock.patch.object(server.time, "monotonic", lambda: clock[0]):
        poll()
        poll()
        write(os.path.join(root, "live", "note.txt"), "x")
        version = runs.version
        looked, opened = poll()
        ok(runs.version > version and looked == {"live"} and not opened & set(rested), f"rest: a running run's change is seen at once, the 20 are left ({looked}, {opened})")

        write(os.path.join(root, "r00", ".state", "notes.json"), {})       # in a subfolder: the folder's own time stays
        runs.get("strix", "r01")
        version = runs.version
        ok(poll(1)[0] == {"live"} and runs.version == version, "rest: a change deep in a run at rest waits")
        looked, _ = poll(server.REST_LOOK_S)
        ok(runs.version > version and "r00" in looked, "rest: and is seen within its time")
        ok("r00" in poll()[0], "rest: a folder that changed lately is looked into every time")

        poll(server.REST_AFTER_S)
        age(os.path.join(root, "r00"))
        poll(server.REST_LOOK_S)
        poll(server.REST_AFTER_S)
        write(os.path.join(root, "r01", ".state", "todos.json"), {})
        runs.held.clear()
        runs.get("strix", "r01")                        # read for a request before the folder is looked into again
        with mock.patch.object(store, "run_event") as told:
            poll(server.REST_LOOK_S)
        ok(mock.call("strix/r01/plan") in told.call_args_list, "rest: what a request read first is still told to the pages")

        other = over("other", os.path.join(tmp, "rest-other"))
        write(os.path.join(other, "run.json"), {"run_name": "exchanged", "status": "failed", "end_time": "2026-01-02T03:20:00+00:00"})
        age(other, long_ago - 100)
        poll(server.REST_AFTER_S)
        os.rename(os.path.join(root, "r02"), os.path.join(tmp, "rest-gone"))
        os.rename(other, os.path.join(root, "r02"))
        looked, _ = poll()
        ok("r02" in looked and status("r02") == "failed", f"rest: a folder exchanged for another is seen at once ({looked})")

        age(over("new"))
        looked, _ = poll()
        ok("new" in looked and status("new") == "ended", "rest: a new folder is seen at once")
        write(os.path.join(root, "live", "run.json"), {"run_name": "live", "status": "completed", "end_time": "2026-01-02T03:30:00+00:00"})
        poll()
        ok(status("live") == "ended", "rest: a run that ends is right at once")
        shutil.rmtree(os.path.join(root, "r03"))
        poll()
        ok(status("r03") is None, "rest: a run whose folder is gone leaves the list")


def test_right_run(ok, tmp):
    """Each conversation says its run; an unplaced one says when it was; a retried call is read for touches."""
    root = os.path.join(tmp, "right")
    make_run(root, "r1", status="completed", start="2026-01-02T03:00:00+00:00", end="2026-01-02T03:10:00+00:00")
    store = server.LiveStore(max_calls=2)
    runs = server.Runs(store, {"strix_runs_dir": root}, None, "strix")
    runs.poll()
    window = server.requests.window(runs.runs["strix"][0])

    def feed(span, conv, text="hello", **kw):
        store.feed(line(rec(span, conv, lab__caller="strix", gen_ai__input__messages=[msg(text)], **kw)))

    def shown(after=0):
        return {c["id"]: c for c in store.state(after)["conversations"]}

    def counted(c):
        """Rule 3 of the contract, "Whose traffic a conversation is"."""
        first, last = (server.requests.epoch(c[k]) for k in ("first_start", "last_start"))
        return None not in (first, last) and window[0] <= first and last <= window[1]

    feed("p1", "placed", f"you are agent {B}, look")
    feed("i1", "inside", start="2026-01-02T03:04:05Z")
    feed("b1", "before", start="2026-01-02T02:59:59Z")
    feed("a1", "after", start="2026-01-02T03:10:02Z")
    feed("s1", "across", start="2026-01-02T03:09:00Z")
    feed("s2", "across", base=1, start="2026-01-02T03:11:00Z", status="started")
    feed("n1", "no time", start=None)
    seq = store.seq
    ok(shown()["placed"]["run"] is None and "first_start" in shown()["placed"], "run: null until the conversation is placed")
    runs.match()
    got = shown()
    ok(got["placed"]["run"] == {"plugin": "strix", "id": "r1"} and got["placed"]["agent"] == B and "first_start" not in got["placed"], "run: the plugin and run it was placed on")
    ok(shown(seq)["placed"]["run"] == {"plugin": "strix", "id": "r1"}, "run: sent again once it is placed")
    ok({k: counted(c) for k, c in got.items() if c["run"] is None} == {"inside": True, "before": False, "after": False, "across": False, "no time": False},
       "an unplaced conversation counts only when all its calls lie in the run's time")
    for n, at in enumerate(("02:59:00", "03:01:00", "03:02:00", "03:03:00")):
        feed(f"d{n}", "dropped", base=n, start=f"2026-01-02T{at}Z")
    c = shown()["dropped"]
    ok(c["calls_dropped"] == 2 and c["first_time"] == "2026-01-02T03:02:00Z" and (c["first_start"], c["last_start"]) == ("2026-01-02T02:59:00Z", "2026-01-02T03:03:00Z"),
       "first_start: that of a call let go stays known")
    for n, at in enumerate(("03:09:00", "03:01:00", "03:02:00")):
        feed(f"o{n}", "out of order", base=n, start=f"2026-01-02T{at}Z")
    c = shown()["out of order"]
    ok((c["calls_dropped"], c["first_start"], c["last_start"]) == (1, "2026-01-02T03:01:00Z", "2026-01-02T03:09:00Z"), "last_start: that of a call let go stays known too")

    said = [{"role": "assistant", "parts": [{"type": "tool_call", "id": "t1", "name": "exec_command", "arguments": {"cmd": "curl http://target.example/retried"}}]}]
    paths = lambda: [x.get("paths") for x in store.state()["tool_lines"] if x["span_id"] == "p2"]
    feed("p2", "placed", base=1, status="error", gen_ai__output__messages=said)
    runs.touch()
    ok(paths() == [], "retry: a failed attempt has no tool lines")
    feed("p2", "placed", base=1, gen_ai__output__messages=said)
    runs.touch()
    ok(paths() == [["/retried"]], f"retry: the second end line's tool calls get their paths ({paths()})")
    feed("p2", "placed", base=1, gen_ai__output__messages=said)
    ok(store.take_finished("strix") == [], "retry: an end line read again is still no second call")
    count = lambda: [n for agents in runs.touched["r1"].paths.values() for _, n, _ in agents.values()]
    had = count()
    for status in ("error", "ok"):
        feed("p2", "placed", base=1, status=status, gen_ai__output__messages=said)
    runs.touch()
    ok(had == [1] and count() == had and paths() == [["/retried"]], f"retry: a log read again from its start counts no touch twice and keeps the paths ({had}, {count()}, {paths()})")


def test_server(ok, tmp):
    d = os.path.join(tmp, "stream")
    os.mkdir(d)
    log = os.path.join(d, "2026-01-02.jsonl")
    append(log, rec("a1", "c/1 é", new=["hello secret"], reply="r"))
    append(os.path.join(tmp, "outside.js"), b"x")
    port = free_port()
    app = server.App({**server.DEFAULTS, "port": port, "prompt_stream_dir": d}, ["port", "prompt_stream_dir"], ping_s=0.3)
    threading.Thread(target=app.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    app.start_watch()
    clients = []

    def req(*a, **k):
        return again(lambda: req_once(*a, **k))

    def req_once(path, method="GET", host=None, body=None):
        c = http.client.HTTPConnection("127.0.0.1", port)
        try:
            c.sock = dial(port)
            c.sock.settimeout(4)
            c.putrequest(method, path, skip_host=True)
            for h in [f"127.0.0.1:{port}"] if host is None else host:
                c.putheader("Host", h)
            if body:
                c.putheader("Content-Length", str(len(body)))
            c.endheaders(body)
            r = c.getresponse()
            endless = r.status == 200 and path == "/api/events" and method == "GET"     # let in where it should not be: do not wait for its end
            return r.status, dict(r.getheaders()), b"" if endless else r.read()
        finally:
            c.close()

    def events(last=None):
        return again(lambda: events_once(last))

    def events_once(last):
        c = http.client.HTTPConnection("127.0.0.1", port)
        c.sock = dial(port)
        c.sock.settimeout(4)            # also for the events: a ping comes every 0.3 s, so a longer silence is a lost connection
        try:
            c.request("GET", "/api/events", headers={} if last is None else {"Last-Event-ID": str(last)})
            r = c.getresponse()
        except (OSError, http.client.HTTPException):
            c.close()
            raise
        clients.append((c, r))
        return r

    def close(r):
        for c, x in clients:
            if x is r:
                x.close()
                c.close()

    def event(r):
        """The next event as {field: value}, pings left out."""
        out, end = {}, time.monotonic() + 10
        while True:
            x = r.readline()
            if not x or time.monotonic() > end:
                raise TimeoutError("no event")
            x = x.decode().rstrip("\n")
            if not x and out:
                return out
            if x and not x.startswith(":"):
                k, _, v = x.partition(": ")
                out[k] = v

    try:
        ok(until(lambda: app.store.calls), "the watcher feeds the store")
        ok(app.server.server_address[0] == "127.0.0.1", "bound to 127.0.0.1")
        good = [req("/api/info", host=[h])[0] for h in (f"127.0.0.1:{port}", f"localhost:{port}", f"LOCALHOST:{port}")]
        bad = [req(p, m, h)[0] for p in ("/", "/api/state", "/api/events", "/static/app.js") for m in ("GET", "POST")
               for h in ([f"evil.example:{port}"], ["127.0.0.1"], [f"127.0.0.1:{port + 1}"], [], [f"127.0.0.1:{port}", "evil.example"])]
        ok(good == [200] * 3 and set(bad) == {403}, f"Host: only 127.0.0.1 and localhost with the port ({good}, {set(bad)})")
        r = [req("/api/state", m, body=b"{}") for m in ("POST", "PUT", "DELETE", "OPTIONS", "PATCH", "BREW")]
        ok({x[0] for x in r} == {405} and r[0][1]["Allow"] == "GET, HEAD", "other methods: 405")
        g, h = req("/api/info"), req("/api/info", "HEAD")
        ok(h[0] == 200 and h[2] == b"" and h[1]["Content-Length"] == str(len(g[2])), "HEAD: the headers without the body")
        ok(req("/api/events", "HEAD")[0] == 200, "HEAD on the event route ends at once")
        r = events()
        heads = [req("/")[1], g[1], req("/none")[1], req("/", host=["x"])[1], req("/", "POST")[1], req("/static/app.js")[1], dict(r.getheaders())]
        close(r)
        ok(all(x.get("Content-Security-Policy") == "default-src 'self'" and x.get("X-Content-Type-Options") == "nosniff" and x.get("Cache-Control") == "no-store"
               and not any(k.lower().startswith("access-control") for k in x) for x in heads), "every reply has the safety headers and none for CORS")
        raw = []
        for start in ("GET /api/info", "GET /api/info HTTP/x", "GET /" + "a" * 70000 + " HTTP/1.1"):
            def send():
                with dial(port) as c, c.makefile("rb") as f:
                    c.settimeout(4)
                    c.sendall(f"{start}\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
                    return f.readline() + f.read(400)
            try:
                raw.append(again(send))
            except ConnectionError:     # reset after the refusal: what was read of it is lost
                raw.append(b"reset")
        ok(all(x == b"reset" or x.startswith(b"HTTP/1.0 4") and b"default-src 'self'" in x and b"nosniff" in x and b"no-store" in x for x in raw)
           and raw[0] != b"reset", "a malformed or HTTP/0.9 request is refused, with the safety headers")
        info = json.loads(g[2])
        ok(info["version"] == server.__version__ and info["settings"] == ["port", "prompt_stream_dir"] and d.encode() not in g[2] and json.dumps(d)[1:-1].encode() not in g[2],
           "/api/info: the settings' names, not their values")

        st = json.loads(req("/api/state")[2])
        ok(st["reset"] and [c["id"] for c in st["conversations"]] == ["c/1 é"] and b"secret" not in req("/api/state")[2], "/api/state: everything, without message text")
        seq = st["seq"]
        now = json.loads(req(f"/api/state?after={seq}")[2])
        append(log, rec("b1", "c2", new=["x"]))
        until(lambda: "b1" in app.store.calls)
        diff = json.loads(req(f"/api/state?after={seq}")[2])
        ok(not now["reset"] and now["conversations"] == now["calls"] == [] and not diff["reset"] and [c["id"] for c in diff["conversations"]] == ["c2"]
           and [c["span_id"] for c in diff["calls"]] == ["b1"] and diff["seq"] > seq, "/api/state?after: only what changed")
        ok([req("/api/state?after=" + x)[0] for x in ("-1", "x", "1" * 40)] == [400] * 3, "a bad `after`: 400")
        c = req("/api/conversation/c%2F1%20%C3%A9")
        ok(c[0] == 200 and texts(json.loads(c[2])["messages"]) == ["hello secret"] and req("/api/conversation/none")[0] == 404, "/api/conversation: the messages, or 404")

        page = req("/")
        ok(page[0] == 200 and page[1]["Content-Type"].startswith("text/html") and b"/static/app.js" in page[2] and req("/static/base.css")[0] == 200, "the page and its files are served")
        esc = ["../__main__.py", "..%2f__main__.py", "%2e%2e/settings.example.json", "..%5c__main__.py", "..\\settings.example.json", "/etc/passwd", "C:/Windows/win.ini",
               "x/../../settings.example.json", "", ".", "index.html/", "index.html%00.js", "index.html::$DATA", ".hidden.js", "%252e%252e/settings.example.json"]
        ok({req("/static/" + x.replace("\\", "%5C"))[0] for x in esc} == {404}, "no path leaves static/")
        root = os.path.join(tmp, "static")
        os.mkdir(root)
        append(os.path.join(root, "a.py"), b"x")
        append(os.path.join(root, "a.js"), b"x")
        link = True
        try:
            os.symlink(os.path.join(tmp, "outside.js"), os.path.join(root, "l.js"))
        except OSError:                 # Windows without the right to make links
            link = False
        ok(server.static_path("a.js", root) and not server.static_path("a.py", root) and not (link and server.static_path("l.js", root)), "only listed extensions, no link out")

        names = (f"s1{n}" for n in itertools.count())

        def live():
            r = events()
            try:
                for _ in range(4):      # the best of four: a busy machine can hold one up
                    t, name = time.monotonic(), next(names)
                    append(log, rec(name, "c3", new=["x"]))
                    e = event(r)
                    while json.loads(e["data"])["span_id"] != name:     # of a try before this one
                        e = event(r)
                    took = time.monotonic() - t
                    if took < 2:
                        break
                return e, took, r.readline()
            finally:
                close(r)

        e, took, quiet = again(live)
        data = json.loads(e["data"])
        ok(took < 2 and data["conversation"] == "c3" and str(data["seq"]) == e["id"], f"an appended line is an event within 2 s ({took:.2f} s)")
        ok(quiet == b": ping\n", "a quiet stream sends pings")

        def read(last, n):
            r = events(last)
            try:
                return [event(r) for _ in range(n)]
            finally:
                close(r)

        append(log, rec("s2", "c3", new=["x"]), rec("s3", "c3", new=["x"]))
        until(lambda: "s3" in app.store.calls)
        got = [json.loads(x["data"]) for x in again(lambda: read(e["id"], 2))]
        ok([x["span_id"] for x in got] == ["s2", "s3"] and got[0]["seq"] == int(e["id"]) + 1, "Last-Event-ID resumes with nothing lost")
        x = again(lambda: read(5, 1))[0]
        ok(x["event"] == "reset" and int(x["id"]) == app.store.seq, "a Last-Event-ID that is too old gives a reset")

        def free(n):
            """Wait for n free places: the server sees a client leave only when loopback delivers the close, at times many seconds late."""
            return until(lambda: app.clients._value == n, 60)

        def take(n):
            """An event client that takes one of n free places. A try whose reply was lost holds a place until the server sees it closed."""
            def once():
                free(n)
                return events_once(None)
            return again(once)

        ok(free(server.MAX_CLIENTS), "a client that leaves frees its place")
        rs = [take(server.MAX_CLIENTS - n) for n in range(server.MAX_CLIENTS)]
        over = req("/api/events")[0]
        ok([r.status for r in rs] == [200] * 8 and over == 503, "the 9th event client gets 503")
        close(rs[0])
        r = take(1)
        ok(r.status == 200, "and gets in when one leaves")
        for x in rs[1:] + [r]:
            close(x)
        until(lambda: app.clients._value == server.MAX_CLIENTS)

        app.stall_s = 5

        def stalled():
            until(lambda: app.clients._value == server.MAX_CLIENTS, 20)     # after a try before this one
            with dial(port, rcvbuf=2048) as c:
                after = app.store.seq
                with app.store.changed:
                    for _ in range(stream.MAX_EVENTS - 10):
                        app.store._event("conversation", "x" * 250)
                c.sendall(f"GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nLast-Event-ID: {after}\r\n\r\n".encode())
                if not until(lambda: app.clients._value == server.MAX_CLIENTS - 1):
                    raise TimeoutError("the client got no place")
                r = events_once(None)
                try:
                    name = next(names)
                    append(log, rec(name, "c3", new=["x"]))
                    other = json.loads(event(r)["data"])["span_id"] == name and app.clients._value == server.MAX_CLIENTS - 2
                finally:
                    close(r)
                return other, until(lambda: app.clients._value == server.MAX_CLIENTS, 20)

        other, closed = again(stalled)
        ok(other, "a client that does not read holds up neither the watcher nor another client")
        ok(closed, "a client that does not read is closed")
    finally:
        for c, x in clients:
            x.close()
            c.close()
        app.close()


def run():
    counts = [0, 0]

    def ok(cond, name):
        counts[0 if cond else 1] += 1
        if not cond:
            print("FAIL", name)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        for test, args in ((test_store, ()), (test_rebuild, ()), (test_limits, ()), (test_tool_lines, ()), (test_segments, ()), (test_reruns, ()), (test_overtaken, ()), (test_totals, ()), (test_returned, ()), (test_health, (tmp,)), (test_tail, (tmp,)), (test_settings, (tmp,)), (test_app, (tmp,)), (test_first_usage, (tmp,)), (test_resting_runs, (tmp,)), (test_right_run, (tmp,)), (test_server, (tmp,))):
            try:
                test(ok, *args)
            except Exception as e:
                traceback.print_exc()
                ok(False, f"{test.__name__} stopped: {type(e).__name__}")
    return tuple(counts)
