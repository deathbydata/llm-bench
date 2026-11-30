"""runqueue.py - a persistent queue of benchmark runs and the runner that starts them one at a time.

Standalone: every outside effect is injected, so the dashboard (a later unit) wires it to its own process slot.

Public interface
----------------
RunQueue(path, spawn, *, validate=None, busy=None, slot_lock=None, preconditions=None, kill=None, poll=None,
         outcome=None, clock=time.time, sleep=time.sleep, pid_alive=None, proc_created=None, kill_pid=None, tick_s=1.0)

  path               the JSON store (the dashboard uses a git-ignored `.run-queue.json` at the repo root).
  spawn(item)        -> handle.  Starts the item's run; called inside `with slot_lock:`.  The runner reads the optional
                     handle attributes pid, call_id, argv (or args) and proc_created.  The item passed is a copy whose
                     `args` are exactly as stored; the runner adds nothing.
  validate(args)     raises ValueError for bad bench_fit arguments; called on add, edit, duplicate and right before start.
  busy()             -> bool: another call (a manual launch) holds the process slot.  Re-checked inside slot_lock.
  slot_lock          the lock manual launches also take; a manual launch must refuse while `holds_slot()` is true.
  preconditions(item)-> list of reasons not to start (empty = go).  The item copy carries the effective
                     `min_free_ram_gb`.  Default `real_preconditions` (ports 8090/18080, llama-server on 8090, free RAM).
  kill(handle)       kills the process tree of the runner's own child (default: taskkill /T /F on handle.pid).
  poll(handle)       -> None while running, else the exit code (default: handle.poll()).
  outcome(item, handle) -> (state, error, load_failure) once the child ended; state is one of FINISHED.  For an item
                     adopted after a restart it is called with handle None and may return None ("cannot tell").
  clock(), sleep(s)  all time goes through these, so tests run on a fake clock.
  pid_alive(pid, created), proc_created(pid), kill_pid(pid)
                     process identity checks and the pid-tree kill used only for an adopted item (defaults: ctypes
                     OpenProcess + GetProcessTimes, taskkill).

Operations (thread-safe; each returns the queue state dict or raises ValueError; add/duplicate also set state["added"]):
  state() / list(), add(req, front=False), edit(id, req), remove(id), move(id, to), duplicate(id, front=False,
  added_by="user"), clear_finished(), pause(), resume(), cancel_running(), set_settings(req), reset().
  req fields for add: args (required), note, time_limit_min, min_free_ram_gb, added_by; edit: the same without added_by.
  move `to`: "top", "bottom", "up", "down" or an index among the waiting items.  edit/remove/move: waiting items only.
Runner: start() / stop() run tick() on a background thread every tick_s; tick() does one non-blocking step.
  holds_slot() is true while an item of the queue is starting or running (adopted ones included).
"""
import copy
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid

STATES = ("waiting", "starting", "running", "ok", "failed", "timed_out", "cancelled", "skipped", "interrupted")
FINISHED = frozenset(STATES[3:])
ACTIVE = frozenset(("starting", "running"))
SETTINGS_DEFAULT = {"paused": True, "min_free_ram_gb": 13, "settle_s": 45, "precheck_wait_s": 300,
                    "load_retry_wait_s": 90, "default_time_limit_min": 90, "keep_finished": 200}
SETTINGS_RANGE = {"min_free_ram_gb": (0, 1024), "settle_s": (0, 3600), "precheck_wait_s": (0, 86400),
                  "load_retry_wait_s": (0, 3600), "default_time_limit_min": (1, 1440), "keep_finished": (0, 100000)}
ADD_FIELDS = frozenset(("args", "note", "time_limit_min", "min_free_ram_gb", "added_by"))
EDIT_FIELDS = frozenset(("args", "note", "time_limit_min", "min_free_ram_gb"))
ITEM_KEYS = ("id", "added_by", "added_t", "args", "note", "time_limit_min", "min_free_ram_gb", "state", "reason", "error",
             "attempts", "call_id", "pid", "proc_created", "argv", "started_t", "ended_t")
NOTE_MAX = 500
PRECHECK_RETRY_S = 15
BENCH_PORT = 8090
BLOCK_PORTS = (8090, 18080)
VERSION = 1


def _num(v, lo, hi, name, integer=False):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or (integer and not isinstance(v, int)) or v != v:
        raise ValueError(f"{name} must be a {'whole ' if integer else ''}number")
    if not lo <= v <= hi:
        raise ValueError(f"{name} must be between {lo} and {hi}")
    return v


def check_settings(req):
    """Range-check a settings dict (all keys optional); returns the checked values."""
    if not isinstance(req, dict):
        raise ValueError("settings must be an object")
    extra = sorted(set(req) - set(SETTINGS_DEFAULT))
    if extra:
        raise ValueError("unknown setting: " + ", ".join(map(str, extra)))
    out = {}
    for k, v in req.items():
        if k == "paused":
            if not isinstance(v, bool):
                raise ValueError("paused must be true or false")
            out[k] = v
        else:
            lo, hi = SETTINGS_RANGE[k]
            out[k] = _num(v, lo, hi, k, integer=(k != "min_free_ram_gb"))
    return out


def _check_args_shape(args):
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ValueError("args must be a list of strings")
    if len(args) > 200 or any(len(a) > 2000 or "\0" in a for a in args):
        raise ValueError("args too long or contain a NUL")
    return list(args)


def _check_stored(it, i):
    if not isinstance(it, dict):
        raise ValueError(f"item {i} is not an object")
    if not isinstance(it.get("id"), str) or not it["id"]:
        raise ValueError(f"item {i} has no id")
    if it.get("state") not in STATES:
        raise ValueError(f"item {i} has an unknown state {it.get('state')!r}")
    _check_args_shape(it.get("args"))
    if it.get("added_by") not in ("user", "agent"):
        raise ValueError(f"item {i}: added_by must be user or agent")
    note = it.get("note", "")
    if not isinstance(note, str) or len(note) > NOTE_MAX:
        raise ValueError(f"item {i}: bad note")
    _num(it.get("time_limit_min"), 1, 1440, f"item {i} time_limit_min", integer=True)
    if it.get("min_free_ram_gb") is not None:
        _num(it["min_free_ram_gb"], 0, 1024, f"item {i} min_free_ram_gb")
    att = it.get("attempts", 0)
    _num(att, 0, 1000, f"item {i} attempts", integer=True)
    if it.get("pid") is not None:
        _num(it["pid"], 0, 2 ** 32, f"item {i} pid", integer=True)
    out = {k: it.get(k) for k in ITEM_KEYS}
    out.update(note=note, attempts=att)
    return out


def _parse(raw):
    try:
        d = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise ValueError(f"not valid JSON ({e})")
    if not isinstance(d, dict) or not isinstance(d.get("items"), list) or not isinstance(d.get("settings"), dict):
        raise ValueError("expected an object with 'settings' (object) and 'items' (list)")
    if d.get("version") != VERSION:
        raise ValueError(f"unknown version {d.get('version')!r}")
    s = dict(SETTINGS_DEFAULT)
    s.update(check_settings(d["settings"]))
    items, ids = [], set()
    for i, it in enumerate(d["items"]):
        items.append(_check_stored(it, i))
        if it["id"] in ids:
            raise ValueError(f"duplicate item id {it['id']}")
        ids.add(it["id"])
    return {"version": VERSION, "settings": s, "items": items}


def _find(d, iid):
    for it in d["items"]:
        if it["id"] == iid:
            return it
    return None


def _need(d, iid, waiting=False):
    it = _find(d, iid)
    if it is None:
        raise ValueError(f"no queue item with id {iid!r}")
    if waiting and it["state"] != "waiting":
        raise ValueError(f"item {iid} is {it['state']}; only waiting items can be changed")
    return it


def _insert(items, it, front):
    idx = len(items)
    if front:
        idx = next((i for i, x in enumerate(items) if x["state"] == "waiting"), len(items))
    items.insert(idx, it)


# ---------------------------------------------------------------- real process / port / RAM helpers (Windows)
def _k32():
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.restype = wintypes.HANDLE
    k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    k.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    return k


def _proc_query(pid):
    """(creation time in 100-ns ticks since 1601, still running) for pid, or None if it cannot be opened."""
    if os.name != "nt" or isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return None
    import ctypes
    from ctypes import wintypes
    k = _k32()
    h = k.OpenProcess(0x1000, False, pid)              # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return None
    try:
        t = [wintypes.FILETIME() for _ in range(4)]
        if not k.GetProcessTimes(h, *[ctypes.byref(x) for x in t]):
            return None
        code = wintypes.DWORD()
        if not k.GetExitCodeProcess(h, ctypes.byref(code)):
            return None
        return (t[0].dwHighDateTime << 32) | t[0].dwLowDateTime, code.value == 259   # STILL_ACTIVE
    finally:
        k.CloseHandle(h)


def process_created(pid):
    q = _proc_query(pid)
    return q[0] if q else None


def pid_alive(pid, created):
    """True only if pid is running now and was created at `created` (so a reused pid is not mistaken for it)."""
    q = _proc_query(pid)
    return bool(q and q[1] and created is not None and q[0] == created)


def kill_pid_tree(pid):
    subprocess.run(["taskkill", "/PID", str(int(pid)), "/T", "/F"], capture_output=True, timeout=20)


def kill_handle_tree(h):
    pid = getattr(h, "pid", None)
    if isinstance(pid, int) and os.name == "nt":
        kill_pid_tree(pid)
    else:
        h.kill()


def port_listening(port, host="127.0.0.1", timeout=0.5):
    with socket.socket() as s:
        s.settimeout(timeout)
        return s.connect_ex((host, port)) == 0


def _port_re(port):
    return re.compile(rf"--port(?:\s+|\s*=\s*){port}(?!\d)")


def llama_servers_on_port(port=BENCH_PORT):
    """[(pid, command line)] of llama-server processes whose command line names `port`.  Read-only; raises on failure."""
    ps = ("Get-CimInstance Win32_Process -Filter \"Name LIKE 'llama-server%'\" | "
          "Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress")
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True, text=True,
                       timeout=60, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode != 0:
        raise OSError(f"process query failed: {(r.stderr or '').strip()[:200]}")
    out = (r.stdout or "").strip()
    rows = json.loads(out) if out else []
    rows = [rows] if isinstance(rows, dict) else rows
    pat = _port_re(port)
    return [(x.get("ProcessId"), x.get("CommandLine") or "") for x in rows if pat.search(x.get("CommandLine") or "")]


def free_ram_gb():
    import ctypes
    from ctypes import wintypes

    class MS(ctypes.Structure):
        _fields_ = [("dwLength", wintypes.DWORD), ("dwMemoryLoad", wintypes.DWORD), ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong), ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong), ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong), ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
    m = MS()
    m.dwLength = ctypes.sizeof(MS)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
        raise OSError("GlobalMemoryStatusEx failed")
    return m.ullAvailPhys / 2 ** 30


def real_preconditions(item):
    """Reasons not to start now.  Only reads; never stops anything.  The user's own server on 8080 is never a blocker."""
    reasons = []
    for p in BLOCK_PORTS:
        try:
            if port_listening(p):
                reasons.append(f"something is listening on 127.0.0.1:{p}")
        except OSError as e:
            reasons.append(f"could not check port {p}: {e}")
    try:
        for pid, _ in llama_servers_on_port(BENCH_PORT):
            reasons.append(f"a llama-server (pid {pid}) is set to port {BENCH_PORT}")
    except Exception as e:
        reasons.append(f"could not check for llama-server processes: {e}")
    need = item.get("min_free_ram_gb")
    need = SETTINGS_DEFAULT["min_free_ram_gb"] if need is None else need
    try:
        free = free_ram_gb()
        if free < need:
            reasons.append(f"free RAM {free:.1f} GB is below {need} GB")
    except Exception as e:
        reasons.append(f"could not read free RAM: {e}")
    return reasons


# ---------------------------------------------------------------- the queue
class RunQueue:
    def __init__(self, path, spawn, *, validate=None, busy=None, slot_lock=None, preconditions=None, kill=None,
                 poll=None, outcome=None, clock=time.time, sleep=time.sleep, pid_alive=None, proc_created=None,
                 kill_pid=None, tick_s=1.0):
        self.path = os.path.abspath(path)
        self._spawn = spawn
        self._validate = validate or (lambda args: None)
        self._busy = busy or (lambda: False)
        self.slot_lock = slot_lock if slot_lock is not None else threading.Lock()
        self._pre = preconditions or real_preconditions
        self._kill = kill or kill_handle_tree
        self._poll = poll or (lambda h: h.poll())
        self._outcome = outcome or self._default_outcome
        self._clock, self._sleep, self.tick_s = clock, sleep, tick_s
        self._pid_alive = pid_alive or globals()["pid_alive"]
        self._proc_created = proc_created or process_created
        self._kill_pid = kill_pid or kill_pid_tree
        self._lock = threading.RLock()
        self._tick_lock = threading.Lock()
        self._stop_ev = threading.Event()
        self._thread = None
        self._seq = 0
        self.broken = None
        self.last_error = None
        self._clear_run()
        self._not_before = 0.0
        self._retry_id = None
        self._wait = None
        self._data = self._load()

    def _clear_run(self):
        self._cur, self._handle, self._adopted, self._deadline = None, None, False, None
        self._cancel = self._timed_out = self._killed = False

    # -------------------------------------------------- store
    def _fresh(self):
        return {"version": VERSION, "settings": dict(SETTINGS_DEFAULT), "items": []}

    def _load(self):
        try:
            with open(self.path, "rb") as f:
                raw = f.read()
        except FileNotFoundError:
            return self._fresh()
        except OSError as e:
            self.broken = f"cannot read the queue file: {e}"
            return self._fresh()
        try:
            data = _parse(raw)
        except ValueError as e:
            self.broken = f"the queue file is corrupt or of the wrong shape: {e}"
            self._keep_aside(raw)
            return self._fresh()
        changed, now = False, self._clock()
        for it in data["items"]:
            if it["state"] not in ACTIVE:
                continue
            changed = True
            data["settings"]["paused"] = True
            if self._cur is None and it["state"] == "running" and self._alive(it.get("pid"), it.get("proc_created")):
                self._cur, self._adopted = it["id"], True
                it["reason"] = "adopted after a restart: waiting for its process to end"
            else:
                it.update(state="interrupted", ended_t=now, reason=f"the queue restarted while this item was {it['state']}")
        if changed:
            try:
                self._save(data)
            except OSError as e:
                self.last_error = f"could not save after restart recovery: {e}"
        return data

    def _keep_aside(self, raw):
        folder, base = os.path.split(self.path)
        try:
            for n in os.listdir(folder):
                if n.startswith(base + ".corrupt-"):
                    with open(os.path.join(folder, n), "rb") as f:
                        if f.read() == raw:
                            return
            dst = stem = os.path.join(folder, f"{base}.corrupt-{time.strftime('%Y%m%d-%H%M%S')}")
            k = 1
            while os.path.exists(dst):
                dst, k = f"{stem}-{k}", k + 1
            with open(dst, "xb") as f:
                f.write(raw)
        except OSError as e:
            self.last_error = f"could not keep the broken file aside: {e}"

    def _save(self, data):
        folder = os.path.dirname(self.path)
        os.makedirs(folder, exist_ok=True)
        self._seq += 1
        tmp = os.path.join(folder, f".{os.path.basename(self.path)}.tmp-{os.getpid()}-{self._seq}")
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=1)
                f.flush()
                os.fsync(f.fileno())
            for k in range(5):
                try:
                    os.replace(tmp, self.path)
                    break
                except PermissionError:          # a reader has the file open for a moment (Windows)
                    if k == 4:
                        raise
                    time.sleep(0.05)
        except BaseException:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise

    def _commit(self, data):
        keep = data["settings"]["keep_finished"]
        fin = [it for it in data["items"] if it["state"] in FINISHED]
        if keep and len(fin) > keep:
            fin.sort(key=lambda it: (it.get("ended_t") or 0, it.get("added_t") or 0))
            drop = {it["id"] for it in fin[:len(fin) - keep]}
            data["items"] = [it for it in data["items"] if it["id"] not in drop]
        self._save(data)
        self._data = data

    # -------------------------------------------------- operations
    def state(self):
        with self._lock:
            d = self._data
            return {"path": self.path, "broken": self.broken, "paused": bool(d["settings"]["paused"] or self.broken),
                    "settings": dict(d["settings"]), "items": copy.deepcopy(d["items"]), "current": self._cur,
                    "adopted": self._adopted, "holds_slot": self._cur is not None, "waiting_on": copy.deepcopy(self._wait),
                    "not_before": self._not_before, "last_error": self.last_error,
                    "runner_alive": bool(self._thread and self._thread.is_alive())}

    list = state

    def holds_slot(self):
        return self._cur is not None

    def _edit(self, fn):
        with self._lock:
            if self.broken:
                raise ValueError(f"{self.broken}; reset the queue to start fresh")
            d = copy.deepcopy(self._data)
            added = fn(d)
            self._commit(d)
            st = self.state()
            if added:
                st["added"] = added
            return st

    def _fields(self, req, allowed):
        if not isinstance(req, dict):
            raise ValueError("the request must be an object")
        extra = sorted(set(req) - allowed)
        if extra:
            raise ValueError("unknown field: " + ", ".join(map(str, extra)))
        out = {}
        if "args" in req:
            out["args"] = _check_args_shape(req["args"])
            self._validate(list(out["args"]))
        if "note" in req:
            if not isinstance(req["note"], str) or len(req["note"]) > NOTE_MAX:
                raise ValueError(f"note must be text of at most {NOTE_MAX} characters")
            out["note"] = req["note"].replace("\0", "")
        if "time_limit_min" in req:
            out["time_limit_min"] = _num(req["time_limit_min"], 1, 1440, "time_limit_min", integer=True)
        if "min_free_ram_gb" in req:
            v = req["min_free_ram_gb"]
            out["min_free_ram_gb"] = None if v is None else _num(v, 0, 1024, "min_free_ram_gb")
        if "added_by" in req:
            if req["added_by"] not in ("user", "agent"):
                raise ValueError("added_by must be user or agent")
            out["added_by"] = req["added_by"]
        return out

    def _new_item(self, d, f):
        it = {k: None for k in ITEM_KEYS}
        it.update(id=time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6], added_by="user", added_t=self._clock(),
                  note="", time_limit_min=d["settings"]["default_time_limit_min"], state="waiting", attempts=0)
        it.update(f)
        return it

    def add(self, req, front=False):
        f = self._fields(req, ADD_FIELDS)
        if "args" not in f:
            raise ValueError("args is required")

        def fn(d):
            it = self._new_item(d, f)
            _insert(d["items"], it, front)
            return it["id"]
        return self._edit(fn)

    def edit(self, item_id, req):
        f = self._fields(req, EDIT_FIELDS)
        return self._edit(lambda d: _need(d, item_id, waiting=True).update(f))

    def remove(self, item_id):
        def fn(d):
            it = _need(d, item_id, waiting=True)
            d["items"].remove(it)
        return self._edit(fn)

    def move(self, item_id, to):
        def fn(d):
            it = _need(d, item_id, waiting=True)
            slots = [i for i, x in enumerate(d["items"]) if x["state"] == "waiting"]
            order = [d["items"][i] for i in slots]
            k = order.index(it)
            order.pop(k)
            if to in ("top", "front"):
                n = 0
            elif to in ("bottom", "back"):
                n = len(order)
            elif to == "up":
                n = max(0, k - 1)
            elif to == "down":
                n = min(len(order), k + 1)
            elif isinstance(to, int) and not isinstance(to, bool):
                n = max(0, min(len(order), to))
            else:
                raise ValueError("move to must be top, bottom, up, down or a position")
            order.insert(n, it)
            for i, x in zip(slots, order):
                d["items"][i] = x
        return self._edit(fn)

    def duplicate(self, item_id, front=False, added_by="user"):
        with self._lock:
            src = _need(self._data, item_id)
            req = {"args": list(src["args"]), "note": src.get("note") or "", "time_limit_min": src["time_limit_min"],
                   "min_free_ram_gb": src.get("min_free_ram_gb"), "added_by": added_by}
        f = self._fields(req, ADD_FIELDS)

        def fn(d):
            it = self._new_item(d, f)
            _insert(d["items"], it, front)
            return it["id"]
        return self._edit(fn)

    def clear_finished(self):
        def fn(d):
            d["items"] = [it for it in d["items"] if it["state"] not in FINISHED]
        return self._edit(fn)

    def pause(self):
        with self._lock:
            if self.broken:
                return self.state()
            self._wait = None
            return self._edit(lambda d: d["settings"].update(paused=True))

    def resume(self):
        return self._edit(lambda d: d["settings"].update(paused=False))

    def set_settings(self, req):
        s = check_settings(req)
        return self._edit(lambda d: d["settings"].update(s))

    def reset(self):
        """The only way out of a broken file: write a new empty, paused queue (the bad file was kept aside on load)."""
        with self._lock:
            if self._cur is not None:
                raise ValueError("an item of the queue is running; cancel it first")
            d = self._fresh()
            self._save(d)
            self._data, self.broken, self._wait, self._retry_id, self._not_before = d, None, None, None, 0.0
            return self.state()

    def cancel_running(self):
        with self._lock:
            if self._cur is None:
                raise ValueError("no queue item is running")
            self._cancel = True
            h, adopted = self._handle, self._adopted
            it = copy.deepcopy(_find(self._data, self._cur)) or {}
        if adopted:
            if self._alive(it.get("pid"), it.get("proc_created")):     # re-verify pid + creation time right before
                self._kill_pid(it["pid"])
        elif h is not None:
            self._kill(h)
        # still starting (no handle yet): the runner kills it as soon as spawn returns
        return self.state()

    # -------------------------------------------------- runner
    def start(self):
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop_ev.clear()
            self._thread = threading.Thread(target=self._loop, name="runqueue", daemon=True)
            self._thread.start()

    def stop(self, timeout=10):
        """Stop the runner thread (a running child is left running and watched again after start())."""
        self._stop_ev.set()
        t = self._thread
        if t is not None and t is not threading.current_thread():
            t.join(timeout)

    def _loop(self):
        while not self._stop_ev.is_set():
            self.tick()
            self._sleep(self.tick_s)

    def tick(self):
        """One non-blocking step.  Calls from several threads are serialised (a concurrent call returns at once)."""
        if not self._tick_lock.acquire(blocking=False):
            return False
        try:
            if self._cur is not None:
                self._watch()
            else:
                self._maybe_start()
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}"
        finally:
            self._tick_lock.release()
        return True

    def _alive(self, pid, created):
        try:
            return isinstance(pid, int) and not isinstance(pid, bool) and created is not None and bool(self._pid_alive(pid, created))
        except Exception:
            return False

    def _default_outcome(self, item, handle):
        if handle is None:
            return None
        rc = self._poll(handle)
        return ("ok", None, False) if rc == 0 else ("failed", f"exit code {rc}", False)

    def _safe_outcome(self, it, h):
        try:
            r = self._outcome(copy.deepcopy(it), h)
            if r is None:
                return None
            state, err, lf = r
            return (state if state in FINISHED else "failed"), err, bool(lf)
        except Exception as e:
            return "failed", f"outcome check raised: {e}", False

    def _gate(self, now):
        if self.broken:
            return "broken"
        if self._data["settings"]["paused"]:
            return "paused"
        if self._cur is not None:
            return "running"
        if now < self._not_before:
            return "settle"
        return None

    def _finish_skip(self, iid, msg):
        with self._lock:
            d = copy.deepcopy(self._data)
            it = _find(d, iid)
            if it is not None and it["state"] == "waiting":
                it.update(state="skipped", reason=msg, ended_t=self._clock())
                self._commit(d)
            if self._retry_id == iid:
                self._retry_id = None

    def _maybe_start(self):
        now = self._clock()
        with self._lock:
            why = self._gate(now)
            if why:
                if why != "settle":
                    self._wait = None
                return
            it = None
            if self._retry_id is not None:
                it = _find(self._data, self._retry_id)
                if it is None or it["state"] != "waiting":
                    it, self._retry_id = None, None
            if it is None:
                it = next((x for x in self._data["items"] if x["state"] == "waiting"), None)
            if it is None:
                self._wait = None
                return
            it, s = copy.deepcopy(it), dict(self._data["settings"])
        if self._busy():
            with self._lock:
                self._wait = None
            return
        try:
            _check_args_shape(it["args"])
            self._validate(list(it["args"]))
        except ValueError as e:
            self._finish_skip(it["id"], f"arguments no longer valid: {e}")
            return
        probe = dict(it, min_free_ram_gb=s["min_free_ram_gb"] if it.get("min_free_ram_gb") is None else it["min_free_ram_gb"])
        try:
            reasons = [str(r) for r in (self._pre(probe) or [])]
        except Exception as e:
            reasons = [f"precondition check raised: {e}"]
        if reasons:
            with self._lock:
                w = self._wait if self._wait and self._wait["id"] == it["id"] else {"id": it["id"], "since": now}
                w["reasons"] = reasons
                self._wait = w
                if now - w["since"] >= s["precheck_wait_s"]:
                    self._wait = None
                    self._finish_skip(it["id"], f"not started: preconditions still unmet after {s['precheck_wait_s']} s: "
                                      + "; ".join(reasons))
                else:
                    self._not_before = now + PRECHECK_RETRY_S
            return
        with self.slot_lock:
            if self._busy():
                return
            with self._lock:
                self._wait = None
                cur = _find(self._data, it["id"])
                if self._gate(self._clock()) or cur is None or cur["state"] != "waiting" or cur["args"] != it["args"]:
                    return
                d = copy.deepcopy(self._data)
                x = _find(d, it["id"])
                x.update(state="starting", attempts=(x.get("attempts") or 0) + 1, started_t=now, ended_t=None, pid=None,
                         proc_created=None, argv=None, call_id=None, reason=None)
                self._commit(d)                       # saved as starting before spawn: a crash cannot start it twice
                self._clear_run()
                self._cur = x["id"]
                if self._retry_id == x["id"]:
                    self._retry_id = None
                item = copy.deepcopy(x)
            try:
                h = self._spawn(item)
            except Exception as e:
                self._end(("failed", f"could not start: {e}", False), retry=False)
                return
        pid = getattr(h, "pid", None)
        created = getattr(h, "proc_created", None)
        if created is None and isinstance(pid, int):
            try:
                created = self._proc_created(pid)
            except Exception:
                created = None
        argv = getattr(h, "argv", None) or getattr(h, "args", None)
        with self._lock:
            d = copy.deepcopy(self._data)
            x = _find(d, item["id"])
            if x is not None:
                x.update(state="running", pid=pid, proc_created=created, call_id=getattr(h, "call_id", None),
                         argv=[str(a) for a in argv] if isinstance(argv, (list, tuple)) else argv)
            self._handle, self._deadline = h, now + item["time_limit_min"] * 60
            cancel = self._cancel
            try:
                self._commit(d)
            except OSError as e:
                self._data, self.last_error = d, f"could not save the running item: {e}"
        if cancel:
            self._kill(h)

    def _watch(self):
        now = self._clock()
        with self._lock:
            it = copy.deepcopy(_find(self._data, self._cur))
        if it is None:
            with self._lock:
                self._clear_run()
            return
        if self._adopted:
            if self._alive(it.get("pid"), it.get("proc_created")):
                return
            if self._cancel:
                return self._end(("cancelled", "cancelled by request (adopted process)", False))
            r = self._safe_outcome(it, None)
            if r is None or r[2] or r[0] == "failed" and r[1] and r[1].startswith("outcome check raised"):
                r = ("interrupted", "its process ended while the queue was restarting; outcome unknown", False)
            return self._end(r)
        h = self._handle
        if h is None:
            return
        rc = self._poll(h)
        if rc is None and not self._killed and self._deadline is not None and now >= self._deadline:
            self._timed_out = self._killed = True
            self._kill(h)
            rc = self._poll(h)
        if rc is None:
            return
        if self._cancel:
            return self._end(("cancelled", "cancelled by request", False))
        if self._timed_out:
            return self._end(("timed_out", f"time limit of {it['time_limit_min']} min reached; killed", False))
        r = self._safe_outcome(it, h) or ("failed", f"exit code {rc}", False)
        if r[2] and it.get("attempts") == 1:
            return self._end(r, retry=True)
        if r[2]:
            r = ("failed", r[1], False)
        self._end(r)

    def _end(self, r, retry=False):
        state, err, _ = r
        now = self._clock()
        with self._lock:
            s = self._data["settings"]
            d = copy.deepcopy(self._data)
            it = _find(d, self._cur)
            if it is not None:
                if retry:
                    d["items"].remove(it)
                    it.update(state="waiting", error=err, pid=None, proc_created=None, ended_t=None,
                              reason=f"model load failed; starting it once more after {s['load_retry_wait_s']} s")
                    _insert(d["items"], it, front=True)
                else:
                    it.update(state=state, error=err, ended_t=now)
            self._commit(d)                           # on a save error the item stays current and is retried next tick
            iid = self._cur
            self._clear_run()
            if retry:
                self._retry_id, self._not_before = iid, now + s["load_retry_wait_s"]
            else:
                self._not_before = now + s["settle_s"]


# ---------------------------------------------------------------- self-test
_CHECKS = [0]


def selftest():
    """The queue store and runner on a fake clock with fake spawn/kill; real processes only `python -c sleep`."""
    import tempfile
    fails = []

    def chk(c, m):
        _CHECKS[0] += 1
        if not c:
            fails.append(m)
    root = tempfile.mkdtemp(prefix="runqueue-selftest-")
    children, envs = [], []

    def child():
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        children.append(p)
        return p

    class FH:
        def __init__(s, item, n):
            s.item, s.rc, s.pid, s.call_id = item, None, None, f"call-{n}"
            s.argv = ["bench_fit.py", *item["args"], "--viz", "on"]

        def poll(s):
            return s.rc

    class Env:
        def __init__(s, sub, **kw):
            os.makedirs(os.path.join(root, sub), exist_ok=True)
            s.path = os.path.join(root, sub, "q.json")
            s.t = [1000.0]
            s.spawned, s.kills, s.pid_kills, s.bad, s.seen_ram, s.reasons = [], [], [], [], [], []
            s.busy_v = s.reject = False
            s.result = lambda item, h: ("ok", None, False)
            s.kw = kw
            envs.append(s)
            s.q = RunQueue(s.path, s.spawn, **dict(dict(
                busy=lambda: s.busy_v, preconditions=s.pre, kill=s.kill, outcome=lambda i, h: s.result(i, h),
                validate=s.val, clock=lambda: s.t[0], sleep=lambda x: None, kill_pid=s.kpid), **kw))

        def val(s, args):
            if s.reject or "--bad" in args:
                raise ValueError("rejected by validate")

        def pre(s, item):
            s.seen_ram.append(item["min_free_ram_gb"])
            return list(s.reasons)

        def spawn(s, item):
            st = s.q.state()
            if st["paused"] or st["broken"] or s.busy_v:
                s.bad.append("spawn while paused, broken or busy")
            if any(h.rc is None for h in s.spawned):
                s.bad.append("two items at once")
            with open(s.path, encoding="utf-8") as f:
                if {i["id"]: i["state"] for i in json.load(f)["items"]}.get(item["id"]) != "starting":
                    s.bad.append("item not saved as starting before spawn")
            h = FH(item, len(s.spawned))
            s.spawned.append(h)
            return h

        def kill(s, h):
            if h is not s.q._handle or h not in s.spawned:
                s.bad.append("kill called with a handle that is not the runner's own running child")
            s.kills.append(h)
            if h.rc is None:
                h.rc = 1

        def kpid(s, pid):
            s.pid_kills.append(pid)
            for p in children:
                if p.pid == pid:
                    p.kill()
                    p.wait()

        def adv(s, dt):
            s.t[0] += dt
            s.q.tick()

        def st(s, iid):
            return next((i for i in s.q.state()["items"] if i["id"] == iid), None)

        def add(s, model, **kw):
            return s.q.add(dict({"args": ["--model", model]}, **kw))["added"]

    def raises(fn):
        try:
            fn()
        except ValueError:
            return True
        return False

    def waiting(e):
        return [i["id"] for i in e.q.state()["items"] if i["state"] == "waiting"]

    try:
        # 1. missing file, request checks, reload
        e = Env("basic")
        st = e.q.state()
        chk(st["paused"] and not st["broken"] and st["items"] == [] and st["settings"] == SETTINGS_DEFAULT,
            "a missing file is an empty, paused queue with the default settings")
        a = e.add("m1", note="first")
        b = e.add("m2", added_by="agent", time_limit_min=5, min_free_ram_gb=20)
        e.adv(1)
        chk(not e.spawned, "nothing starts while paused")
        for name, fn in [("unknown add field", lambda: e.q.add({"args": [], "bogus": 1})),
                         ("unknown edit field", lambda: e.q.edit(a, {"state": "ok"})),
                         ("unknown setting", lambda: e.q.set_settings({"speed": 1})),
                         ("settle_s -1", lambda: e.q.set_settings({"settle_s": -1})),
                         ("keep_finished 1.5", lambda: e.q.set_settings({"keep_finished": 1.5})),
                         ("paused 0", lambda: e.q.set_settings({"paused": 0})),
                         ("time limit 0", lambda: e.q.add({"args": [], "time_limit_min": 0})),
                         ("time limit 1441", lambda: e.q.add({"args": [], "time_limit_min": 1441})),
                         ("note 501", lambda: e.q.add({"args": [], "note": "x" * 501})),
                         ("args not a list", lambda: e.q.add({"args": "--model m"})),
                         ("no args", lambda: e.q.add({"note": "x"})),
                         ("validate on add", lambda: e.q.add({"args": ["--bad"]})),
                         ("validate on edit", lambda: e.q.edit(a, {"args": ["--bad"]})),
                         ("added_by", lambda: e.q.add({"args": [], "added_by": "root"})),
                         ("unknown id", lambda: e.q.remove("nope"))]:
            chk(raises(fn), f"refused: {name}")
        chk(len(e.q.state()["items"]) == 2, "refused requests change nothing")
        r = Env("basic").q
        it = next(i for i in r.state()["items"] if i["id"] == b)
        chk(it["added_by"] == "agent" and it["time_limit_min"] == 5 and it["min_free_ram_gb"] == 20 and it["state"] == "waiting"
            and r.state()["items"][0]["time_limit_min"] == 90 and r.state()["items"][0]["note"] == "first",
            "items survive a reload with their fields")

        # 2. one at a time, saved as starting before spawn, exact args, settle gap
        e.q.resume()
        e.adv(0)
        chk(len(e.spawned) == 1 and e.spawned[0].item["id"] == a and e.spawned[0].item["args"] == ["--model", "m1"],
            "the first waiting item starts with its args exactly as stored")
        x = e.st(a)
        chk(e.q.holds_slot() and x["state"] == "running" and x["call_id"] == "call-0" and x["attempts"] == 1
            and x["argv"] == ["bench_fit.py", "--model", "m1", "--viz", "on"], "the running item records call id, argv, attempts")
        e.adv(1)
        chk(len(e.spawned) == 1, "a second item does not start while one runs")
        e.spawned[0].rc = 0
        e.adv(1)
        chk(e.st(a)["state"] == "ok" and e.st(a)["ended_t"] == e.t[0] and not e.q.holds_slot(), "an ended item is recorded ok")
        e.adv(44)
        chk(len(e.spawned) == 1, "settle gap: nothing starts before settle_s")
        e.adv(1)
        chk(len(e.spawned) == 2 and e.spawned[1].item["id"] == b, "the next item starts after the settle gap")
        chk(e.seen_ram[0] == 13 and e.seen_ram[-1] == 20, "preconditions see the item's RAM override or the default")

        # 3. pause: the current item finishes, nothing new starts
        c = e.add("m3")
        e.q.pause()
        e.spawned[1].rc = 0
        e.adv(1)
        chk(e.st(b)["state"] == "ok", "pause lets the current item finish and be recorded")
        e.adv(500)
        chk(len(e.spawned) == 2, "pause starts nothing new")

        # 4. busy(), also when it turns true between the first check and the one inside slot_lock
        e.q.resume()
        e.busy_v = True
        e.adv(1)
        chk(len(e.spawned) == 2 and not e.q.holds_slot(), "nothing starts while busy()")
        calls = [0]

        def flip():
            calls[0] += 1
            return calls[0] >= 2
        e.q._busy = flip
        e.adv(1)
        chk(len(e.spawned) == 2 and e.st(c)["state"] == "waiting" and calls[0] == 2, "busy() turning true is caught inside slot_lock")
        e.q._busy = lambda: e.busy_v
        e.busy_v = False
        e.adv(1)
        chk(len(e.spawned) == 3 and e.spawned[2].item["id"] == c, "starts once busy() is clear")

        # 5. non-waiting items cannot be changed; cancel then carry on
        d1 = e.add("m4")
        for name, fn in [("edit running", lambda: e.q.edit(c, {"note": "x"})), ("remove running", lambda: e.q.remove(c)),
                         ("move running", lambda: e.q.move(c, "top")), ("remove finished", lambda: e.q.remove(a)),
                         ("edit finished", lambda: e.q.edit(a, {"note": "x"})), ("move finished", lambda: e.q.move(a, 0))]:
            chk(raises(fn), f"refused: {name}")
        h = e.spawned[2]
        e.q.cancel_running()
        chk(e.kills == [h], "cancel kills only the running item's own child")
        e.adv(1)
        chk(e.st(c)["state"] == "cancelled" and not e.q.holds_slot(), "a cancelled item is recorded cancelled")
        e.adv(45)
        chk(len(e.spawned) == 4 and e.spawned[3].item["id"] == d1, "the queue carries on after a cancel")
        e.spawned[3].rc = 0
        e.adv(1)
        chk(raises(e.q.cancel_running), "cancel with nothing running is refused")

        # 6. front, move, edit, duplicate, remove, clear_finished
        e.q.pause()
        x1, x2 = e.add("m5"), e.add("m6")
        x3 = e.q.add({"args": ["--model", "m7"]}, front=True)["added"]
        chk(waiting(e) == [x3, x1, x2], "add at the front")
        e.q.move(x2, "top")
        e.q.move(x3, "down")
        chk(waiting(e) == [x2, x1, x3], f"move top / down: {waiting(e)}")
        e.q.move(x2, 2)
        chk(waiting(e) == [x1, x3, x2], "move to a position")
        e.q.edit(x1, {"note": "edited", "time_limit_min": 7, "min_free_ram_gb": None})
        chk(e.st(x1)["note"] == "edited" and e.st(x1)["time_limit_min"] == 7, "edit a waiting item")
        dup = e.q.duplicate(a)["added"]
        chk(e.st(dup)["state"] == "waiting" and e.st(dup)["args"] == ["--model", "m1"] and e.st(dup)["attempts"] == 0
            and dup != a, "duplicate a finished item as a new waiting one")
        e.q.remove(x3)
        chk(e.st(x3) is None, "remove a waiting item")
        e.q.clear_finished()
        chk(not [i for i in e.q.state()["items"] if i["state"] in FINISHED] and len(e.q.state()["items"]) == 3,
            "clear_finished keeps only unfinished items")

        # 7. preconditions: recheck every 15 s, skip after precheck_wait_s; validate failure right before start
        p = Env("pre")
        p.q.set_settings({"paused": False, "settle_s": 0})
        i1, i2 = p.add("m1"), p.add("m2")
        p.reasons = ["something is listening on 127.0.0.1:8090"]
        p.adv(0)
        chk(not p.spawned and p.q.state()["waiting_on"]["reasons"] == p.reasons, "an unmet precondition holds the start")
        n0 = len(p.seen_ram)
        p.adv(10)
        chk(len(p.seen_ram) == n0, "preconditions are not rechecked sooner than 15 s")
        p.adv(5)
        chk(len(p.seen_ram) == n0 + 1, "preconditions are rechecked after 15 s")
        for _ in range(18):
            p.adv(15)
        chk(p.st(i1)["state"] == "waiting" and not p.spawned, "still waiting before precheck_wait_s")
        p.adv(15)
        chk(p.st(i1)["state"] == "skipped" and "8090" in (p.st(i1)["reason"] or "") and not p.spawned,
            "after precheck_wait_s the item is skipped with the reasons")
        p.reasons = []
        p.adv(1)
        chk(len(p.spawned) == 1 and p.spawned[0].item["id"] == i2, "the next item starts once the preconditions are met")
        p.spawned[0].rc = 0
        p.adv(1)
        i3 = p.add("m3")
        p.reject = True
        p.adv(1)
        chk(p.st(i3)["state"] == "skipped" and "rejected" in (p.st(i3)["reason"] or "") and len(p.spawned) == 1,
            "args failing validate right before start: skipped with the message, not spawned")
        p.reject = False

        # 8. time limit
        t = Env("limit")
        t.q.set_settings({"paused": False})
        j = t.add("m1", time_limit_min=1)
        t.adv(0)
        t.adv(59)
        chk(not t.kills and t.st(j)["state"] == "running", "no kill before the time limit")
        t.adv(2)
        chk(t.kills == [t.spawned[0]] and t.st(j)["state"] == "timed_out", "time limit: own child killed, recorded timed_out")

        # 9. load failure: retried exactly once after load_retry_wait_s
        lf = Env("retry")
        lf.q.set_settings({"paused": False, "settle_s": 0})
        k, k2 = lf.add("m1"), lf.add("m2")
        lf.result = lambda item, h: ("failed", "error: failed to load model", True)
        lf.adv(0)
        lf.spawned[0].rc = 1
        lf.adv(1)
        chk(lf.st(k)["state"] == "waiting" and lf.st(k)["attempts"] == 1 and len(lf.spawned) == 1, "a first load failure waits to retry")
        lf.adv(89)
        chk(len(lf.spawned) == 1, "the retry waits load_retry_wait_s")
        lf.adv(1)
        chk(len(lf.spawned) == 2 and lf.spawned[1].item["id"] == k and lf.st(k)["attempts"] == 2, "the same item starts once more")
        lf.spawned[1].rc = 1
        lf.adv(1)
        chk(lf.st(k)["state"] == "failed" and "failed to load" in (lf.st(k)["error"] or ""), "a second load failure is recorded failed")
        lf.result = lambda item, h: ("ok", None, False)
        lf.adv(0)
        chk(len(lf.spawned) == 3 and lf.spawned[2].item["id"] == k2, "no third attempt; the queue moves on")

        # 10. trim finished items
        tr = Env("trim")
        tr.q.set_settings({"paused": False, "settle_s": 0, "keep_finished": 2})
        ids = [tr.add(f"m{n}") for n in range(4)]
        for _ in range(4):
            tr.adv(1)
            tr.spawned[-1].rc = 0
            tr.adv(1)
        fin = [i["id"] for i in tr.q.state()["items"] if i["state"] in FINISHED]
        chk(len(tr.spawned) == 4 and fin == ids[2:], f"keep_finished trims the oldest finished items: {fin}")

        # 11. corrupt, truncated, wrong-shape files start nothing and are kept aside
        src = Env("src")
        src.add("m1")
        with open(src.path, "rb") as f:
            good = f.read()
        wrong_item = json.loads(good)
        wrong_item["items"][0]["state"] = "bogus"
        for name, raw in [("corrupt", b"{not json at all"), ("truncated", good[:len(good) // 2]),
                          ("wrong-shape", b'{"version": 1, "settings": {}, "items": "x"}'), ("list", b"[]"),
                          ("bad-item", json.dumps(wrong_item).encode())]:
            sub = "bad-" + name
            os.makedirs(os.path.join(root, sub))
            path = os.path.join(root, sub, "q.json")
            with open(path, "wb") as f:
                f.write(raw)
            bq = Env(sub)
            st = bq.q.state()
            chk(st["broken"] and st["paused"], f"{name}: loads as broken and paused")
            chk(raises(bq.q.resume) and raises(lambda: bq.q.add({"args": []})) and raises(lambda: bq.q.set_settings({"paused": False})),
                f"{name}: resume, add and settings are refused")
            bq.adv(1000)
            bq.q.pause()
            Env(sub)
            copies = [n for n in os.listdir(os.path.join(root, sub)) if n.startswith("q.json.corrupt-")]
            with open(path, "rb") as f:
                same = f.read() == raw
            with open(os.path.join(root, sub, copies[0]) if copies else path, "rb") as f:
                kept = f.read() == raw
            chk(not bq.spawned and same and len(copies) == 1 and kept, f"{name}: nothing started, file kept, copied aside once")
            bq.q.reset()
            with open(path, "rb") as f:
                fresh = _parse(f.read())
            chk(not bq.q.state()["broken"] and bq.q.state()["paused"] and fresh["items"] == [], f"{name}: reset makes a new empty paused file")

        # 12. restart: items saved starting/running are never started again
        def saved(sub, state, pid=None, created=None):
            r = Env(sub)
            iid = r.add("r")
            r.add("next")
            with open(r.path, encoding="utf-8") as f:
                dd = json.load(f)
            dd["items"][0].update(state=state, pid=pid, proc_created=created, attempts=1, started_t=1.0)
            dd["settings"]["paused"] = False
            with open(r.path, "w", encoding="utf-8") as f:
                json.dump(dd, f)
            return iid
        iid = saved("rs-starting", "starting")
        r = Env("rs-starting")
        chk(r.st(iid)["state"] == "interrupted" and r.q.state()["paused"] and not r.q.holds_slot(), "starting after a restart: interrupted, paused")
        r.q.resume()
        r.adv(1)
        chk(len(r.spawned) == 1 and r.spawned[0].item["id"] != iid, "a starting item is not started again; the next one runs")

        p1 = child()
        iid = saved("rs-alive", "running", p1.pid, process_created(p1.pid))
        r = Env("rs-alive")
        st = r.q.state()
        chk(r.st(iid)["state"] == "running" and st["adopted"] and r.q.holds_slot() and st["paused"], "a live pid with the same creation time is adopted")
        r.q.resume()
        r.adv(100)
        chk(not r.spawned and p1.poll() is None, "an adopted item holds the slot; its process is left alone")
        r.q.cancel_running()
        chk(r.pid_kills == [p1.pid] and not r.kills, "cancel on an adopted item kills only its verified pid")
        r.adv(1)
        chk(r.st(iid)["state"] == "cancelled" and not r.q.holds_slot(), "the adopted item is recorded cancelled")
        r.adv(45)
        chk(len(r.spawned) == 1 and r.spawned[0].item["id"] != iid, "the cancelled adopted item is not started again")

        p2 = child()
        iid = saved("rs-ends", "running", p2.pid, process_created(p2.pid))
        r = Env("rs-ends")
        r.result = lambda i, h: None if h is None else ("ok", None, False)
        r.q.resume()
        r.adv(1)
        chk(r.st(iid)["state"] == "running" and not r.spawned, "the adopted item waits while its pid lives")
        p2.kill()
        p2.wait()
        r.adv(1)
        chk(r.st(iid)["state"] == "interrupted" and not r.spawned and not r.pid_kills, "an adopted pid that ends is recorded interrupted")
        r.adv(45)
        chk(len(r.spawned) == 1 and r.spawned[0].item["id"] != iid, "after the adopted item the next one runs, not it")

        p3 = child()
        c3 = process_created(p3.pid)
        p3.kill()
        p3.wait()
        iid = saved("rs-dead", "running", p3.pid, c3)
        r = Env("rs-dead")
        chk(r.st(iid)["state"] == "interrupted" and r.q.state()["paused"] and not r.q.holds_slot(), "a dead pid: interrupted, paused")

        p4 = child()
        iid = saved("rs-reused", "running", p4.pid, process_created(p4.pid) + 1)
        r = Env("rs-reused")
        chk(r.st(iid)["state"] == "interrupted" and not r.q.holds_slot() and raises(r.q.cancel_running)
            and not r.pid_kills and p4.poll() is None, "a reused pid (other creation time) is not adopted and never killed")

        # 13. atomic write
        aw = Env("atomic")
        ai = aw.add("a")
        with open(aw.path, "rb") as f:
            before = f.read()
        real_fsync = os.fsync

        def boom(fd):
            raise OSError("simulated crash during the write")
        os.fsync = boom
        try:
            try:
                aw.add("b")
                chk(False, "a failed write raises")
            except OSError:
                pass
        finally:
            os.fsync = real_fsync
        with open(aw.path, "rb") as f:
            chk(f.read() == before and os.listdir(os.path.dirname(aw.path)) == ["q.json"] and len(aw.q.state()["items"]) == 1,
                "an interrupted write leaves the old file whole and no partial file")
        aw.q.resume()
        os.fsync = boom
        try:
            aw.adv(1)
        finally:
            os.fsync = real_fsync
        chk(not aw.spawned and aw.st(ai)["state"] == "waiting" and not aw.q.holds_slot()
            and os.listdir(os.path.dirname(aw.path)) == ["q.json"], "if 'starting' cannot be saved, nothing is spawned")
        aw.adv(1)
        chk(len(aw.spawned) == 1, "it starts once the save works")

        # 14. threads: runner thread + a second ticking thread + manual launches through the shared slot lock
        lock, live, manual, bad, nsp = threading.Lock(), [0], [False], [], [0]

        class TH:
            def __init__(s):
                s.t0, s.pid = time.time(), None

            def poll(s):
                return 0 if time.time() - s.t0 > 0.03 else None

        def tspawn(item):
            if manual[0]:
                bad.append("spawn while a manual launch holds the slot")
            if live[0]:
                bad.append("two at once")
            live[0] += 1
            nsp[0] += 1
            return TH()

        def tout(item, h):
            live[0] -= 1
            return "ok", None, False
        os.makedirs(os.path.join(root, "threads"))
        tq = RunQueue(os.path.join(root, "threads", "q.json"), tspawn, busy=lambda: manual[0], slot_lock=lock,
                      preconditions=lambda i: [], kill=lambda h: bad.append("kill"), outcome=tout, tick_s=0.002)
        tq.set_settings({"paused": False, "settle_s": 0})
        for n in range(6):
            tq.add({"args": ["--model", f"t{n}"]})
        stop = threading.Event()

        def launcher():
            while not stop.is_set():
                with lock:
                    if tq.holds_slot():
                        if live[0] == 0:
                            pass
                    else:
                        if live[0]:
                            bad.append("holds_slot false while a queue child runs")
                        manual[0] = True
                time.sleep(0.004)
                manual[0] = False
                time.sleep(0.006)

        def hammer():
            while not stop.is_set():
                tq.tick()
                time.sleep(0.001)
        th = [threading.Thread(target=launcher, daemon=True), threading.Thread(target=hammer, daemon=True)]
        tq.start()
        for x in th:
            x.start()
        end = time.time() + 15
        while time.time() < end and any(i["state"] not in FINISHED for i in tq.state()["items"]):
            time.sleep(0.02)
        stop.set()
        tq.stop()
        for x in th:
            x.join(5)
        chk(not bad and nsp[0] == 6 and all(i["state"] == "ok" for i in tq.state()["items"]),
            f"threads: six items one at a time, never alongside a manual launch: {nsp[0]} {bad[:3]}")

        # 15. real helpers: one read-only smoke check each
        ram = free_ram_gb()
        chk(isinstance(ram, float) and 0 < ram < 4096, f"free_ram_gb reads a plausible value: {ram}")
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        port = s.getsockname()[1]
        chk(port not in (8080, 8090, 8765, 18080) and port_listening(port), "port_listening sees a listening port")
        s.close()
        chk(not port_listening(port), "port_listening sees a closed port")
        chk(isinstance(llama_servers_on_port(BENCH_PORT), list), "llama_servers_on_port queries the process list")
        pat = _port_re(8090)
        chk(pat.search("llama-server -m x --port 8090") and pat.search("--port=8090 -c 1") and not pat.search("--port 8080")
            and not pat.search("--port 80901"), "the port pattern names 8090 only")
        me = process_created(os.getpid())
        chk(me and pid_alive(os.getpid(), me) and not pid_alive(os.getpid(), me + 1), "pid_alive checks pid and creation time")

        for x in envs:
            chk(not x.bad, f"invariants held: {x.bad[:3]}")
    except Exception as ex:
        import traceback
        fails.append(f"raised: {ex!r} {traceback.format_exc()[-600:]}")
    finally:
        for c in children:
            try:
                c.kill()
                c.wait(5)
            except Exception:
                pass
        shutil.rmtree(root, ignore_errors=True)
    return fails


if __name__ == "__main__":
    _f = selftest()
    print(f"runqueue selftest {'FAILED' if _f else 'OK'} ({_CHECKS[0]} checks)")
    for _x in _f:
        print("  FAIL " + _x)
    sys.exit(1 if _f else 0)
