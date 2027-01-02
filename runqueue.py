"""runqueue.py - a persistent queue of benchmark runs and the runner that starts them: one per free remote lane, or alone.

Standalone: every outside effect is injected, so the dashboard (a later unit) wires it to its own process slot.

Public interface
----------------
RunQueue(path, spawn, *, validate=None, busy=None, slot_lock=None, preconditions=None, kill=None, poll=None,
         outcome=None, clock=time.time, sleep=time.sleep, pid_alive=None, proc_created=None, kill_pid=None, tick_s=1.0,
         mono=time.monotonic, models=None, scan=None, lane_busy=None, threads=True, lane_up=None, port_busy=None,
         free_ram=None, fixed_block=None)

Which items run together
------------------------
  A lane is the host:port of a models.json entry's `endpoint`.  An item whose --models are all remote endpoints holds the
  lanes of its models; items that share no lane run at the same time, up to the setting max_parallel (1 = one at a time, in
  queue order; 0 = automatic: one per lane).  The setting is always
  saved, and a version from before it refuses a queue file that has it ("unknown setting": the queue is broken there until
  the key is taken out of the file or the queue is reset).  Two rules keep the rest exclusive: (a) an item naming a local or unknown model, or no --models, runs alone;
  (b) at most one running item has the Juice Shop module (one external target).  Running items with a scan-type module are
  capped by scan_max (0 = as many as llama-server lanes answer, at least one); each holds a block of scan ports of its own,
  stored on the item as scan_block (block N = the usual ports + 1000*N), and one does not start beside another while free RAM
  is below scan_min_free_ram_gb.  A waiting item that cannot start is passed over for a later one that can.  The settle gap and the
  load-retry wait belong to what the ended item used: its lanes, or everything when it ran alone.

  path               the JSON store (the dashboard uses a git-ignored `.run-queue.json` at the repo root).  A file
                     over 5 MB, or one that does not parse (deep nesting included), loads as broken.
                     Lock file: `path + ".lock"` is held with an exclusive OS lock (msvcrt / fcntl) for the object's
                     life, until close().  If another object or process holds it, the queue is broken ("another
                     dashboard is using this queue file"), paused, and never spawns or writes the file.
  spawn(item)        -> handle.  Starts the item's run; called inside `with slot_lock:`.  The runner reads the optional
                     handle attributes pid, call_id, argv (or args) and proc_created.  The item passed is a copy whose
                     `args` are exactly as stored; the runner adds nothing.
  validate(args)     raises ValueError for bad bench_fit arguments; called on add, edit, duplicate and right before start.
  busy()             -> bool: another call (a manual launch) holds the process slot.  Re-checked inside slot_lock.
  slot_lock          the lock manual launches also take; a manual launch must refuse while `holds_slot()` is true.
  models()           -> the {name: entry} of models.json (default: the file beside this one); read on every start decision.
  scan(args)         -> the scan-type modules in the arguments, as a set of names; empty or False = none; True = has one, cannot
                     tell which (counts as Juice Shop too).  Default: True for every item.
  lane_busy(entry)   -> True while the entry's llama-server serves somebody else, False idle, None cannot tell (does not
                     block).  Asked twice, 10 s apart, before a remote item starts, for entries with "server": "llama".
                     A busy lane is waited for as long as it takes: it never counts toward precheck_wait_s.
  lane_up(entry)     -> True when the entry's llama-server answers (GET /health, no key).  Asked for every lane of the "server":
                     "llama" entries every 15 s, on a thread per lane.  With max_parallel other than 1 an item whose lane does
                     not answer is held, as by an unmet precondition.
  fixed_block(args)  -> the only block of scan ports the item may run on (a fork replays messages that name its parent's
                     ports), or None = any.  While a running item holds that block the item is passed over.
  port_busy(port)    -> bool, for choosing a free block of scan ports; free_ram() -> GB, for scan_min_free_ram_gb.
  threads            the checks before a start run on their own thread, so a slow one never delays watching other runs.
  preconditions(item)-> list of reasons not to start (empty = go).  The item copy carries the effective
                     `min_free_ram_gb`.  Default `real_preconditions` (ports 8090 and the item's scan target port, llama-server on 8090, free RAM
                     - only 2 GB by default when every --models is a remote endpoint;
                     it raises when the process query fails or times out).  A precondition function that raises is a
                     check error, not an unmet condition: the queue pauses itself, puts the reason in
                     state()["paused_reason"] (cleared by resume()), and the item stays waiting.
  kill(handle)       kills the process tree of the runner's own child (default: taskkill /T /F on handle.pid).
  poll(handle)       -> None while running, else the exit code (default: handle.poll()).
  outcome(item, handle) -> (state, error, load_failure) once the child ended; state is one of FINISHED.  For an item
                     adopted after a restart it is called with handle None and may return None ("cannot tell").
  clock(), sleep(s)  all time goes through these (and mono), so tests run on a fake clock.  clock() is wall time and is
                     used only for stored timestamps (added_t, started_t, ended_t).
  mono()             monotonic time for durations: the time limit, the settle gap, the precondition wait and the
                     load-retry wait.  After a restart there is no monotonic history, so an adopted item's time limit
                     is worked out once, at adoption, from its started_t by wall clock.
  pid_alive(pid, created), proc_created(pid), kill_pid(pid)
                     process identity checks and the pid-tree kill used only for an adopted item (defaults: ctypes
                     OpenProcess + GetProcessTimes, taskkill).

Operations (thread-safe; each returns the queue state dict or raises ValueError; add/duplicate also set state["added"]):
  state() / list(), add(req, front=False), edit(id, req), remove(id), move(id, to), duplicate(id, front=False,
  added_by="user"), clear_finished(), pause(), resume(), cancel_running(by=None, item_id=None), set_settings(req), reset().
  req fields for add: args (required), note, time_limit_min, min_free_ram_gb, added_by; edit: the same without added_by.
  move `to`: "top", "bottom", "up", "down" or an index among the waiting items.  edit/remove/move: waiting items only.
  duplicate copies args without --allow-remote (a hosted endpoint's consent is for one launch), so validate refuses a copy
  of a hosted run (validate raises ConsentRequired for it; only then does duplicate add its relaunch hint).  edit refuses
  new args that keep --allow-remote with a --models value other than the item's own (the consent was for those models).
  cancel_running() during the wait before a load-failure retry records that item cancelled.  cancel_running(by) also
  (no item_id: the only running item; refused when several run)
  stores by (cut to 200 chars) as the item's cancelled_by and ends its text with ": <by>"; by=None leaves both as before.
  extend_running(id, add_min, reason, ext_id) adds minutes to a running item's time limit (capped at 1440) and records
  {id: ext_id, min, reason, t} in its limit_extensions; the same ext_id twice extends once.  running_items() ->
  copies of the items the runner holds now (adopted included); running_item() -> the first, or None.
  state()["running"] lists them: {id, pid, proc_created, call_id, lanes (null = runs alone), scan, scan_block, adopted, stopping,
  started_t, time_limit_min}; state()["current"] and ["adopted"] are those of the first.  ["waits"] lists the items held by
  a precondition, ["waiting_on"] is the first of them.  ["lanes"]: [{lane, up (null = not asked yet), checked_t}].
Runner: start() / stop() run tick() on a background thread every tick_s; tick() does one non-blocking step.
  close() stops the runner and releases the lock file; the object is then broken and writes nothing more.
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
import urllib.parse
import urllib.request
import uuid

STATES = ("waiting", "starting", "running", "ok", "failed", "timed_out", "cancelled", "skipped", "interrupted")
FINISHED = frozenset(STATES[3:])
ACTIVE = frozenset(("starting", "running"))
SETTINGS_DEFAULT = {"paused": True, "min_free_ram_gb": 13, "settle_s": 45, "precheck_wait_s": 300,
                    "load_retry_wait_s": 90, "default_time_limit_min": 90, "keep_finished": 200, "max_parallel": 0,
                    "scan_max": 0, "scan_min_free_ram_gb": 2.5}      # max_parallel, scan_max: 0 = automatic
SETTINGS_RANGE = {"min_free_ram_gb": (0, 1024), "settle_s": (0, 3600), "precheck_wait_s": (0, 86400),
                  "load_retry_wait_s": (0, 3600), "default_time_limit_min": (1, 1440), "keep_finished": (0, 100000),
                  "max_parallel": (0, 16), "scan_max": (0, 16), "scan_min_free_ram_gb": (0, 1024)}
ADD_FIELDS = frozenset(("args", "note", "time_limit_min", "min_free_ram_gb", "added_by"))
EDIT_FIELDS = frozenset(("args", "note", "time_limit_min", "min_free_ram_gb"))
ITEM_KEYS = ("id", "added_by", "added_t", "args", "note", "time_limit_min", "min_free_ram_gb", "state", "reason", "error",
             "attempts", "call_id", "pid", "proc_created", "argv", "started_t", "ended_t", "limit_extensions",
             "cancelled_by", "scan_block")
NOTE_MAX = 500
BY_MAX = 200                         # cancelled_by: who asked for the cancel
CONSENT_FLAG = "--allow-remote"      # one launch's consent to a hosted endpoint: never copied by duplicate()


class ConsentRequired(ValueError):
    """validate's refusal of a run on a hosted endpoint that needs consent (no --allow-remote).  A subclass so duplicate()
    adds its hint only for this refusal, and the dashboard's fork route can tell it from any other 400."""


def _has_consent(args):
    return any(isinstance(a, str) and a.split("=", 1)[0] == CONSENT_FLAG for a in args)


def _models_of(args):
    """Every --models value in args, in order (the models a run sends prompts to; none = every model)."""
    out = []
    for i, a in enumerate(args):
        if a == "--models":
            out.append(args[i + 1] if i + 1 < len(args) else None)
        elif isinstance(a, str) and a.startswith("--models="):
            out.append(a.split("=", 1)[1])
    return out


def _load_models():
    """models.json["models"] beside this file, or None on any error."""
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "models.json"), encoding="utf-8-sig") as f:
            return json.load(f)["models"]
    except Exception:
        return None


def _ram_need(item, settings_default, models):
    """The free RAM in GB an item needs: its own value; else the endpoint floor when every --models name is a remote
    endpoint in `models`; else the settings default."""
    if item.get("min_free_ram_gb") is not None:
        return item["min_free_ram_gb"]
    values = _models_of(item["args"])
    if values and isinstance(models, dict) and all(
            isinstance(v, str) and all(isinstance(models.get(n), dict) and models[n].get("endpoint") for n in v.split(","))
            for v in values):
        return ENDPOINT_MIN_FREE_RAM_GB
    return settings_default


ENDPOINT_MIN_FREE_RAM_GB = 2  # free-RAM floor when every model is a remote endpoint
EXT_MAX = 200                # limit_extensions entries kept on one item
PRECHECK_RETRY_S = 15
BENCH_PORT = 8090
SCAN_PORT = 18080            # block 0 of the scan ports: the scan target, and the scanplus services with their nmap range
SCAN_RANGE = (18180, 18189)
SCAN_BLOCKS = 16             # block N adds 1000*N to them (bench_fit.py --scan-block N)
VERSION = 1
MAX_FILE_BYTES = 5 * 2 ** 20
LOCK_HELD = "another dashboard is using this queue file"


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
            out[k] = _num(v, lo, hi, k, integer=k not in ("min_free_ram_gb", "scan_min_free_ram_gb"))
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
    for k in ("added_t", "started_t", "ended_t", "proc_created"):
        v = it.get(k)
        if v is not None and (isinstance(v, bool) or not isinstance(v, (int, float)) or v != v):
            raise ValueError(f"item {i} {k} must be a number or null")
    if it.get("scan_block") is not None:   # absent in queue files written before port blocks
        _num(it["scan_block"], 0, SCAN_BLOCKS - 1, f"item {i} scan_block", integer=True)
    cb = it.get("cancelled_by")            # absent in queue files written before it existed
    if cb is not None and (not isinstance(cb, str) or len(cb) > BY_MAX):
        raise ValueError(f"item {i}: cancelled_by must be a string of at most {BY_MAX} chars")
    ext = it.get("limit_extensions")
    if ext is None:                        # queue files written before limit extensions existed
        ext = []
    if not isinstance(ext, list) or len(ext) > EXT_MAX or not all(isinstance(x, dict) and isinstance(x.get("id"), str) for x in ext):
        raise ValueError(f"item {i}: limit_extensions must be a list of objects with an id")
    out = {k: it.get(k) for k in ITEM_KEYS}
    out.update(note=note, attempts=att, limit_extensions=ext)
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


def scan_ports(block):
    """Every port of one block of scan ports."""
    return [1000 * block + p for p in (SCAN_PORT, *range(SCAN_RANGE[0], SCAN_RANGE[1] + 1))]


def real_preconditions(item):
    """Reasons not to start now.  Only reads; never stops anything.  The user's own server on 8080 is never a blocker."""
    reasons = []
    for p in (BENCH_PORT, scan_ports(item.get("scan_block") or 0)[0]):     # the item's own block (0 when it has none)
        try:
            if port_listening(p):
                reasons.append(f"something is listening on 127.0.0.1:{p}")
        except OSError as e:
            reasons.append(f"could not check port {p}: {e}")
    try:
        servers = llama_servers_on_port(BENCH_PORT)
    except Exception as e:                 # a check error, not an unmet condition: the queue pauses itself
        raise OSError(f"could not check for llama-server processes: {e}") from e
    for pid, _ in servers:
        reasons.append(f"a llama-server (pid {pid}) is set to port {BENCH_PORT}")
    need = item.get("min_free_ram_gb")
    need = SETTINGS_DEFAULT["min_free_ram_gb"] if need is None else need
    try:
        free = free_ram_gb()
        if free < need:
            reasons.append(f"free RAM {free:.1f} GB is below {need} GB")
    except Exception as e:
        reasons.append(f"could not read free RAM: {e}")
    return reasons


# ---------------------------------------------------------------- lanes
EXCLUSIVE = "*"              # the resource of an item that runs alone
SCAN_ITEM = "scan item"      # marks an item with a scan-type module: counted against the scan cap, shared by several
JUICE_SHOP = "juice shop"    # the resource of an item with the juiceshop module: one external target, one at a time
NOT_LANES = frozenset((SCAN_ITEM, JUICE_SHOP))
MAX_RUNS = 16                # the most items at once when max_parallel is automatic
LANE_GAP_S = 10              # seconds between the two reads that must both find a lane idle
LANE_READ_S = 2              # time box of one read
LANE_HEALTH_S = 15           # how long the answer of a lane's /health counts
LANE_HUNG_S = 6              # a health check still going on after this long counts as no answer


def lane_of(endpoint):
    """The host:port of an endpoint URL (localhost is 127.0.0.1); ValueError when it has no host."""
    u = urllib.parse.urlsplit(endpoint)
    host = (u.hostname or "").rstrip(".")
    if not host:
        raise ValueError("the endpoint has no host")
    return f"{'127.0.0.1' if host == 'localhost' else host}:{u.port or (443 if u.scheme == 'https' else 80)}"


def _named_entries(args, models):
    """The models.json entries of every --models name, or None when a name is missing, unknown or there is none."""
    names = [n for v in _models_of(args) for n in (v.split(",") if isinstance(v, str) else [None])]
    ents = [models.get(n) if isinstance(models, dict) else None for n in names]
    return ents if ents and all(isinstance(e, dict) for e in ents) else None


def lanes_of(args, models):
    """The lanes an item uses, or None = it runs alone: a local or unknown model, no --models, or an unusable endpoint."""
    try:
        ents = _named_entries(args, models)
        return frozenset(lane_of(e["endpoint"]) for e in ents) if ents and all(e.get("endpoint") for e in ents) else None
    except (ValueError, TypeError, AttributeError):
        return None


def _llama_lanes(args, models):
    """{lane: [entries]} of the item's llama-server endpoints: the lanes whose load can be read."""
    out = {}
    for e in _named_entries(args, models) or []:
        if e.get("server") == "llama" and e not in out.setdefault(lane_of(e["endpoint"]), []):
            out[lane_of(e["endpoint"])].append(e)
    return {k: v for k, v in out.items() if v}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None                           # the key goes to the entry's own endpoint only (nor to a proxy, see lane_busy)


def _server_url(entry, path):
    """<endpoint without /v1><path>."""
    base = entry["endpoint"].rstrip("/")
    return (base[:-3] if base.endswith("/v1") else base).rstrip("/") + path


def lane_up(entry):
    """True when the entry's llama-server answers GET /health with 200 (503 while it loads a model).  No key, redirect or proxy."""
    try:
        with urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({})).open(_server_url(entry, "/health"), timeout=LANE_READ_S) as r:
            return r.status == 200
    except Exception:
        return False


def lane_busy(entry):
    """True when the entry's llama-server has a request running or waiting, False when it has none, None = cannot tell
    (which blocks nothing).  One GET <endpoint without /v1>/metrics with the entry's key, which is read here and kept nowhere."""
    try:
        req = urllib.request.Request(_server_url(entry, "/metrics"))
        key = os.environ.get(entry.get("api_key_env") or "") or ""
        if key:
            req.add_unredirected_header("Authorization", "Bearer " + key)
        end, text = time.monotonic() + LANE_READ_S, b""
        with urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({})).open(req, timeout=LANE_READ_S) as r:
            while time.monotonic() < end and len(text) < 2 ** 20:
                part = r.read1(65536)
                if not part:
                    break
                text += part
            else:
                return None
        n = [re.findall(rb"^llamacpp:" + k + rb"(?:\{[^}\n]*\})?[ \t]+([0-9.eE+-]+)", text, re.M)
             for k in (b"requests_processing", b"requests_deferred")]
        return any(float(v) > 0 for vs in n for v in vs) if all(n) else None
    except Exception:
        return None


class _Job:
    """One check, on its own thread (threads=False: at once, on the caller's)."""
    def __init__(self, fn, threads):
        self.done, self.value, self.error = threading.Event(), None, None
        if threads:
            threading.Thread(target=self._go, args=(fn,), name="runqueue-check", daemon=True).start()
        else:
            self._go(fn)

    def _go(self, fn):
        try:
            self.value = fn()
        except Exception as e:
            self.error = str(e) or type(e).__name__
        finally:
            self.done.set()


class _Run:
    """What the runner keeps of one running item."""
    def __init__(self, iid, res, adopted=False, block=None):
        self.id, self.res, self.adopted = iid, res, adopted        # res: the resources it holds; None = it runs alone
        self.block = block                                         # its block of scan ports; None = no scan-type module
        self.handle, self.deadline = None, None
        self.cancel = self.timed_out = self.killed = False


# ---------------------------------------------------------------- the queue
class RunQueue:
    def __init__(self, path, spawn, *, validate=None, busy=None, slot_lock=None, preconditions=None, kill=None,
                 poll=None, outcome=None, clock=time.time, sleep=time.sleep, pid_alive=None, proc_created=None,
                 kill_pid=None, tick_s=1.0, mono=time.monotonic, models=None, scan=None, lane_busy=None, threads=True,
                 lane_up=None, port_busy=None, free_ram=None, fixed_block=None):
        self.path = os.path.abspath(path)
        self._mono = mono
        self._models = models or (lambda: _load_models())
        self._scan = scan or (lambda args: True)
        self._lane_busy = lane_busy or globals()["lane_busy"]
        self._lane_up = lane_up or globals()["lane_up"]
        self._port_busy = port_busy or port_listening
        self._free_ram = free_ram or free_ram_gb
        self._fixed_block = fixed_block or (lambda args: None)
        self._health, self._health_next = {}, 0.0     # lane -> {up, checked_t, job, t}; mono time of the next look at every lane
        self._threads = threads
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
        self.paused_reason = None
        self._dirty = False
        self._lockf = None
        self._runs = {}              # item id -> _Run, in start order
        self._nb = {}                # resource -> mono time before which nothing that needs it starts
        self._retry = set()          # ids waiting for their one retry after a load failure
        self._waits = {}             # item id -> {id, since, reasons, next}: held by an unmet precondition
        self._checks = {}            # item id -> the precondition check in progress (see _try)
        why = self._take_lock()
        if why:
            self.broken = why
            self._data = self._fresh()
        else:
            self._data = self._load()

    def _take_lock(self):
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            f = open(self.path + ".lock", "a+b")
        except OSError as e:
            return f"cannot open the queue lock file: {e}"
        try:
            if os.name == "nt":
                import msvcrt
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            f.close()
            return LOCK_HELD
        self._lockf = f
        return None

    def close(self):
        """Stop the runner and release the lock file; the object is broken afterwards and writes nothing more."""
        self.stop()
        with self._lock:
            f, self._lockf = self._lockf, None
            if f is None:
                return
            if not self.broken:
                self.broken = "this queue object was closed"
        try:
            if os.name == "nt":
                import msvcrt
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        f.close()

    # -------------------------------------------------- store
    def _fresh(self):
        return {"version": VERSION, "settings": dict(SETTINGS_DEFAULT), "items": []}

    def _load(self):
        try:
            with open(self.path, "rb") as f:
                raw = f.read(MAX_FILE_BYTES + 1)
        except FileNotFoundError:
            return self._fresh()
        except OSError as e:
            self.broken = f"cannot read the queue file: {e}"
            return self._fresh()
        if len(raw) > MAX_FILE_BYTES:
            self.broken = "the queue file is larger than 5 MB"
            return self._fresh()
        try:
            data = _parse(raw)
        except Exception as e:                 # RecursionError from deep nesting included
            self.broken = f"the queue file is corrupt or of the wrong shape: {e}"
            self._keep_aside(raw)
            return self._fresh()
        changed, now, models = False, self._clock(), None
        for it in data["items"]:
            if it["state"] not in ACTIVE:
                continue
            changed = True
            data["settings"]["paused"] = True
            if it["state"] == "running" and self._alive(it.get("pid"), it.get("proc_created")):
                models = self._models() if models is None else models
                res = lanes_of(it["args"], models)
                scan, block = self._scan_res(it["args"]), it.get("scan_block")
                if block is not None:
                    scan |= {SCAN_ITEM}
                elif scan:                     # started before port blocks existed: the usual ports
                    block = it["scan_block"] = 0
                run = self._runs[it["id"]] = _Run(it["id"], res if res is None else res | scan, adopted=True, block=block)
                it["reason"] = "adopted after a restart: waiting for its process to end"
                left = it["time_limit_min"] * 60          # no monotonic history: take the limit from started_t once
                if it.get("started_t") is not None:
                    left = it["started_t"] + left - now
                run.deadline = self._mono() + left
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
        if self._lockf is None:
            raise OSError("the queue lock file is not held; not writing")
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
        self._dirty = False

    # -------------------------------------------------- operations
    def state(self):
        with self._lock:
            d, runs = self._data, []
            for r in self._runs.values():
                it = _find(d, r.id) or {}
                runs.append(dict({k: it.get(k) for k in ("pid", "proc_created", "call_id", "started_t", "time_limit_min")}, id=r.id,
                                 adopted=r.adopted, lanes=None if r.res is None else sorted(r.res - NOT_LANES),
                                 scan=r.res is None or SCAN_ITEM in r.res, scan_block=r.block, stopping=bool(r.cancel or r.timed_out or r.killed)))
            waits = [{k: copy.deepcopy(v) for k, v in self._waits[it["id"]].items() if k not in ("busy", "ram")}
                     for it in d["items"] if it["id"] in self._waits]
            return {"path": self.path, "broken": self.broken, "paused": bool(d["settings"]["paused"] or self.broken),
                    "settings": dict(d["settings"]), "items": copy.deepcopy(d["items"]), "running": runs,
                    "current": runs[0]["id"] if runs else None, "adopted": bool(runs and runs[0]["adopted"]),
                    "holds_slot": bool(runs), "waits": waits, "waiting_on": waits[0] if waits else None,
                    "lanes": [{"lane": k, "up": h["up"], "checked_t": h["checked_t"]} for k, h in sorted(self._health.items())],
                    "not_before": max(self._nb.values(), default=0.0), "last_error": self.last_error,
                    "paused_reason": self.paused_reason, "runner_alive": bool(self._thread and self._thread.is_alive())}

    list = state

    def holds_slot(self):
        return bool(self._runs)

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
                  note="", time_limit_min=d["settings"]["default_time_limit_min"], state="waiting", attempts=0, limit_extensions=[])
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

        def fn(d):
            it = _need(d, item_id, waiting=True)
            # the consent (--allow-remote) was given for the models the item names: an edit may keep it only with those models
            if "args" in f and _has_consent(f["args"]) and _has_consent(it["args"]) and _models_of(f["args"]) != _models_of(it["args"]):
                raise ValueError(f"this item's {CONSENT_FLAG} was given for its models ({', '.join(map(str, _models_of(it['args']))) or 'every model'}); "
                                 "an edit cannot keep it while changing --models. Remove the item and add the run again for the new "
                                 "models, confirming the hosted endpoint for them.")
            it.update(f)
        return self._edit(fn)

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
        """A copy never carries the hosted-endpoint consent (--allow-remote): it is dropped, so validate refuses a copy of a
        hosted run (the user launches it again and ticks the confirmation for that launch)."""
        with self._lock:
            src = _need(self._data, item_id)
            args = [a for a in src["args"] if not (isinstance(a, str) and a.split("=", 1)[0] == CONSENT_FLAG)]
            req = {"args": args, "note": src.get("note") or "", "time_limit_min": src["time_limit_min"],
                   "min_free_ram_gb": src.get("min_free_ram_gb"), "added_by": added_by}
        try:
            f = self._fields(req, ADD_FIELDS)
        except ConsentRequired as e:            # the hint only for the consent refusal itself, not for any other failure
            if len(args) == len(src["args"]):
                raise
            raise ValueError(f"{e}  A copy does not carry the consent for a hosted endpoint ({CONSENT_FLAG}): launch the run "
                             "again from the Launch page and tick the confirmation.") from None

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
            self._waits, self._checks = {}, {}
            st = self._edit(lambda d: d["settings"].update(paused=True))
            self.paused_reason = st["paused_reason"] = None
            return st

    def resume(self):
        with self._lock:
            st = self._edit(lambda d: d["settings"].update(paused=False))
            self.paused_reason = st["paused_reason"] = None
            return st

    def set_settings(self, req):
        s = check_settings(req)
        with self._lock:
            st = self._edit(lambda d: d["settings"].update(s))
            if s.get("paused") is False:
                self.paused_reason = st["paused_reason"] = None
            return st

    def reset(self):
        """The only way out of a broken file: write a new empty, paused queue (the bad file was kept aside on load)."""
        with self._lock:
            if self._lockf is None:
                raise ValueError(f"{self.broken or 'the queue lock file is not held'}; the queue file is left alone")
            if os.path.isdir(self.path):
                raise ValueError(f"the queue path {self.path} is a folder, not a file; move it away first")
            if self._runs:
                raise ValueError("an item of the queue is running; cancel it first")
            d = self._fresh()
            self._save(d)
            self._data, self.broken, self._waits, self._checks, self._retry, self._nb = d, None, {}, {}, set(), {}
            self.paused_reason, self._dirty = None, False
            return self.state()

    def cancel_running(self, by=None, item_id=None):
        """Cancel the running item `item_id` (or one waiting for its load-failure retry).  Without an id: the only running
        item; refused when several run."""
        by = None if by is None else str(by)[:BY_MAX]
        with self._lock:
            if item_id is None:
                ids = list(self._runs) or [i for i in self._retry if (_find(self._data, i) or {}).get("state") == "waiting"]
                if not ids:
                    raise ValueError("no queue item is running")
                if len(ids) > 1:
                    raise ValueError(f"{len(ids)} queue items are {'running' if self._runs else 'waiting to retry'} ({', '.join(ids)}); "
                                     "give the id of the one to cancel")
                item_id = ids[0]
            run = self._runs.get(item_id)
            if run is None:
                w = _find(self._data, item_id) if item_id in self._retry else None
                if w is None or w["state"] != "waiting":
                    raise ValueError(f"item {item_id} is not running")
                d = copy.deepcopy(self._data)        # waiting to retry after a load failure: cancel it there
                _find(d, item_id).update(state="cancelled", reason="cancelled by request while waiting to retry"
                                         + (f": {by}" if by is not None else ""), ended_t=self._clock())
                if by is not None:
                    _find(d, item_id)["cancelled_by"] = by
                self._commit(d)
                self._retry.discard(item_id)
                return self.state()
            run.cancel = True
            if by is not None:
                d = copy.deepcopy(self._data)
                _find(d, item_id)["cancelled_by"] = by
                try:
                    self._commit(d)
                except OSError as e:                  # keep it in memory; tick() retries the save
                    self._data, self._dirty = d, True
                    self.last_error = f"could not save the cancel request (will retry): {e}"
            h, adopted = run.handle, run.adopted
            it = copy.deepcopy(_find(self._data, item_id)) or {}
        if adopted:
            if self._alive(it.get("pid"), it.get("proc_created")):     # re-verify pid + creation time right before
                self._kill_pid(it["pid"])
        elif h is not None:
            self._kill(h)
        # still starting (no handle yet): the runner kills it as soon as spawn returns
        return self.state()

    def running_items(self):
        """Copies of the items the runner holds now (adopted ones included), the longest running first."""
        with self._lock:
            return [copy.deepcopy(it) for it in (_find(self._data, i) for i in self._runs) if it is not None]

    def running_item(self):
        """The first of running_items(), or None."""
        return next(iter(self.running_items()), None)

    def extend_running(self, item_id, add_min, reason, ext_id):
        """Add add_min minutes to the time limit of a running item: the in-memory deadline moves by the minutes
        actually added and the new time_limit_min is saved, so adoption after a restart agrees.  The total is capped at
        1440 (then fewer minutes are added and the result says capped).  {id: ext_id, min, reason, t} goes into the
        item's limit_extensions; a second call with the same ext_id changes nothing (result "already": true).
        Raises ValueError for anything but the running, not killed item, or bad values; OSError if the save fails
        (then nothing changed)."""
        _num(add_min, 1, 1440, "add_min", integer=True)
        if not isinstance(ext_id, str) or not 1 <= len(ext_id) <= 100:
            raise ValueError("ext_id must be text of 1 to 100 characters")
        if not isinstance(reason, str) or len(reason) > NOTE_MAX:
            raise ValueError(f"reason must be text of at most {NOTE_MAX} characters")
        with self._lock:
            if self.broken:
                raise ValueError(f"{self.broken}; reset the queue to start fresh")
            run = self._runs.get(item_id)
            if run is None:
                raise ValueError(f"item {item_id} is not running now")
            if run.killed or run.cancel or run.timed_out:
                raise ValueError(f"item {item_id} is being stopped; its time limit is not extended")
            cur = _find(self._data, item_id)
            if cur is None or cur["state"] != "running":
                raise ValueError(f"item {item_id} is {cur['state'] if cur else 'gone'}; only a running item can be extended")
            exts = list(cur.get("limit_extensions") or [])
            old = cur["time_limit_min"]
            if any(x.get("id") == ext_id for x in exts):
                return {"id": item_id, "added_min": 0, "time_limit_min": old, "capped": False, "already": True}
            if len(exts) >= EXT_MAX:
                raise ValueError(f"item {item_id} already has {EXT_MAX} time-limit extensions")
            new = _num(min(1440, old + add_min), 1, 1440, "time_limit_min", integer=True)
            capped = new < old + add_min
            d = copy.deepcopy(self._data)
            x = _find(d, item_id)
            x["time_limit_min"] = new
            x["limit_extensions"] = exts + [{"id": ext_id, "min": new - old, "t": self._clock(),
                                             "reason": reason + (f" (capped at 1440 min; {new - old} of {add_min} min added)" if capped else "")}]
            self._commit(d)
            if run.deadline is not None:
                run.deadline += (new - old) * 60
            return {"id": item_id, "added_min": new - old, "time_limit_min": new, "capped": capped, "already": False}

    # -------------------------------------------------- runner
    def start(self):
        with self._lock:
            self._stop_ev.clear()                 # a runner left over from a timed-out stop() carries on
            if self._thread and self._thread.is_alive():
                return
            self._thread = threading.Thread(target=self._loop, name="runqueue", daemon=True)
            self._thread.start()

    def stop(self, timeout=10):
        """Stop the runner thread (a running child is left running and watched again after start())."""
        self._stop_ev.set()
        t = self._thread
        if t is not None and t is not threading.current_thread():
            t.join(timeout)

    def _loop(self):
        while True:
            with self._lock:                      # decided under the lock start() takes: exactly one runner
                if self._stop_ev.is_set():
                    if self._thread is threading.current_thread():
                        self._thread = None
                    return
            self.tick()
            self._sleep(self.tick_s)

    def tick(self):
        """One non-blocking step.  Calls from several threads are serialised (a concurrent call returns at once)."""
        if not self._tick_lock.acquire(blocking=False):
            return False
        try:
            if self._dirty and self._lockf is not None:      # an earlier save failed: try it again
                with self._lock:
                    try:
                        self._commit(self._data)
                    except OSError as e:
                        self.last_error = f"could not save the queue (will retry): {e}"
            try:
                self._check_lanes()
            except Exception as e:                        # nor does a fault here
                self.last_error = f"{type(e).__name__}: {e}"
            n = len(self._runs)
            for run in list(self._runs.values()):
                try:
                    self._watch(run)
                except Exception as e:                    # one run's fault never stops the watching of the others
                    self.last_error = f"{type(e).__name__}: {e}"
            if len(self._runs) == n:                      # an item that just ended: starts wait for the next tick
                self._maybe_start()
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}"
        finally:
            self._tick_lock.release()
        return True

    def _check_lanes(self):
        """Keep the answer of every llama-server lane's /health: asked every LANE_HEALTH_S, each on its own check thread."""
        now = self._mono()
        if self.broken:
            return
        if now >= self._health_next:
            self._health_next = now + LANE_HEALTH_S
            models, found, health = self._models(), {}, {}
            for e in models.values() if isinstance(models, dict) else ():
                try:
                    if e.get("server") == "llama":
                        found.setdefault(lane_of(e["endpoint"]), e)
                except (AttributeError, KeyError, TypeError, ValueError):
                    pass                                  # not an entry with a usable endpoint: its items run alone
            for lane, e in found.items():
                h = health[lane] = self._health.get(lane) or {"up": None, "checked_t": None, "job": None, "t": now}
                if h["job"] is None:
                    h.update(t=now, job=_Job(lambda e=e: self._lane_up(e), self._threads))
            with self._lock:
                self._health = health
        with self._lock:
            for h in self._health.values():
                if h["job"] is not None and h["job"].done.is_set():
                    h.update(up=h["job"].value is True, checked_t=self._clock(), job=None)
                elif h["job"] is not None and now - h["t"] > LANE_HUNG_S:
                    h.update(up=False, checked_t=self._clock())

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

    def _gate(self, res, now, one):
        """Why an item needing the resources `res` (None = exclusive) cannot start now: "running", "settle" or None."""
        if self._runs:
            if one or res is None or any(r.res is None or r.res & (res - {SCAN_ITEM}) for r in self._runs.values()):
                return "running"
        nb = self._nb
        keys = list(nb) if one or res is None else [k for k in nb if k in res or k == EXCLUSIVE]
        return "settle" if any(now < nb[k] for k in keys) else None

    def _finish_skip(self, iid, msg):
        with self._lock:
            d = copy.deepcopy(self._data)
            it = _find(d, iid)
            if it is not None and it["state"] == "waiting":
                it.update(state="skipped", reason=msg, ended_t=self._clock())
                self._commit(d)
            self._retry.discard(iid)

    def _self_pause(self, msg):
        with self._lock:
            self._waits, self._checks, self.paused_reason = {}, {}, msg
            d = copy.deepcopy(self._data)
            d["settings"]["paused"] = True
            try:
                self._commit(d)
            except OSError as e:
                self._data, self._dirty, self.last_error = d, True, f"could not save the pause: {e}"

    def _hold(self):
        """Forget every precondition wait and check: nothing may start now."""
        with self._lock:
            self._waits, self._checks = {}, {}

    def _maybe_start(self):
        """Start every waiting item that can start now, in queue order (a load-failure retry first).  An item whose lane is
        busy is passed over.  An item held by an unmet precondition keeps its place before later items of its own lane (of
        the busy lane, when one is), not before the others; a local item waits for an earlier one whose first check is
        still going on.  With max_parallel 1 only the head of the queue is looked at.  A scan item that the scan cap, Juice Shop
        or low memory holds is passed over like one whose lane is busy."""
        now = self._mono()
        with self._lock:
            s = dict(self._data["settings"])
            if self.broken or s["paused"]:
                self._waits, self._checks = {}, {}
                return
            items = [copy.deepcopy(x) for x in self._data["items"] if x["state"] == "waiting"]
            self._retry &= {x["id"] for x in items}
            items.sort(key=lambda x: x["id"] not in self._retry)       # stable
        one, most = s["max_parallel"] == 1, s["max_parallel"] or MAX_RUNS
        if not items or len(self._runs) >= most or self._busy():
            return self._hold()
        scan_most = s["scan_max"] or max(1, sum(h["up"] is True for h in self._health.values()))
        turns, low_ram = 0, False                   # scan items about to start; one is held for memory: no later one passes it
        models, keep, held, checking = self._models(), set(), set(), False
        for it in items[:1] if one else items:
            if len(self._runs) >= most:
                break
            lanes = lanes_of(it["args"], models)
            why = self._gate(lanes, now, one)       # the lanes first: cheap, and enough for most items
            res = lanes
            if why is None and lanes is not None:
                res = lanes | self._scan_res(it["args"])
                why = self._gate(res, now, one)
            if why == "settle":
                keep.add(it["id"])
            if why:
                continue
            scan = not one and res is not None and SCAN_ITEM in res
            beside = sum(r.block is not None for r in self._runs.values()) if scan else 0
            down = scan and self._lanes_down(_llama_lanes(it["args"], models))     # named also when the cap would hold the item
            if scan and not down and (low_ram or beside + turns >= scan_most):
                continue
            if scan and self._fixed(it["args"]) in self._blocks():
                continue
            key = frozenset((EXCLUSIVE,)) if res is None else res
            if key & held or res is None and checking:
                continue
            keep.add(it["id"])
            if not down and self._ram_hold(it["id"], beside, s, now):
                low_ram = True
                continue
            r = self._try(it, res, s, now, models)
            if r == "stop":
                return
            if r == "checking" and res is None:     # an exclusive item's turn: nothing may overtake it while it is being checked
                keep.update(x["id"] for x in items)
                break
            w = self._waits.get(it["id"])
            if r != "gone":                         # a scan turn and Juice Shop are held only by an item about to start
                held |= key - {SCAN_ITEM} if w is None else set(w["busy"]) or key - NOT_LANES
                turns += scan and w is None
            checking |= r == "checking" and w is None
        with self._lock:
            for t in (self._waits, self._checks):
                for k in [k for k in t if k not in keep]:
                    del t[k]

    def _scan_res(self, args):
        """The marks of an item with a scan-type module; one that cannot be told counts as having them all."""
        try:
            scan = self._scan(list(args))
        except Exception:
            scan = True
        if not scan:
            return frozenset()
        return NOT_LANES if scan is True or "juiceshop" in scan else frozenset((SCAN_ITEM,))

    def _fixed(self, args):
        try:
            return self._fixed_block(list(args))
        except Exception:                             # arguments no longer valid: _try skips the item with the reason
            return None

    def _lanes_down(self, lanes):
        """Those of `lanes` whose last health check got no answer."""
        return [k for k in lanes if (self._health.get(k) or {}).get("up") is False]

    def _ram_hold(self, iid, beside, s, now):
        """True while the item, about to scan beside `beside` running scan items, waits for memory: for as long as it takes (it
        never counts toward precheck_wait_s).  Anything else about to start is never held here (beside 0)."""
        why = None
        if beside:
            need = s["scan_min_free_ram_gb"]
            try:
                free = self._free_ram()
                if free < need:
                    why = f"free RAM {free:.1f} GB is below {need} GB, the least for one more scan beside a running one"
            except Exception as e:
                why = f"could not read free RAM: {e}"
        with self._lock:
            w = self._waits.get(iid)
            if why is None:
                if w is not None and w.get("ram"):
                    del self._waits[iid]
                return False
            if w is None or not w.get("ram"):
                w = self._waits[iid] = {"id": iid, "since": now, "next": now, "busy": [], "ram": True}
            if now >= w["next"]:
                w["next"] = now + PRECHECK_RETRY_S
            w["reasons"] = [why]
            self._checks.pop(iid, None)               # its lane is read afresh once there is memory
        return True

    def _unmet(self, iid, busy, reasons, s, now):
        """The item's checks found reasons not to start: hold it, or skip it once they lasted precheck_wait_s."""
        self._checks.pop(iid, None)
        with self._lock:
            w = self._waits.setdefault(iid, {"id": iid, "since": now})
            if w.pop("ram", False) or busy or w.get("busy"):    # time spent waiting for memory or a busy lane never counts
                w["since"] = now
            w.update(reasons=reasons, next=now + PRECHECK_RETRY_S, busy=busy)
        if not busy and now - w["since"] >= s["precheck_wait_s"]:
            with self._lock:
                self._waits.pop(iid, None)
            self._finish_skip(iid, f"not started: preconditions still unmet after {s['precheck_wait_s']} s: "
                              + "; ".join(reasons))
            return "gone"
        return "unmet"

    def _try(self, it, res, s, now, models):
        """One step of a startable item's checks; starts it when all passed.  Returns "stop" (start nothing more on this
        tick), "gone" (started or skipped), "checking" or "unmet"."""
        iid = it["id"]
        w = self._waits.get(iid)
        if w is not None and now < w["next"]:
            return "unmet"
        c = self._checks.get(iid)
        lanes = _llama_lanes(it["args"], models) if res is not None else {}
        if c is None or c["args"] != it["args"] or c["res"] != res or c["lanes"] != lanes:
            try:
                _check_args_shape(it["args"])
                self._validate(list(it["args"]))
            except Exception as e:
                self._finish_skip(iid, f"arguments no longer valid: {e}")
                return "gone"
            c = {"args": it["args"], "res": res, "job": None, "due": now, "lanes": lanes}
            c["phase"] = 1 if c["lanes"] else 2
            self._checks[iid] = c
        if lanes and s["max_parallel"] != 1:
            up = {k: (self._health.get(k) or {}).get("up") for k in lanes}
            if None in up.values():               # an entry just added, or the first look is still going on
                if any(k not in self._health for k in up):
                    self._health_next = now
                return "checking"
            down = self._lanes_down(up)
            if down:
                return self._unmet(iid, [], [f"lane {k} is not answering" for k in down], s, now)
            if w is not None and all(x.endswith(" is not answering") for x in w["reasons"]):
                with self._lock:              # it answers again: the wait is over, a later outage is timed afresh
                    self._waits.pop(iid, None)
        if c["job"] is None:
            if now < c["due"]:
                return "checking"
            probe = dict(it, min_free_ram_gb=_ram_need(it, s["min_free_ram_gb"], models))
            blocks = []                               # the port blocks it may take, the lowest free one first
            if self._scan_res(it["args"]):            # alone or one at a time: always the usual ports
                taken, fixed = self._blocks(), self._fixed(it["args"])
                blocks = [fixed or 0] if fixed is not None or res is None or s["max_parallel"] == 1 else [b for b in range(SCAN_BLOCKS) if b not in taken]
            c["job"] = _Job(lambda: self._check(c["lanes"], probe if c["phase"] == 2 else None, blocks), self._threads)
        if not c["job"].done.is_set():
            return "checking"
        job, c["job"] = c["job"], None
        if job.error is not None:                 # a check error, not an unmet condition: pause, skip nothing
            self._self_pause(f"paused: the precondition check failed: {job.error}")
            return "stop"
        busy, reasons, block = job.value
        if reasons:
            return self._unmet(iid, busy, reasons, s, now)
        if c["phase"] == 1:
            c.update(phase=2, due=now + LANE_GAP_S)
            return "checking"
        if block is not None and block in self._blocks():      # another item took it while this one was being checked
            c["due"] = now
            return "checking"
        self._checks.pop(iid, None)
        return self._start_item(it, res, block)

    def _blocks(self):
        """The blocks of scan ports that running items hold."""
        return {r.block for r in self._runs.values() if r.block is not None}

    def _check(self, lanes, probe, blocks):
        """(lanes in use by somebody else, the reasons not to start, the block of scan ports), run on a check thread.  The ports
        and the injected preconditions are asked only when no lane is in use and probe is not None.  A single block is not
        looked at here: the preconditions name what is wrong with it."""
        busy = [k for k, ents in lanes.items() if any(self._lane_busy(e) for e in ents)]
        if busy:
            return busy, [f"lane {k} is busy with another client" for k in busy], None
        if probe is None:
            return busy, [], None
        block = blocks[0] if blocks else None
        if len(blocks) > 1:
            block = next((b for b in blocks if not any(self._port_busy(p) for p in scan_ports(b))), None)
            if block is None:
                return busy, ["no block of scan ports is free"], None
        return busy, [str(r) for r in (self._pre(dict(probe, scan_block=block)) or [])], block

    def _start_item(self, it, res, block=None):
        with self.slot_lock:
            if self._busy():
                return "stop"
            with self._lock:
                s, cur = self._data["settings"], _find(self._data, it["id"])
                if self.broken or s["paused"]:
                    return "stop"
                if (cur is None or cur["state"] != "waiting" or cur["args"] != it["args"] or len(self._runs) >= (s["max_parallel"] or MAX_RUNS)
                        or self._gate(res, self._mono(), s["max_parallel"] == 1)):
                    return "checking"
                self._waits.pop(it["id"], None)
                d = copy.deepcopy(self._data)
                x = _find(d, it["id"])
                x.update(state="starting", attempts=(x.get("attempts") or 0) + 1, started_t=self._clock(), ended_t=None, pid=None,
                         proc_created=None, argv=None, call_id=None, reason=None, scan_block=block)
                self._commit(d)                       # saved as starting before spawn: a crash cannot start it twice
                run = self._runs[x["id"]] = _Run(x["id"], res, block=block)
                self._retry.discard(x["id"])
                item = copy.deepcopy(x)
            m0 = self._mono()                         # the time limit counts from the spawn
            try:
                h = self._spawn(item)
            except Exception as e:
                self._end(run, ("failed", f"could not start: {e}", False), retry=False)
                return "gone"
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
            run.handle, run.deadline = h, m0 + item["time_limit_min"] * 60
            cancel = run.cancel
            try:
                self._commit(d)
            except OSError as e:
                self._data, self.last_error = d, f"could not save the running item: {e}"
        if cancel:
            self._kill(h)
        return "gone"

    def _watch(self, run):
        """One look at one running item: its time limit, then whether it ended."""
        now = self._mono()
        with self._lock:
            it = copy.deepcopy(_find(self._data, run.id))
            if it is None:
                self._runs.pop(run.id, None)
                return
        if run.adopted:
            alive = self._alive(it.get("pid"), it.get("proc_created"))
            if alive and not run.killed and run.deadline is not None and now >= run.deadline:
                run.timed_out = True
                self._kill_pid(it["pid"])             # verified alive just above; a raise is retried next tick
                run.killed = True
                alive = self._alive(it.get("pid"), it.get("proc_created"))
            if alive:
                return
            if run.cancel:
                return self._end(run, ("cancelled", "cancelled by request (adopted process)", False))
            if run.timed_out:
                return self._end(run, ("timed_out", f"time limit of {it['time_limit_min']} min reached; killed (adopted process)",
                                       False))
            r = self._safe_outcome(it, None)
            if r is None or r[2] or r[0] == "failed" and r[1] and r[1].startswith("outcome check raised"):
                r = ("interrupted", "its process ended while the queue was restarting; outcome unknown", False)
            return self._end(run, r)
        h = run.handle
        if h is None:
            return
        if not run.killed and run.deadline is not None and now >= run.deadline:   # before polling
            run.timed_out = True
            self._kill(h)                             # a raise leaves killed False: retried next tick
            run.killed = True
        try:
            rc = self._poll(h)
        except Exception as e:                        # cannot tell: treat it as still running
            self.last_error, rc = f"poll raised: {e}", None
        if rc is None:
            return
        if run.cancel:
            return self._end(run, ("cancelled", "cancelled by request", False))
        if run.timed_out:
            return self._end(run, ("timed_out", f"time limit of {it['time_limit_min']} min reached; killed", False))
        r = self._safe_outcome(it, h) or ("failed", f"exit code {rc}", False)
        if r[2] and it.get("attempts") == 1:
            return self._end(run, r, retry=True)
        if r[2]:
            r = ("failed", r[1], False)
        self._end(run, r)

    def _end(self, run, r, retry=False):
        state, err, _ = r
        now, mnow = self._clock(), self._mono()
        with self._lock:
            s = self._data["settings"]
            d = copy.deepcopy(self._data)
            it = _find(d, run.id)
            if it is not None:
                if retry:
                    d["items"].remove(it)
                    it.update(state="waiting", error=err, pid=None, proc_created=None, ended_t=None, scan_block=None,
                              reason=f"model load failed; starting it once more after {s['load_retry_wait_s']} s")
                    _insert(d["items"], it, front=True)
                else:
                    if state == "cancelled" and it.get("cancelled_by"):
                        err = f"{err}: {it['cancelled_by']}"
                    it.update(state=state, error=err, ended_t=now)
            try:
                self._commit(d)
            except OSError as e:                      # free the lane in memory anyway; tick() retries the save
                self._data, self._dirty = d, True
                self.last_error = f"could not save the ended item (will retry): {e}"
            self._runs.pop(run.id, None)
            if retry:
                self._retry.add(run.id)
            until = mnow + (s["load_retry_wait_s"] if retry else s["settle_s"])
            for k in (EXCLUSIVE,) if run.res is None else run.res - {SCAN_ITEM}:      # the settle gap (or the retry wait) of what it used
                self._nb[k] = until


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
            s.mp = kw.pop("max_parallel", 1)          # the older checks are about one item at a time
            s.kw = kw
            envs.append(s)
            s.open()

        def open(s):
            s.q = RunQueue(s.path, s.spawn, **dict(dict(
                busy=lambda: s.busy_v, preconditions=s.pre, kill=s.kill, outcome=lambda i, h: s.result(i, h),
                validate=s.val, clock=lambda: s.t[0], mono=lambda: s.t[0], sleep=lambda x: None, kill_pid=s.kpid, threads=False,
                lane_up=lambda ent: True, port_busy=lambda p: False, free_ram=lambda: 100.0),
                **s.kw))
            s.q._data["settings"]["max_parallel"] = s.mp

        def val(s, args):
            if s.reject or "--bad" in args:
                raise ValueError("rejected by validate")
            if any(str(x).startswith("hosted") for x in args) and "--allow-remote" not in args:   # stands in for the dashboard's consent rule
                raise ConsentRequired("hosted endpoint: needs --allow-remote")

        def pre(s, item):
            s.seen_ram.append(item["min_free_ram_gb"])
            return list(s.reasons)

        def spawn(s, item):
            st = s.q.state()
            if st["paused"] or st["broken"] or s.busy_v:
                s.bad.append("spawn while paused, broken or busy")
            if s.mp == 1 and any(h.rc is None for h in s.spawned):
                s.bad.append("two items at once")
            with open(s.path, encoding="utf-8") as f:
                if {i["id"]: i["state"] for i in json.load(f)["items"]}.get(item["id"]) != "starting":
                    s.bad.append("item not saved as starting before spawn")
            h = FH(item, len(s.spawned))
            s.spawned.append(h)
            return h

        def kill(s, h):
            if not any(h is r.handle for r in s.q._runs.values()) or h not in s.spawned:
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
        chk(st["paused"] and not st["broken"] and st["items"] == [] and st["settings"] == dict(SETTINGS_DEFAULT, max_parallel=1),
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
        e.q.close()
        r = Env("basic").q
        it = next(i for i in r.state()["items"] if i["id"] == b)
        chk(it["added_by"] == "agent" and it["time_limit_min"] == 5 and it["min_free_ram_gb"] == 20 and it["state"] == "waiting"
            and r.state()["items"][0]["time_limit_min"] == 90 and r.state()["items"][0]["note"] == "first",
            "items survive a reload with their fields")
        r.close()
        e.open()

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
        # a hosted run's consent is never copied: the copy is refused (validate wants the flag), nothing is added
        hz = e.q.add({"args": ["--model", "hosted", "--allow-remote"]})["added"]
        n_items = len(e.q.state()["items"])
        try:
            e.q.duplicate(hz)
            herr = ""
        except ValueError as ex:
            herr = str(ex)
        chk("needs --allow-remote" in herr and "Launch page" in herr and len(e.q.state()["items"]) == n_items
            and not [i for i in e.q.state()["items"] if i["id"] != hz and "--allow-remote" in i["args"]],
            f"duplicate of a hosted item drops --allow-remote and is refused: {herr!r}")
        e.q.remove(hz)
        # with a validator that would accept it, the copy still carries no consent
        e.q._validate = lambda args: None
        hz = e.q.add({"args": ["--model", "hosted", "--allow-remote"]})["added"]
        hd = e.q.duplicate(hz)["added"]
        chk(e.st(hd)["args"] == ["--model", "hosted"], f"duplicate never copies --allow-remote: {e.st(hd)['args']}")
        e.q._validate = e.val
        e.q.remove(hz)
        e.q.remove(hd)
        # the relaunch hint only when the copy's failure is the consent refusal itself
        hz = e.q.add({"args": ["--model", "hosted", "--allow-remote"]})["added"]
        e.reject = True
        try:
            e.q.duplicate(hz)
            herr = ""
        except ValueError as ex:
            herr = str(ex)
        e.reject = False
        chk(herr == "rejected by validate", f"duplicate: another validation failure carries no consent hint: {herr!r}")
        e.q.remove(hz)
        # edit: the consent was given for the item's models; it cannot be kept while --models changes
        hz = e.q.add({"args": ["--models", "hostedA", "--allow-remote"]})["added"]
        for new in (["--models", "hostedB", "--allow-remote"], ["--models=hostedB", "--allow-remote"],
                    ["--models", "hostedA,hostedB", "--allow-remote"], ["--allow-remote"]):
            try:
                e.q.edit(hz, {"args": new})
                herr = ""
            except ValueError as ex:
                herr = str(ex)
            chk("cannot keep it while changing --models" in herr and e.st(hz)["args"] == ["--models", "hostedA", "--allow-remote"],
                f"edit keeping --allow-remote with other models {new} is refused, item unchanged: {herr!r}")
        try:
            e.q.edit(hz, {"args": ["--models", "hostedB"]})
            herr = ""
        except ConsentRequired as ex:
            herr = str(ex)
        chk("needs --allow-remote" in herr and e.st(hz)["args"] == ["--models", "hostedA", "--allow-remote"],
            f"edit of a hosted item without the flag is refused by ordinary validation: {herr!r}")
        for new in (["--models", "hostedA", "--ctx", "4096", "--allow-remote"], ["--models=hostedA", "--allow-remote"]):
            e.q.edit(hz, {"args": new})
            chk(e.st(hz)["args"] == new, f"edit keeping --allow-remote with the same models is accepted: {e.st(hz)['args']}")
        e.q.remove(hz)
        lz = e.q.add({"args": ["--models", "m1"]})["added"]
        e.q.edit(lz, {"args": ["--models", "hostedB", "--allow-remote"]})
        chk(e.st(lz)["args"] == ["--models", "hostedB", "--allow-remote"],
            "edit of an item without consent to a hosted model with the flag typed in the edit is accepted")
        e.q.remove(lz)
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
        bad_time = json.loads(good)
        bad_time["items"][0]["started_t"] = "yesterday"
        deep = b'{"version": 1, "settings": {}, "items": ' + b"[" * 100000 + b"]" * 100000 + b"}"
        for name, raw in [("corrupt", b"{not json at all"), ("truncated", good[:len(good) // 2]),
                          ("wrong-shape", b'{"version": 1, "settings": {}, "items": "x"}'), ("list", b"[]"),
                          ("bad-item", json.dumps(wrong_item).encode()), ("bad-time", json.dumps(bad_time).encode()),
                          ("deep", deep)]:
            sub = "bad-" + name
            os.makedirs(os.path.join(root, sub))
            path = os.path.join(root, sub, "q.json")
            with open(path, "wb") as f:
                f.write(raw)
            try:
                bq = Env(sub)
            except Exception as ex2:
                chk(False, f"{name}: loading raised {ex2!r:.100}")
                continue
            st = bq.q.state()
            chk(st["broken"] and st["paused"], f"{name}: loads as broken and paused")
            chk(raises(bq.q.resume) and raises(lambda: bq.q.add({"args": []})) and raises(lambda: bq.q.set_settings({"paused": False})),
                f"{name}: resume, add and settings are refused")
            bq.adv(1000)
            bq.q.pause()
            old = bq
            bq.q.close()
            bq = Env(sub)
            copies = [n for n in os.listdir(os.path.join(root, sub)) if n.startswith("q.json.corrupt-")]
            with open(path, "rb") as f:
                same = f.read() == raw
            with open(os.path.join(root, sub, copies[0]) if copies else path, "rb") as f:
                kept = f.read() == raw
            chk(not old.spawned and same and len(copies) == 1 and kept, f"{name}: nothing started, file kept, copied aside once")
            bq.q.reset()
            with open(path, "rb") as f:
                fresh = _parse(f.read())
            chk(not bq.q.state()["broken"] and bq.q.state()["paused"] and fresh["items"] == [], f"{name}: reset makes a new empty paused file")

        # 12. restart: items saved starting/running are never started again
        def saved(sub, state, pid=None, created=None, started=1.0):
            r = Env(sub)
            iid = r.add("r")
            r.add("next")
            r.q.close()
            with open(r.path, encoding="utf-8") as f:
                dd = json.load(f)
            dd["items"][0].update(state=state, pid=pid, proc_created=created, attempts=1, started_t=started)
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
            chk(f.read() == before and sorted(os.listdir(os.path.dirname(aw.path))) == ["q.json", "q.json.lock"]
                and len(aw.q.state()["items"]) == 1,
                "an interrupted write leaves the old file whole and no partial file")
        aw.q.resume()
        os.fsync = boom
        try:
            aw.adv(1)
        finally:
            os.fsync = real_fsync
        chk(not aw.spawned and aw.st(ai)["state"] == "waiting" and not aw.q.holds_slot()
            and sorted(os.listdir(os.path.dirname(aw.path))) == ["q.json", "q.json.lock"],
            "if 'starting' cannot be saved, nothing is spawned")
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
                      preconditions=lambda i: [], kill=lambda h: bad.append("kill"), outcome=tout, tick_s=0.002, models=lambda: {})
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
        getattr(tq, "close", tq.stop)()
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

        # 16. fixes from the independent check; each block records its own failure so one cannot hide the rest
        def t_lock():
            l1 = Env("lock")
            a1 = l1.add("m1")
            with open(l1.path, "rb") as f:
                before = f.read()
            l2 = Env("lock")
            st2 = l2.q.state()
            l2.adv(100)
            refused = raises(l2.q.resume) and raises(l2.q.reset) and raises(lambda: l2.q.add({"args": []}))
            with open(l1.path, "rb") as f:
                after = f.read()
            chk(st2["broken"] and "another dashboard" in st2["broken"] and st2["paused"] and not l2.spawned and refused
                and after == before, f"lock: a second object on the same file is broken and never writes: {st2['broken']}")
            code = ("import sys; sys.path.insert(0, sys.argv[1]); import runqueue; "
                    "print(runqueue.RunQueue(sys.argv[2], lambda i: None).broken)")
            out = subprocess.run([sys.executable, "-c", code, os.path.dirname(os.path.abspath(__file__)), l1.path],
                                 capture_output=True, text=True, timeout=60)
            chk("another dashboard" in out.stdout, f"lock: another process is refused: {out.stdout.strip()} {out.stderr[-200:]}")
            l1.q.close()
            l2.q.close()
            l3 = Env("lock")
            chk(not l3.q.state()["broken"] and [i["id"] for i in l3.q.state()["items"]] == [a1],
                "lock: after close() the next object takes the file")

        def t_spawn_fail():
            sf = Env("spawnfail")
            sf.q.set_settings({"paused": False, "settle_s": 0})
            j = sf.add("m1")

            def failing(item):
                os.fsync = boom
                raise RuntimeError("spawn failed")
            sf.q._spawn = failing
            try:
                sf.adv(0)
            finally:
                os.fsync = real_fsync
            mem = sf.st(j)["state"] == "failed" and not sf.q.holds_slot()
            sf.adv(1)
            with open(sf.path, encoding="utf-8") as f:
                disk = {i["id"]: i["state"] for i in json.load(f)["items"]}.get(j)
            chk(mem and disk == "failed", f"spawn_fail_save: slot freed in memory, save retried later ({mem} {disk})")

        def t_kill_retry():
            kf = Env("killfail")
            kf.q.set_settings({"paused": False})
            j = kf.add("m1", time_limit_min=1)
            kf.adv(0)
            n = [0]

            def flaky(h):
                n[0] += 1
                if n[0] == 1:
                    raise OSError("taskkill failed")
                kf.kill(h)
            kf.q._kill = flaky
            kf.adv(61)
            first = kf.st(j)["state"] == "running" and not kf.kills
            kf.adv(1)
            chk(first and kf.kills == [kf.spawned[0]] and kf.st(j)["state"] == "timed_out",
                "kill_retry: a kill that fails at the time limit is retried on the next tick")

        def t_poll_raises():
            pr = Env("pollraise")
            pr.q.set_settings({"paused": False})
            j = pr.add("m1", time_limit_min=1)
            pr.adv(0)

            def bad_poll(h):
                raise OSError("poll failed")
            pr.q._poll = bad_poll
            pr.adv(61)
            first = pr.kills == [pr.spawned[0]] and pr.st(j)["state"] == "running"
            pr.q._poll = lambda h: h.poll()
            pr.adv(1)
            chk(first and pr.st(j)["state"] == "timed_out", "poll_raises: a raising poll still gets the time limit")

        def t_validate_raises():
            vr = Env("valraise")
            vr.q.set_settings({"paused": False})
            j = vr.add("m1")

            def crash(args):
                raise RuntimeError("validator crashed")
            vr.q._validate = crash
            vr.adv(0)
            chk(vr.st(j)["state"] == "skipped" and "validator crashed" in (vr.st(j)["reason"] or "") and not vr.spawned,
                "validate_raises: any exception from validate skips the item with the message")

        def t_oversize():
            os.makedirs(os.path.join(root, "big"))
            with open(os.path.join(root, "big", "q.json"), "wb") as f:
                f.write(b" " * (5 * 2 ** 20 + 1))
            ov = Env("big")
            st = ov.q.state()
            ov.adv(10)
            chk(st["broken"] and "5 MB" in st["broken"] and st["paused"] and not ov.spawned, f"oversize: a file over 5 MB is broken: {st['broken']}")

        def t_restart_runner():
            gate = threading.Event()

            def slp(x):
                gate.wait()
                time.sleep(0.002)
            os.makedirs(os.path.join(root, "restart"))
            rq = RunQueue(os.path.join(root, "restart", "q.json"), lambda i: None, preconditions=lambda i: [], sleep=slp, tick_s=0, models=lambda: {})
            try:
                rq.start()
                time.sleep(0.05)
                rq.stop(timeout=0.05)
                rq.start()
                gate.set()
                time.sleep(0.2)
                n = sum(1 for x in threading.enumerate() if x.name == "runqueue" and x.is_alive())
                chk(rq.state()["runner_alive"] and n == 1, f"restart_runner: start() after a timed-out stop() leaves one runner ({n})")
            finally:
                gate.set()
                getattr(rq, "close", rq.stop)()

        def t_mono():
            m = [5000.0]
            mo = Env("mono", mono=lambda: m[0])
            mo.q.set_settings({"paused": False})
            j = mo.add("m1", time_limit_min=1)
            mo.add("m2")
            mo.adv(0)
            mo.adv(3600)
            no_kill = not mo.kills and mo.st(j)["state"] == "running"
            m[0] += 61
            mo.adv(0)
            chk(no_kill and mo.st(j)["state"] == "timed_out", "mono_limit: the time limit runs on mono, not wall-clock jumps")
            mo.adv(1000)
            gap = len(mo.spawned) == 1
            m[0] += 45
            mo.adv(0)
            chk(gap and len(mo.spawned) == 2, "mono_settle: the settle gap runs on mono")

        def t_adopted_limit():
            p5 = child()
            iid = saved("rs-limit", "running", p5.pid, process_created(p5.pid), started=1000.0 - 90 * 60 + 10)
            r = Env("rs-limit")
            r.q.resume()
            r.adv(5)
            early = not r.pid_kills and r.st(iid)["state"] == "running"
            r.adv(6)
            chk(early and r.pid_kills == [p5.pid] and r.st(iid)["state"] == "timed_out",
                "adopted_limit: an adopted item gets its time limit from started_t")

        def t_start_at_spawn():
            ls = Env("late")
            ls.q.set_settings({"paused": False})
            j = ls.add("m1", time_limit_min=1)

            def slow_pre(item):
                ls.t[0] += 50
                return []
            ls.q._pre = slow_pre
            ls.adv(0)
            ls.adv(55)
            ok = ls.st(j)["started_t"] == 1050 and not ls.kills
            ls.adv(6)
            chk(ok and ls.kills, "start_at_spawn: started_t and the deadline are set at spawn, after the preconditions")

        def t_cancel_retry():
            cr = Env("retry-cancel")
            cr.q.set_settings({"paused": False, "settle_s": 0})
            k = cr.add("m1")
            cr.result = lambda item, h: ("failed", "error: failed to load model", True)
            cr.adv(0)
            cr.spawned[0].rc = 1
            cr.adv(1)
            try:
                cr.q.cancel_running()
                ok = True
            except ValueError:
                ok = False
            cr.adv(200)
            chk(ok and cr.st(k)["state"] == "cancelled" and len(cr.spawned) == 1,
                "cancel_retry: cancel during the load-retry wait cancels the item")

        def t_cancel_by():
            cb = Env("cancel-by")
            cb.q.set_settings({"paused": False, "settle_s": 0})
            a, b = cb.add("m1"), cb.add("m2")
            cb.adv(0)
            cb.q.cancel_running(by="agent, Queue page cancel, Python-urllib/3.12")
            chk(cb.st(a)["cancelled_by"] == "agent, Queue page cancel, Python-urllib/3.12",
                "cancel_by: the cancel request is stored on the item at once")
            cb.adv(1)
            ia = cb.st(a)
            chk(ia["state"] == "cancelled" and ia["error"] == "cancelled by request: agent, Queue page cancel, Python-urllib/3.12",
                f"cancel_by: the ended item's text names who cancelled ({ia['error']!r})")
            cb.adv(45)
            cb.q.cancel_running()
            cb.adv(1)
            ib = cb.st(b)
            chk(ib["state"] == "cancelled" and ib["error"] == "cancelled by request" and ib["cancelled_by"] is None,
                f"cancel_by: without by the item is as before ({ib['error']!r})")
            c = cb.add("m3")
            cb.adv(45)
            cb.q.cancel_running(by="x" * 300)
            cb.adv(1)
            chk(cb.st(c)["cancelled_by"] == "x" * 200, "cancel_by: a long by is cut to 200 chars")
            for name, val in (("too long", "y" * 201), ("not a string", 5)):
                os.makedirs(os.path.join(root, "cbbad-" + name.replace(" ", "")))
                bp = os.path.join(root, "cbbad-" + name.replace(" ", ""), "q.json")
                bad = dict(cb.st(a), cancelled_by=val)
                with open(bp, "w", encoding="utf-8") as f:
                    json.dump({"version": VERSION, "settings": dict(SETTINGS_DEFAULT), "items": [bad]}, f)
                chk(bool(Env("cbbad-" + name.replace(" ", "")).q.state()["broken"]), f"cancel_by: a cancelled_by {name} is refused on load")

        def t_check_error():
            pe = Env("pre-error")
            pe.q.set_settings({"paused": False, "settle_s": 0})
            j = pe.add("m1")

            def pre_boom(item):
                raise OSError("process query timed out")
            pe.q._pre = pre_boom
            pe.adv(0)
            st = pe.q.state()
            chk(st["paused"] and "timed out" in (st.get("paused_reason") or "") and pe.st(j)["state"] == "waiting"
                and not pe.spawned, "check_error: a raising precondition pauses the queue with paused_reason")
            pe.adv(1000)
            chk(pe.st(j)["state"] == "waiting" and not pe.spawned, "check_error: the item is never skipped for it")
            pe.q._pre = pe.pre
            pe.q.resume()
            pe.adv(0)
            chk(pe.q.state().get("paused_reason", "x") is None and len(pe.spawned) == 1,
                "check_error: resume clears paused_reason and the item starts")
            g = globals()
            orig = {k: g[k] for k in ("port_listening", "llama_servers_on_port", "free_ram_gb")}

            def q_fail(port=BENCH_PORT):
                raise subprocess.TimeoutExpired("powershell", 60)
            g.update(port_listening=lambda p: False, llama_servers_on_port=q_fail, free_ram_gb=lambda: 100.0)
            try:
                real_preconditions({"min_free_ram_gb": 1})
                rp = False
            except Exception:
                rp = True
            finally:
                g.update(orig)
            chk(rp, "check_error: real_preconditions raises when the process query fails")

        def t_ram_floor():
            g = globals()
            eps = {"ep": {"endpoint": "http://x"}, "ep2": {"endpoint": "http://y"}, "loc": {"path": "m.gguf"},
                   "blank": {"endpoint": ""}}
            orig = g.get("_load_models")
            g["_load_models"] = lambda: eps
            try:
                rf = Env("ramfloor")
                rf.q.add({"args": ["--models", "ep,ep2"]})
                rf.q.resume()
                rf.adv(0)
                chk(rf.seen_ram == [2], f"ram_floor: an all-endpoint item with no own value needs 2 GB: {rf.seen_ram}")
            finally:
                g["_load_models"] = orig

            def need(args, own=None, models=eps):
                return _ram_need({"args": args, "min_free_ram_gb": own}, 13, models)
            chk(need(["--models", "ep"]) == 2 and need(["--models=ep"]) == 2 and need(["--models", "ep,ep2"]) == 2,
                "ram_floor: endpoint models, both forms and comma lists, need 2 GB")
            chk(need(["--models", "ep"], own=13) == 13 and need(["--models", "ep"], own=0) == 0,
                "ram_floor: the item's own value wins")
            chk(all(need(a) == 13 for a in (["--models", "ep,loc"], ["--models=loc"], ["--models", "nope"],
                    ["--models", "blank"], ["--models", "ep,"], ["--models", "ep", "--models", "loc"], ["--models"], [])),
                "ram_floor: local, unknown, empty or no --models keeps the default")
            chk(all(need(["--models", "ep"], models=m) == 13 for m in (None, {}, [], {"ep": None})),
                "ram_floor: no usable models.json keeps the default")

        def t_reset_dir():
            os.makedirs(os.path.join(root, "dirpath", "q.json"))
            dq = Env("dirpath")
            try:
                dq.q.reset()
                msg = ""
            except ValueError as ex2:
                msg = str(ex2)
            except Exception as ex2:
                msg = "wrong: " + repr(ex2)
            chk("folder" in msg, f"reset_dir: reset on a folder path is a clear ValueError: {msg[:120]}")

        def t_extend():
            ex = Env("extend")
            ex.q.set_settings({"paused": False, "settle_s": 0})
            j = ex.add("m1", time_limit_min=10)
            k = ex.add("m2", time_limit_min=10)
            ex.adv(0)
            chk(ex.q.running_item()["id"] == j and ex.st(j)["limit_extensions"] == [], "extend: a new item has no extensions")
            dl = ex.q._runs[j].deadline
            r = ex.q.extend_running(j, 30, "retry hard", "c1")
            chk(r == {"id": j, "added_min": 30, "time_limit_min": 40, "capped": False, "already": False}
                and ex.q._runs[j].deadline == dl + 30 * 60, f"extend: the deadline moves by exactly the minutes {r}")
            with open(ex.path, encoding="utf-8") as f:
                stored = _find(json.load(f), j)
            chk(stored["time_limit_min"] == 40 and [(x["id"], x["min"], x["reason"]) for x in stored["limit_extensions"]] == [("c1", 30, "retry hard")],
                f"extend: the stored limit and limit_extensions are saved {stored.get('limit_extensions')}")
            r = ex.q.extend_running(j, 30, "retry hard", "c1")
            chk(r["already"] and r["added_min"] == 0 and ex.q._runs[j].deadline == dl + 30 * 60 and ex.st(j)["time_limit_min"] == 40
                and len(ex.st(j)["limit_extensions"]) == 1, "extend: the same id twice extends once")
            for name, fn in (("a waiting item", lambda: ex.q.extend_running(k, 5, "x", "c2")),
                             ("another item's id", lambda: ex.q.extend_running("nope", 5, "x", "c2")),
                             ("0 minutes", lambda: ex.q.extend_running(j, 0, "x", "c2")),
                             ("1.5 minutes", lambda: ex.q.extend_running(j, 1.5, "x", "c2")),
                             ("no ext id", lambda: ex.q.extend_running(j, 5, "x", ""))):
                chk(raises(fn), f"extend: refused for {name}")
            chk(ex.st(j)["time_limit_min"] == 40 and ex.st(k)["time_limit_min"] == 10 and ex.q._runs[j].deadline == dl + 30 * 60,
                "extend: the refusals changed nothing")
            r = ex.q.extend_running(j, 1440, "add sast", "c3")
            chk(r["capped"] and r["time_limit_min"] == 1440 and r["added_min"] == 1400 and ex.q._runs[j].deadline == dl + 1430 * 60
                and "capped at 1440" in ex.st(j)["limit_extensions"][-1]["reason"] and ex.st(j)["limit_extensions"][-1]["min"] == 1400,
                f"extend: a sum over 1440 extends to 1440 and says so {r}")
            r = ex.q.extend_running(j, 5, "goto", "c4")
            chk(r["added_min"] == 0 and r["capped"] and ex.st(j)["time_limit_min"] == 1440, "extend: at 1440 already adds nothing, still recorded")
            ex.q._runs[j].killed = True
            chk(raises(lambda: ex.q.extend_running(j, 5, "x", "c5")), "extend: refused for a killed item")
            ex.q._runs[j].killed = False
            # adoption after a restart uses the extended limit
            p6 = child()
            iid = saved("rs-ext", "running", p6.pid, process_created(p6.pid), started=1000.0 - 90 * 60 + 10)
            r1 = Env("rs-ext")
            r1.q.extend_running(iid, 20, "retry", "e1")
            r1.q.close()
            r2 = Env("rs-ext")
            r2.q.resume()
            r2.adv(5 + 19 * 60)
            early = not r2.pid_kills and r2.st(iid)["state"] == "running" and r2.st(iid)["time_limit_min"] == 110
            r2.adv(70)
            chk(early and r2.pid_kills == [p6.pid] and r2.st(iid)["state"] == "timed_out",
                "extend: adoption after a restart uses the extended limit")
            # an old queue file without limit_extensions still loads
            os.makedirs(os.path.join(root, "oldfile"))
            op = os.path.join(root, "oldfile", "q.json")
            old_item = {"id": "o1", "added_by": "user", "added_t": 1.0, "args": ["--model", "m"], "note": "", "time_limit_min": 90,
                        "min_free_ram_gb": None, "state": "ok", "reason": None, "error": None, "attempts": 1, "call_id": None,
                        "pid": None, "proc_created": None, "argv": None, "started_t": 1.0, "ended_t": 2.0}
            with open(op, "w", encoding="utf-8") as f:
                json.dump({"version": VERSION, "settings": dict(SETTINGS_DEFAULT), "items": [old_item]}, f)
            ol = Env("oldfile")
            chk(not ol.q.state()["broken"] and ol.st("o1")["limit_extensions"] == [], f"extend: an old queue file without the key loads ({ol.q.state()['broken']})")
            chk(not ol.q.state()["broken"] and ol.st("o1").get("cancelled_by", "absent") is None,
                "cancel_by: an old queue item without cancelled_by loads")

        for fn in (t_lock, t_spawn_fail, t_kill_retry, t_poll_raises, t_validate_raises, t_oversize, t_restart_runner,
                   t_mono, t_adopted_limit, t_start_at_spawn, t_cancel_retry, t_cancel_by, t_check_error, t_ram_floor, t_reset_dir, t_extend):
            try:
                fn()
            except Exception as ex2:
                os.fsync = real_fsync
                chk(False, f"{fn.__name__} raised {ex2!r:.150}")

        # 17. several items at once (max_parallel > 1): one per lane, rules (a) and (b)
        eps = {"c1": {"endpoint": "http://rig:8080/v1", "server": "llama"}, "c2": {"endpoint": "http://RIG:8080", "server": "llama"},
               "d1": {"endpoint": "http://rig:8081/v1"}, "e1": {"endpoint": "https://api.example/v1"}, "loc": {"path": "m.gguf"},
               "s1": {"endpoint": "http://rig:8091/v1", "server": "llama"}, "s2": {"endpoint": "http://rig:8092/v1", "server": "llama"},
               "s3": {"endpoint": "http://rig:8093/v1", "server": "llama"}}

        def par(sub, n=4, **kw):
            busy = {}
            e = Env(sub, max_parallel=n, models=lambda: eps, scan=lambda args: {"scan", "juiceshop"} & set(args),
                    lane_busy=kw.pop("lane_busy", lambda ent: busy.get(lane_of(ent["endpoint"]), False)), **kw)
            e.lane = busy
            e.q.set_settings({"paused": False, "settle_s": 0})
            return e

        def rem(e, models, *more, **kw):
            return e.q.add(dict({"args": ["--models", models, *more]}, **kw))["added"]

        def going(e):
            return [r["id"] for r in e.q.state()["running"]]

        def t_lanes_of():
            chk(lanes_of(["--models", "c1,d1"], eps) == {"rig:8080", "rig:8081"} and lanes_of(["--models=c2"], eps) == {"rig:8080"}
                and lanes_of(["--models", "e1"], eps) == {"api.example:443"}, "lanes: host:port of the endpoints, case and /v1 aside")
            chk(all(lanes_of(a, m) is None for a, m in ((["--models", "loc"], eps), (["--models", "c1,loc"], eps), (["--models", "nope"], eps),
                    ([], eps), (["--models"], eps), (["--models", "c1"], None), (["--models", "x"], {"x": {"endpoint": "http://h:bad"}}))),
                "lanes: a local, unknown or missing model, or a bad endpoint, runs alone")
            chk(lane_of("http://localhost:9/v1") == lane_of("http://127.0.0.1:9"), "lanes: localhost is 127.0.0.1")

        def t_parallel():
            e = par("par")
            a, b, c = rem(e, "c1"), rem(e, "c2"), rem(e, "d1")
            e.adv(0)
            chk(going(e) == [c], "parallel: the d lane starts at once; the llama lane is still being read")
            e.adv(9)
            chk(going(e) == [c], "parallel: the second lane read waits 10 s")
            e.adv(1)
            st = e.q.state()
            chk(going(e) == [c, a] and st["current"] == c and [r["lanes"] for r in st["running"]] == [["rig:8081"], ["rig:8080"]]
                and [i["id"] for i in e.q.running_items()] == [c, a] and e.q.running_item()["id"] == c,
                f"parallel: two lanes run at once and state() lists both {st['running']}")
            e.adv(500)
            chk(e.st(b)["state"] == "waiting", "parallel: a second item for the same lane waits")
            e.spawned[1].rc = 0
            e.adv(1)
            chk(e.st(a)["state"] == "ok" and going(e) == [c], "parallel: one ends, the other runs on")
            e.adv(1)
            e.adv(10)
            chk(going(e) == [c, b], "parallel: the lane's next item starts after it")
            # the settle gap belongs to the lane
            e.q.set_settings({"settle_s": 45})
            c2, x = rem(e, "d1"), rem(e, "e1")
            e.spawned[0].rc = 0
            e.adv(1)
            e.adv(1)
            chk(set(going(e)) == {b, x}, "parallel: the settle gap of one lane does not hold another")
            e.adv(44)
            chk(set(going(e)) == {b, x, c2}, "parallel: the ended lane starts again after its settle gap")

        def t_rule_a():
            e = par("rule-a")
            a, b, c = rem(e, "d1"), rem(e, "loc"), rem(e, "e1")
            e.adv(0)
            chk(going(e) == [a, c], "rule a: a local item waits while others run, and a later remote one passes it")
            e.spawned[0].rc = e.spawned[1].rc = 0
            e.adv(1)
            d = rem(e, "d1")
            e.adv(1)
            chk(going(e) == [b] and e.q.state()["running"][0]["lanes"] is None, "rule a: it starts when nothing runs")
            e.adv(100)
            chk(going(e) == [b] and e.st(d)["state"] == "waiting", "rule a: nothing starts beside a local item")
            e.spawned[2].rc = 0
            e.adv(1)
            e.adv(1)
            chk(going(e) == [d], "rule a: the next one starts after it")
            u = par("rule-a2")
            u.add("m1")
            rem(u, "d1")
            u.adv(0)
            u.adv(1)
            chk(len(going(u)) == 1, "rule a: an item without --models runs alone")

        def t_rule_b():
            e = par("rule-b")
            e.q.set_settings({"scan_max": 1})
            a, b, c = rem(e, "d1", "scan"), rem(e, "e1", "scan"), rem(e, "e1")
            e.adv(0)
            chk(going(e) == [a, c], "rule b: a second scan item waits; a later item without scan passes it")
            e.spawned[0].rc = e.spawned[1].rc = 0
            e.adv(1)
            e.adv(1)
            chk(going(e) == [b] and e.q.state()["running"][0]["scan"], "rule b: it starts when the first scan item ended")

            def no(args):
                raise ValueError("cannot tell")
            e.q._scan = no
            chk(e.q._scan_res([]) == {SCAN_ITEM, JUICE_SHOP}, "rule b: an item whose modules cannot be told counts as a scan and Juice Shop item")

        def t_blocked_head():
            e = par("head")
            a, a2, b = rem(e, "c1"), rem(e, "c2"), rem(e, "d1")
            e.lane["rig:8080"] = True
            e.adv(0)
            st = e.q.state()
            chk(going(e) == [b] and st["waiting_on"]["id"] == a and st["waiting_on"]["reasons"] == ["lane rig:8080 is busy with another client"]
                and [w["id"] for w in st["waits"]] == [a], f"head: a busy lane holds its own items in order, not another lane's {st['waits']}")
            for _ in range(20):
                e.adv(15)
            chk(e.st(a)["state"] == e.st(a2)["state"] == "waiting" and e.q.state()["waiting_on"]["id"] == a,
                f"head: a lane busy for longer than precheck_wait_s keeps its item waiting, never skipped ({e.st(a)['reason']})")
            e.reasons = ["low RAM"]                      # another unmet precondition counts from when the lane was idle
            e.lane.clear()
            e.adv(15)
            e.adv(10)
            chk(e.st(a)["state"] == "waiting" and e.q.state()["waiting_on"]["reasons"] == ["low RAM"], "head: the busy time does not count for another precondition")
            for _ in range(13):
                e.adv(15)
                e.adv(10)
            chk(e.st(a)["state"] == "skipped" and "low RAM" in e.st(a)["reason"], "head: another unmet precondition still skips after precheck_wait_s")
            e.reasons = []
            for _ in range(3):
                e.adv(15)
            chk(going(e) == [b, a2], "head: the lane's next item starts once it is idle")
            one = par("head-one", 1)
            a, b = rem(one, "c1"), rem(one, "d1")
            one.lane["rig:8080"] = True
            one.adv(0)
            one.adv(20)
            chk(going(one) == [], "max_parallel 1: the head of the queue blocks the rest, as before")
            one.lane.clear()
            one.adv(15)
            one.adv(10)
            one.adv(10)
            chk(going(one) == [a] and one.st(b)["state"] == "waiting", "max_parallel 1: one at a time also across lanes")
            two = par("max-two", 2)
            for m in ("d1", "e1", "c1"):
                rem(two, m)
            for _ in range(3):
                two.adv(10)
            chk(len(going(two)) == 2, "max_parallel 2: no third item")
            chk(all(raises(lambda v=v: two.q.set_settings({"max_parallel": v})) for v in (-1, 17, 1.5)), "max_parallel: 0 to 16")

        def t_held_only_its_lane():
            e = par("held")
            a, b, c = rem(e, "c1,d1", "scan"), rem(e, "e1", "scan"), rem(e, "d1")
            e.lane["rig:8080"] = True
            e.adv(0)
            e.adv(1)
            chk(e.st(a)["state"] == "waiting" and going(e) == [b, c], "held: a busy lane holds neither the scan turn nor the item's other lanes")
            chk(all(set(w) == {"id", "since", "reasons", "next"} for w in e.q.state()["waits"]), "held: state() lists a wait without its lanes")
            f = par("turn")
            a, b = rem(f, "c1"), rem(f, "loc")
            f.adv(0)
            f.adv(10)
            chk(going(f) == [a] and f.st(b)["state"] == "waiting", "turn: a local item does not overtake a remote one whose lane is being read")
            g = par("turn-busy")
            a, b = rem(g, "c1"), rem(g, "loc")
            g.lane["rig:8080"] = True
            g.adv(0)
            g.adv(1)
            chk(going(g) == [b], "turn: it does pass one held by a busy lane")

        def t_lane_idle():
            seen, ans = [], [False, True, None, False]

            def reader(ent):
                seen.append(ent["endpoint"])
                return ans.pop(0)
            e = par("idle", lane_busy=reader)
            a = rem(e, "c1")
            e.adv(0)
            e.adv(10)
            chk(len(seen) == 2 and not going(e) and e.q.state()["waiting_on"]["id"] == a, "idle: a request seen on the second read holds the item")
            e.adv(15)
            e.adv(10)
            chk(len(seen) == 4 and going(e) == [a], "idle: a read that cannot tell does not block")
            rem(e, "d1")
            e.adv(1)
            chk(len(seen) == 4 and len(going(e)) == 2, "idle: an entry that is not a llama-server is not read")
            # the real reader against a small local server
            import http.server
            box, got = {"code": 200, "body": b""}, []

            class H(http.server.BaseHTTPRequestHandler):
                def do_GET(s):
                    got.append((s.path, s.headers.get("Authorization")))
                    s.send_response(box["code"])
                    if box["code"] == 302:
                        s.send_header("Location", "/elsewhere")
                    s.send_header("Content-Length", str(len(box["body"])))
                    s.end_headers()
                    s.wfile.write(box["body"])

                def log_message(s, *a):
                    pass
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            os.environ["RUNQUEUE_SELFTEST_KEY"] = "k-123"
            try:
                ent = {"endpoint": f"http://127.0.0.1:{srv.server_address[1]}/v1", "api_key_env": "RUNQUEUE_SELFTEST_KEY"}
                res = []
                for code, p, d in ((200, b"0", b"0"), (200, b"1", b"0"), (200, b"0", b"2"), (200, b"x", b"0"), (500, b"1", b"1"), (302, b"1", b"1")):
                    box.update(code=code, body=b"# HELP llamacpp:requests_processing n\nllamacpp:requests_processing " + p + b"\nllamacpp:requests_deferred " + d + b"\n")
                    res.append(lane_busy(ent))
                chk(res == [False, True, True, None, None, None], f"idle: the metrics answer is read {res}")
                chk(set(got) == {("/metrics", "Bearer k-123")}, f"idle: GET /metrics beside /v1, with the entry's key, no redirect followed {got}")
                got.clear()
                ups = []
                for code in (200, 503, 302):
                    box.update(code=code)
                    ups.append(lane_up(ent))
                chk(ups == [True, False, False] and set(got) == {("/health", None)}, f"health: GET /health beside /v1, without the key, no redirect followed {ups} {got}")
                got.clear()
                box.update(code=200)
                old = {k: os.environ.pop(k, None) for k in ("http_proxy", "no_proxy")}
                os.environ["http_proxy"] = f"http://127.0.0.1:{srv.server_address[1]}"
                try:
                    v = lane_busy(dict(ent, endpoint="http://127.0.0.1:1/v1")) or lane_up(dict(ent, endpoint="http://127.0.0.1:1/v1")) or None
                finally:
                    del os.environ["http_proxy"]
                    os.environ.update({k: x for k, x in old.items() if x is not None})
                chk(v is None and not got, f"idle: the key is not sent to a configured proxy {got}")
            finally:
                del os.environ["RUNQUEUE_SELFTEST_KEY"]
                srv.shutdown()
                srv.server_close()
            chk(lane_busy(ent) is None and lane_busy({}) is None, "idle: no server, or a broken entry: cannot tell")

        def t_two_runs():
            e = par("two")
            a, b = rem(e, "d1", time_limit_min=1), rem(e, "e1", time_limit_min=1)
            e.adv(0)
            chk(raises(e.q.cancel_running) and not e.kills, "two: cancel without an id is refused while two run")
            chk(raises(lambda: e.q.cancel_running(item_id="nope")), "two: cancel of an unknown id is refused")
            chk(e.q.extend_running(b, 5, "retry", "x1")["time_limit_min"] == 6, "two: extend by id")
            e.adv(61)
            chk(e.st(a)["state"] == "timed_out" and e.kills == [e.spawned[0]] and going(e) == [b], "two: the time limit ends only its own item")
            c = rem(e, "d1")
            e.adv(1)
            e.q.cancel_running(by="user", item_id=b)
            chk([(r["id"], r["stopping"]) for r in e.q.state()["running"]] == [(b, True), (c, False)], "two: state() says which is being stopped")
            e.adv(1)
            chk(e.st(b)["state"] == "cancelled" and e.st(b)["cancelled_by"] == "user" and e.st(c)["cancelled_by"] is None and going(e) == [c]
                and e.kills == e.spawned[:2], "two: cancel by id ends only that item")
            e.q.cancel_running()
            e.adv(1)
            chk(e.st(c)["state"] == "cancelled", "two: without an id the only running item is cancelled")
            # a raising kill of one run does not stop the watching of the other
            f = par("two-kill")
            a, b = rem(f, "d1", time_limit_min=1), rem(f, "e1")
            f.adv(0)

            def bad(h):
                raise OSError("taskkill failed")
            f.q._kill = bad
            f.spawned[1].rc = 0
            f.adv(61)
            chk(f.st(b)["state"] == "ok" and going(f) == [a], "two: a kill that raises leaves the other run watched")
            f.q._kill = f.kill
            f.adv(1)
            # a load failure keeps its lane for the retry; the other lanes go on
            g = par("two-retry")
            a, a2, b = rem(g, "d1"), rem(g, "d1"), rem(g, "e1")
            g.adv(0)
            g.result = lambda item, h: ("failed", "load", True) if item["id"] == a and item["attempts"] == 1 else ("ok", None, False)
            g.spawned[0].rc = g.spawned[1].rc = 0
            g.adv(1)
            c = rem(g, "e1")
            g.adv(1)
            chk(going(g) == [c] and g.st(a)["state"] == "waiting", "two: the retry wait holds only its lane")
            g.q.move(a2, "top")
            g.adv(90)
            chk(going(g) == [c, a] and g.st(a)["attempts"] == 2, "two: the retry is the lane's next item")

        def t_adopt_two():
            e = par("adopt")
            a, b, c = rem(e, "d1"), rem(e, "e1"), rem(e, "d1")
            e.q.close()
            p7, p8 = child(), child()
            with open(e.path, encoding="utf-8") as f:
                dd = json.load(f)
            for it, p in zip(dd["items"], (p7, p8)):
                it.update(state="running", pid=p.pid, proc_created=process_created(p.pid), attempts=1, started_t=999.0)
            with open(e.path, "w", encoding="utf-8") as f:
                json.dump(dd, f)
            r = par("adopt")
            r.result = lambda i, h: None if h is None else ("ok", None, False)
            st = r.q.state()
            chk(going(r) == [a, b] and st["adopted"] and all(x["adopted"] for x in st["running"]) and st["running"][0]["lanes"] == ["rig:8081"],
                f"adopt: every live running item is adopted with its lane {st['running']}")
            r.adv(1)
            chk(going(r) == [a, b], "adopt: a lane of an adopted item is taken")
            r.q.cancel_running(item_id=a)
            r.adv(1)
            chk(r.st(a)["state"] == "cancelled" and r.pid_kills == [p7.pid] and p8.poll() is None and going(r) == [b], "adopt: cancel by id kills only that pid")
            r.adv(1)
            chk(going(r) == [b, c], "adopt: the freed lane takes the next item")

        def t_slow_check():
            gate, tid = threading.Event(), []

            def slow(item):
                tid.append(threading.current_thread())
                gate.wait(20)
                return []
            e = par("slow", threads=True)
            a = rem(e, "d1")
            end = time.time() + 10
            while not going(e) and time.time() < end:
                e.adv(0)
                time.sleep(0.005)
            e.q._pre = slow
            b = rem(e, "e1")
            t0 = time.time()
            e.adv(0)
            e.spawned[0].rc = 0
            e.adv(0)
            chk(e.st(a)["state"] == "ok" and time.time() - t0 < 5 and e.st(b)["state"] == "waiting",
                "slow: a precondition check that hangs does not hold up watching the other run")
            gate.set()
            while not going(e) and time.time() < end:
                e.adv(0)
                time.sleep(0.005)
            chk(going(e) == [b] and tid and tid[0] is not threading.current_thread() and len(tid) == 1, "slow: the item starts when its check is done")
            # an exclusive item being checked is not overtaken
            gate.clear()
            f = par("slow-local", threads=True)
            f.q._pre = lambda item: slow(item) if "loc" in item["args"] else []
            a, b = rem(f, "loc"), rem(f, "e1")
            for _ in range(5):
                f.adv(0)
                time.sleep(0.01)
            held = not going(f)
            gate.set()
            end = time.time() + 10
            while not going(f) and time.time() < end:
                f.adv(0)
                time.sleep(0.005)
            chk(held and going(f) == [a], "slow: a local item at the head is not overtaken while it is being checked")

        def blocks(e):
            return {r["id"]: r["scan_block"] for r in e.q.state()["running"]}

        def rig(sub, n=0, **kw):                         # a queue whose lanes, ports and free RAM the test sets
            down, ports, ram = {"rig:8080"}, set(), [100.0]
            e = par(sub, n, lane_up=lambda ent: lane_of(ent["endpoint"]) not in down, port_busy=lambda p: p in ports,
                    free_ram=lambda: ram[0], **kw)
            e.down, e.ports, e.ram = down, ports, ram
            return e

        def t_scan_lanes():
            e = rig("scan3")
            a, b, c, x = rem(e, "s1", "scan"), rem(e, "s2", "scan"), rem(e, "s3", "scan"), rem(e, "e1", "scan")
            e.adv(0)
            e.adv(10)
            chk(blocks(e) == {a: 0, b: 1, c: 2} and [h.item["scan_block"] for h in e.spawned] == [0, 1, 2] and e.st(b)["scan_block"] == 1,
                f"scan: three scan items on three lanes run at once, each with its own block {blocks(e)}")
            chk(e.st(x)["state"] == "waiting", "scan: automatic cap: no more scan items than lanes that answer")
            st = e.q.state()
            chk([(n["lane"], n["up"]) for n in st["lanes"]] == [("rig:8080", False), ("rig:8091", True), ("rig:8092", True), ("rig:8093", True)]
                and all(n["checked_t"] is not None for n in st["lanes"]), f"scan: state() lists every llama-server lane {st['lanes']}")
            e.spawned[1].rc = 0
            e.adv(1)
            e.adv(1)
            chk(blocks(e) == {a: 0, c: 2, x: 1}, f"scan: a freed block is used again {blocks(e)}")
            e.q.set_settings({"scan_max": 4})
            d = rem(e, "s2", "scan")
            e.ports.add(3000 + 18185)
            e.adv(1)
            e.adv(10)
            chk(blocks(e).get(d) == 4, f"scan: scan_max beats the lane count, and a block with a port in use is passed over {blocks(e)}")
            f = rig("scan-ports")
            f.ports.update(1000 * n + 18080 for n in range(16))
            a = rem(f, "s1", "scan")
            f.adv(0)
            f.adv(10)
            chk(not f.spawned and f.q.state()["waiting_on"]["reasons"] == ["no block of scan ports is free"], "scan: no free block holds the item")
            chk(all(raises(lambda v=v: f.q.set_settings(v)) for v in ({"scan_max": 17}, {"scan_max": 1.5}, {"scan_min_free_ram_gb": -1}))
                and f.q.set_settings({"scan_min_free_ram_gb": 3.5})["settings"]["scan_min_free_ram_gb"] == 3.5, "scan: the settings are range-checked")

        def t_lane_health():
            e = rig("health")
            e.down.update(("rig:8092", "rig:8093"))
            a, b, c, d = rem(e, "s1", "scan"), rem(e, "s2", "scan"), rem(e, "e1", "scan"), rem(e, "e1")
            e.adv(0)
            chk(e.q.state()["waiting_on"]["reasons"] == ["lane rig:8092 is not answering"], "health: a lane that is down holds its item, with the reason")
            e.adv(10)
            chk(going(e) == [d, a] and e.st(c)["state"] == "waiting", "health: one lane up: one scan item; an item without scan is not held")
            e.down.discard("rig:8092")
            for _ in range(3):
                e.adv(10)
            chk(going(e) == [d, a, b], "health: the lane comes up: the cap rises and its item starts")
            e.down.add("rig:8092")
            for h in e.spawned[1:]:
                h.rc = 0
            e.adv(20)
            b2, a2 = rem(e, "s2", "scan"), rem(e, "s1", "scan")
            e.spawned[0].rc = 0
            e.adv(1)
            e.adv(10)
            chk(going(e) == [c] and e.st(a2)["state"] == e.st(b2)["state"] == "waiting" and [w["id"] for w in e.q.state()["waits"]] == [b2],
                "health: the lane goes down: the cap falls and its item is held")
            for _ in range(22):
                e.adv(15)
            chk(e.st(b2)["state"] == "skipped" and "lane rig:8092 is not answering" in e.st(b2)["reason"], "health: still down after precheck_wait_s: skipped")
            # a lane that answers now and then: each outage is timed on its own
            f = rig("health-flap")
            f.q.set_settings({"precheck_wait_s": 60})
            f.down.add("rig:8091")
            a = rem(f, "s1")
            for _ in range(4):
                f.adv(15)
            f.down.discard("rig:8091")
            f.adv(15)
            up = f.q.state()["waits"]
            f.down.add("rig:8091")
            for _ in range(2):
                f.adv(15)
            chk(up == [] and f.st(a)["state"] == "waiting" and [w["id"] for w in f.q.state()["waits"]] == [a],
                f"health: an outage is timed afresh once the lane has answered {up} {f.st(a)['state']}")
            # the lane goes down while the item's last check is under way: it does not start
            f, go = rig("health-late", threads=True), threading.Event()
            f.q._pre = lambda item: go.wait(20) and []
            a = rem(f, "s1")

            def settle(cond, dt=0):
                end = time.time() + 10
                while not cond() and time.time() < end:
                    f.adv(dt)
                    time.sleep(0.005)
                return cond()
            settle(lambda: (f.q._checks.get(a) or {}).get("phase") == 2)
            f.adv(10)
            f.down.add("rig:8091")
            f.adv(6)
            settle(lambda: f.q.state()["waits"])
            go.set()
            time.sleep(0.05)
            f.adv(0)
            chk(not f.spawned and f.q.state()["waiting_on"]["reasons"] == ["lane rig:8091 is not answering"], "health: a lane lost during the last check holds the item")
            # a lane added to models.json between two looks, and a check that hangs
            f = rig("health-new")
            more = {"s1": eps["s1"]}
            f.q._models = lambda: more
            f.adv(0)
            more["s2"] = eps["s2"]
            a = rem(f, "s2")
            for dt in (1, 1, 10):
                f.adv(dt)
            chk(going(f) == [a], "health: a lane added since the last look is asked at once")
            gate = threading.Event()
            g = rig("health-hung", threads=True)
            g.q._lane_up = lambda ent: gate.wait(20)
            a = rem(g, "s1")
            g.adv(0)
            chk(g.q.state()["lanes"][0]["up"] is None and not g.q.state()["waits"], "health: nothing is decided before the first answer")
            g.adv(7)
            up = [n["up"] for n in g.q.state()["lanes"]]
            chk(set(up) == {False} and g.q.state()["waiting_on"]["id"] == a, f"health: a check that hangs counts as no answer {up}")
            gate.set()

        def t_fixed_block():
            e = rig("fixed")                             # a fork of a scan request: the messages it replays name its parent's ports
            e.q._fixed_block = lambda args: int(args[-1]) if args[-1].isdigit() else None
            a, b, c = rem(e, "s1", "scan"), rem(e, "s2", "scan", "0"), rem(e, "s3", "scan", "5")
            for dt in (0, 10, 1):
                e.adv(dt)
            chk(blocks(e) == {a: 0, c: 5} and e.st(b)["state"] == "waiting" and not e.q.state()["waits"], f"scan: an item that needs a block waits for it, passed over; another gets its own {blocks(e)}")
            e.spawned[0].rc = 0
            for dt in (1, 1, 10):
                e.adv(dt)
            chk(blocks(e) == {b: 0, c: 5}, f"scan: it starts once the block is free {blocks(e)}")
            e.q._fixed_block = lambda args: int("no recording")
            d = rem(e, "s1", "scan")
            for dt in (1, 10):
                e.adv(dt)
            chk(blocks(e).get(d) == 1, "scan: a block that cannot be told does not stop the queue")

        def t_scan_ram():
            e = rig("ram")
            e.ram[0] = 2.0
            a, b, c, d = rem(e, "s1", "scan"), rem(e, "s2", "scan"), rem(e, "s2"), rem(e, "s3", "scan")
            for _ in range(3):
                e.adv(10)
            chk(going(e) == [a, c], "ram: low memory holds the second scan item, not the first, nor an item without scan on its lane")
            w = e.q.state()["waits"]
            chk([x["id"] for x in w] == [b] and "free RAM 2.0 GB is below 2.5 GB" in w[0]["reasons"][0] and set(w[0]) == {"id", "since", "reasons", "next"},
                f"ram: the reason is shown {w}")
            e.spawned[1].rc = 0
            for _ in range(40):
                e.adv(15)
            chk(e.st(b)["state"] == e.st(d)["state"] == "waiting", "ram: it is never skipped for that")
            e.ram[0] = 9.0
            e.adv(1)
            e.adv(10)
            chk(set(going(e)) == {a, b, d}, "ram: they start once there is memory")
            e.ram[0] = 1.0
            b2 = rem(e, "s2", "scan")
            for h in e.spawned:
                h.rc = 0
            e.adv(1)
            e.adv(1)
            e.adv(10)
            chk(going(e) == [b2], "ram: the only scan item is not held")

        def t_juice():
            e = rig("juice")
            a, b, c = rem(e, "s1", "juiceshop"), rem(e, "s2", "juiceshop"), rem(e, "s3", "scan")
            e.adv(0)
            e.adv(10)
            chk(blocks(e) == {a: 0, c: 1} and e.st(b)["state"] == "waiting", "juice: two Juice Shop items never overlap; a scan item runs beside one")
            chk(all(set(r["lanes"]) <= {"rig:8091", "rig:8093"} for r in e.q.state()["running"]), "juice: it is not listed as a lane")
            e.spawned[0].rc = 0
            for dt in (1, 1, 10):
                e.adv(dt)
            chk(going(e) == [c, b], "juice: the second starts after the first")

        def t_adopt_block():
            e = rig("adopt-block")
            a, b, c = rem(e, "s1", "scan"), rem(e, "s2", "scan"), rem(e, "s3", "scan")
            e.q.close()
            p1, p2 = child(), child()
            with open(e.path, encoding="utf-8") as f:
                dd = json.load(f)
            for it, p in zip(dd["items"], (p1, p2)):
                it.update(state="running", pid=p.pid, proc_created=process_created(p.pid), attempts=1, started_t=999.0)
            dd["items"][0].pop("scan_block")             # written before port blocks existed
            dd["items"][1]["scan_block"] = 3
            dd["settings"] = {"max_parallel": 4, "paused": False}
            with open(e.path, "w", encoding="utf-8") as f:
                json.dump(dd, f)
            r = rig("adopt-block", 4)
            chk(blocks(r) == {a: 0, b: 3} and r.st(a)["scan_block"] == 0, f"adopt: an item keeps its block; one stored without a block has block 0 {blocks(r)}")
            r.adv(1)
            r.adv(10)
            chk(blocks(r) == {a: 0, b: 3, c: 1}, f"adopt: the next scan item takes the lowest block left {blocks(r)}")
            with open(r.path, encoding="utf-8") as f:
                raw = json.load(f)
            raw["settings"] = {"max_parallel": 4}
            s2 = _parse(json.dumps(raw).encode())["settings"]
            chk(s2["max_parallel"] == 4 and s2["scan_max"] == 0 and _parse(b'{"version": 1, "settings": {}, "items": []}')["settings"]["max_parallel"] == 0,
                "adopt: a stored max_parallel is kept; the default is automatic")
            raw["items"][0]["scan_block"] = 16
            chk(raises(lambda: _parse(json.dumps(raw).encode())), "adopt: a stored block out of range is refused")

        def t_one_unchanged():
            e = rig("one", 1)
            e.down.add("rig:8091")
            e.ram[0] = 0.5
            e.ports.add(18080)
            got = []
            e.q._pre = lambda it: got.append(it["scan_block"]) or []
            a, b = rem(e, "s1", "scan"), rem(e, "s2", "scan")
            e.adv(0)
            e.adv(10)
            chk(blocks(e) == {a: 0} and got == [0] and e.st(b)["state"] == "waiting", "max_parallel 1: one at a time, on the usual ports, no lane health or memory rule")
            g, ports = globals(), []
            orig = {k: g[k] for k in ("port_listening", "llama_servers_on_port", "free_ram_gb")}
            g.update(port_listening=lambda p: ports.append(p), llama_servers_on_port=lambda port=BENCH_PORT: [], free_ram_gb=lambda: 100.0)
            try:
                for n in (None, 0, 2):
                    real_preconditions({"min_free_ram_gb": 1, "scan_block": n})
            finally:
                g.update(orig)
            chk(ports == [8090, 18080, 8090, 18080, 8090, 20080], f"scan: the real preconditions look at the item's own block {ports}")

        for fn in (t_scan_lanes, t_lane_health, t_fixed_block, t_scan_ram, t_juice, t_adopt_block, t_one_unchanged,
                   t_lanes_of, t_parallel, t_rule_a, t_rule_b, t_blocked_head, t_held_only_its_lane, t_lane_idle, t_two_runs, t_adopt_two, t_slow_check):
            try:
                fn()
            except Exception as ex2:
                import traceback
                chk(False, f"{fn.__name__} raised {ex2!r:.150} {traceback.format_exc()[-300:]}")

        for x in envs:
            chk(not x.bad, f"invariants held: {x.bad[:3]}")
    except Exception as ex:
        import traceback
        fails.append(f"raised: {ex!r} {traceback.format_exc()[-600:]}")
    finally:
        for x in envs:
            try:
                x.q.close()
            except Exception:
                pass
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
