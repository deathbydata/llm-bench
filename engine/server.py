"""engine/server.py - llama-server control: start, wait for and stop the one server this harness launches, its launch
arguments (the thinking budget among them), and the system readings taken around a load (free RAM, VRAM, the port check).

Moved out of bench_fit.py (structure only).  bench_fit re-imports every name, so bench_fit.start_server etc. still exist and
bench_fit's own callers (run_one) look them up there: a test that stubs bench_fit.start_server still reaches run_one.  Code
here looks names up in this module, so a stub meant for it (tune.py's server calls, the functions below calling each other)
goes on engine.server.  It has no import of bench_fit."""
import csv
import ctypes
import json
import re
import socket
import subprocess
import time
import urllib.request

from engine.state import state

PORT = 8090
BASE = f"http://127.0.0.1:{PORT}"
_POPEN = subprocess.Popen       # the real class, kept at import: self-tests replace subprocess.Popen with a function
RBUDGET_UNLIMITED_ADD = 8192    # what a budget of -1 counts as in the per-request thinking limit

# ----------------------------------------------------------------- system helpers

class _MemStatus(ctypes.Structure):
    _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

def free_ram_gb():
    m = _MemStatus(); m.dwLength = ctypes.sizeof(m)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
    return round(m.ullAvailPhys / 1024**3, 1)

def total_ram_gb():
    m = _MemStatus(); m.dwLength = ctypes.sizeof(m)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
    return round(m.ullTotalPhys / 1024**3, 1)

def top_ram_procs(n=5):
    """Top-n process names by summed working set, plus vmmem if present (it may report 0 to an
    unprivileged query; compare with total_ram_used_gb to see the gap)."""
    try:
        out = subprocess.run(["tasklist", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=30).stdout
        tot = {}
        for rec in csv.reader(out.splitlines()):
            if len(rec) >= 5:
                kb = int("".join(ch for ch in rec[4] if ch.isdigit()) or 0)
                tot[rec[0]] = tot.get(rec[0], 0) + kb
        top = sorted(tot.items(), key=lambda kv: -kv[1])[:n]
        for k, v in tot.items():
            if k.lower().startswith("vmmem") and k not in dict(top):
                top.append((k, v))
        return [f"{k} {round(v / 1024**2, 2)}GB" for k, v in top]
    except Exception:
        return []

def vm_ram_mb():
    """Hyper-V per-VM physical memory (MB) from the Dynamic Memory counter; {} if unavailable."""
    try:
        out = subprocess.run(["typeperf", r"\Hyper-V Dynamic Memory VM(*)\Physical Memory", "-sc", "1"],
                             capture_output=True, text=True, timeout=30).stdout
        rows = list(csv.reader(l for l in out.splitlines() if l.startswith('"')))
        return {h.split("(")[1].split(")")[0]: float(v) for h, v in zip(rows[0][1:], rows[1][1:]) if v.strip()}
    except Exception:
        return {}

def vram_used_mib():
    try:
        out = subprocess.run(["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
                             capture_output=True, text=True, timeout=20).stdout
        return max(int(x) for x in out.split())
    except Exception:
        return None

def port_in_use():
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", PORT)) == 0

# ----------------------------------------------------------------- server control

def server_args(cfg, mcfg, ctx):
    """Server arguments after '-m <model>' and before host/port, exactly as launched (also hashed by config_fp)."""
    args = list(cfg["base_args"]) + list(mcfg.get("args", []))
    if mcfg.get("mmproj"):
        args += ["--mmproj", mcfg["mmproj"]]
    return args + ["-c", str(ctx)]

def _budget_at(args):
    """The last thinking budget in server args (the part before the closing '-c <ctx>'): (index, form, value text), form 2
    for '--reasoning-budget <n>' (index of <n>), 1 for '--reasoning-budget=<n>' (index of the argument); None when there is
    none.  A bare '--reasoning-budget' (no value before '-c', or another flag next) is not a budget."""
    head, found = args[:-2], None
    for i, x in enumerate(head):
        x = str(x)
        if x == "--reasoning-budget" and i + 1 < len(head):
            v = str(head[i + 1])
            if not v.startswith("-") or re.fullmatch(r"-\d+", v):
                found = (i + 1, 2, v)
        elif x.startswith("--reasoning-budget="):
            found = (i, 1, x.split("=", 1)[1])
    return found

def entry_budget(args):
    """The value text of the last thinking budget in an entry's own args (no trailing '-c <ctx>'), or None.  _budget_at ignores
    the last two items, so the args are given to it with a trailing '-c <ctx>'."""
    at = _budget_at(list(args) + ["-c", "0"])
    return at[2] if at is not None else None

def args_with_budget(args, value):
    """A copy of an entry's own args (no trailing '-c <ctx>') with the last thinking budget replaced in place, keeping its
    form ('--reasoning-budget <n>' or '--reasoning-budget=<n>'), or '--reasoning-budget <v>' appended when there is none.
    value None leaves the args unchanged.  launch_args uses this same replace."""
    out = list(args)
    if value is None:
        return out
    at = _budget_at(out + ["-c", "0"])
    if at is None:
        return out + ["--reasoning-budget", str(value)]
    if at[1] == 2:
        out[at[0]] = str(value)
    else:
        out[at[0]] = f"--reasoning-budget={value}"
    return out

def _own_budget(cfg, mcfg):
    """The int of the entry's own last thinking budget (_budget_at), None when it has none or it is not an integer."""
    at = _budget_at(server_args(cfg, mcfg, 0))
    try:
        return int(at[2]) if at is not None else None
    except ValueError:
        return None

def _rbudget_plan(cfg, mcfg):
    """(budget to launch with, None = the entry's own args; effective budget; source).  The global (on, not a tune run, a
    local entry) replaces the entry's own unless the entry is pinned or its own budget is 0 (thinking off stays off); a fork
    whose parent had the global on uses the parent's recorded budget and source (RBUDGET_FORK) whatever the pin is today.
    An endpoint entry with "server": "llama" (#199) goes the same way, per request only: nothing is launched and its args are
    ignored, so its own budget is unknown (None).  No budget for a hosted entry or one that drops the field."""
    if mcfg.get("endpoint") and (mcfg.get("server") != "llama" or "reasoning_budget_tokens" in (mcfg.get("drop_fields") or [])):
        return None, None, "entry"
    own = None if mcfg.get("endpoint") else _own_budget(cfg, mcfg)
    if not state.RBUDGET_GLOBAL or state.TUNE_RUN:
        return None, own, "entry"
    if state.RBUDGET_FORK is not None:
        return state.RBUDGET_FORK[0], state.RBUDGET_FORK[0], state.RBUDGET_FORK[1]
    if mcfg.get("reasoning_budget_pin") is True or own == 0:
        return None, own, "entry"
    return state.RBUDGET, state.RBUDGET, "global"

def launch_args(cfg, mcfg, ctx):
    """server_args as launched: with a budget to launch (_rbudget_plan) the entry's last thinking budget is replaced in
    place ('--reasoning-budget <n>' or '--reasoning-budget=<n>'), or '--reasoning-budget <n>' put before '-c <ctx>' when
    there is none (args_with_budget, on the entry's own args).  config_fp keeps hashing server_args, the entry's own args,
    so the global budget is never a configuration change."""
    args = server_args(cfg, mcfg, ctx)
    v = _rbudget_plan(cfg, mcfg)[0]
    if v is None:
        return args
    return args_with_budget(args[:-2], v) + args[-2:]

def effective_budget(cfg, mcfg):
    """(the thinking budget launched for this entry, its source "global" or "entry") (_rbudget_plan); None for a hosted
    entry or one without a budget."""
    _v, eff, src = _rbudget_plan(cfg, mcfg)
    return eff, src

def budget_add(cfg, mcfg):
    """This entry's budget for the per-request thinking limit (RBUDGET_ADD): the effective budget with -1 counted as
    RBUDGET_UNLIMITED_ADD; None (no per-request field) with the global off, for a hosted entry, in a tune run, and when
    the effective budget is unknown."""
    if not state.RBUDGET_GLOBAL or state.TUNE_RUN:
        return None
    v, _src = effective_budget(cfg, mcfg)
    if v is None:
        return None
    return RBUDGET_UNLIMITED_ADD if v == -1 else max(0, v)

def start_server(cfg, mcfg, ctx, logpath):
    cmd = [cfg["llama_server"], "-m", mcfg["path"]] + launch_args(cfg, mcfg, ctx)
    cmd += ["--host", "127.0.0.1", "--port", str(PORT)]
    log = open(logpath, "w", encoding="utf-8", errors="replace")
    log.write("CMD: " + " ".join(cmd) + "\n"); log.flush()
    try:
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT,
                                creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    except BaseException:
        log.close()
        raise
    return proc, log

def stop_server(proc, log):
    """Stop only the process we started.  A second Ctrl+C while waiting still kills it."""
    try:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=30)
    except BaseException:
        if proc is not None and proc.poll() is None:
            proc.kill()
        raise
    finally:
        if log:
            log.close()

def wait_ready(proc, timeout_s, logpath):
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        if proc.poll() is not None:
            return None, f"server exited (code {proc.returncode}) during load: {log_tail(logpath)}"
        try:
            with urllib.request.urlopen(BASE + "/health", timeout=5) as r:
                if json.loads(r.read()).get("status") == "ok":
                    return time.time() - t0, None
        except Exception:
            pass
        time.sleep(2)
    return None, f"load timeout after {timeout_s}s"

def parallel_tools_cap(props):
    """/props "chat_template_caps"."supports_parallel_tool_calls"; None when absent or not a bool."""
    v = (props.get("chat_template_caps") or {}).get("supports_parallel_tool_calls")
    return v if isinstance(v, bool) else None

def _str_list(v):
    return [x[:40] for x in v if isinstance(x, str) and x][:20] if isinstance(v, list) else None

def effort_levels(caps):
    """/props "chat_template_caps"."reasoning_effort_levels", comma-joined (row field server_effort_levels); None when absent or empty."""
    return ",".join(_str_list((caps or {}).get("reasoning_effort_levels")) or []) or None

def effort_check(effort, caps):
    """(error, warning), both "" when fine, for a thinking effort about to be sent to a server with these chat_template_caps
    (None = unreadable).  "" (nothing sent) and "off" always pass."""
    if effort in ("", "off"):
        return "", ""
    caps = caps if isinstance(caps, dict) else {}
    sup = caps.get("supports_reasoning_effort")
    levels, rejected = _str_list(caps.get("reasoning_effort_levels")), _str_list(caps.get("reasoning_effort_rejected"))
    if not isinstance(sup, bool) and levels is None and rejected is None:
        return "", f"the server does not report which thinking effort levels it accepts; \"{effort}\" is sent unchecked"
    if sup is False:
        return f"--effort {effort}: the server's chat template takes no thinking effort level (accepted: only off and default)", ""
    if effort in (rejected or []) or (levels and effort not in levels):
        good = ", ".join(x for x in levels or [] if x not in (rejected or []))
        return f"--effort {effort}: the server does not accept this level (accepted: {good or 'levels not reported'}; off and default always work)", ""
    return "", ""

def props_facts(props):
    """Row fields from the /props answer of a llama-server started elsewhere ("server": "llama", #195), each None when absent
    or of another type: context per slot, model file name (else the alias), build, slots, the template's parallel-call caps, its thinking effort levels."""
    count = lambda v: v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else None
    text = lambda v: v[:200] if isinstance(v, str) and v else None
    part = lambda k: props.get(k) if isinstance(props.get(k), dict) else {}
    model = text(props.get("model_path")) or text(props.get("model_alias"))
    return {"server_n_ctx": count(part("default_generation_settings").get("n_ctx")),
            "server_model": re.split(r"[\\/]", model)[-1] or None if model else None,
            "server_build": text(props.get("build_info")), "server_slots": count(props.get("total_slots")),
            "tmpl_parallel_tools": parallel_tools_cap({"chat_template_caps": part("chat_template_caps")}),
            "server_effort_levels": effort_levels(part("chat_template_caps"))}

def template_caps(proc):
    """After a load: /props "chat_template_caps", what the chat template can do (llama.cpp tools/server: get_res_props,
    oaicompat_chat_params_parse): its parallel tool-call capability, which llama-server uses for a request without
    "parallel_tool_calls" (parallel_tools_cap), and its thinking effort levels (effort_check).  None when absent or unreadable.
    Asked only of a server this harness launched (proc a Popen): a stubbed start (self-tests) gets None and sends nothing."""
    if not (isinstance(_POPEN, type) and isinstance(proc, _POPEN)):
        return None
    try:
        with urllib.request.urlopen(BASE + "/props", timeout=10) as r:
            caps = json.loads(r.read()).get("chat_template_caps")
            return caps if isinstance(caps, dict) else None
    except Exception:
        return None

def log_tail(path):
    try:
        lines = [l.strip() for l in open(path, encoding="utf-8", errors="replace") if l.strip()]
        keep = [l for l in lines if re.search(r"error|fail|out of memory|cuda", l, re.I)] or lines
        return " | ".join(keep[-2:])[:300]
    except Exception:
        return ""
