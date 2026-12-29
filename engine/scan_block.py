"""scan_block.py - the block of target ports one run's scan and scanplus targets listen on (--scan-block N, issue #241).

Block 0 is the configured ports and changes nothing.  Block N adds 1000*N to scan.target_port, scanplus.ports and
scanplus.range, as overrides in the loaded config, so several runs can scan at once.  The sections as they were before are
kept under KEY: module_fp hashes those (base), so a run's fingerprints are the same in every block.
docs/contracts/parallel-queue.md, "Seam for stage 2"."""
import os
import socket
from concurrent.futures import ThreadPoolExecutor

import scanplus_test

MAX_BLOCK = 15
STEP = 1000
KEY = "_scan_block"         # in the loaded config only (never in models.json), only for N > 0
SECTIONS = ("scan", "scanplus")


def base(cfg):
    """The config as it was before apply(); cfg itself without a block."""
    kept = (cfg or {}).get(KEY)
    if not kept:
        return cfg
    return {**{k: v for k, v in cfg.items() if k != KEY and k not in SECTIONS}, **kept["base"]}


def ports_of(cfg, n):
    """Block n's ports: {"block", "target_port", "ports", "range"}, counted from the configured (or default) ones."""
    cfg, add = base(cfg) or {}, STEP * n
    _host, ports, lo, hi = scanplus_test.scope(cfg)
    return {"block": n, "target_port": int((cfg.get("scan") or {}).get("target_port", 18080)) + add,
            "ports": [p + add for p in ports], "range": [lo + add, hi + add]}


def _all(b):
    return {b["target_port"], *b["ports"], *range(b["range"][0], b["range"][1] + 1)}


def apply(cfg, n):
    """cfg with block n's ports; cfg itself for block 0.  ValueError when a port of the block is not a port number, or when the
    configured ports are so far apart that two blocks share some."""
    if not n:
        return cfg
    b = ports_of(cfg, n)
    top = max(b["target_port"], *b["ports"], *b["range"])
    if top > 65535:
        raise ValueError(f"block {n} needs port {top}, above 65535 (see scan.target_port and scanplus.ports in the config)")
    own = _all(ports_of(cfg, 0))
    shared = next((p for k in range(1, MAX_BLOCK + 1) for p in sorted(own & _all(ports_of(cfg, k)))), None)
    if shared is not None:
        raise ValueError(f"the configured ports of two blocks overlap at port {shared} (see scan.target_port and scanplus.range in the config)")
    return {**cfg, "scan": {**(cfg.get("scan") or {}), "target_port": b["target_port"]},
            "scanplus": {**(cfg.get("scanplus") or {}), "ports": b["ports"], "range": b["range"]},
            KEY: {"info": b, "base": {k: cfg[k] for k in SECTIONS if k in cfg}}}


def fields(cfg):
    """{"scan_block": {block, target_port, ports, range}} for the row and run_start; {} for block 0."""
    kept = (cfg or {}).get(KEY)
    return {"scan_block": dict(kept["info"])} if kept else {}


def _listening(host, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)       # Windows takes 2 s to refuse a local connection
        return s.connect_ex((host, port)) == 0


def _bindable(host, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if os.name != "nt":     # there a port in TIME_WAIT needs it; on Windows it would allow a port that is in use
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
        except OSError:
            return False
    return True


def taken_port(cfg):
    """The first port of this run's block that is in use, or None (always None for block 0).  The whole nmap range counts, not
    only the targets' own ports: the model would see a service there that is not the lab's.  Both probes are needed: a bind to
    127.0.0.1 can succeed beside a listener on 0.0.0.0, and a listener with a full backlog refuses a connection.
    The ports are looked at together: a free one takes the whole 0.3 s."""
    b = fields(cfg).get("scan_block")
    if not b:
        return None
    plus_host = scanplus_test.scope(cfg)[0]
    todo = [((cfg.get("scan") or {}).get("target_host", "127.0.0.1"), b["target_port"])]
    todo += [(plus_host, p) for p in range(b["range"][0], b["range"][1] + 1)]        # scope(): the range holds the ports
    with ThreadPoolExecutor(min(64, len(todo))) as pool:
        used = list(pool.map(lambda hp: not _bindable(*hp) or _listening(*hp), todo))
    return next((port for (_host, port), u in zip(todo, used) if u), None)
