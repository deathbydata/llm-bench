"""engine/locks.py - what two benchmark processes writing one results folder need: a lock file, a whole-line append and a
result stamp no other run has.  Standard library only, no import of other engine modules, nothing done at import."""
import contextlib
import os
import time
import uuid
from datetime import datetime, timedelta

STAMP_FMT = "%Y%m%d-%H%M%S"
MARKER_MAX_AGE = 2 * 86400


def _create(path, data=b""):
    """Exclusive create; False when the file is there (or, on Windows, is being deleted by another process)."""
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except (FileExistsError, PermissionError):
        return False
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    return True


def _is_stale(path, stale):
    try:
        return time.time() - os.stat(path).st_mtime > stale
    except OSError:
        return False


def _remove(path):
    for _ in range(50):
        try:
            os.remove(path)
            return
        except PermissionError:     # Windows: another process has it open for a moment
            time.sleep(0.02)
        except OSError:
            return


def _break_stale(lock, stale):
    """Remove a stale lock.  Only the holder of the guard file does that, and it looks again under the guard, so a second
    waiter cannot remove the lock the first one has just made."""
    guard = lock + ".take"
    if not _create(guard):
        if _is_stale(guard, stale):     # its maker died
            _remove(guard)
        return
    try:
        if _is_stale(lock, stale):
            _remove(lock)
    finally:
        _remove(guard)


def _acquire(lock, token, timeout, stale):
    end = time.monotonic() + timeout
    while True:
        try:
            if _create(lock, token):
                return True
            if _is_stale(lock, stale):
                _break_stale(lock, stale)
        except OSError:
            return False
        if time.monotonic() >= end:
            return False
        time.sleep(0.01)


def _release(lock, token):
    for _ in range(50):
        try:
            with open(lock, "rb") as f:
                ours = f.read() == token
            break
        except PermissionError:
            time.sleep(0.02)
        except OSError:
            return
    else:
        return
    if ours:
        _remove(lock)


@contextlib.contextmanager
def locked(path, timeout=10.0, stale=30.0):
    """Hold path + ".lock" for the body.  Yields True when held, False when the timeout passed: the body runs anyway (a
    benchmark must never lose its result over a lock).  A lock older than `stale` seconds is taken over."""
    lock = path + ".lock"
    token = f"{os.getpid()} {uuid.uuid4().hex}".encode()
    held = None
    try:
        held = _acquire(lock, token, timeout, stale)
        yield held
    finally:
        if held is not False:       # None: interrupted while acquiring; the lock may be ours already (the token tells)
            _release(lock, token)


def append_line(path, text):
    """Append text and a newline to path in one write, under the lock."""
    with locked(path):
        with open(path, "a", encoding="utf-8") as f:
            f.write(text + "\n")


def _prune(folder):
    try:
        for name in os.listdir(folder):
            p = os.path.join(folder, name)
            if _is_stale(p, MARKER_MAX_AGE):
                _remove(p)
    except OSError:
        pass


def reserve_stamp(results_dir, now=None):
    """A result stamp no other run has: the current second, or the next one that has no marker in <results_dir>/.stamps,
    no <stamp>.json and no live/<stamp>_* recording.  Never raises: the plain current stamp if the folder cannot be used."""
    t = now or datetime.now()
    first = t.strftime(STAMP_FMT)
    try:
        marks = os.path.join(results_dir, ".stamps")
        os.makedirs(marks, exist_ok=True)
        _prune(marks)
        live = os.path.join(results_dir, "live")
        recorded = os.listdir(live) if os.path.isdir(live) else []
        for _ in range(3600):
            stamp = t.strftime(STAMP_FMT)
            if (not os.path.exists(os.path.join(results_dir, stamp + ".json"))
                    and not any(n.startswith(stamp + "_") for n in recorded)):
                try:
                    os.close(os.open(os.path.join(marks, stamp), os.O_CREAT | os.O_EXCL | os.O_WRONLY))
                    return stamp
                except FileExistsError:
                    pass
            t += timedelta(seconds=1)
    except OSError:
        pass
    return first
