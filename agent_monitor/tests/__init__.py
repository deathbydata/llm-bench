"""Tests of the agent live monitor, and the shared test lock the browser tests take."""
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _selector():
    sys.path.append(os.path.join(_ROOT, "devtools"))
    import select_tests
    return select_tests


def _pin_zone():
    """The page prints local time: every page a test drives is in UTC, so CI and any PC read alike."""
    sys.path.append(os.path.join(_ROOT, "devtools", "uitest"))
    import uihelp
    if getattr(uihelp.connect, "utc", False):
        return
    plain = uihelp.connect

    def connect(*a, **k):
        ws = plain(*a, **k)
        ws.call("Emulation.setTimezoneOverride", timezoneId="UTC")
        return ws
    connect.utc = True
    uihelp.connect = connect


def take_lock(wait_s):
    """True when this test may run: the lock is ours now, or the selector that started us holds it."""
    _pin_zone()
    s = _selector()
    holder = os.environ.get("LLMBENCH_LOCK_HOLDER")
    if holder and str(s.read_lock(s.LOCK_PATH).get("pid")) == holder:
        return True
    return s.acquire_lock(s.LOCK_PATH, wait_s)


def drop_lock():
    """Removes the lock only if this process took it."""
    s = _selector()
    s.release_lock(s.LOCK_PATH)
