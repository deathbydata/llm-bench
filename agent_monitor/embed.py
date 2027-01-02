"""The monitor inside another program: the server `main` runs, on 127.0.0.1, in a daemon thread
(docs/contracts/agent-monitor-embed.md)."""
import os
import re
import threading

from .server import app as server

ORIGIN = r"https?://[A-Za-z0-9_-][A-Za-z0-9._-]*(:[0-9]{1,5})?"


class Handle:
    def __init__(self, app):
        self._app = app
        self.port = app.server.server_address[1]
        self._thread = threading.Thread(target=app.server.serve_forever, daemon=True, name="agent-monitor")
        app.start_watch()
        self._thread.start()

    @property
    def running(self):
        return self._thread.is_alive()

    def close(self):
        """Stop serving and free the port.  A second call does nothing."""
        self._app.close()
        self._thread.join(5)


def start(settings, allow_parent=None):
    """Start the monitor with the keys of its settings file; port 0, the default here, takes any free port.
    `allow_parent`: the origin, or a list of the origins, that may show the page in a frame; None: no page may.
    ValueError says what is wrong, never a value; OSError: the port cannot be opened."""
    parents = [allow_parent] if isinstance(allow_parent, str) else allow_parent
    if parents is not None and not (isinstance(parents, (list, tuple)) and parents
                                    and all(isinstance(p, str) and re.fullmatch(ORIGIN, p) for p in parents)):
        raise ValueError("allow_parent must be an origin such as http://127.0.0.1:8000")
    s, keys = server.check_settings({"port": 0, **settings}, any_port=True)
    for k in ("prompt_stream_dir", "target_maps_dir", *sorted(server.runs_settings())):
        if s[k] and not os.path.isdir(s[k]):
            raise ValueError(f"the folder of {k} was not found")
    return Handle(server.App(s, keys, any_port=True, frame_ancestors=" ".join(parents or ["'none'"])))
