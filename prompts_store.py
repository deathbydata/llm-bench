"""Saved system prompts: named prompts with numbered versions, one JSON file per name.  Standard library only.

    store = PromptStore(folder, text_max=20000)       # nothing is read or created until the first call
    store.list()                                      -> {"prompts": [summary...], "count", "total_bytes", "skipped", "limits"}
    store.get(name, version=None)                     -> {"name", "next_version", "bytes", "versions": [version...]}
                                                         or, with a version, {"name", "version": version}
    store.save(name, text, note="", source=None, saved_by="user") -> {"name", "version", "created", "versions"}
    store.rename(name, new_name)                      -> {"name", "from"}
    store.duplicate(name, new_name, version=None)     -> {"name", "from", "versions"}
    store.delete(name, version=None)                  -> {"name", "version", "trash", "versions_left"}
    store.apply(op, body)                             one of save / rename / duplicate / delete from a JSON body; unknown
                                                      fields refused (the dashboard's POST /api/control/prompts/<op>)

Every refusal raises PromptError(code, message); code is an HTTP status: 400 bad input, 404 no such prompt or version,
409 a name taken, an unreadable file in the way, or a storage limit reached, 503 the folder is locked by another writer.
A disk fault raises OSError.  docs/contracts/prompts.md is the contract.

Storage.  <folder>/p-<hex of the lower-cased name>.json holds one prompt: {"format": "llm-bench-prompt", "name",
"next_version", "versions": [{"n", "text", "note", "t", "saved_by", "source"?}]}.  Saving under an existing name adds a
version; version numbers are never reused, even after a delete.  Every write is a temp file in the folder plus os.replace,
under a thread lock and an exclusive OS lock on <folder>/.lock (msvcrt / fcntl, as runqueue.py locks its state file), so
two dashboards sharing the folder cannot interleave.  A delete moves the data to <folder>/.trash/ (never unlinks).  A file
that cannot be read or is not ours is skipped by list() and is never overwritten.
"""
import contextlib, copy, json, os, re, secrets, sys, threading, time
from datetime import datetime, timezone

FORMAT = "llm-bench-prompt"
NAME_MAX = 60
NAME_RE = re.compile(r"[A-Za-z0-9 ._-]{1,%d}" % NAME_MAX)          # plus: no leading/trailing space or dot, no device name
# the same rule as dashboard.WIN_RESERVED_RE (its self-test checks they match): Windows device names
WIN_RESERVED_RE = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$", re.I)
# the same rule as dashboard.LIVE_ID_RE (checked there too): a recording id
LIVE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$")
FILE_RE = re.compile(r"p-((?:[0-9a-f]{2}){1,%d})\.json" % NAME_MAX)
TEXT_MAX = 20000                 # the dashboard passes its FORK_MAX_SYSTEM (the fork editor's limit), the same value
NOTE_MAX = 200
MAX_PROMPTS, MAX_VERSIONS, MAX_TOTAL_BYTES = 200, 200, 20 * 1024 * 1024
SAVED_BY = ("user", "agent")     # as the run queue's added_by
SOURCE_STR = {"recording": (LIVE_ID_RE, "a recording id"),
              "module": (re.compile(r"[a-z][a-z0-9_]{0,39}"), "a test name of 1 to 40 lower-case letters, digits or _"),
              "model": (re.compile(r"[A-Za-z0-9][A-Za-z0-9._+:@/-]{0,119}"), "a model name of 1 to 120 plain characters")}
SOURCE_INT = {"rid": (0, 10 ** 9), "attempt": (1, 10 ** 6)}
OPS = {"save": {"name", "text", "note", "source", "saved_by"}, "rename": {"name", "new_name"},
       "duplicate": {"name", "new_name", "version"}, "delete": {"name", "version"}}
LOCK_NAME, TRASH_NAME = ".lock", ".trash"


class PromptError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def name_error(name, field="name"):
    """None when `name` is an acceptable prompt name, else the reason."""
    rule = f"{field} must be 1 to {NAME_MAX} letters, digits, spaces, dots, dashes or underscores, not starting or ending with a space or dot"
    if not isinstance(name, str) or not NAME_RE.fullmatch(name) or name[0] in " ." or name[-1] in " .":
        return rule
    if WIN_RESERVED_RE.match(name) or WIN_RESERVED_RE.match(re.sub(r" +(?=\.|$)", "", name)):
        return f"{field} must not be a Windows device name (CON, PRN, AUX, NUL, COM1-9, LPT1-9)"
    return None


def file_name(name):
    """The file that holds prompt `name` (checked first): p-<hex of the lower-cased name>.json.  Case-insensitive, like Windows."""
    return "p-" + name.lower().encode("ascii").hex() + ".json"


def _int(v, lo, hi):
    return type(v) is int and lo <= v <= hi


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _check_version(version, may_be_none=True):
    if version is None and may_be_none:
        return
    if not _int(version, 1, 10 ** 9):
        raise PromptError(400, "version must be a whole number of at least 1" + (" or absent" if may_be_none else ""))


class PromptStore:
    def __init__(self, folder, text_max=TEXT_MAX, max_prompts=MAX_PROMPTS, max_versions=MAX_VERSIONS,
                 max_total_bytes=MAX_TOTAL_BYTES, lock_wait=10.0):
        self.folder = os.path.abspath(folder)
        self.text_max, self.max_prompts, self.max_versions, self.max_total_bytes = text_max, max_prompts, max_versions, max_total_bytes
        self.lock_wait = lock_wait
        self._tlock = threading.Lock()
        self._seq = 0

    def limits(self):
        return {"name_max": NAME_MAX, "text_max": self.text_max, "note_max": NOTE_MAX, "prompts_max": self.max_prompts,
                "versions_max": self.max_versions, "total_bytes_max": self.max_total_bytes}

    # ------------------------------------------------------------------ files
    def _path(self, name, field="name"):
        """The checked path for a prompt name: the name passes name_error and the file sits directly inside the folder."""
        why = name_error(name, field)
        if why:
            raise PromptError(400, why)
        fn = file_name(name)
        p = os.path.join(self.folder, fn)
        rp = os.path.realpath(p)
        if os.path.normcase(os.path.dirname(rp)) != os.path.normcase(os.path.realpath(self.folder)) or os.path.basename(rp) != fn:
            raise PromptError(409, f"the file for '{name}' ({fn}) is not a plain file in the prompts folder; it is left alone")
        return p

    def _valid(self, doc, fn):
        if not isinstance(doc, dict) or doc.get("format") != FORMAT or name_error(doc.get("name")) or file_name(doc["name"]) != fn:
            return False
        vs, nxt = doc.get("versions"), doc.get("next_version")
        if not isinstance(vs, list) or not vs or not _int(nxt, 2, 10 ** 9):
            return False
        last = 0
        for v in vs:
            if (not isinstance(v, dict) or not _int(v.get("n"), last + 1, nxt - 1) or not isinstance(v.get("text"), str)
                    or not isinstance(v.get("note"), str) or not isinstance(v.get("t"), str) or not isinstance(v.get("saved_by"), str)
                    or not isinstance(v.get("source", {}), dict)):
                return False
            last = v["n"]
        return True

    def _read(self, path):
        """(doc, size) or (None, 0) when there is no file.  An unreadable or foreign file -> PromptError 409."""
        fn = os.path.basename(path)
        bad = PromptError(409, f"a file for this name exists but cannot be read as a saved prompt ({fn}); it is left alone: move it away by hand")
        try:
            if os.path.islink(path) or (os.path.exists(path) and not os.path.isfile(path)):
                raise bad
            with open(path, "rb") as f:
                raw = f.read(self.max_total_bytes + 1)
        except FileNotFoundError:
            return None, 0
        if len(raw) > self.max_total_bytes:
            raise bad
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            raise bad from None
        if not self._valid(doc, fn):
            raise bad
        return doc, len(raw)

    def _load(self, name):
        """The prompt stored under exactly `name` -> (path, doc); 404 when there is none (or only a different-case name)."""
        path = self._path(name)
        doc, _ = self._read(path)
        if doc is None or doc["name"] != name:
            raise PromptError(404, f"no prompt named '{name}'" + (f" (did you mean '{doc['name']}'?)" if doc else ""))
        return path, doc

    def _files(self):
        """[(file name, size)] of every prompt-shaped file in the folder, readable or not."""
        out = []
        try:
            names = os.listdir(self.folder)
        except FileNotFoundError:
            return out
        for n in sorted(names):
            if FILE_RE.fullmatch(n):
                try:
                    out.append((n, os.lstat(os.path.join(self.folder, n)).st_size))
                except FileNotFoundError:
                    pass
        return out

    def _room(self, data, replacing=(), new_file=False):
        """Refuse a write of `data` bytes that would pass a storage limit.  `replacing`: file names this write replaces."""
        files = self._files()
        if new_file and len(files) >= self.max_prompts:
            raise PromptError(409, f"there are already {self.max_prompts} saved prompts (the most kept); delete one first")
        total = sum(s for n, s in files if n not in replacing) + len(data)
        if total > self.max_total_bytes:
            raise PromptError(409, f"the saved prompts would take more than {self.max_total_bytes // (1024 * 1024)} MB; delete prompts or versions first")

    @staticmethod
    def _encode(doc):
        return json.dumps(doc, ensure_ascii=False, indent=1).encode("utf-8")

    def _replace(self, src, dst):
        for k in range(10):
            try:
                os.replace(src, dst)
                return
            except PermissionError:          # a reader has the file open for a moment (Windows)
                if k == 9:
                    raise
                time.sleep(0.05)

    def _write(self, path, data):
        self._seq += 1
        tmp = os.path.join(self.folder, f".tmp-{os.getpid()}-{self._seq}-{secrets.token_hex(3)}")
        try:
            with open(tmp, "xb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            self._replace(tmp, path)
        except BaseException:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise

    def _trash_path(self, fn):
        tdir = os.path.join(self.folder, TRASH_NAME)
        os.makedirs(tdir, exist_ok=True)
        while True:
            p = os.path.join(tdir, f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}-{fn}")
            if not os.path.exists(p):
                return p

    @contextlib.contextmanager
    def _locked(self):
        """The thread lock, then an exclusive OS lock on <folder>/.lock (waits up to lock_wait seconds)."""
        with self._tlock:
            os.makedirs(self.folder, exist_ok=True)
            f = open(os.path.join(self.folder, LOCK_NAME), "a+b")
            try:
                deadline = time.monotonic() + self.lock_wait
                while True:
                    try:
                        if os.name == "nt":
                            import msvcrt
                            f.seek(0)
                            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise PromptError(503, "the prompts folder is busy (another dashboard is writing to it); try again") from None
                        time.sleep(0.02)
                try:
                    yield
                finally:
                    try:
                        if os.name == "nt":
                            import msvcrt
                            f.seek(0)
                            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                    except OSError:
                        pass
            finally:
                f.close()

    # ------------------------------------------------------------------ checks of values
    def _check_text(self, text):
        if not isinstance(text, str) or not 1 <= len(text) <= self.text_max or "\0" in text:
            raise PromptError(400, f"text must be text of 1 to {self.text_max} characters with no NUL")
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:
            raise PromptError(400, "text must be valid text") from None

    @staticmethod
    def _check_note(note):
        if not isinstance(note, str) or len(note) > NOTE_MAX or any(ord(c) < 32 or 0x7f <= ord(c) < 0xa0 for c in note):
            raise PromptError(400, f"note must be one line of at most {NOTE_MAX} characters")
        try:
            note.encode("utf-8")
        except UnicodeEncodeError:
            raise PromptError(400, "note must be valid text") from None

    @staticmethod
    def _check_source(source):
        """A checked copy of `source` ({} when absent)."""
        if source is None:
            return {}
        if not isinstance(source, dict):
            raise PromptError(400, "source must be an object or absent")
        allowed = set(SOURCE_STR) | set(SOURCE_INT)
        if set(source) - allowed:
            raise PromptError(400, "unknown source field (only " + ", ".join(sorted(allowed)) + " are accepted)")
        out = {}
        for k, v in source.items():
            if k in SOURCE_INT:
                lo, hi = SOURCE_INT[k]
                if not _int(v, lo, hi):
                    raise PromptError(400, f"source.{k} must be a whole number from {lo} to {hi}")
            else:
                rx, what = SOURCE_STR[k]
                if not isinstance(v, str) or not rx.fullmatch(v) or (k == "recording" and WIN_RESERVED_RE.match(v)):
                    raise PromptError(400, f"source.{k} must be {what}")
            out[k] = v
        return out

    # ------------------------------------------------------------------ operations
    def list(self):
        prompts, skipped, total = [], [], 0
        for fn, size in self._files():
            total += size
            try:
                doc, size = self._read(os.path.join(self.folder, fn))
            except PromptError:
                skipped.append(fn)
                continue
            except OSError:
                skipped.append(fn)
                continue
            if doc is None:                  # removed between the listing and the read
                continue
            last = doc["versions"][-1]
            prompts.append({"name": doc["name"], "versions": len(doc["versions"]), "latest": last["n"], "latest_t": last["t"],
                            "latest_note": last["note"], "latest_chars": len(last["text"]), "first_t": doc["versions"][0]["t"], "bytes": size})
        prompts.sort(key=lambda p: p["name"].lower())
        return {"prompts": prompts, "count": len(prompts), "total_bytes": total, "skipped": skipped, "limits": self.limits()}

    def get(self, name, version=None):
        _check_version(version)
        path, doc = self._load(name)
        if version is None:
            return {"name": doc["name"], "next_version": doc["next_version"], "bytes": len(self._encode(doc)), "versions": doc["versions"]}
        v = next((x for x in doc["versions"] if x["n"] == version), None)
        if v is None:
            raise PromptError(404, f"no version {version} of '{name}'")
        return {"name": doc["name"], "version": v}

    def save(self, name, text, note="", source=None, saved_by="user"):
        path = self._path(name)
        self._check_text(text)
        self._check_note(note)
        src = self._check_source(source)
        if not isinstance(saved_by, str) or saved_by not in SAVED_BY:
            raise PromptError(400, 'saved_by must be "user" or "agent"')
        with self._locked():
            doc, _ = self._read(path)
            created = doc is None
            if doc is None:
                doc = {"format": FORMAT, "name": name, "next_version": 1, "versions": []}
            elif doc["name"] != name:
                raise PromptError(409, f"a prompt named '{doc['name']}' already exists (names are not case-sensitive); save under that name or choose another")
            elif len(doc["versions"]) >= self.max_versions:
                raise PromptError(409, f"'{name}' already has {self.max_versions} versions (the most kept); delete some first")
            n = doc["next_version"]
            v = {"n": n, "text": text, "note": note, "t": _now(), "saved_by": saved_by}
            if src:
                v["source"] = src
            doc["versions"].append(v)
            doc["next_version"] = n + 1
            data = self._encode(doc)
            self._room(data, replacing=(os.path.basename(path),), new_file=created)
            self._write(path, data)
        return {"name": name, "version": n, "created": created, "versions": len(doc["versions"])}

    def rename(self, name, new_name):
        self._path(name)
        dst = self._path(new_name, "new_name")
        if new_name == name:
            raise PromptError(400, "new_name is the same as name")
        with self._locked():
            path, doc = self._load(name)
            doc["name"] = new_name
            data = self._encode(doc)
            if dst == path:                  # only the case changes: the same file
                self._room(data, replacing=(os.path.basename(path),))
                self._write(path, data)
                return {"name": new_name, "from": name}
            other, _ = self._read(dst)       # an unreadable file in the way -> 409 as well
            if other is not None:
                raise PromptError(409, f"a prompt named '{other['name']}' already exists (names are not case-sensitive)")
            self._room(data, replacing=(os.path.basename(path),))
            self._write(dst, data)
            for k in range(10):
                try:
                    os.remove(path)
                    break
                except FileNotFoundError:
                    break
                except PermissionError:
                    if k == 9:
                        raise
                    time.sleep(0.05)
        return {"name": new_name, "from": name}

    def duplicate(self, name, new_name, version=None):
        self._path(name)
        dst = self._path(new_name, "new_name")
        _check_version(version)
        with self._locked():
            _, doc = self._load(name)
            other, _ = self._read(dst)
            if other is not None:
                raise PromptError(409, f"a prompt named '{other['name']}' already exists (names are not case-sensitive)")
            if version is None:
                new = dict(copy.deepcopy(doc), name=new_name)
            else:
                v = next((x for x in doc["versions"] if x["n"] == version), None)
                if v is None:
                    raise PromptError(404, f"no version {version} of '{name}'")
                new = {"format": FORMAT, "name": new_name, "next_version": 2, "versions": [dict(copy.deepcopy(v), n=1)]}
            data = self._encode(new)
            self._room(data, new_file=True)
            self._write(dst, data)
        return {"name": new_name, "from": name, "versions": len(new["versions"])}

    def delete(self, name, version=None):
        self._path(name)
        _check_version(version)
        with self._locked():
            path, doc = self._load(name)
            fn = os.path.basename(path)
            if version is not None and not any(x["n"] == version for x in doc["versions"]):
                raise PromptError(404, f"no version {version} of '{name}'")
            if version is None or len(doc["versions"]) == 1:      # the whole prompt (or its last version): move the file
                tp = self._trash_path(fn)
                self._replace(path, tp)
                return {"name": name, "version": version, "trash": os.path.basename(tp), "versions_left": 0}
            gone = next(x for x in doc["versions"] if x["n"] == version)
            tp = self._trash_path(f"v{version}-{fn}")
            with open(tp, "xb") as f:        # the deleted version, as a one-version prompt file
                f.write(self._encode({"format": FORMAT, "name": name, "next_version": doc["next_version"], "versions": [gone]}))
            doc["versions"] = [x for x in doc["versions"] if x["n"] != version]
            self._write(path, self._encode(doc))      # smaller than before: no limit can be passed
        return {"name": name, "version": version, "trash": os.path.basename(tp), "versions_left": len(doc["versions"])}

    def apply(self, op, body):
        """One operation from a JSON body (POST /api/control/prompts/<op>): unknown fields refused, every value checked."""
        if op not in OPS:
            raise PromptError(404, "unknown operation")
        if not isinstance(body, dict):
            raise PromptError(400, "body must be a JSON object")
        if set(body) - OPS[op]:
            raise PromptError(400, "unknown field (only " + ", ".join(sorted(OPS[op])) + " are accepted)")
        g = body.get
        if op == "save":
            return self.save(g("name"), g("text"), g("note", ""), g("source"), g("saved_by", "user"))
        if op == "rename":
            return self.rename(g("name"), g("new_name"))
        if op == "duplicate":
            return self.duplicate(g("name"), g("new_name"), g("version"))
        return self.delete(g("name"), g("version"))


# ---------------------------------------------------------------------- self-test (offline, temp folder)
def _child_saves(folder, n):
    """Run by the self-test in a second process: n saves under one name, as another dashboard would."""
    s = PromptStore(folder)
    for i in range(int(n)):
        s.save("Shared", f"child {i}")
    return 0


def selftest():
    import shutil, subprocess, tempfile
    fails, count = [], [0]

    def ok(cond, msg):
        count[0] += 1
        if not cond:
            fails.append(msg)

    def raises(fn, code, frag=""):
        try:
            fn()
        except PromptError as e:
            return e.code == code and frag in str(e)
        return False

    root = tempfile.mkdtemp(prefix="prompts-selftest-")
    try:
        folder = os.path.join(root, "prompts")
        s = PromptStore(folder)
        ok(s.list() == {"prompts": [], "count": 0, "total_bytes": 0, "skipped": [], "limits": s.limits()} and not os.path.exists(folder),
           "an absent folder lists as empty and is not created by a read")
        ok(s.limits() == {"name_max": 60, "text_max": 20000, "note_max": 200, "prompts_max": 200, "versions_max": 200, "total_bytes_max": 20 * 1024 * 1024},
           f"default limits ({s.limits()})")

        # versions accumulate, nothing is overwritten
        r1 = s.save("Alpha", "first text", "n1", {"recording": "20261201-150237_m_4096", "rid": 3, "module": "hard", "attempt": 1, "model": "qwen3-8b"})
        r2 = s.save("Alpha", "second text\r\nline é ✓")
        ok(r1 == {"name": "Alpha", "version": 1, "created": True, "versions": 1} and r2 == {"name": "Alpha", "version": 2, "created": False, "versions": 2},
           f"save adds versions ({r1} {r2})")
        g = s.get("Alpha")
        ok([v["n"] for v in g["versions"]] == [1, 2] and g["versions"][0]["text"] == "first text" and g["versions"][1]["text"] == "second text\r\nline é ✓"
           and g["versions"][0]["note"] == "n1" and g["versions"][1]["note"] == "" and g["next_version"] == 3, "get returns every version intact")
        v1 = g["versions"][0]
        ok(v1["source"] == {"recording": "20261201-150237_m_4096", "rid": 3, "module": "hard", "attempt": 1, "model": "qwen3-8b"} and v1["saved_by"] == "user"
           and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", v1["t"]) and "source" not in g["versions"][1], f"version fields ({v1})")
        ok(s.get("Alpha", 1) == {"name": "Alpha", "version": v1} and raises(lambda: s.get("Alpha", 3), 404) and raises(lambda: s.get("Alpha", 0), 400)
           and raises(lambda: s.get("Alpha", True), 400) and raises(lambda: s.get("Alpha", "1"), 400), "get one version; a missing or bad version is refused")
        ok(sorted(os.listdir(folder)) == [".lock", file_name("Alpha")], f"the folder holds the lock and one file ({os.listdir(folder)})")
        ok(s.save("Alpha", "x", saved_by="agent")["version"] == 3 and s.get("Alpha", 3)["version"]["saved_by"] == "agent", "saved_by agent is kept")
        lst = s.list()
        ok(lst["count"] == 1 and lst["prompts"][0]["name"] == "Alpha" and lst["prompts"][0]["versions"] == 3 and lst["prompts"][0]["latest"] == 3
           and lst["prompts"][0]["latest_note"] == "" and lst["prompts"][0]["bytes"] == os.path.getsize(os.path.join(folder, file_name("Alpha")))
           and lst["total_bytes"] == lst["prompts"][0]["bytes"], f"list summary ({lst})")

        # names
        before = sorted(os.listdir(folder))
        for bad in ("", " a", "a ", ".a", "a.", "..", ".", "a/b", "a\\b", "../x", "..\\x", "CON", "con", "nul.txt", "Com1", "LPT9.log", "con .txt", "aux ",
                    "a:b", "a*b", "a?b", "a\x00b", "a\nb", "é", "x" * 61, 5, None, ["a"], "C:\\x", "a\tb"):
            ok(raises(lambda: s.save(bad, "t"), 400, "name"), f"name {bad!r:.20} is refused")
            ok(raises(lambda: s.get(bad), 400) and raises(lambda: s.delete(bad), 400) and raises(lambda: s.rename("Alpha", bad), 400)
               and raises(lambda: s.duplicate("Alpha", bad), 400), f"name {bad!r:.20} is refused by every operation")
        ok(sorted(os.listdir(folder)) == before, "refused names wrote nothing")
        ok(s.save("x" * 60, "t")["version"] == 1 and s.save("a-b_c.d 9", "t")["created"] and s.save("CONSOLE", "t")["created"], "a 60-character name, punctuation and CONSOLE are fine")
        for n in ("x" * 60, "a-b_c.d 9", "CONSOLE"):
            s.delete(n)
        # case-insensitive uniqueness
        ok(raises(lambda: s.save("alpha", "t"), 409, "'Alpha' already exists") and raises(lambda: s.save("ALPHA", "t"), 409), "a case-colliding save is refused")
        ok(raises(lambda: s.get("alpha"), 404, "did you mean 'Alpha'") and raises(lambda: s.delete("ALPHA"), 404), "operations need the exact name")
        s.save("Beta", "b")
        ok(raises(lambda: s.rename("Beta", "ALPHA"), 409) and raises(lambda: s.duplicate("Beta", "aLpHa"), 409), "rename / duplicate onto a case-colliding name are refused")
        ok(len(s.get("Alpha")["versions"]) == 3 and s.get("Beta")["versions"][0]["text"] == "b", "the refusals changed nothing")

        # values and limits
        sm = PromptStore(os.path.join(root, "small"), text_max=50, max_prompts=3, max_versions=4, max_total_bytes=3000)
        ok(sm.save("t", "x" * 50)["created"] and raises(lambda: sm.save("t", "x" * 51), 400, "1 to 50") and raises(lambda: sm.save("t", ""), 400)
           and raises(lambda: sm.save("t", 5), 400) and raises(lambda: sm.save("t", None), 400) and raises(lambda: sm.save("t", "a\0b"), 400)
           and raises(lambda: sm.save("t", "\ud800"), 400), "text: empty, over the limit, not a string, NUL, a lone surrogate -> 400")
        ok(raises(lambda: s.save("Alpha", "x" * 20001), 400, "20000") and s.save("Alpha", "y" * 20000)["version"] == 4, "text: the default limit is 20000 characters")
        for note in ("n" * 201, "a\nb", "a\rb", 5, None, "\x7f"):
            ok(raises(lambda: sm.save("t", "x", note), 400, "note"), f"note {note!r:.20} is refused")
        ok(sm.save("t", "x", "n" * 200)["version"] == 2, "a 200-character note is fine")
        for src in ("r", [], {"x": 1}, {"recording": ".."}, {"recording": "a/b"}, {"recording": "CON"}, {"recording": "a" * 202}, {"recording": 5},
                    {"rid": "3"}, {"rid": True}, {"rid": -1}, {"rid": 3.0}, {"attempt": 0}, {"attempt": None}, {"module": "Hard"}, {"module": "a b"},
                    {"model": "m" * 121}, {"model": "a b"}, {"model": "a\nb"}, {"module": ""}):
            ok(raises(lambda: sm.save("t", "x", "", src), 400, "source"), f"source {src!r:.30} is refused")
        ok(raises(lambda: sm.save("t", "x", "", None, "root"), 400, "saved_by") and raises(lambda: sm.save("t", "x", "", None, None), 400), "saved_by unknown -> 400")
        ok(sm.save("t", "x", "", {})["version"] == 3 and "source" not in sm.get("t", 3)["version"], "an empty source is stored as none")
        ok(sm.save("t", "x")["version"] == 4 and raises(lambda: sm.save("t", "x"), 409, "4 versions"), "versions per prompt: the limit is refused")
        sm.save("u", "x")
        sm.save("v", "x")
        ok(raises(lambda: sm.save("w", "x"), 409, "3 saved prompts") and raises(lambda: sm.duplicate("u", "w"), 409, "3 saved prompts"), "number of prompts: the limit is refused")
        sm.delete("v")
        big = PromptStore(sm.folder, text_max=2000, max_prompts=3, max_versions=4, max_total_bytes=3000)
        ok(raises(lambda: big.save("u", "x" * 1990), 409, "MB") and big.save("u", "x" * 900)["version"] == 2, "total bytes: a save that would pass the limit is refused")
        ok(sm.list()["total_bytes"] <= 3000, "total bytes stay within the limit")

        # rename
        before_alpha = s.get("Alpha")
        ok(s.rename("Alpha", "Gamma") == {"name": "Gamma", "from": "Alpha"} and raises(lambda: s.get("Alpha"), 404)
           and s.get("Gamma")["versions"] == before_alpha["versions"] and not os.path.exists(os.path.join(folder, file_name("Alpha"))),
           "rename moves every version to the new name; the old name is gone")
        ok(raises(lambda: s.rename("Gamma", "Beta"), 409, "already exists") and raises(lambda: s.rename("Nope", "Delta"), 404)
           and raises(lambda: s.rename("Gamma", "Gamma"), 400), "rename onto an existing name, of a missing prompt, or to itself is refused")
        ok(s.rename("Gamma", "GAMMA")["name"] == "GAMMA" and s.get("GAMMA")["versions"] == before_alpha["versions"] and raises(lambda: s.get("Gamma"), 404),
           "rename may change only the case")
        ok(s.save("GAMMA", "after rename")["version"] == 5, "numbering continues after a rename")

        # duplicate
        ok(s.duplicate("GAMMA", "Copy all") == {"name": "Copy all", "from": "GAMMA", "versions": 5}
           and s.get("Copy all")["versions"] == s.get("GAMMA")["versions"] and s.get("Copy all")["next_version"] == 6, "duplicate copies every version")
        d1 = s.duplicate("GAMMA", "Copy one", 1)
        g1 = s.get("Copy one")
        ok(d1["versions"] == 1 and [v["n"] for v in g1["versions"]] == [1] and g1["versions"][0]["text"] == "first text"
           and g1["versions"][0]["source"] == v1["source"] and g1["next_version"] == 2, "duplicate of one version makes version 1 of the new prompt")
        ok(raises(lambda: s.duplicate("GAMMA", "Copy two", 99), 404) and raises(lambda: s.duplicate("GAMMA", "Beta"), 409)
           and raises(lambda: s.duplicate("Nope", "Copy two"), 404) and raises(lambda: s.duplicate("GAMMA", "Copy two", "1"), 400), "duplicate refusals")

        # delete (to the trash, never unlinked)
        trash = os.path.join(folder, TRASH_NAME)
        r = s.delete("GAMMA", 2)
        g = s.get("GAMMA")
        ok(r["versions_left"] == 4 and [v["n"] for v in g["versions"]] == [1, 3, 4, 5], f"delete one version keeps the others ({r})")
        tdoc = json.load(open(os.path.join(trash, r["trash"]), encoding="utf-8"))
        ok(tdoc["versions"][0]["text"] == "second text\r\nline é ✓" and tdoc["name"] == "GAMMA", "the deleted version is in the trash")
        ok(s.save("GAMMA", "after delete")["version"] == 6, "a deleted version's number is never reused")
        ok(raises(lambda: s.delete("GAMMA", 2), 404) and raises(lambda: s.delete("Nope"), 404) and raises(lambda: s.delete("GAMMA", -1), 400), "delete refusals")
        raw = open(os.path.join(folder, file_name("Copy one")), "rb").read()
        r = s.delete("Copy one")
        ok(raises(lambda: s.get("Copy one"), 404) and open(os.path.join(trash, r["trash"]), "rb").read() == raw and r["versions_left"] == 0,
           "delete a whole prompt moves its file to the trash unchanged")
        r = s.delete("Copy all", 3)
        r = s.delete("Copy all")
        ok(len([n for n in os.listdir(trash) if n.endswith(file_name("Copy all"))]) == 2, "both deletes of a prompt are kept in the trash")
        s.save("Solo", "only")
        r = s.delete("Solo", 1)
        ok(r["versions_left"] == 0 and raises(lambda: s.get("Solo"), 404) and os.path.exists(os.path.join(trash, r["trash"])),
           "deleting the last version deletes the prompt (to the trash)")

        # corrupt and foreign files
        bad_fn = os.path.join(folder, file_name("Broken"))
        open(bad_fn, "wb").write(b"{not json")
        mis_fn = os.path.join(folder, file_name("Other"))
        json.dump({"format": FORMAT, "name": "Somebody", "next_version": 2, "versions": [{"n": 1, "text": "x", "note": "", "t": "", "saved_by": "user"}]},
                  open(mis_fn, "w"))
        for n in ("notes.txt", "p-zz.json", "p-.json", "P-41.json"):
            open(os.path.join(folder, n), "w").write("foreign")
        os.makedirs(os.path.join(folder, file_name("Dir")))
        lst = s.list()
        ok(sorted(lst["skipped"]) == sorted([file_name("Broken"), file_name("Other"), file_name("Dir")]) and "Broken" not in [p["name"] for p in lst["prompts"]],
           f"corrupt, mismatched and directory entries are skipped; foreign names are ignored ({lst['skipped']})")
        ok(raises(lambda: s.save("Broken", "t"), 409, "cannot be read") and raises(lambda: s.save("other", "t"), 409) and raises(lambda: s.save("Dir", "t"), 409)
           and raises(lambda: s.rename("Beta", "Broken"), 409) and raises(lambda: s.duplicate("Beta", "Other"), 409) and raises(lambda: s.get("Broken"), 409)
           and raises(lambda: s.delete("Broken"), 409), "a save, rename or duplicate onto an unreadable file is refused")
        ok(open(bad_fn, "rb").read() == b"{not json" and json.load(open(mis_fn))["name"] == "Somebody", "the unreadable files are untouched")
        ok(not [n for n in os.listdir(folder) if n.startswith(".tmp-")], "no temp file is left")

        # concurrency: two stores (as two dashboards) and a second process saving under one name
        a, b = PromptStore(folder), PromptStore(folder)
        errs = []

        def worker(st, tag):
            try:
                for i in range(12):
                    st.save("Shared", f"{tag} {i}")
            except Exception as e:
                errs.append(repr(e))
        child = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--child-saves", folder, "12"])
        ths = [threading.Thread(target=worker, args=(st, f"{tag}{k}")) for st, tag in ((a, "a"), (b, "b")) for k in range(3)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        rc = child.wait(120)
        g = s.get("Shared")
        texts = sorted(v["text"] for v in g["versions"])
        want = sorted([f"{tag}{k} {i}" for tag in "ab" for k in range(3) for i in range(12)] + [f"child {i}" for i in range(12)])
        ok(not errs and rc == 0 and texts == want and [v["n"] for v in g["versions"]] == list(range(1, 85)),
           f"concurrent saves from threads, two stores and a second process lose nothing ({errs[:2]} rc={rc} {len(texts)})")

        # apply(): the dashboard's body interface
        ok(s.apply("save", {"name": "Api", "text": "t", "note": "n", "source": {"rid": 1}, "saved_by": "agent"})["version"] == 1
           and raises(lambda: s.apply("save", {"name": "Api", "text": "t", "extra": 1}), 400, "unknown field")
           and raises(lambda: s.apply("rename", {"name": "Api"}), 400, "new_name") and raises(lambda: s.apply("delete", {"name": "Api", "version": 1.0}), 400)
           and raises(lambda: s.apply("nuke", {}), 404) and raises(lambda: s.apply("save", []), 400), "apply checks field names and values")
        ok(s.apply("duplicate", {"name": "Api", "new_name": "Api2", "version": 1})["versions"] == 1 and s.apply("rename", {"name": "Api2", "new_name": "Api3"})["name"] == "Api3"
           and s.apply("delete", {"name": "Api3"})["versions_left"] == 0, "apply runs duplicate, rename and delete")

        # the lock: a held lock makes a writer wait, then refuse
        w = PromptStore(folder, lock_wait=0.3)
        with b._locked():
            ok(raises(lambda: w.save("Api", "t"), 503, "busy"), "a writer refuses with 503 while another holds the folder lock")
        ok(w.save("Api", "t")["version"] == 2, "the lock is released afterwards")
    except Exception as e:
        import traceback
        fails.append(f"raised: {e!r} {traceback.format_exc()[-800:]}")
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return fails, count[0]


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--child-saves":
        sys.exit(_child_saves(sys.argv[2], sys.argv[3]))
    if sys.argv[1:] != ["--selftest"]:
        print("usage: prompts_store.py --selftest", file=sys.stderr)
        sys.exit(2)
    _f, _n = selftest()
    print(f"prompts_store selftest {'FAILED' if _f else 'OK'} ({_n} checks)")
    for _x in _f:
        print("  FAIL " + _x)
    sys.exit(1 if _f else 0)
