"""Saved system prompts: named prompts with numbered versions, one JSON file per name.  Standard library only.

    store = PromptStore(folder, text_max=20000)       # nothing is read or created until the first call
    store.list()                                      -> {"prompts": [summary...], "count", "total_bytes", "trash_bytes", "skipped", "limits"}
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
version; version numbers are never reused, even after a delete: <folder>/.next.json keeps the next number of every name
whose prompt was deleted or renamed away, and a new prompt under that name starts from it.  Every write is a temp file in
the folder plus os.replace, under a thread lock and an exclusive OS lock on <folder>/.lock (msvcrt / fcntl, as runqueue.py
locks its state file), so two dashboards sharing the folder cannot interleave; readers take the thread lock too.  A delete
moves the data to <folder>/.trash/ (never unlinks; at most 50 MB, emptied only by hand).  A file that cannot be read or is
not ours is skipped by list() and is never overwritten.
"""
import contextlib, copy, json, os, re, secrets, stat, sys, threading, time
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
LOCK_NAME, TRASH_NAME, NEXT_NAME = ".lock", ".trash", ".next.json"
MAX_TRASH_BYTES = 50 * 1024 * 1024   # a delete that would pass it is refused; nothing purges the trash
NEXT_FORMAT, NEXT_MAX, NEXT_MAX_BYTES = "llm-bench-prompt-next", 5000, 1024 * 1024   # used numbers of deleted names: at most 5000 names, 1 MB
REPLACE_TRIES = 40                   # x 50 ms: about 2 s for a reader in another process to close the file (Windows)
TMP_AGE_S = 60                       # a temp file older than this was left by a crashed writer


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


def _is_junction(p):
    """A Windows junction or any other reparse point (os.path.isjunction exists only from Python 3.12)."""
    try:
        if getattr(os.path, "isjunction", None) and os.path.isjunction(p):
            return True
        return bool(getattr(os.lstat(p), "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    except OSError:
        return False


class PromptStore:
    def __init__(self, folder, text_max=TEXT_MAX, max_prompts=MAX_PROMPTS, max_versions=MAX_VERSIONS,
                 max_total_bytes=MAX_TOTAL_BYTES, max_trash_bytes=MAX_TRASH_BYTES, max_names_kept=NEXT_MAX, lock_wait=10.0):
        self.folder = os.path.abspath(folder)
        self.text_max, self.max_prompts, self.max_versions, self.max_total_bytes = text_max, max_prompts, max_versions, max_total_bytes
        self.max_trash_bytes, self.max_names_kept = max_trash_bytes, max_names_kept
        self.lock_wait = lock_wait
        self._tlock = threading.Lock()        # every writer and every reader of this object (a reader never overlaps a replace)
        self._seq = 0

    def limits(self):
        return {"name_max": NAME_MAX, "text_max": self.text_max, "note_max": NOTE_MAX, "prompts_max": self.max_prompts,
                "versions_max": self.max_versions, "total_bytes_max": self.max_total_bytes, "trash_bytes_max": self.max_trash_bytes}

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
            if os.path.islink(path) or _is_junction(path) or (os.path.lexists(path) and not os.path.isfile(path)):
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
        """The prompt stored under exactly `name` -> (path, doc, size); 404 when there is none (or only a different-case name)."""
        path = self._path(name)
        doc, size = self._read(path)
        if doc is None or doc["name"] != name:
            raise PromptError(404, f"no prompt named '{name}'" + (f" (did you mean '{doc['name']}'?)" if doc else ""))
        return path, doc, size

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
        for k in range(REPLACE_TRIES):
            try:
                os.replace(src, dst)
                return
            except PermissionError:          # a reader (another process) has the file open for a moment (Windows)
                if k == REPLACE_TRIES - 1:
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

    def _sweep_tmp(self):
        """Remove temp files a crashed writer left (older than a minute; a live writer holds the lock and is faster)."""
        now = time.time()
        try:
            names = os.listdir(self.folder)
        except OSError:
            return
        for n in names:
            if n.startswith(".tmp-"):
                p = os.path.join(self.folder, n)
                try:
                    st = os.lstat(p)
                    if stat.S_ISREG(st.st_mode) and now - st.st_mtime > TMP_AGE_S:
                        os.remove(p)
                except OSError:
                    pass

    # ------------------------------------------------------------------ the trash
    def _trash_dir(self, create=True):
        """<folder>/.trash, checked: a real folder (not a link, junction or file) whose real parent is the store folder.
        None when it does not exist and create is false."""
        tdir = os.path.join(self.folder, TRASH_NAME)
        bad = PromptError(409, f"{TRASH_NAME} in the prompts folder is not a plain folder (a link, junction or file); nothing was deleted: fix it by hand")
        if os.path.lexists(tdir):
            if os.path.islink(tdir) or _is_junction(tdir) or not os.path.isdir(tdir):
                raise bad
        elif create:
            os.mkdir(tdir)
        else:
            return None
        rp = os.path.realpath(tdir)
        if os.path.normcase(os.path.dirname(rp)) != os.path.normcase(os.path.realpath(self.folder)) or os.path.basename(rp).lower() != TRASH_NAME:
            raise bad
        return tdir

    @staticmethod
    def _dir_bytes(d):
        total = 0
        for n in os.listdir(d):
            try:
                st = os.lstat(os.path.join(d, n))
            except FileNotFoundError:
                continue
            if stat.S_ISREG(st.st_mode):
                total += st.st_size
        return total

    def _trash_room(self, tdir, n):
        if self._dir_bytes(tdir) + n > self.max_trash_bytes:
            raise PromptError(409, f"the trash of saved prompts ({TRASH_NAME} in the prompts folder) would pass "
                                   f"{self.max_trash_bytes // (1024 * 1024)} MB; empty it by hand (delete files in prompts/{TRASH_NAME}), then delete again")

    def _trash_path(self, tdir, fn):
        while True:                      # UTC time stamp
            p = os.path.join(tdir, f"{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}-{secrets.token_hex(2)}-{fn}")
            if not os.path.lexists(p):
                return p

    # ------------------------------------------------------------------ used version numbers of absent names
    def _read_next(self):
        """{lower-cased name: next version number} for names whose prompt was deleted or renamed away."""
        p = os.path.join(self.folder, NEXT_NAME)
        bad = PromptError(409, f"the record of used version numbers ({NEXT_NAME} in the prompts folder) cannot be read; it is left alone: fix or move it by hand")
        try:
            if os.path.islink(p) or _is_junction(p) or (os.path.lexists(p) and not os.path.isfile(p)):
                raise bad
            with open(p, "rb") as f:
                raw = f.read(NEXT_MAX_BYTES + 1)
        except FileNotFoundError:
            return {}
        if len(raw) > NEXT_MAX_BYTES:
            raise bad
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            raise bad from None
        nx = doc.get("next") if isinstance(doc, dict) and doc.get("format") == NEXT_FORMAT else None
        if not isinstance(nx, dict) or any(name_error(k) or k != k.lower() or not _int(v, 2, 10 ** 9) for k, v in nx.items()):
            raise bad
        return nx

    def _check_next(self, nx):
        if len(nx) > self.max_names_kept:
            raise PromptError(409, f"the record of used version numbers already holds {self.max_names_kept} deleted names; "
                                   f"remove old entries from prompts/{NEXT_NAME} by hand, then try again")

    def _write_next(self, nx):
        self._check_next(nx)
        self._write(os.path.join(self.folder, NEXT_NAME), self._encode({"format": NEXT_FORMAT, "next": dict(sorted(nx.items()))}))

    @contextlib.contextmanager
    def _locked(self):
        """The thread lock, then an exclusive OS lock on <folder>/.lock (waits up to lock_wait seconds); stale temp files go first."""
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
                    self._sweep_tmp()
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
        with self._tlock:
            return self._list()

    def _list(self):
        prompts, skipped, total = [], [], 0
        for fn, size in self._files():
            total += size
            try:
                doc, size = self._read(os.path.join(self.folder, fn))
            except (PromptError, OSError):
                try:
                    blocked = bytes.fromhex(FILE_RE.fullmatch(fn).group(1)).decode("ascii")
                except (ValueError, UnicodeDecodeError):
                    blocked = None
                skipped.append({"file": fn, "name": blocked if blocked and not name_error(blocked) and blocked == blocked.lower() else None})
                continue
            if doc is None:                  # removed between the listing and the read
                continue
            last = doc["versions"][-1]
            prompts.append({"name": doc["name"], "versions": len(doc["versions"]), "latest": last["n"], "latest_t": last["t"],
                            "latest_note": last["note"], "latest_chars": len(last["text"]), "first_t": doc["versions"][0]["t"], "bytes": size})
        prompts.sort(key=lambda p: p["name"].lower())
        try:
            tdir = self._trash_dir(create=False)
            trash = self._dir_bytes(tdir) if tdir else 0
        except (PromptError, OSError):
            trash = None
        return {"prompts": prompts, "count": len(prompts), "total_bytes": total, "trash_bytes": trash, "skipped": skipped, "limits": self.limits()}

    def get(self, name, version=None):
        _check_version(version)
        with self._tlock:
            path, doc, size = self._load(name)
        if version is None:
            return {"name": doc["name"], "next_version": doc["next_version"], "bytes": size, "versions": doc["versions"]}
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
        key = name.lower()
        with self._locked():
            doc, _ = self._read(path)
            created, nx = doc is None, None
            if doc is None:                  # a new name, or one deleted before: numbering goes on from its record
                nx = self._read_next()
                doc = {"format": FORMAT, "name": name, "next_version": nx.get(key, 1), "versions": []}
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
            if nx and key in nx:             # the file now carries the numbering
                del nx[key]
                self._write_next(nx)
        return {"name": name, "version": n, "created": created, "versions": len(doc["versions"])}

    def rename(self, name, new_name):
        self._path(name)
        dst = self._path(new_name, "new_name")
        if new_name == name:
            raise PromptError(400, "new_name is the same as name")
        with self._locked():
            path, doc, _ = self._load(name)
            doc["name"] = new_name
            if dst == path:                  # only the case changes: the same file, the same numbering
                data = self._encode(doc)
                self._room(data, replacing=(os.path.basename(path),))
                self._write(path, data)
                return {"name": new_name, "from": name}
            other, _ = self._read(dst)       # an unreadable file in the way -> 409 as well
            if other is not None:
                raise PromptError(409, f"a prompt named '{other['name']}' already exists (names are not case-sensitive)")
            nx = self._read_next()
            old, new = name.lower(), new_name.lower()
            nx[old] = max(nx.get(old, 1), doc["next_version"])          # the old name never reuses its numbers
            doc["next_version"] = max(doc["next_version"], nx.pop(new, 1))   # nor does the new one
            self._check_next(nx)
            data = self._encode(doc)
            self._room(data, replacing=(os.path.basename(path),))
            self._write(dst, data)
            self._write_next(nx)
            for k in range(REPLACE_TRIES):
                try:
                    os.remove(path)
                    break
                except FileNotFoundError:
                    break
                except PermissionError:
                    if k == REPLACE_TRIES - 1:
                        raise
                    time.sleep(0.05)
        return {"name": new_name, "from": name}

    def duplicate(self, name, new_name, version=None):
        self._path(name)
        dst = self._path(new_name, "new_name")
        _check_version(version)
        with self._locked():
            _, doc, _ = self._load(name)
            other, _ = self._read(dst)
            if other is not None:
                raise PromptError(409, f"a prompt named '{other['name']}' already exists (names are not case-sensitive)")
            nx = self._read_next()
            used = nx.pop(new_name.lower(), 1)       # the next number the new name may use (1 if it never existed)
            if version is None:              # an exact copy, numbering carried on past both histories
                new = dict(copy.deepcopy(doc), name=new_name, next_version=max(doc["next_version"], used))
            else:
                v = next((x for x in doc["versions"] if x["n"] == version), None)
                if v is None:
                    raise PromptError(404, f"no version {version} of '{name}'")
                new = {"format": FORMAT, "name": new_name, "next_version": used + 1, "versions": [dict(copy.deepcopy(v), n=used)]}
            data = self._encode(new)
            self._room(data, new_file=True)
            self._write(dst, data)
            if used > 1:
                self._write_next(nx)
        return {"name": new_name, "from": name, "versions": len(new["versions"])}

    def delete(self, name, version=None):
        self._path(name)
        _check_version(version)
        with self._locked():
            path, doc, size = self._load(name)
            fn = os.path.basename(path)
            if version is not None and not any(x["n"] == version for x in doc["versions"]):
                raise PromptError(404, f"no version {version} of '{name}'")
            tdir = self._trash_dir()
            if version is None or len(doc["versions"]) == 1:      # the whole prompt (or its last version): move the file
                self._trash_room(tdir, size)
                nx = self._read_next()
                key = name.lower()
                nx[key] = max(nx.get(key, 1), doc["next_version"])
                self._write_next(nx)         # first: a crash after it never lets the numbers be reused
                tp = self._trash_path(tdir, fn)
                self._replace(path, tp)
                return {"name": name, "version": version, "trash": os.path.basename(tp), "versions_left": 0}
            gone = next(x for x in doc["versions"] if x["n"] == version)
            copy_data = self._encode({"format": FORMAT, "name": name, "next_version": doc["next_version"], "versions": [gone]})
            self._trash_room(tdir, len(copy_data))
            tp = self._trash_path(tdir, f"v{version}-{fn}")
            with open(tp, "xb") as f:        # the deleted version, as a one-version prompt file, on disk before the prompt changes
                f.write(copy_data)
                f.flush()
                os.fsync(f.fileno())
            doc["versions"] = [x for x in doc["versions"] if x["n"] != version]
            self._write(path, self._encode(doc))      # smaller than before: no limit can be passed
        return {"name": name, "version": version, "trash": os.path.basename(tp), "versions_left": len(doc["versions"])}

    def apply(self, op, body):
        """One operation from a JSON body (POST /api/control/prompts/<op>): unknown fields refused, every value checked.
        A field sent as null is refused: null has no meaning for any field (leave the field out instead)."""
        if op not in OPS:
            raise PromptError(404, "unknown operation")
        if not isinstance(body, dict):
            raise PromptError(400, "body must be a JSON object")
        if set(body) - OPS[op]:
            raise PromptError(400, "unknown field (only " + ", ".join(sorted(OPS[op])) + " are accepted)")
        nulls = sorted(k for k, v in body.items() if v is None)
        if nulls:
            raise PromptError(400, f"{nulls[0]} must not be null (leave the field out instead)")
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
        ok(s.list() == {"prompts": [], "count": 0, "total_bytes": 0, "trash_bytes": 0, "skipped": [], "limits": s.limits()} and not os.path.exists(folder),
           "an absent folder lists as empty and is not created by a read")
        ok(s.limits() == {"name_max": 60, "text_max": 20000, "note_max": 200, "prompts_max": 200, "versions_max": 200, "total_bytes_max": 20 * 1024 * 1024,
                          "trash_bytes_max": 50 * 1024 * 1024} and s.max_names_kept == 5000, f"default limits ({s.limits()})")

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
        ok(sorted(lst["skipped"], key=lambda x: x["file"]) == sorted([{"file": file_name(n), "name": n.lower()} for n in ("Broken", "Other", "Dir")], key=lambda x: x["file"])
           and "Broken" not in [p["name"] for p in lst["prompts"]],
           f"corrupt, mismatched and directory entries are skipped with the lower-cased name they block; foreign names are ignored ({lst['skipped']})")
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

        # null is refused for every field, and version null never means "the whole prompt"
        s.save("NullT", "a")
        s.save("NullT", "b")
        for op, body in (("delete", {"name": "NullT", "version": None}), ("duplicate", {"name": "NullT", "new_name": "N2", "version": None}),
                         ("save", {"name": "NullT", "text": "t", "note": None}), ("save", {"name": "NullT", "text": "t", "saved_by": None}),
                         ("save", {"name": "NullT", "text": "t", "source": None}), ("rename", {"name": "NullT", "new_name": None}),
                         ("save", {"name": None, "text": "t"}), ("save", {"name": "NullT", "text": None})):
            ok(raises(lambda: s.apply(op, body), 400, "must not be null"), f"apply {op} {body} -> 400 null")
        ok([v["n"] for v in s.get("NullT")["versions"]] == [1, 2] and raises(lambda: s.get("N2"), 404), "the null bodies changed nothing")

        # version numbers are never reused: re-save after a whole delete, rename and duplicate onto deleted names
        t3 = PromptStore(os.path.join(root, "t3"))
        for i in range(3):
            t3.save("Re", f"r{i}")
        t3.delete("Re")
        r = t3.save("Re", "again")
        ok(r == {"name": "Re", "version": 4, "created": True, "versions": 1} and [v["n"] for v in t3.get("Re")["versions"]] == [4]
           and t3.get("Re")["next_version"] == 5, f"a re-save after a whole delete continues at 4 ({r})")
        ok("re" not in t3._read_next(), "the record entry is dropped once the name exists again")
        t3.save("One", "x")
        t3.delete("One", 1)
        ok(t3.save("one", "y")["version"] == 2, "after deleting the only version, a re-save (in any case) continues at 2")
        t3.rename("Re", "Moved")
        ok(t3.save("Re", "new re")["version"] == 5 and t3.get("Moved")["next_version"] == 5 and [v["n"] for v in t3.get("Moved")["versions"]] == [4],
           "rename: the target keeps the versions; the old name never reuses its numbers")
        for i in range(3):
            t3.save("T", f"t{i}")
        t3.delete("T")
        t3.save("S", "s1")
        t3.rename("S", "T")
        g = t3.get("T")
        ok([v["n"] for v in g["versions"]] == [1] and g["next_version"] == 4 and t3.save("T", "t4")["version"] == 4,
           "rename onto a deleted name: versions kept, new saves continue past the deleted prompt's numbers")
        t3.save("U", "u1")
        t3.save("U", "u2")
        t3.delete("U")
        t3.duplicate("Moved", "U", 4)
        g = t3.get("U")
        ok([v["n"] for v in g["versions"]] == [3] and g["next_version"] == 4 and g["versions"][0]["text"] == "again",
           "duplicate one version onto a deleted name takes that name's next number")
        t3.save("W", "w1")
        t3.delete("W")
        t3.duplicate("T", "W")
        ok([v["n"] for v in t3.get("W")["versions"]] == [1, 4] and t3.get("W")["next_version"] == 5, "duplicate all keeps the numbers; next goes past both histories")
        nf = os.path.join(t3.folder, NEXT_NAME)
        raw = open(nf, "rb").read()
        open(nf, "wb").write(b"{bad")
        ok(raises(lambda: t3.save("Fresh", "x"), 409, NEXT_NAME) and t3.save("T", "ok")["version"] == 5 and raises(lambda: t3.delete("W"), 409, NEXT_NAME)
           and open(nf, "rb").read() == b"{bad", "an unreadable record blocks new names and whole deletes (and is left alone), not saves to existing prompts")
        open(nf, "wb").write(raw)
        tk = PromptStore(os.path.join(root, "tk"), max_names_kept=2)
        for n in ("a1", "a2", "a3"):
            tk.save(n, "x")
        tk.delete("a1")
        tk.delete("a2")
        ok(raises(lambda: tk.delete("a3"), 409, "by hand") and tk.get("a3")["versions"][0]["text"] == "x" and len(tk._read_next()) == 2,
           "a full record of deleted names refuses the delete and keeps the prompt")

        # the trash: a cap, refused (not purged) when passed; UTC time stamps; a plain folder only
        tc = PromptStore(os.path.join(root, "tc"), max_trash_bytes=1200)
        tc.save("A", "a" * 600)
        tc.save("B", "b" * 600)
        tc.save("B", "c" * 600)
        r = tc.delete("A")
        stamp = time.strptime(r["trash"][:15], "%Y%m%d-%H%M%S")
        import calendar
        ok(abs(calendar.timegm(stamp) - time.time()) < 30, f"trash file names carry the UTC time ({r['trash'][:15]})")
        tdir = os.path.join(tc.folder, TRASH_NAME)
        ok(raises(lambda: tc.delete("B", 1), 409, "empty it by hand") and raises(lambda: tc.delete("B"), 409, "empty it by hand")
           and [v["n"] for v in tc.get("B")["versions"]] == [1, 2] and len(os.listdir(tdir)) == 1, "a delete that would pass the trash cap is refused; nothing moves")
        ok(tc.list()["trash_bytes"] == os.path.getsize(os.path.join(tdir, r["trash"])), "list reports the trash size")
        for n in os.listdir(tdir):
            os.remove(os.path.join(tdir, n))
        ok(tc.delete("B", 1)["versions_left"] == 1, "after emptying the trash by hand the delete works")
        tb = PromptStore(os.path.join(root, "tb"))
        tb.save("A", "a")
        tdir = os.path.join(tb.folder, TRASH_NAME)
        open(tdir, "w").write("x")
        ok(raises(lambda: tb.delete("A"), 409, "not a plain folder") and tb.get("A")["versions"][0]["text"] == "a", "a file named .trash is refused")
        os.remove(tdir)
        outside = os.path.join(root, "outside")
        os.makedirs(outside)
        made = None
        if os.name == "nt":
            made = "junction" if subprocess.run(["cmd", "/c", "mklink", "/J", tdir, outside], capture_output=True).returncode == 0 else None
        if not made:
            try:
                os.symlink(outside, tdir, target_is_directory=True)
                made = "symlink"
            except (OSError, NotImplementedError):
                pass
        if made:
            ok(raises(lambda: tb.delete("A"), 409, "not a plain folder") and os.listdir(outside) == [] and tb.get("A")["versions"][0]["text"] == "a",
               f"a {made} .trash is refused; nothing moves through it")
            os.rmdir(tdir) if os.name == "nt" else os.unlink(tdir)
        else:
            print("NOTE: could not create a junction or symlink here; the linked .trash check was skipped")
        target = os.path.join(root, "outside.json")
        open(target, "w").write("outside")
        try:
            os.symlink(target, os.path.join(tb.folder, file_name("Linked")))
            linked = True
        except (OSError, NotImplementedError):
            linked = False
            print("NOTE: could not create a file symlink here (needs Developer Mode or admin on Windows); the linked prompt file check was skipped")
        if linked:
            ok(raises(lambda: tb.save("Linked", "x"), 409) and raises(lambda: tb.get("Linked"), 409) and open(target).read() == "outside"
               and {"file": file_name("Linked"), "name": "linked"} in tb.list()["skipped"], "a linked prompt file is never read or written through")
            os.unlink(os.path.join(tb.folder, file_name("Linked")))

        # readers take the thread lock; a replace waits about 2 s for a reader in another process
        held = threading.Event()

        def hold():
            with s._tlock:
                held.set()
                time.sleep(0.4)
        th = threading.Thread(target=hold)
        th.start()
        held.wait()
        t0 = time.monotonic()
        s.list()
        s.get("Beta")
        waited = time.monotonic() - t0
        th.join()
        ok(waited >= 0.3, f"list and get wait for a writer of this process ({waited:.2f} s)")
        real_replace, calls = os.replace, [0]

        def flaky(a, b):
            calls[0] += 1
            if calls[0] <= 25:
                raise PermissionError(13, "the file is open")
            return real_replace(a, b)
        os.replace = flaky
        try:
            r = s.save("Beta", "after a busy reader")
        finally:
            os.replace = real_replace
        ok(r["created"] is False and calls[0] == 26 and s.get("Beta", r["version"])["version"]["text"] == "after a busy reader",
           f"a replace retries for about 2 s ({calls[0]} tries)")

        # the one-version trash copy is on disk before the prompt changes
        real_fsync, synced = os.fsync, []
        s.save("Fs", "1")
        s.save("Fs", "2")
        os.fsync = lambda fd: synced.append(fd) or real_fsync(fd)
        try:
            s.delete("Fs", 1)
        finally:
            os.fsync = real_fsync
        ok(len(synced) == 2, f"a version delete syncs the trash copy and the rewritten prompt ({len(synced)} syncs)")

        # temp files: a crashed writer's are removed by the next writer; a failed write leaves none
        old, new = os.path.join(folder, ".tmp-999-1-dead"), os.path.join(folder, ".tmp-999-2-live")
        for p in (old, new):
            open(p, "w").write("partial")
        os.utime(old, (time.time() - 120, time.time() - 120))
        s.save("Beta", "sweep")
        ok(not os.path.exists(old) and os.path.exists(new), "a temp file older than a minute is removed at the next write; a fresh one is kept")
        os.remove(new)
        beta = os.path.join(folder, file_name("Beta"))
        raw = open(beta, "rb").read()

        def boom(a, b):
            raise OSError("disk full")
        s._replace = boom
        try:
            s.save("Beta", "never")
            failed = False
        except OSError:
            failed = True
        finally:
            del s._replace
        ok(failed and not [n for n in os.listdir(folder) if n.startswith(".tmp-")] and open(beta, "rb").read() == raw,
           "a failed write removes its temp file and leaves the prompt as it was")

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
