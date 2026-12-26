"""Uploaded test-module packages. Standard library only. Nothing here is imported into the running process.

    store = ModuleStore(folder)
    store.list()                         -> {"modules": [...], "count"}
    store.get(name)                      -> one package, including its source
    store.save(name, source, data=None)  -> writes <folder>/<name>/<name>_test.py and optional <name>_data.py
    store.delete(name)                   -> moves that package into <folder>/.trash
    store.apply(op, body)                -> save or delete from a JSON object (POST /api/control/modules/<op>)

A saved package is "pending": the files are on disk for a later process. This store does not edit MODULES and
does not execute the source. Registering it into a live harness is the checklist devtools/new_test_module.py prints.

Refusals raise ModuleError(code, message): 400 bad input, 404 no such upload, 409 a built-in name or a path
that is not a plain directory. A disk fault raises OSError.
"""
import ast, os, re, shutil, sys, tempfile, time

NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,30}$")
# the same rule as dashboard.WIN_RESERVED_RE
WIN_RESERVED_RE = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$", re.I)
SOURCE_MAX = 256 * 1024
OPS = ("save", "delete")
# names the harness already runs; an upload cannot replace one of these
BUILTINS = frozenset({"gen", "prefill", "tools", "agent", "hard", "cap", "sast", "sqli", "xss", "reasonloop",
                      "scan", "scanplus", "juiceshop", "socmal", "soctir", "dfirmcq", "dfirctf", "owaspj", "seven"})
FORMAT = "llm-bench-module"


class ModuleError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _inside(root, path):
    root = os.path.normcase(os.path.realpath(root))
    path = os.path.normcase(os.path.realpath(path))
    try:
        return os.path.commonpath([root, path]) == root
    except ValueError:
        return False


class ModuleStore:
    def __init__(self, folder, builtins=BUILTINS):
        self.folder = os.path.abspath(folder)
        self.builtins = frozenset(builtins)

    def _check_name(self, name):
        if not isinstance(name, str) or not NAME_RE.fullmatch(name) or WIN_RESERVED_RE.match(name):
            raise ModuleError(400, "name must be a short lowercase identifier (a-z, digits, underscore)")
        if name in self.builtins:
            raise ModuleError(409, f"{name} is a built-in module; an upload cannot replace it")
        if name != os.path.basename(name) or ".." in name:
            raise ModuleError(400, "name escapes the store")
        return name

    def _pkg(self, name):
        """Absolute path of <folder>/<name>, refused when it is not inside the store or is a symlink."""
        self._check_name(name)
        root = os.path.realpath(self.folder)
        path = os.path.abspath(os.path.join(self.folder, name))
        # A symlink is refused before realpath: realpath follows it, so an outside target looks like an escape.
        if os.path.lexists(path) and os.path.islink(path):
            raise ModuleError(409, "the package path is a symlink")
        if not _inside(root if os.path.isdir(root) else os.path.realpath(os.path.dirname(path)), path):
            raise ModuleError(400, "name escapes the store")
        return path

    def _read(self, path):
        with open(path, encoding="utf-8") as f:
            return f.read()

    def _write(self, directory, filename, text):
        os.makedirs(directory, exist_ok=True)
        dest = os.path.join(directory, filename)
        if os.path.islink(dest):
            raise ModuleError(409, "refusing to follow a symlink")
        fd, tmp = tempfile.mkstemp(prefix=filename + ".", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            os.replace(tmp, dest)
        except BaseException:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise

    def _summary(self, name):
        path = self._pkg(name)
        test = os.path.join(path, name + "_test.py")
        data = os.path.join(path, name + "_data.py")
        files = []
        if os.path.isfile(test) and not os.path.islink(test):
            files.append(name + "_test.py")
        if os.path.isfile(data) and not os.path.islink(data):
            files.append(name + "_data.py")
        return {"name": name, "status": "pending", "registered": False,
                "files": files, "bytes": sum(os.path.getsize(os.path.join(path, n)) for n in files)}

    def list(self):
        out = []
        if os.path.isdir(self.folder):
            for name in sorted(os.listdir(self.folder)):
                if name.startswith(".") or not NAME_RE.fullmatch(name):
                    continue
                path = os.path.join(self.folder, name)
                if os.path.isdir(path) and not os.path.islink(path) and os.path.isfile(os.path.join(path, name + "_test.py")):
                    out.append(self._summary(name))
        return {"modules": out, "count": len(out), "status_means": "pending: stored for a later process, not imported into this one"}

    def get(self, name):
        path = self._pkg(name)
        test = os.path.join(path, name + "_test.py")
        if not os.path.isfile(test) or os.path.islink(test):
            raise ModuleError(404, f"no uploaded module {name}")
        body = {"name": name, "status": "pending", "registered": False, "source": self._read(test)}
        data = os.path.join(path, name + "_data.py")
        if os.path.isfile(data) and not os.path.islink(data):
            body["data"] = self._read(data)
        return body

    def _source(self, text, what):
        if not isinstance(text, str) or not text.strip():
            raise ModuleError(400, f"{what} must be a non-empty string")
        if "\x00" in text:
            raise ModuleError(400, f"{what} must not contain a NUL")
        if len(text.encode("utf-8")) > SOURCE_MAX:
            raise ModuleError(400, f"{what} is over {SOURCE_MAX} bytes")
        try:
            ast.parse(text)
        except (SyntaxError, ValueError, MemoryError, RecursionError) as e:
            msg = getattr(e, "msg", None) or str(e) or e.__class__.__name__
            raise ModuleError(400, f"{what} is not valid Python: {msg}") from e
        return text

    def save(self, name, source, data=None):
        name = self._check_name(name)
        source = self._source(source, "source")
        if data is not None:
            data = self._source(data, "data")
        path = self._pkg(name)
        self._write(path, name + "_test.py", source if source.endswith("\n") else source + "\n")
        data_path = os.path.join(path, name + "_data.py")
        if data is None:
            if os.path.isfile(data_path) and not os.path.islink(data_path):
                os.remove(data_path)
        else:
            self._write(path, name + "_data.py", data if data.endswith("\n") else data + "\n")
        out = self._summary(name)
        out["note"] = "pending: the running process was not changed. Register it on the next start; devtools/new_test_module.py prints the checklist."
        return out

    def delete(self, name):
        name = self._check_name(name)
        path = self._pkg(name)
        test = os.path.join(path, name + "_test.py")
        if not os.path.isfile(test):
            raise ModuleError(404, f"no uploaded module {name}")
        trash = os.path.join(self.folder, ".trash")
        os.makedirs(trash, exist_ok=True)
        base = os.path.join(trash, f"{name}-{time.strftime('%Y%m%d-%H%M%S')}")
        dest, n = base, 1
        while os.path.exists(dest):
            n += 1
            dest = f"{base}-{n}"
        if not _inside(os.path.realpath(self.folder), os.path.abspath(dest)):
            raise ModuleError(400, "trash path escapes the store")
        shutil.move(path, dest)
        return {"name": name, "deleted": True, "trash": os.path.basename(dest)}

    def apply(self, op, body):
        if op not in OPS:
            raise ModuleError(404, f"unknown op {op!r}")
        if not isinstance(body, dict):
            raise ModuleError(400, "body must be a JSON object")
        allowed = {"name", "source", "data"} if op == "save" else {"name"}
        extra = set(body) - allowed
        if extra:
            raise ModuleError(400, "unknown field: " + ", ".join(sorted(extra)))
        if "name" not in body:
            raise ModuleError(400, "name is required")
        if op == "delete":
            return self.delete(body["name"])
        if "source" not in body:
            raise ModuleError(400, "source is required")
        return self.save(body["name"], body["source"], body.get("data"))


def selftest():
    fails = []

    def chk(c, m):
        if not c:
            fails.append(m)

    d = tempfile.mkdtemp(prefix="modules-store-")
    try:
        st = ModuleStore(os.path.join(d, "mods"))
        chk(st.list() == {"modules": [], "count": 0,
                          "status_means": "pending: stored for a later process, not imported into this one"}, "empty list")
        for bad in ("Sast", "a/b", "..", "con", "reasonloop", "scan", "", "a" * 40, "has space", "A"):
            try:
                st.save(bad, "x = 1\n")
                chk(False, f"accepted {bad!r}")
            except ModuleError as e:
                chk(e.code in (400, 409), f"{bad!r} -> {e.code} {e}")
        try:
            st.save("demo", "def (\n")
            chk(False, "bad python accepted")
        except ModuleError as e:
            chk(e.code == 400, f"syntax: {e}")
        try:
            st.save("boom", "-" * 200000 + "1\n")
            chk(False, "pathological source accepted")
        except ModuleError as e:
            chk(e.code == 400, f"pathological: {e}")
        saved = st.save("demo", "VALUE = 1\n", data="DATA = 2\n")
        chk(saved["status"] == "pending" and saved["registered"] is False and saved["files"] == ["demo_test.py", "demo_data.py"],
            f"save: {saved}")
        chk("demo" not in sys.modules, "save did not import the module")
        got = st.get("demo")
        chk(got["source"] == "VALUE = 1\n" and got["data"] == "DATA = 2\n" and got["status"] == "pending", f"get: {got}")
        st.save("demo", "VALUE = 3\n")
        chk(st.get("demo")["source"] == "VALUE = 3\n" and "data" not in st.get("demo"), "replace drops the data file")
        chk(st.list()["count"] == 1, "list count")
        try:
            st.apply("save", {"name": "demo", "source": "VALUE = 4\n", "extra": 1})
            chk(False, "extra field accepted")
        except ModuleError as e:
            chk(e.code == 400, f"extra: {e}")
        gone = st.delete("demo")
        chk(gone["deleted"] is True and st.list()["count"] == 0, f"delete: {gone}")
        try:
            st.get("demo")
            chk(False, "get after delete")
        except ModuleError as e:
            chk(e.code == 404, f"missing: {e}")
        real_strftime = time.strftime
        time.strftime = lambda *a_, **k_: "20200101-000000"
        try:
            outs = []
            for i in (1, 2):
                st.apply("save", {"name": "demo", "source": f"VALUE = {i}\n"})
                outs.append(st.delete("demo")["trash"])
        finally:
            time.strftime = real_strftime
        tr = os.path.join(st.folder, ".trash")
        chk(len(set(outs)) == 2, f"same-second trash names: {outs}")
        chk(all(os.path.isfile(os.path.join(tr, o, "demo_test.py")) for o in outs), f"same-second trash contents: {outs}")
        try:
            st.apply("nope", {"name": "demo"})
            chk(False, "unknown op")
        except ModuleError as e:
            chk(e.code == 404, f"op: {e}")
        # a symlink package is not written through
        os.makedirs(st.folder, exist_ok=True)
        outside = os.path.join(d, "outside")
        os.makedirs(outside)
        link = os.path.join(st.folder, "linked")
        try:
            os.symlink(outside, link)
        except OSError:
            chk(True, "symlink not available on this platform")
        else:
            try:
                st.save("linked", "VALUE = 1\n")
                chk(False, "symlink package accepted")
            except ModuleError as e:
                chk(e.code == 409 and not os.path.isfile(os.path.join(outside, "linked_test.py")), f"symlink: {e}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    if "--selftest" in sys.argv[1:]:
        _f = selftest()
        print("FAIL" if _f else "PASS")
        for _x in _f:
            print("  FAIL " + _x)
        sys.exit(1 if _f else 0)
    sys.exit("usage: modules_store.py --selftest")
