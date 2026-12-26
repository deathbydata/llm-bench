"""Scaffold a harness test module and print where to register it. Standard library only.

    uv run --no-project python devtools/new_test_module.py <name> [--dir DIR] [--print-only]
    uv run --no-project python devtools/new_test_module.py --selftest

Copies devtools/test_template.py to <dir>/<name>_test.py, renaming tmpl to <name>.
Does not edit the engine. Prints the registration checklist and the upload API.
An upload (modules_store.py) stores files as pending; it does not register the running process.
"""
import os, re, sys, tempfile, shutil

NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,30}$")
WIN_RESERVED_RE = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$", re.I)
HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HERE, "test_template.py")


def check_name(name):
    if not isinstance(name, str) or not NAME_RE.fullmatch(name) or WIN_RESERVED_RE.match(name):
        raise ValueError(f"name must be a short lowercase identifier, not {name!r}")
    return name


def checklist(name):
    """Sites to touch by hand. Line numbers in older docs pointed at bench_fit.py and are stale."""
    return "\n".join([
        f"Module {name}: files written, not registered.",
        "Registration checklist (engine/, current names):",
        "- engine/runner.py: MODULES, MODULE_DESC, ALIASES, module_plan, headline, _module_table, and a run_" + name + " wrapper that sets labels and REC.score",
        "- engine/fingerprints.py: FP_FILES and _fp_objects (use [] when chat is handed in)",
        "- engine/results.py: HIST_COLS, including " + name + "_score, " + name + "_total, " + name + "_s, and the force_ended / ended_by_user / ended_at / cases_planned columns",
        "- engine/request.py: ENDTEST_ONESHOT when the module is one request per case, like sast",
        "- dashboard.py: MODULE_LABELS, MODULE_ORDER, the _K metric rows, and the per-module time row",
        "- devtools/test_map.json: map " + name + "_test.py to a self-test command",
        "Upload API (stores the files, does not import them into the running process):",
        "- POST /api/control/modules/save   body {\"name\", \"source\", \"data\"?}",
        "- POST /api/control/modules/delete body {\"name\"}",
        "- GET /api/modules and GET /api/modules/<name>",
        "A saved upload is pending until the next process start. Registration is the checklist above, not an automatic import.",
        ""])


def render(name, template_text):
    check_name(name)
    return template_text.replace("tmpl", name)


def write_module(name, dest_dir, template_path=TEMPLATE):
    check_name(name)
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(os.path.abspath(dest_dir), name + "_test.py")
    root = os.path.abspath(dest_dir)
    if os.path.commonpath([root, dest]) != root:
        raise ValueError("destination escapes the directory")
    if os.path.exists(dest):
        raise ValueError(f"{dest} already exists")
    with open(template_path, encoding="utf-8") as f:
        text = render(name, f.read())
    with open(dest, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return dest


def selftest():
    fails = []

    def chk(c, m):
        if not c:
            fails.append(m)

    text = open(TEMPLATE, encoding="utf-8").read()
    out = render("demo", text)
    chk("tmpl" not in out and "demo_score" in out and "def run_demo(" in out and "template" in out, "rename tmpl only")
    for bad in ("Demo", "a/b", "con", ""):
        try:
            check_name(bad)
            chk(False, f"accepted {bad!r}")
        except ValueError:
            chk(True, bad)
    d = tempfile.mkdtemp(prefix="scaffold-")
    try:
        path = write_module("demo", d)
        body = open(path, encoding="utf-8").read()
        chk(os.path.basename(path) == "demo_test.py" and "demo_score" in body and "tmpl_" not in body, "wrote the skeleton")
        try:
            write_module("demo", d)
            chk(False, "overwrite")
        except ValueError:
            chk(True, "no overwrite")
        sheet = checklist("demo")
        for bit in ("engine/runner.py", "engine/fingerprints.py", "engine/results.py", "dashboard.py",
                    "devtools/test_map.json", "/api/control/modules/save", "GET /api/modules", "pending"):
            chk(bit in sheet, f"checklist has {bit}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


def main(argv):
    if "--selftest" in argv:
        f = selftest()
        print("FAIL" if f else "PASS")
        for x in f:
            print("  FAIL " + x)
        return 1 if f else 0
    args = [a for a in argv if a != "--print-only"]
    print_only = "--print-only" in argv
    dest = os.getcwd()
    if "--dir" in args:
        i = args.index("--dir")
        dest = args[i + 1]
        del args[i:i + 2]
    if len(args) != 1:
        print("usage: new_test_module.py <name> [--dir DIR] [--print-only]", file=sys.stderr)
        return 2
    name = args[0]
    try:
        check_name(name)
        if not print_only:
            print("wrote " + write_module(name, dest))
        print(checklist(name), end="")
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
