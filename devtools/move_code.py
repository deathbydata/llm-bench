#!/usr/bin/env python3
"""Move top-level functions and constants out of a module into other files, rewriting the moved code so it still acts on
the source module: every name that resolved to one of the source module's globals becomes <alias>.NAME (module objects
are imported instead), `global` statements for those names are dropped, and globals() becomes vars(<alias>).

  move_code.py PLAN.json            check the plan and print what would be written
  move_code.py PLAN.json --write    write the target files and the source without the moved code

PLAN.json:
  {"source": "bench_fit.py", "module": "bench_fit", "alias": "bf",
   "prelude": ["from _engine import bf", "import _engine"],       # lines put after the imports of every target file
   "targets": {"tests/engine_x.py": {"doc": "one line", "names": ["selftest_a", "_HELPER"],
                                     "main": "sys.exit(_engine.run_tests(\"engine_x\", [selftest_a]))"}}}
  A target without "main" gets no __main__ block.  Paths are relative to the repository root.

Scopes come from symtable, so only names that really resolve to module globals are touched (locals, closures, class
attributes and builtins are left alone).  Cross references between target files become `from <file> import NAME`.

What it cannot handle (it stops with an error instead of guessing):
  - annotations in the moved code (3.14 annotation scopes are not matched);
  - a `global` statement that shares its line with other code;
  - a source global used as a walrus, `except ... as`, import or def/class target inside the moved code (no attribute form);
  - names it cannot resolve (not a source global, not a builtin, not moved);
  - two lambdas or generator expressions on one line are matched to their symbol tables in source order; a name
    missing from the matched table stops it;
  - code that reaches the source module's globals by string (getattr(sys.modules[...], "X"), eval/exec of text that names
    them): such text is not rewritten.  exec(..., globals(), ...) is fine (globals() becomes vars(alias)).
  - references from the code left in the source to the moved names are only reported; fix those by hand."""
import ast
import builtins
import importlib
import json
import os
import symtable
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef, ast.GeneratorExp)
INLINED = (ast.ListComp, ast.SetComp, ast.DictComp)
COMP_NAME = {ast.GeneratorExp: "<genexpr>", ast.Lambda: "<lambda>"}


class MoveError(Exception):
    pass


def top_names(node):
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return [node.name]
    if isinstance(node, ast.Assign):
        return [n.id for t in node.targets for n in ast.walk(t) if isinstance(n, ast.Name)]
    if isinstance(node, (ast.AnnAssign, ast.AugAssign)) and isinstance(node.target, ast.Name):
        return [node.target.id]
    return []


def chunks(src_lines, tree, moved):
    """{name: (first_line, last_line)} (1-based, inclusive): the node plus the blank and comment lines above it."""
    out, prev_end = {}, 0
    for node in tree.body:
        names = top_names(node)
        hit = [n for n in names if n in moved]
        if hit:
            if len(hit) != len(names):
                raise MoveError(f"line {node.lineno}: a statement binds moved and kept names {names}")
            out[hit[0]] = (prev_end + 1, node.end_lineno)
            for n in hit[1:]:
                out[n] = None
        prev_end = node.end_lineno
    return out


def scope_key(node):
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return (node.name, node.lineno)
    return (COMP_NAME[type(node)], node.lineno)


def assign_names(tree, table):
    """[(Name node, symtable of the scope it is evaluated in)] for every Name in the tree that is not a comprehension's
    own loop variable.  List, set and dict comprehensions are inlined (no symbol table of their own since 3.12): their
    loop variables are skipped and their other names belong to the enclosing scope."""
    out = []

    def children_of(tab):
        pool = {}
        for c in tab.get_children():
            if str(c.get_type()) not in ("function", "class"):
                continue
            pool.setdefault((c.get_name(), c.get_lineno()), []).append(c)
        return pool

    def visit(x, tab, pool, shadow):
        if isinstance(x, INLINED):
            gens = x.generators
            visit(gens[0].iter, tab, pool, shadow)
            inner = set(shadow)
            for g in gens:
                inner |= {n.id for n in ast.walk(g.target) if isinstance(n, ast.Name)}
            parts = [gens[0].target] + gens[0].ifs
            for g in gens[1:]:
                parts += [g.target, g.iter] + g.ifs
            parts += [x.key, x.value] if isinstance(x, ast.DictComp) else [x.elt]
            for y in parts:
                visit(y, tab, pool, inner)
        elif isinstance(x, SCOPES):
            enter(x, tab, pool, shadow)
        elif isinstance(x, ast.Name):
            if x.id in shadow:
                return
            try:
                tab.lookup(x.id)
            except KeyError:
                raise MoveError(f"line {x.lineno}: {x.id} is not in the symbol table matched to its scope")
            out.append((x, tab))
        else:
            for child in ast.iter_child_nodes(x):
                visit(child, tab, pool, shadow)

    def enter(node, tab, pool, shadow):
        outer, inner = [], []
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            a = node.args
            for x in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg]:
                if x is not None and x.annotation is not None:
                    raise MoveError(f"line {node.lineno}: annotations are not handled")
            if getattr(node, "returns", None) is not None:
                raise MoveError(f"line {node.lineno}: annotations are not handled")
            outer += [d for d in a.defaults + a.kw_defaults if d is not None] + list(getattr(node, "decorator_list", []))
            inner += node.body if isinstance(node.body, list) else [node.body]
        elif isinstance(node, ast.ClassDef):
            outer += node.bases + [k.value for k in node.keywords] + node.decorator_list
            inner += node.body
        else:                                   # generator expression: its first iterable is evaluated outside
            gens = node.generators
            outer.append(gens[0].iter)
            inner += [gens[0].target] + gens[0].ifs
            for g in gens[1:]:
                inner += [g.target, g.iter] + g.ifs
            inner.append(node.elt)
        for x in outer:
            visit(x, tab, pool, shadow)
        cands = pool.get(scope_key(node))
        if not cands:
            raise MoveError(f"line {node.lineno}: no symbol table for scope {scope_key(node)}")
        child = cands.pop(0)                    # same kind on one line: taken in source order
        cpool = children_of(child)
        for x in inner:
            visit(x, child, cpool, frozenset())  # a new scope: an outer comprehension variable is a free variable here

    pool = children_of(table)
    for stmt in tree.body:
        visit(stmt, table, pool, frozenset())
    return out


def module_import_line(name, mod):
    real = mod.__name__
    if real == name:
        return f"import {name}"
    if real.startswith(name + "."):
        return f"import {real}"
    return f"import {real} as {name}"


def plan_files(plan):
    src_path = os.path.join(ROOT, plan["source"])
    alias = plan["alias"]
    with open(src_path, encoding="utf-8") as f:
        src = f.read()
    lines = src.splitlines(keepends=True)
    tree = ast.parse(src)
    where = {}
    for tgt, spec in plan["targets"].items():
        for n in spec["names"]:
            if n in where:
                raise MoveError(f"{n} is placed in two targets")
            where[n] = tgt
    spans = chunks(lines, tree, set(where))
    missing = [n for n in where if n not in spans]
    if missing:
        raise MoveError(f"not top-level names of {plan['source']}: {missing}")
    sys.path.insert(0, ROOT)
    mod = importlib.import_module(plan["module"])
    ns = {k: v for k, v in vars(mod).items() if k not in where}
    kept_globals = set()
    keep_tree_names = set()
    for node in tree.body:
        if not any(n in where for n in top_names(node)):
            for x in ast.walk(node):
                if isinstance(x, ast.Global):
                    kept_globals.update(x.names)
                if isinstance(x, ast.Name):
                    keep_tree_names.add((x.id, x.lineno, getattr(node, "name", None)))
    remaining_refs = sorted({(nm, owner) for nm, _ln, owner in keep_tree_names if nm in where})

    outputs = {}
    builtin_names = set(dir(builtins))
    for tgt, spec in plan["targets"].items():
        order = sorted((spans[n][0], n) for n in spec["names"] if spans[n])
        text = "".join("".join(lines[a - 1:b]) for a, n in order for a, b in [spans[n]])
        ftree = ast.parse(text)
        table = symtable.symtable(text, tgt, "exec")
        bound_here = {n for node in ftree.body for n in top_names(node)}
        for n in bound_here:
            if n not in where:
                raise MoveError(f"{tgt}: binds {n} at module level, which is not in the plan")
        declared = set()
        for x in ast.walk(ftree):
            if isinstance(x, ast.Global):
                declared.update(x.names)
            if isinstance(x, ast.Name) and x.id in (alias, "_engine"):
                raise MoveError(f"{tgt} line {x.lineno}: the moved code uses the name {x.id}")
        edits = []                     # (line, byte_start, byte_end, text)
        imports, cross, decisions = set(), {}, {}
        stored = set()
        for node, tab in assign_names(ftree, table):
            if str(tab.get_type()) == "module":
                if node.id in bound_here:
                    continue
            else:
                sym = tab.lookup(node.id)
                if not sym.is_global():
                    continue
            n = node.id
            if n in bound_here:
                continue
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                stored.add(n)
            if n in where:
                if where[n] != tgt:
                    cross.setdefault(where[n], set()).add(n)
                continue
            if n in ns or n in declared or n in kept_globals:
                decisions.setdefault(n, []).append(node)
                continue
            if n in builtin_names:
                continue
            raise MoveError(f"{tgt} line {node.lineno}: cannot resolve {n}")
        for n, nodes in decisions.items():
            if isinstance(ns.get(n), types.ModuleType) and n not in stored and n not in declared:
                imports.add(module_import_line(n, ns[n]))
                continue
            for node in nodes:
                edits.append((node.lineno, node.col_offset, node.end_col_offset, f"{alias}.{n}"))
        # globals() -> vars(alias)
        for x in ast.walk(ftree):
            if isinstance(x, ast.Call) and isinstance(x.func, ast.Name) and x.func.id == "globals" and not x.args \
                    and not x.keywords and x.lineno == x.end_lineno:
                edits.append((x.lineno, x.col_offset, x.end_col_offset, f"vars({alias})"))
        # global statements: drop the names that now live on the alias
        tlines = text.splitlines(keepends=True)
        drop_lines = set()
        for x in ast.walk(ftree):
            if isinstance(x, ast.Global):
                keep = [n for n in x.names if n in bound_here]
                seg = tlines[x.lineno - 1]
                if x.lineno != x.end_lineno or seg.strip() != ast.get_source_segment(text, x):
                    raise MoveError(f"{tgt} line {x.lineno}: a global statement shares its line")
                if keep:
                    indent = seg[:len(seg) - len(seg.lstrip())]
                    edits.append((x.lineno, 0, len(seg.rstrip("\r\n").encode("utf-8")), indent + "global " + ", ".join(keep)))
                else:
                    drop_lines.add(x.lineno)
        # apply edits (byte offsets) from the end of each line
        by_line = {}
        for ln, a, b, rep in edits:
            if ln in drop_lines:
                continue
            by_line.setdefault(ln, []).append((a, b, rep))
        new = []
        for i, line in enumerate(tlines, 1):
            if i in drop_lines:
                continue
            if i in by_line:
                bl = line.encode("utf-8")
                spots = sorted(by_line[i], reverse=True)
                for (a, b, rep), nxt in zip(spots, spots[1:] + [None]):
                    if nxt is not None and nxt[1] > a:
                        raise MoveError(f"{tgt} line {i}: overlapping edits")
                    bl = bl[:a] + rep.encode("utf-8") + bl[b:]
                line = bl.decode("utf-8")
            new.append(line)
        body = "".join(new)
        head = [f'"""{spec["doc"]}"""'] if spec.get("doc") else []
        imp = sorted(imports | ({"import sys"} if spec.get("main") else set()))
        head += list(plan.get("prelude", [])) + imp        # the prelude first: it may set up sys.path for the imports
        for other, names in sorted(cross.items()):
            head.append(f"from {os.path.splitext(os.path.basename(other))[0]} import {', '.join(sorted(names))}")
        out = "\n".join(head) + "\n" + body.rstrip("\n") + "\n"
        if spec.get("main"):
            out += "\n\nif __name__ == \"__main__\":\n    " + spec["main"] + "\n"
        compile(out, tgt, "exec")
        outputs[tgt] = out
    # the source without the moved code
    cut = set()
    for n, sp in spans.items():
        if sp:
            cut.update(range(sp[0], sp[1] + 1))
    rest = "".join(l for i, l in enumerate(lines, 1) if i not in cut)
    return outputs, rest, remaining_refs


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 2
    with open(args[0], encoding="utf-8") as f:
        plan = json.load(f)
    try:
        outputs, rest, refs = plan_files(plan)
    except MoveError as e:
        print("error: " + str(e))
        return 1
    for tgt, text in outputs.items():
        print(f"{tgt}: {text.count(chr(10))} lines")
    print(f"{plan['source']}: {rest.count(chr(10))} lines after the move")
    for nm, owner in refs:
        print(f"  left in {plan['source']}: {owner or '(module level)'} uses moved name {nm} (fix by hand)")
    if "--write" in args:
        for tgt, text in outputs.items():
            p = os.path.join(ROOT, tgt)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        with open(os.path.join(ROOT, plan["source"]), "w", encoding="utf-8", newline="\n") as f:
            f.write(rest)
        print("written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
