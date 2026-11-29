"""Code a test runs through a registration the call graph doesn't link: the language or framework looks the function
up by a name or a key at run time. Each is a fact about the language or framework, not one project's habit:

- `getattr(self, "handle_%s" % cmd)` (and `this["on" + x]` in JavaScript): the class's methods with that prefix run
  when the method doing the lookup does (shuup's OrderEditView.dispatch_command -> handle_finalize).
- Django signals, `post_save.connect(fn, sender=Model)` / `@receiver(post_save, sender=Model)`: fn runs whenever a
  test saves that model.
- Dispatch by class, `@Operations.implementation_for(ExecuteSQLOp)` / `@fn.register(SomeType)`: the function runs when
  that class is used (Alembic's op.execute -> execute_sql).
- `importlib.import_module(f"docs_src.arguments.{name}")` with the names quoted in the same test file (pytest params):
  those modules load and the test drives them (typer's docs examples).
"""

import re
from collections import defaultdict
from pathlib import Path

PREFIX_LOOKUP = re.compile(
    r"""getattr\(\s*self\s*,\s*f?["']([A-Za-z_]\w*?)(?:%s|\{[^}"']*\})["']"""  # getattr(self, "handle_%s" % x)
    r"""|getattr\(\s*self\s*,\s*["']([A-Za-z_]\w*)["']\s*\+"""  # getattr(self, "handle_" + x)
    r"""|\bthis\[\s*["'`]([A-Za-z_$][\w$]*)["'`]\s*\+|\bthis\[\s*`([A-Za-z_$][\w$]*)\$\{"""  # this["on" + x], this[`on${x}`]
)
SIGNAL = re.compile(
    r"\b(pre_save|post_save|pre_delete|post_delete|m2m_changed|pre_init|post_init)\.connect\(\s*(\w+)\s*"
    r"(?:,[^)]*?\bsender\s*=\s*([\w.]+))?"
)
RECEIVER = re.compile(
    r"@receiver\(\s*\[?\s*(?:signals\.)?(pre_save|post_save|pre_delete|post_delete|m2m_changed)\b[^)]*?"
    r"(?:\bsender\s*=\s*([\w.]+))?[^)]*\)\s*\n(?:\s*@.*\n)*\s*def\s+(\w+)"
)
BY_CLASS = re.compile(
    r"@[\w.]+\.(?:implementation_for|register|dispatch_for)\(\s*([\w.]+)\s*[,)][^\n]*\n(?:\s*@.*\n)*\s*(?:async\s+)?def\s+(\w+)"
)
IMPORT_BY_NAME = re.compile(r"""f["']([A-Za-z_][\w.]*)\.\{""")
QUOTED = re.compile(r"""["']([A-Za-z_]\w{3,})["']""")
BUILTIN = {"int", "str", "float", "bool", "bytes", "list", "dict", "tuple", "set", "object", "type", "NoneType"}


def registered(root: Path, fn: dict, reached: set[str], blob: str, texts: dict[str, str]) -> set[str]:
    """Functions reached through a registration, from what tests already reach (`reached`), the text of the test files
    (`blob`) and the source files' text (`texts`, by path; only files that can hold a registration)."""
    by_file: dict[str, list[tuple[int, int, str]]] = defaultdict(list)
    methods: dict[tuple[str, str], list[str]] = defaultdict(list)  # (file, class) -> method ids
    by_name: dict[tuple[str, str], str] = {}  # (file, top-level name) -> id
    for fid, f in fn.items():
        by_file[f["file"]].append((f["line"], f.get("end") or f["line"], fid))
        if f["kind"] == "method" and "." in f["qualname"]:
            methods[(f["file"], f["qualname"].rsplit(".", 1)[0])].append(fid)
        elif f["kind"] == "function":
            by_name[(f["file"], f["name"])] = fid
    used = {(fn[r]["file"], fn[r]["qualname"].rsplit(".", 1)[0]) for r in reached if r in fn and fn[r]["kind"] == "method"}
    used_names = {cls.rsplit(".", 1)[-1] for _, cls in used}

    def class_used(name: str) -> bool:
        short = name.rsplit(".", 1)[-1]
        return short in used_names or re.search(rf"\b{re.escape(short)}\b", blob) is not None

    def enclosing(rel: str, line: int) -> str | None:
        inside = [(s, fid) for s, e, fid in by_file.get(rel, ()) if s <= line <= e and fn[fid]["kind"] != "module"]
        return max(inside)[1] if inside else None

    out: set[str] = set()
    for rel, text in texts.items():
        for m in PREFIX_LOOKUP.finditer(text):
            prefix = next(g for g in m.groups() if g)
            at = enclosing(rel, text.count("\n", 0, m.start()) + 1)
            if at and at in reached and fn[at]["kind"] == "method":
                cls = fn[at]["qualname"].rsplit(".", 1)[0]
                out |= {mid for mid in methods.get((rel, cls), ()) if fn[mid]["name"].startswith(prefix) and mid != at}
        handlers = [(h, sender) for _, h, sender in SIGNAL.findall(text)]
        handlers += [(h, sender) for _, sender, h in RECEIVER.findall(text)]
        for handler, sender in handlers:  # (no sender: it runs on every model's save)
            if (rel, handler) in by_name and (class_used(sender) if sender else bool(blob)):
                out.add(by_name[(rel, handler)])
        for key, name in BY_CLASS.findall(text):
            if key.rsplit(".", 1)[-1] not in BUILTIN and (rel, name) in by_name and class_used(key):
                out.add(by_name[(rel, name)])
    return out


def imported_by_name(fn: dict, test_texts: list[str]) -> set[str]:
    """The modules a test imports by a name it builds (`import_module(f"pkg.mod.{param}")`), with the names quoted in
    the same file: each module's top level, from which the test drives what it defines."""
    modules = {f["file"]: fid for fid, f in fn.items() if f["kind"] == "module"}
    out: set[str] = set()
    hit: set[str] = set()
    for text in test_texts:
        if "import_module" not in text:
            continue
        names = set(QUOTED.findall(text))
        for prefix in set(IMPORT_BY_NAME.findall(text)):
            base = prefix.replace(".", "/")
            for name in names:
                for rel in (f"{base}/{name}.py", f"{base}/{name}/__init__.py"):
                    if rel in modules:
                        out.add(modules[rel])
                        hit.add(rel)
    # (and what its top level registers with a decorator: `@app.command() def main`, run when the test drives `mod.app`)
    out |= {fid for fid, f in fn.items() if f["file"] in hit and f["kind"] == "function" and f.get("decorated")}
    return out
