#!/usr/bin/env python3
"""Name the Rust tests that read the workflows, the README, the contributing guide or the docs.

Without an argument: the integration test targets. A target belongs to the set when
its source file, or any file it reaches through `mod x;` or `#[path]`, contains one of
MARKERS (a comment counts too: running one test too many is harmless).

With `--lib`: the module paths (`a::b`) of the library's files under src/ that read a
marked file: a string literal holding a marker is the argument of `include_str!` or
`include_bytes!`, or the file uses `CARGO_MANIFEST_DIR` and has such a literal. Comments
do not count there.

Run from the repository root: `python3 -I .github/scripts/ci_wiring/discover.py [--lib]`.
"""

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MARKERS = (".github/", ".github", "README.md", "CONTRIBUTING.md", "docs/", '"docs"', '".github"')
# Raw strings, char literals (`'"'`, not lifetimes such as `'a`) and strings.
# The comments are not matched here: a block comment nests, so it takes a scan.
TOKENS = re.compile(r'r(#*)".*?"\1|\'(?:\\.|[^\'\\\n])\'|"(?:\\.|[^"\\\n])*"', re.S)
# A `mod x;` or an inline `mod x {`, and the braces that open and close a module.
DECLARATION = re.compile(r'((?:#\[[^\]\n]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*([;{])|([{}])')
PATH_ATTR = re.compile(r'#\[path\s*=\s*"([^"]+)"\]')
INCLUDE = re.compile(r'include_(?:str|bytes)!\s*\(\s*$')
CONCAT = re.compile(r'concat!\s*\(')


class WiringError(Exception):
    """The set cannot be named: a path is missing or no test reads the markers."""


def tokens(text):
    """The (span, is_comment) of every comment and literal, in order."""
    found = []
    index = 0
    while index < len(text):
        if text.startswith("//", index):
            end = text.find("\n", index)
            end = len(text) if end < 0 else end
            found.append(((index, end), True))
            index = end
        elif text.startswith("/*", index):
            end = block_comment_end(text, index)
            found.append(((index, end), True))
            index = end
        else:
            match = TOKENS.match(text, index)
            if match is None:
                index += 1
                continue
            found.append((match.span(), False))
            index = match.end()
    return found


def block_comment_end(text, start):
    """The end of the block comment that opens at `start`: a block comment nests."""
    depth = 0
    index = start
    while index < len(text):
        if text.startswith("/*", index):
            depth += 1
            index += 2
        elif text.startswith("*/", index):
            depth -= 1
            index += 2
            if not depth:
                return index
        else:
            index += 1
    return len(text)


def targets(root):
    """The name and source path of every integration test Cargo will run."""
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    entries = manifest.get("test", [])
    result = []
    for entry in entries:
        if "name" not in entry:
            raise WiringError("[[test]] entry has no name")
        result.append((entry["name"], entry.get("path", f"tests/{entry['name']}.rs")))
    if manifest.get("package", {}).get("autotests") is not False:
        tests = root / "tests"
        if tests.is_dir():
            explicit = {name for name, _ in result}
            defaults = [(path.stem, path.relative_to(root).as_posix())
                        for path in sorted(tests.glob("*.rs"))]
            defaults += [(path.parent.name, path.relative_to(root).as_posix())
                         for path in sorted(tests.glob("*/main.rs"))]
            result.extend((name, source) for name, source in defaults if name not in explicit)
    return result


def declarations(text):
    """(path attribute, name, enclosing inline modules) of every `mod name;` that is code."""
    spans = tokens(text)
    code = blank_comments(text, spans)
    stack, found = [], []
    for match in DECLARATION.finditer(code):
        if any(start <= match.start() < end for (start, end), is_comment in spans if not is_comment):
            continue
        if match[4] == "{":
            stack.append(None)
        elif match[4] == "}":
            if stack:
                stack.pop()
        elif match[3] == "{":
            stack.append(match[2])
        else:
            path = PATH_ATTR.search(match[1])
            found.append((path[1] if path else "", match[2], tuple(name for name in stack if name)))
    return found


def walk(root, source):
    """Every file the source reaches through `mod` declarations: (file, module path, text)."""
    entry = root / source
    if not entry.is_file():
        raise WiringError(f"test source does not exist: {source}")
    found = []
    pending = [(entry, True, (), frozenset())]  # (file, child layout, module path, ancestors)
    while pending:
        current, module_root, modpath, ancestors = pending.pop()
        if current in ancestors:
            continue
        ancestors = ancestors | {current}
        text = current.read_text(encoding="utf-8", errors="replace")
        found.append((current, modpath, text))
        base = current.parent if module_root else current.parent / current.stem
        for attr, module, inline in declarations(text):
            if attr:
                candidates = [current.parent.joinpath(*inline) / attr]
            else:
                directory = base.joinpath(*inline)
                candidates = [directory / f"{module}.rs", directory / module / "mod.rs"]
            child = next((path for path in candidates if path.is_file()), None)
            if child is None:
                raise WiringError(f"{source} declares a module that does not exist: {module}")
            pending.append((child, bool(attr) or child.name == "mod.rs", modpath + inline + (module,), ancestors))
    return found


def wiring_tests(root):
    """The sorted names of the test targets that read a marker, directly or through `mod`."""
    names = []
    for name, source in targets(root):
        texts = [text for _, _, text in walk(root, source)]
        if any(marker in text for text in texts for marker in MARKERS):
            names.append(name)
    if not names:
        raise WiringError("no test target reads the workflows, the README, the contributing guide or the docs")
    return sorted(names)


def reads_marked_file(text):
    """A marked literal is the argument of include_str!/include_bytes!, or the file uses CARGO_MANIFEST_DIR."""
    spans = tokens(text)
    code = blank_comments(text, spans)
    literals = [(start, end, text[start:end]) for (start, end), is_comment in spans if not is_comment]
    marked = [(start, value) for start, value in literal_arguments(code, literals)
              if any(marker in value for marker in MARKERS)]
    if any(INCLUDE.search(code[:start]) for start, _ in marked):
        return True
    return bool(marked) and "CARGO_MANIFEST_DIR" in code


def blank_comments(text, spans):
    """Replace comments with spaces while preserving every source position."""
    code = list(text)
    for (start, end), is_comment in spans:
        if is_comment:
            code[start:end] = " " * (end - start)
    return "".join(code)


def literal_arguments(code, literals):
    """The (position, value) of every literal argument; the literals of a concat!() are one argument."""
    skeleton = list(code)
    for start, end, _ in literals:
        skeleton[start:end] = " " * (end - start)
    skeleton = "".join(skeleton)
    groups = []
    for match in CONCAT.finditer(skeleton):
        close = closing_paren(skeleton, match.end() - 1)
        inside = [literal for literal in literals if match.end() <= literal[0] < close]
        groups.append((match.start(), inside))
    joined = {start for _, inside in groups for start, _, _ in inside}
    arguments = [(start, value) for start, _, value in literals if start not in joined]
    for start, inside in groups:
        pieces = [literal_contents(value) for _, _, value in sorted(inside)]
        arguments.append((start, '"' + "".join(pieces) + '"'))
    return arguments


def literal_contents(value):
    """Return a Rust string literal's contents without its raw-string markers."""
    raw = re.fullmatch(r'r(#*)"(.*?)"\1', value, re.S)
    if raw:
        return raw[2]
    return value[1:-1]


def closing_paren(text, open_index):
    """The index of the parenthesis that closes the one at `open_index`."""
    depth = 0
    for index in range(open_index, len(text)):
        if text[index] == "(":
            depth += 1
        elif text[index] == ")":
            depth -= 1
            if not depth:
                return index
    return len(text)


def module_path_of_file(src, file):
    """The module path a file gets from its place under src/ (used when no declaration reaches it)."""
    parts = list(file.relative_to(src).with_suffix("").parts)
    if parts[-1] == "mod":
        parts.pop()
    return tuple(parts)


def library_modules(root):
    """The sorted module paths (`a::b`) of the library files that read a marked file."""
    src = root / "src"
    reached = {}
    for crate_root in (src / "lib.rs", src / "main.rs"):
        if crate_root.is_file():
            for file, modpath, _ in walk(root, crate_root.relative_to(root).as_posix()):
                reached.setdefault(file, modpath)
    modules = set()
    for file in sorted(src.rglob("*.rs")):
        if not reads_marked_file(file.read_text(encoding="utf-8", errors="replace")):
            continue
        modpath = reached.get(file)
        if modpath is None:
            modpath = module_path_of_file(src, file)
        if not modpath:
            raise WiringError(f"{file.relative_to(root).as_posix()} is a crate root that reads a marked file")
        modules.add("::".join(modpath))
    if not modules:
        raise WiringError("no library file reads the workflows, the README, the contributing guide or the docs")
    return sorted(modules)


def main(argv):
    try:
        names = library_modules(ROOT) if "--lib" in argv else wiring_tests(ROOT)
    except (OSError, WiringError, tomllib.TOMLDecodeError) as error:
        print(f"discover.py: {error}", file=sys.stderr)
        return 1
    print("\n".join(names))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
