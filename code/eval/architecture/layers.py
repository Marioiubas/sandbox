#!/usr/bin/env python3
"""Who depends on whom, checked against layers.toml (ADR-091).

  layers.py --check    exit 1 and say why, if a crate or a module of brokerd
                       uses what it may not, has no place, or if modules use
                       each other in a circle that is not written down
  layers.py --show     print the modules of brokerd with what they use

It reads the source text, not the compiler's view. Test code is left out. A
path made by a macro is not seen; the workspace has none. Standard library
only."""
import argparse
import os
import pathlib
import re
import sys
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
CODE = os.path.dirname(os.path.dirname(HERE))
TESTS = re.compile(r"(^|/)(tests|\w+_tests)(/|\.rs$)")


def parts(body):
    """The items of a `use` group, split at its own commas only."""
    depth, cur, out = 0, "", []
    for ch in body:
        depth += (ch == "{") - (ch == "}")
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    return [p for p in out + [cur] if p]


def expand(path):
    """`a::{b, c::{d}}` as `a::b` and `a::c::d`."""
    m = re.match(r"^(.*?)\{(.*)\}$", path, re.S)
    return [m[1] + y for p in parts(m[2]) for y in expand(p)] if m else [path]


def without_tests(src):
    """The source without comments and without what follows the first inline
    test module (they stand at the end of a file)."""
    src = re.split(r"\n#\[cfg\((?:all\()?test\b[^\n]*\]\n(?:pub(?:\(\w+\))? )?mod \w+ \{", src)[0]
    return re.sub(r"(?m)(^|\s)//.*$", "", src)


def used(src, depth):
    """The top-level modules a source file names. `depth` is the number of
    modules it is inside of: that many `super` lead to the crate's root."""
    src, out = without_tests(src), set()
    top = re.compile(r"^(?:crate|" + "::".join(["super"] * depth) + r")::(\w+)")
    uses = re.findall(r"\buse\s+((?:crate|super)\b[^;]*);", src)
    rest = re.sub(r"\buse\s+(?:crate|super)\b[^;]*;", "", src)
    paths = [p for u in uses for p in expand(re.sub(r"\s+as\s+\w+|\s+", "", u))]
    paths += re.findall(r"(?<![\w:])(?:crate|super)(?:::\w+)+", rest)
    for p in paths:
        if m := top.match(p):
            out.add(m[1])
    return out


def modules(root):
    """{top-level module: the others it uses}, from a crate's src folder."""
    files = {}
    for d, _, names in os.walk(root):
        for n in names:
            rel = os.path.relpath(os.path.join(d, n), root)
            if n.endswith(".rs") and not TESTS.search(rel) and rel not in ("lib.rs", "main.rs"):
                files[rel] = pathlib.Path(d, n).read_text(encoding="utf-8")
    names = {rel.split(os.sep)[0].removesuffix(".rs") for rel in files}
    out = {n: set() for n in names}
    for rel, src in files.items():
        at = rel.removesuffix(".rs").split(os.sep)
        depth = len(at) - (at[-1] == "mod")
        out[at[0]] |= (used(src, depth) & names) - {at[0]}
    return out


def circles(graph):
    """The groups of modules that use each other (Tarjan)."""
    at, low, stack, out = {}, {}, [], []

    def go(v):
        at[v] = low[v] = len(at)
        stack.append(v)
        for w in sorted(graph[v]):
            if w not in at:
                go(w)
                low[v] = min(low[v], low[w])
            elif w in stack:
                low[v] = min(low[v], at[w])
        if low[v] == at[v]:
            i = stack.index(v)
            group = sorted(stack[i:])
            del stack[i:]
            if len(group) > 1:
                out.append(group)

    for v in sorted(graph):
        if v not in at:
            go(v)
    return out


def crates(code):
    """{crate: the workspace crates it depends on}, but for tests."""
    found = {}
    for c in sorted(os.listdir(os.path.join(code, "crates"))):
        p = os.path.join(code, "crates", c, "Cargo.toml")
        if os.path.exists(p):
            found[c] = tomllib.loads(pathlib.Path(p).read_text(encoding="utf-8"))
    out = {}
    for c, t in found.items():
        tables = [t] + list(t.get("target", {}).values())
        out[c] = {d for x in tables for k in ("dependencies", "build-dependencies") for d in x.get(k, {})} & set(found)
    return out


def judge_crates(may, does):
    bad = [f"crate {c} has no entry" for c in sorted(does.keys() - may.keys())]
    bad += [f"crate {c} is gone" for c in sorted(may.keys() - does.keys())]
    for c in sorted(may.keys() & does.keys()):
        bad += [f"crate {c} may not use {d}" for d in sorted(does[c] - set(may[c]))]
        bad += [f"crate {c} does not use {d} any more: take it out" for d in sorted(set(may[c]) - does[c])]
    return bad


def judge_modules(layers, graph):
    place = {m: i for i, l in enumerate(layers) for m in l["modules"]}
    bad = [f"module {m} has no layer" for m in sorted(graph.keys() - place.keys())]
    bad += [f"module {m} is gone" for m in sorted(place.keys() - graph.keys())]
    if len(place) != sum(len(l["modules"]) for l in layers):
        bad.append("a module stands in two layers")
    for m in sorted(graph.keys() & place.keys()):
        for d in sorted(graph[m]):
            if d in place and place[d] > place[m]:
                bad.append(f"module {m} ({layers[place[m]]['name']}) may not use {d} ({layers[place[d]]['name']})")
    known = sorted(sorted(l["circle"]) for l in layers if l.get("circle"))
    if (now := circles(graph)) != known:
        bad.append(f"modules that use each other in a circle: {now}, written down: {known}")
    return bad


def main():
    a = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    g = a.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--show", action="store_true")
    a = a.parse_args()
    graph = modules(os.path.join(CODE, "crates", "brokerd", "src"))
    if a.show:
        for m in sorted(graph):
            print(f"{m}: {' '.join(sorted(graph[m]))}")
        return 0
    t = tomllib.loads(pathlib.Path(HERE, "layers.toml").read_text(encoding="utf-8"))
    bad = judge_crates(t["crates"], crates(CODE)) + judge_modules(t["brokerd"], graph)
    print("\n".join(bad) or f"{len(t['crates'])} crates and {len(graph)} modules of brokerd are where they belong")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
