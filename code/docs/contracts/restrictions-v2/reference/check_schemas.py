#!/usr/bin/env python3
"""Checks every fixture (and the data_policy and restrictions objects in it)
against the schemas, with a validator for the subset of JSON Schema
2020-12 those schemas use. Standard library only. Exit status 1 on any
failure. Negative fixtures may be structurally invalid on purpose; those
expecting `invalid_request` are reported, not failed.
"""
import glob, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def check(v, s, path="$"):
    errs = []
    if "const" in s and v != s["const"]:
        errs.append(f"{path}: expected {s['const']!r}")
    if "enum" in s and v not in s["enum"]:
        errs.append(f"{path}: {v!r} not in {s['enum']}")
    t = s.get("type")
    if t == "integer":
        if not (isinstance(v, int) and not isinstance(v, bool)):
            return errs + [f"{path}: not an integer"]
    elif t and not isinstance(v, TYPES[t]) or (t in ("object", "array", "string") and isinstance(v, bool)):
        return errs + [f"{path}: not {t}"]
    if isinstance(v, str):
        if "pattern" in s and not re.search(s["pattern"], v):
            errs.append(f"{path}: {v!r} does not match {s['pattern']}")
        if len(v) < s.get("minLength", 0) or len(v) > s.get("maxLength", 1 << 30):
            errs.append(f"{path}: length")
    if isinstance(v, int) and not isinstance(v, bool):
        if v < s.get("minimum", -(1 << 63)) or v > s.get("maximum", 1 << 63):
            errs.append(f"{path}: out of range")
    if isinstance(v, list):
        if len(v) < s.get("minItems", 0) or len(v) > s.get("maxItems", 1 << 30):
            errs.append(f"{path}: item count")
        for i, x in enumerate(v):
            if "items" in s:
                errs += check(x, s["items"], f"{path}[{i}]")
    if isinstance(v, dict):
        for k in s.get("required", []):
            if k not in v:
                errs.append(f"{path}: missing {k}")
        props = s.get("properties", {})
        for k, x in v.items():
            if k in props:
                errs += check(x, props[k], f"{path}.{k}")
            elif s.get("additionalProperties") is False:
                errs.append(f"{path}: unknown field {k}")
    if "oneOf" in s and sum(not check(v, o, path) for o in s["oneOf"]) != 1:
        errs.append(f"{path}: not exactly one of oneOf")
    if "not" in s and not check(v, s["not"], path):
        errs.append(f"{path}: matches a forbidden schema")
    if "if" in s:
        branch = s.get("then") if not check(v, s["if"], path) else s.get("else")
        if branch:
            errs += check(v, branch, path)
    return errs


def main():
    sch = {n: json.load(open(os.path.join(ROOT, "schemas", n + ".schema.json"))) for n in ("fixture", "data-policy-v1", "restrictions-v2")}
    failed, expected_invalid = 0, 0
    for f in sorted(glob.glob(os.path.join(ROOT, "fixtures", "*", "*.json"))):
        fx = json.load(open(f))
        errs = check(fx, sch["fixture"])
        for key, name in (("data_policy", "data-policy-v1"), ("restrictions", "restrictions-v2")):
            if key in fx["request"]:
                errs += check(fx["request"][key], sch[name], f"request.{key}")
        if fx["host"].get("overlay"):
            errs += check(fx["host"]["overlay"], sch["restrictions-v2"], "host.overlay")
        if errs and fx["expect"].get("reason") == "invalid_request":
            expected_invalid += 1
        elif errs:
            failed += 1
            print(os.path.basename(f), *errs, sep="\n  ")
    print(f"schema check: {failed} unexpected failures, {expected_invalid} fixtures invalid by design")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
