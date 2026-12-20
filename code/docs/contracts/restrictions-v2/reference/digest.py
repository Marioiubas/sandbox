#!/usr/bin/env python3
"""Reference implementation of the noetform.digest/v1 encoding used by
broker.data-policy/v1 (ADR-058), written apart from the Rust one.

Run with no arguments to regenerate digest-vectors.json next to this file;
run with --check to verify the committed vectors. Standard library only.
"""
import hashlib, json, os, sys

SCHEME = "noetform.digest/v1"


def S(x):
    b = x.encode("utf-8")
    return len(b).to_bytes(4, "big") + b


def L(items):
    return len(items).to_bytes(4, "big") + b"".join(items)


def O(present, body=b""):
    return b"\x01" + body if present else b"\x00"


def digest(domain, body):
    return "sha256:" + hashlib.sha256(S(SCHEME) + S(domain) + body).hexdigest()


def merged(obligations):
    """One per (part, kind); union of categories (absent absorbs) and flows."""
    by = {}
    for o in obligations:
        k = (o["part"], o["kind"])
        if k not in by:
            by[k] = {"part": o["part"], "kind": o["kind"],
                     "categories": None if o.get("categories") is None else list(o["categories"]),
                     "flows": list(o["flows"])}
        else:
            e = by[k]
            if e["categories"] is None or o.get("categories") is None:
                e["categories"] = None
            else:
                e["categories"] += o["categories"]
            e["flows"] += o["flows"]
    out = []
    for k in sorted(by, key=lambda k: (k[0], k[1].encode())):
        e = by[k]
        if e["categories"] is not None:
            e["categories"] = sorted(set(e["categories"]), key=str.encode)
        e["flows"] = sorted(set(e["flows"]), key=str.encode)
        out.append(e)
    return out


def obligation(o):
    cats = o["categories"]
    return (S(str(o["part"])) + S(o["kind"])
            + O(cats is not None, L([S(c) for c in cats]) if cats is not None else b"")
            + L([S(f) for f in o["flows"]]))


def obligations_body(obligations):
    return L([obligation(o) for o in merged(obligations)])


def manifest(parts):
    return digest("part-manifest", L([S(p["id"]) + S(p["digest"]) for p in parts]))


def obligations_digest(obligations):
    return digest("obligations", obligations_body(obligations))


def history(chain):
    items = []
    for d in chain:
        body = b"".join(S(d[k]) for k in ("id", "authority", "decision_format", "policy_digest", "destination", "route"))
        body += O(d.get("from") is not None, S(d["from"]) if d.get("from") is not None else b"")
        body += obligations_body(d["obligations"])
        items.append(body)
    return digest("decision-history", L(items))


def vectors():
    h = lambda c: "sha256:" + c * 64
    p0, p1 = {"id": "part-a", "digest": h("2")}, {"id": "part-b", "digest": h("3")}
    red = {"part": 0, "kind": "redact", "categories": ["pii.email"], "flows": ["flow.email"]}
    pan = {"part": 0, "kind": "redact", "categories": ["pci.pan"], "flows": ["flow.pan"]}
    drop = {"part": 1, "kind": "drop-field", "flows": ["flow.ssn"]}
    d0 = {"id": "d0", "authority": "aegisq", "decision_format": "aegisq.data-decision/1-experimental",
          "policy_digest": h("1"), "destination": "a.example", "route": "direct", "obligations": [red]}
    d1 = dict(d0, id="d1", destination="b.example", route="reroute", obligations=[pan, drop])
    d1["from"] = "d0"
    v = []
    v.append({"name": "manifest-empty", "kind": "manifest", "input": [], "digest": manifest([])})
    v.append({"name": "manifest-two-parts", "kind": "manifest", "input": [p0, p1], "digest": manifest([p0, p1])})
    v.append({"name": "manifest-reordered", "kind": "manifest", "input": [p1, p0], "digest": manifest([p1, p0])})
    v.append({"name": "manifest-unicode-id", "kind": "manifest", "input": [{"id": "pärt-ü", "digest": h("4")}],
              "digest": manifest([{"id": "pärt-ü", "digest": h("4")}])})
    v.append({"name": "obligations-empty", "kind": "obligations", "input": [], "digest": obligations_digest([])})
    v.append({"name": "obligations-union", "kind": "obligations", "input": [red, pan, drop],
              "digest": obligations_digest([red, pan, drop])})
    v.append({"name": "obligations-union-other-order", "kind": "obligations", "input": [drop, pan, red],
              "digest": obligations_digest([drop, pan, red])})
    whole = {"part": 0, "kind": "redact", "flows": ["flow.all"]}
    v.append({"name": "obligations-whole-part-absorbs", "kind": "obligations", "input": [red, whole],
              "digest": obligations_digest([red, whole])})
    v.append({"name": "history-direct", "kind": "history", "input": [d0], "digest": history([d0])})
    v.append({"name": "history-reroute", "kind": "history", "input": [d0, d1], "digest": history([d0, d1])})
    return v


if __name__ == "__main__":
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "digest-vectors.json")
    out = {"scheme": SCHEME, "vectors": vectors()}
    if "--check" in sys.argv:
        ok = json.load(open(path, encoding="utf-8")) == out
        print("vectors match" if ok else "vectors DIFFER")
        sys.exit(0 if ok else 1)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
        f.write("\n")
