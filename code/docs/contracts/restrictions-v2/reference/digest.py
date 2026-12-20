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


def opt_s(x):
    return O(x is not None, S(x) if x is not None else b"")


def exec_evidence(req, res):
    """ADR-060: the evidence digest of a `broker.exec/v1` result and its
    request (domain `exec-evidence`)."""
    b = b"".join(S(res[k]) for k in ("workspace_id", "workload_id", "attempt_id"))
    b += opt_s(res.get("session_id"))
    b += L([S(a) for a in req["argv"]])
    e = res.get("executable")
    if e is None:
        b += b"\x00"
    else:
        i = e.get("interpreter")
        b += b"\x01" + S(e["path"]) + S(e["sha256"])
        b += O(i is not None, S(i["path"]) + S(i["sha256"]) if i is not None else b"")
    b += L([S(x["path"]) + S(x["sha256"]) for x in req.get("inputs", [])])
    b += opt_s(res.get("effective_policy_digest"))
    b += S(res["state"])
    b += opt_s(None if res.get("exit_code") is None else str(res["exit_code"]))
    b += opt_s(None if res.get("signal") is None else str(res["signal"]))
    b += L([S(o["path"]) + S(o["sha256"]) + S(str(o["size"])) for o in res.get("outputs", [])])
    return digest("exec-evidence", b)


def exec_receipt(rec):
    """ADR-064: the receipt digest of a `broker.receipt/v1` (domain
    `exec-receipt`). Covers the receipt's version, the result's ids,
    session, state, failure reason and evidence digest, the challenge, the
    anchor (genesis, seq, hash) and the broker version; then an empty list
    reserved for extensions."""
    res, a = rec["result"], rec["anchor"]
    failure = res.get("failure")
    b = S(rec["version"])
    b += b"".join(S(res[k]) for k in ("workspace_id", "workload_id", "attempt_id"))
    b += opt_s(res.get("session_id"))
    b += S(res["state"])
    b += opt_s(failure["reason"] if failure else None)
    b += opt_s(res.get("evidence_digest"))
    b += opt_s(rec.get("challenge"))
    b += S(a["genesis"]) + S(str(a["seq"])) + S(a["hash"])
    b += S(rec["broker_version"])
    b += L([])
    return digest("exec-receipt", b)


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
    x = lambda c: c * 64
    req = {"argv": ["python3", "-I", "train.py"], "inputs": [{"path": "base.ckpt", "sha256": x("a")}]}
    res = {"workspace_id": "w", "workload_id": "job-1", "attempt_id": "attempt-1", "session_id": "s-1",
           "executable": {"path": "/usr/bin/python3", "sha256": x("b")}, "effective_policy_digest": h("c"),
           "state": "succeeded", "exit_code": 0, "signal": None,
           "outputs": [{"path": "model.ckpt", "sha256": x("d"), "size": 1234}]}
    v.append({"name": "exec-evidence-succeeded", "kind": "exec-evidence", "input": {"request": req, "result": res},
              "digest": exec_evidence(req, res)})
    failed = dict(res, state="failed", exit_code=-1, outputs=[],
                  executable={"path": "/w/check.sh", "sha256": x("e"),
                              "interpreter": {"path": "/bin/sh", "sha256": x("f")}})
    v.append({"name": "exec-evidence-failed-script", "kind": "exec-evidence",
              "input": {"request": dict(req, inputs=[]), "result": failed},
              "digest": exec_evidence(dict(req, inputs=[]), failed)})
    rres = {"version": "broker.exec/v1", "workspace_id": "w", "workload_id": "job-1", "attempt_id": "attempt-1",
            "session_id": "01KCRBQ2Z6V3N7H8M4T5P1W9XA", "state": "succeeded", "failure": None, "exit_code": 0,
            "signal": None, "outputs": [], "started_at": 1797260000, "ended_at": 1797260004,
            "evidence_digest": h("e")}
    rec = {"version": "broker.receipt/v1", "result": rres, "challenge": "c0" * 16,
           "anchor": {"genesis": x("1"), "seq": 42, "hash": x("a")}, "broker_version": "0.9.0",
           "authentication": {"status": "unauthenticated", "deferred_to": "G-CRYPTO"}}
    rec["receipt_digest"] = exec_receipt(rec)
    v.append({"name": "exec-receipt-1", "kind": "exec-receipt", "input": rec, "digest": rec["receipt_digest"]})
    rev = dict(rec, result=dict(rres, state="cancelled", exit_code=None,
                                failure={"reason": "revoked", "message": "revoked"}))
    rev.pop("challenge")
    rev["receipt_digest"] = exec_receipt(rev)
    v.append({"name": "exec-receipt-revoked-no-challenge", "kind": "exec-receipt", "input": rev,
              "digest": rev["receipt_digest"]})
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
