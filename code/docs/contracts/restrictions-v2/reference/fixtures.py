#!/usr/bin/env python3
"""Generates the synthetic contract fixtures (ADR-058) into ../fixtures.

Evidence digests come from digest.py, the reference encoding, so a
fixture whose bindings all match exercises the Rust implementation against
an independent one. Every value is synthetic. Standard library only.
"""
import json, os, shutil, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import digest as dg  # noqa: E402

FMT = "aegisq.data-decision/1-experimental"
h = lambda c: "sha256:" + c * 64
PARTS = [{"id": "part-a", "digest": h("2")}, {"id": "part-b", "digest": h("3")}]
ACCEPT = {"required": False, "authorities": ["aegisq"], "formats": [FMT]}
REQUIRE = dict(ACCEPT, required=True)


def dec(i, dest, frm=None, obl=(), route=None, **kw):
    d = {"id": i, "authority": "aegisq", "decision_format": FMT, "policy_digest": h("1"),
         "destination": dest, "route": route or ("reroute" if frm else "direct"), "obligations": list(obl)}
    if frm:
        d["from"] = frm
    d.update(kw)
    return d


def red(part, cat, flow):
    return {"part": part, "kind": "redact", "categories": [cat], "flows": [flow]}


def dp(decisions, parts=PARTS, evidence=()):
    v = {"version": "broker.data-policy/v1", "parts": parts, "decisions": decisions}
    if evidence:
        v["evidence"] = list(evidence)
    return v


def evidence(chain, final, **kw):
    all_ = dg.merged([o for d in chain for o in d["obligations"]])
    e = {"workspace_id": "w", "workload_id": "job-1", "attempt_id": "attempt-1",
         "manifest_digest": dg.manifest(PARTS),
         "parts": [{"id": p["id"], "input_digest": p["digest"], "output_digest": h("7")} for p in PARTS],
         "decision_history_digest": dg.history(chain), "final_destination": final,
         "obligations_digest": dg.obligations_digest(all_), "issuer": "aegisq"}
    e.update(kw)
    return e


def overlay(allow, min_iso=None, **kw):
    p = {"allow": [{"host": x} for x in allow]}
    if min_iso:
        p["min_isolation"] = min_iso
    o = {"version": "broker.restrictions/v2", "issuer": "aegisq", "id": "synthetic-fixture",
         "source_digest": h("c"), "stage": "static", "data": "synthetic", "persistent": p}
    o.update(kw)
    return o


F = []


def fx(name, covers, desc, request=None, host=None, expect=None, positive=False):
    hst = {"overlay": None, "approve": False, "required": False, "data_policy": ACCEPT}
    hst.update(host or {})
    F.append(("positive" if positive else "negative", name,
              {"name": name, "covers": covers, "description": desc, "host": hst, "request": request or {}, "expect": expect}))


def R(reason, contains=None):
    return {"state": "refused", "reason": reason, **({"message_contains": contains} if contains else {})}


ONE = [red(0, "pii.email", "flow.email")]
d0 = dec("d0", "a.example", obl=ONE)
d1 = dec("d1", "b.example", "d0")
CH = [d0, d1]

fx("direct-no-obligations", "baseline", "An approved static overlay, task restrictions and an authoritative decision with no obligations run.",
   request={"restrictions": overlay(["a.example"]), "data_policy": dp([dec("d0", "a.example")])},
   host={"overlay": overlay(["a.example", "b.example"]), "approve": True, "required": True, "data_policy": REQUIRE},
   expect={"state": "succeeded"}, positive=True)
fx("omitted-decision-required", "omission", "The host requires an authoritative decision; the request carries none.",
   host={"data_policy": REQUIRE}, expect=R("data_policy_missing"))
fx("empty-decision-list-required", "omission", "An empty decision list is an omission, not an authoritative empty set.",
   request={"data_policy": dp([])}, host={"data_policy": REQUIRE}, expect=R("data_policy_missing"))
fx("missing-evidence", "missing evidence", "A per-part obligation with no fulfilment evidence: the broker applies no transforms.",
   request={"data_policy": dp([d0])}, expect=R("obligation_unverified", "no fulfilment evidence"))
fx("reroute-sheds-original", "reroute", "A reroute decision whose origin decision is missing would shed its protections (AegisQ I-24).",
   request={"data_policy": dp([d1])}, expect=R("data_policy_rejected", "does not carry"))
fx("reroute-carries-original", "reroute", "The original destination's obligations go with the reroute (I-24); still unverifiable.",
   request={"network": ["a", "b"], "data_policy": dp(CH)}, expect=R("obligation_unverified", "1 obligation"))
fx("reroute-union", "reroute", "Original and target obligations accumulate by union.",
   request={"network": ["a", "b"], "data_policy": dp([d0, dec("d1", "b.example", "d0", [red(0, "pci.pan", "flow.pan"), {"part": 1, "kind": "drop-field", "flows": ["flow.ssn"]}])])},
   expect=R("obligation_unverified", "2 obligation"))
fx("kill-switch-fallback-carries-original", "fallback", "A kill-switch fallback carries the original destination's obligations like a reroute.",
   request={"network": ["a", "b"], "data_policy": dp([d0, dec("d1", "b.example", "d0", route="kill-switch-fallback")])}, expect=R("obligation_unverified", "1 obligation"))
fx("kill-switch-fallback-sheds-original", "fallback", "A fallback decision without its origin's decision is refused.",
   request={"data_policy": dp([dec("d1", "b.example", "d0", route="kill-switch-fallback")])}, expect=R("data_policy_rejected", "does not carry"))
fx("isolation-fallback", "fallback", "A workload-persistent isolation floor is never met by falling back to a weaker tier.",
   request={"restrictions": overlay(["a.example"], "microvm")}, expect=R("isolation_unavailable", "microvm"))
fx("route-cycle", "route integrity (SB-01)", "Two reroutes of each other: no origin and no final destination.",
   request={"data_policy": dp([dec("d0", "a.example", "d1"), dec("d1", "b.example", "d0")])}, expect=R("data_policy_rejected", "no direct decision"))
fx("route-disconnected", "route integrity", "A cycle beside a valid chain is not on the route.",
   request={"data_policy": dp([dec("d0", "a.example"), dec("d1", "b.example", "d2"), dec("d2", "c.example", "d1")])}, expect=R("data_policy_rejected", "not on the route"))
fx("route-branching", "route integrity", "One decision rerouted twice: more than one final destination.",
   request={"data_policy": dp([dec("d0", "a.example"), dec("d1", "b.example", "d0"), dec("d2", "c.example", "d0")])}, expect=R("data_policy_rejected", "rerouted twice"))
fx("route-two-origins", "route integrity", "Two direct decisions.",
   request={"data_policy": dp([dec("d0", "a.example"), dec("d1", "b.example")])}, expect=R("data_policy_rejected", "direct decisions"))
fx("route-duplicate-decision", "duplicate or contradictory", "The same decision id twice.",
   request={"data_policy": dp([dec("d0", "a.example"), dec("d0", "a.example")])}, expect=R("data_policy_rejected", "duplicate decision id"))
fx("route-contradictory-policy", "duplicate or contradictory", "A reroute decided under a different policy digest than its origin.",
   request={"data_policy": dp([dec("d0", "a.example"), dec("d1", "b.example", "d0", policy_digest=h("9"))])}, expect=R("data_policy_rejected", "different policy digests"))
fx("route-destination-twice", "duplicate or contradictory", "A route that returns to a destination already decided.",
   request={"data_policy": dp([dec("d0", "a.example"), dec("d1", "b.example", "d0"), dec("d2", "a.example", "d1")])}, expect=R("data_policy_rejected", "decided twice"))
fx("authority-not-configured", "authority binding", "A decision from an authority the host does not accept (the orchestrator).",
   request={"data_policy": dp([dec("d0", "a.example", authority="intelligenceos")])}, expect=R("data_policy_rejected", "not configured"))
fx("authority-switch-on-reroute", "authority binding", "A reroute bound to a different authority than the decision it reroutes.",
   request={"data_policy": dp([dec("d0", "a.example"), dec("d1", "b.example", "d0", authority="other")])},
   host={"data_policy": dict(ACCEPT, authorities=["aegisq", "other"])}, expect=R("data_policy_rejected", "bound to authority"))
fx("unknown-decision-format", "format", "A decision format the host does not accept.",
   request={"data_policy": dp([dec("d0", "a.example", decision_format="aegisq.data-decision/2")])}, expect=R("data_policy_rejected", "unknown decision format"))
fx("final-destination-not-granted", "route integrity", "The route ends at a destination the request may not reach.",
   request={"data_policy": dp([dec("d0", "a.example"), dec("d1", "z.example", "d0")])}, expect=R("data_policy_rejected", "not one this request may reach"))
fx("part-outside-manifest", "part identity", "An obligation on a part index with no manifest entry.",
   request={"data_policy": dp([dec("d0", "a.example", obl=[red(2, "pii.email", "flow.email")])])}, expect=R("data_policy_rejected", "payload manifest"))
fx("relocation-overlay-absent", "relocation", "A request planned against a host overlay, relocated to a host without it.",
   request={"restrictions_digest": h("d")}, expect=R("restrictions_mismatch"))
fx("relocation-required-overlay-missing", "relocation", "The host requires an overlay and has none: refused, not run unrestricted.",
   host={"required": True}, expect=R("launch_refused", "requires a restriction overlay"))
fx("relocation-unapproved-overlay", "relocation", "The target host's v2 overlay has not been approved by digest.",
   host={"overlay": overlay(["a.example"])}, expect=R("launch_refused", "not approved"))
fx("relocation-attempt-bound-evidence", "relocation", "Evidence issued for an earlier attempt is not reused by a retry or relocation.",
   request={"network": ["a", "b"], "data_policy": dp(CH, evidence=[evidence(CH, "b.example", attempt_id="attempt-0")])}, expect=R("obligation_unverified", "this attempt"))
for field, val, what in [("manifest_digest", h("5"), "payload manifest"),
                         ("parts", [{"id": "part-a", "input_digest": h("6"), "output_digest": h("7")}], "input digest"),
                         ("decision_history_digest", h("5"), "complete decision history"),
                         ("final_destination", "a.example", "final destination"),
                         ("obligations_digest", h("5"), "effective obligations"),
                         ("issuer", "intelligenceos", "issuer")]:
    fx("evidence-wrong-" + field.replace("_", "-"), "mismatched payload", f"Evidence whose {field} does not match the request.",
       request={"network": ["a", "b"], "data_policy": dp(CH, evidence=[evidence(CH, "b.example", **{field: val})])}, expect=R("obligation_unverified", what))
fx("evidence-reordered-manifest", "mismatched payload", "Evidence issued before the payload manifest was reordered.",
   request={"network": ["a", "b"], "data_policy": dp(CH, parts=list(reversed(PARTS)), evidence=[evidence(CH, "b.example")])}, expect=R("obligation_unverified", "payload manifest"))
fx("evidence-bound-unauthenticated", "missing evidence", "Evidence whose every binding matches, with a signature: still not authenticated.",
   request={"network": ["a", "b"], "data_policy": dp(CH, evidence=[evidence(CH, "b.example", signature="unverifiable")])}, expect=R("obligation_unverified", "not authenticated"))
fx("gate-production-data", "gate", "Task restrictions over non-synthetic data are not authorized before P0b.",
   request={"restrictions": overlay(["a.example"], data="production")}, expect=R("invalid_request"))
fx("gate-live-decisions", "gate", "Live decisions (not static restrictions) are not authorized before P0a.",
   request={"restrictions": overlay(["a.example"], stage="decisions")}, expect=R("invalid_request"))
fx("destination-bound-obligations-in-overlay", "persistent vs request", "An overlay may not carry destination-bound obligations: a reroute would shed them.",
   request={"restrictions": overlay(["a.example"], destinations=[{"host": "a.example", "obligations": [{"kind": "redact"}]}])}, expect=R("invalid_request"))
fx("data-policy-unknown-version", "malformed", "A data_policy of an unknown version.",
   request={"data_policy": dict(dp([dec("d0", "a.example")]), version="broker.data-policy/v2")}, expect=R("invalid_request"))

# Deny precedence (ADR-072): a destination any layer denies is never a
# reachable final destination, whatever the decisions allow.
NOT_REACHABLE = "not one this request may reach"
fx("deny-precedence-overlay-excludes-final-destination", "deny precedence",
   "An authoritative decision allows a.example and broker.toml grants it, but the approved host overlay allows only b.example: a deny in any layer wins.",
   request={"network": ["a"], "data_policy": dp([dec("d0", "a.example")])},
   host={"overlay": overlay(["b.example"]), "approve": True, "required": True}, expect=R("data_policy_rejected", NOT_REACHABLE))
fx("deny-precedence-task-restrictions-exclude-final-destination", "deny precedence",
   "Restrictions carried by the request allow only b.example; the decision's destination a.example is excluded although the host has no overlay.",
   request={"network": ["a"], "restrictions": overlay(["b.example"]), "data_policy": dp([dec("d0", "a.example")])},
   expect=R("data_policy_rejected", NOT_REACHABLE))
fx("deny-precedence-reroute-target-excluded", "deny precedence",
   "A reroute to b.example, which broker.toml grants but the approved host overlay does not allow: refused, never sent to the original destination instead.",
   request={"network": ["a", "b"], "data_policy": dp([dec("d0", "a.example"), dec("d1", "b.example", "d0")])},
   host={"overlay": overlay(["a.example"]), "approve": True, "required": True}, expect=R("data_policy_rejected", NOT_REACHABLE))
fx("deny-precedence-every-layer-allows", "deny precedence",
   "broker.toml, the approved host overlay and the request's restrictions all allow a.example, and the decision has no obligations: it runs.",
   request={"network": ["a"], "restrictions": overlay(["a.example"]), "data_policy": dp([dec("d0", "a.example")])},
   host={"overlay": overlay(["a.example", "b.example"]), "approve": True, "required": True}, expect={"state": "succeeded"}, positive=True)

# Unavailable authorities: what an orchestrator might send when the
# authority cannot be reached. None of it runs ungoverned.
fx("authority-unavailable-required-host", "unavailable authority",
   "The authority was unreachable and the orchestrator sent the request with no data_policy to a host that requires decisions.",
   host={"data_policy": REQUIRE}, expect=R("data_policy_missing"))
fx("authority-unavailable-orchestrator-substitutes", "unavailable authority",
   "The authority was unreachable and the orchestrator issued a permissive decision in its place. Only configured authorities decide.",
   request={"data_policy": dp([dec("d0", "a.example", authority="intelligenceos")])},
   host={"data_policy": REQUIRE}, expect=R("data_policy_rejected", "not configured"))
fx("authority-unavailable-evidence-without-decision", "unavailable authority",
   "The authority was unreachable, so the orchestrator sent fulfilment evidence with no decision. Evidence never stands in for a decision.",
   request={"data_policy": dp([], evidence=[evidence([], "a.example")])}, expect=R("data_policy_rejected", "evidence without any decision"))

if __name__ == "__main__":
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures")
    shutil.rmtree(out, ignore_errors=True)
    for kind, name, body in F:
        os.makedirs(os.path.join(out, kind), exist_ok=True)
        with open(os.path.join(out, kind, name + ".json"), "w", encoding="utf-8") as f:
            json.dump(body, f, indent=2)
            f.write("\n")
    print(len(F), "fixtures")
