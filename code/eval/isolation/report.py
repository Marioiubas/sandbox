"""Render results.jsonl from bench.sh as a Markdown table (one column per tier)."""

import json
import platform
import sys

rows = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
tiers = list(dict.fromkeys(r["tier"] for r in rows))
metrics = list(dict.fromkeys(r["metric"] for r in rows))
by = {(r["tier"], r["metric"]): r for r in rows}

print(f"Host: {platform.system()} {platform.release()} {platform.machine()}\n")
print("| metric | " + " | ".join(tiers) + " |")
print("|---|" + "---|" * len(tiers))
for m in metrics:
    cells = []
    for t in tiers:
        r = by.get((t, m))
        if r is None:
            cells.append("")
        elif r["unit"] == "pass":
            cells.append("pass" if r["value"] == 1 else f"**FAIL** ({r['note']})")
        elif r["unit"] == "flag":
            cells.append(f"**{r['note']}**")
        else:
            v = r["value"]
            cells.append(f"{v:g} {r['unit']}" if isinstance(v, float) else f"{v} {r['unit']}")
    print(f"| {m} | " + " | ".join(cells) + " |")
notes = {r["metric"]: r["note"] for r in rows if r["note"] and r["unit"] not in ("pass", "flag")}
print()
for m, n in notes.items():
    print(f"- `{m}`: {n}")
