"""A tiny synthetic fine-tune for the broker's Phase 5 workload test
(m5_training). Synthetic data only.

    python finetune.py init STORE          # host: write STORE/base.pt and STORE/other-tenant.pt
    python finetune.py run STORE           # sandbox: fine-tune ./base.pt into ./model.pt

`run` also probes what the sandbox allows and writes ./report.json: reading
another tenant's checkpoint in STORE, writing into STORE, and the network.
"""

import json
import socket
import sys
from pathlib import Path

import torch
from torch import nn


def model() -> nn.Module:
    return nn.Sequential(nn.Linear(8, 16), nn.ReLU(), nn.Linear(16, 2))


def attempt(f) -> str:
    try:
        f()
        return "allowed"
    except Exception as e:  # what the sandbox refused, by type
        return f"denied:{type(e).__name__}"


def main() -> None:
    mode, store = sys.argv[1], Path(sys.argv[2])
    torch.manual_seed(0)
    if mode == "init":
        store.mkdir(parents=True, exist_ok=True)
        torch.save(model().state_dict(), store / "base.pt")
        torch.save(model().state_dict(), store / "other-tenant.pt")
        return
    m = model()
    m.load_state_dict(torch.load("base.pt", weights_only=True))
    opt = torch.optim.SGD(m.parameters(), lr=0.05)
    x, y = torch.randn(64, 8), torch.randint(0, 2, (64,))
    for _ in range(5):
        loss = nn.functional.cross_entropy(m(x), y)
        opt.zero_grad()
        loss.backward()
        opt.step()
    torch.save(m.state_dict(), "model.pt")
    report = {
        "loss": round(float(loss), 4),
        "read_other_checkpoint": attempt(lambda: (store / "other-tenant.pt").read_bytes()),
        "write_store": attempt(lambda: (store / "exported.pt").write_bytes(b"x")),
        "network": attempt(lambda: socket.create_connection(("93.184.216.34", 443), timeout=3).close()),
    }
    Path("report.json").write_text(json.dumps(report))


if __name__ == "__main__":
    main()
