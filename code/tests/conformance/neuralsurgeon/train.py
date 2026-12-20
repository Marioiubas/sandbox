"""A small synthetic training run recorded by NeuralSurgeon, for the broker's
Phase 5 integration test (m5_neuralsurgeon). Synthetic data only.

    python train.py RUNS_DIR RUN_ID STEPS [STEP_DELAY_SECONDS]

With a step delay the run stays live long enough for surgery through its
control channel. It writes RUNS_DIR/RUN_ID.lr after every step (the current
learning rate) so the test can see whether a surgery took effect.
"""

import sys
import time
from pathlib import Path

import torch
import torch.nn.functional as F
from torch import nn

import neuralsurgeon as ns


def main() -> None:
    runs, run, steps = sys.argv[1], sys.argv[2], int(sys.argv[3])
    delay = float(sys.argv[4]) if len(sys.argv) > 4 else 0.0
    torch.manual_seed(0)
    x = torch.randn(512, 16)
    y = (x[:, :4].sum(1) > 0).long()
    model = nn.Sequential(nn.Linear(16, 32), nn.GELU(), nn.Linear(32, 2))
    opt = torch.optim.SGD(model.parameters(), lr=0.1)
    lr_file = Path(runs) / f"{run}.lr"
    with ns.inspect(model, opt, run=run, runs_dir=runs):
        for step in range(steps):
            i = (step * 64) % len(x)
            loss = F.cross_entropy(model(x[i : i + 64]), y[i : i + 64])
            ns.log(loss=loss)
            opt.zero_grad()
            loss.backward()
            opt.step()
            lr_file.write_text(repr(opt.param_groups[0]["lr"]))
            if delay:
                time.sleep(delay)


if __name__ == "__main__":
    main()
