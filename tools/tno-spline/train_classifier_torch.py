"""C3 of build_tno_spline.py: the no-key network trained on the GPU with PyTorch.

Usage: python train_classifier_torch.py IN.npz OUT.npz

IN holds `f`, the five features already standardised (float64, n x 5), and `y`, 1 where TNO's rate is no key. The
network is 5-128-128-128-1 with ReLU hidden layers and a logistic output, trained on the binary cross-entropy with
AdamW (learning rate 1e-3 falling to 1e-5 on a cosine over 400 epochs, batch 4,096, weight decay 1e-6), seed 0,
PyTorch's deterministic algorithms. It trains in float32; OUT holds the weights as float64 (`w0`, `b0`, ...,
`h @ w + b` as NumPy uses them) and `info`, so that build_tno_spline.py and the page evaluate the same float64
network. Needs only PyTorch with CUDA and NumPy.
"""
from __future__ import annotations

import json
import os
import sys
import time

os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")

import numpy as np  # noqa: E402
import torch  # noqa: E402

LAYERS = (128, 128, 128)
EPOCHS = 400
BATCH = 4096
LR, LR_END, WEIGHT_DECAY = 1e-3, 1e-5, 1e-6


def main() -> None:
    src, dst = sys.argv[1], sys.argv[2]
    if not torch.cuda.is_available():
        sys.exit("no CUDA device")
    torch.manual_seed(0)
    torch.use_deterministic_algorithms(True)
    dev = torch.device("cuda")
    z = np.load(src)
    f = torch.tensor(z["f"], dtype=torch.float32, device=dev)
    y = torch.tensor(z["y"], dtype=torch.float32, device=dev)
    sizes = (f.shape[1], *LAYERS, 1)
    mods = []
    for i in range(len(sizes) - 1):
        mods.append(torch.nn.Linear(sizes[i], sizes[i + 1]))
        if i < len(sizes) - 2:
            mods.append(torch.nn.ReLU())
    net = torch.nn.Sequential(*mods).to(dev)
    opt = torch.optim.AdamW(net.parameters(), lr=LR, weight_decay=WEIGHT_DECAY)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=EPOCHS, eta_min=LR_END)
    loss_fn = torch.nn.BCEWithLogitsLoss()
    gen = torch.Generator(device="cpu").manual_seed(0)
    n = f.shape[0]
    t0 = time.perf_counter()
    last = float("nan")
    for _ in range(EPOCHS):
        order = torch.randperm(n, generator=gen).to(dev)
        total = 0.0
        for s in range(0, n, BATCH):
            idx = order[s:s + BATCH]
            opt.zero_grad(set_to_none=True)
            loss = loss_fn(net(f[idx]).squeeze(1), y[idx])
            loss.backward()
            opt.step()
            total += float(loss.detach()) * len(idx)
        sched.step()
        last = total / n
    linears = [m for m in net if isinstance(m, torch.nn.Linear)]
    out = {}
    for i, m in enumerate(linears):
        out[f"w{i}"] = m.weight.detach().cpu().double().numpy().T.copy()  # NumPy's h @ w
        out[f"b{i}"] = m.bias.detach().cpu().double().numpy().copy()
    info = {"layers": list(LAYERS), "epochs": EPOCHS, "batch": BATCH, "final_train_loss": last,
            "seconds": time.perf_counter() - t0, "torch": torch.__version__, "cuda": torch.version.cuda,
            "device": torch.cuda.get_device_name(0)}
    np.savez(dst, info=json.dumps(info), **out)
    print(json.dumps(info), flush=True)


if __name__ == "__main__":
    main()
