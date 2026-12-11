
from pathlib import Path
import pandas as pd
import numpy as np

ROOT = Path(__file__).resolve().parent.parent

df = pd.read_csv(
    ROOT / "data/processed/metrics_clean.csv"
)

valid = df[
    (df["ExitCode"] == 0)
    & np.isfinite(df["ActualBandwidth_bps"])
    & (df["ActualBandwidth_bps"] >= 0)
].copy()

for (client, profile, target), g in valid.groupby(
    ["Client", "Profile", "TargetBandwidth_bps"]
):

    R = g["ActualBandwidth_bps"]

    # 1. Mean traffic rate
    n = len(R)
    sum_R = R.sum()
    mean_R = sum_R / n

    # 2. Sample standard deviation
    sum_squared = ((R - mean_R) ** 2).sum()

    variance = (
        sum_squared / (n - 1)
        if n > 1 else np.nan
    )

    std_R = np.sqrt(variance)

    # 3. Coefficient of variation
    cv = (
        std_R / mean_R * 100
        if mean_R > 0 else np.nan
    )

    # 4. 95th percentile
    p95 = R.quantile(0.95)

    # 5. Packet loss
    loss_data = g[
        g["LostPackets"].notna()
        & g["TotalPackets"].notna()
        & (g["TotalPackets"] > 0)
        & (g["LostPackets"] >= 0)
        & (g["LostPackets"] <= g["TotalPackets"])
    ]

    lost = loss_data["LostPackets"].sum()
    total = loss_data["TotalPackets"].sum()

    loss = (
        lost / total * 100
        if total > 0 else np.nan
    )

    # 6. Mean jitter
    jitter = g["Jitter_ms"].dropna()
    jitter = jitter[jitter >= 0]

    nj = len(jitter)
    sum_jitter = jitter.sum()

    mean_jitter = (
        sum_jitter / nj if nj > 0 else np.nan
    )

    # 7. Target rate deviation
    error = (
        abs(mean_R - target) / target * 100
        if target > 0 else np.nan
    )

    print("\n" + "=" * 60)
    print(f"CLIENT: {client}")
    print(f"PROFILE: {profile}")
    print(f"TARGET: {target:.2f} bit/s")

    print("\n1. Mean traffic rate")
    print(f"n = {n}")
    print(f"Sum(Ri) = {sum_R:.6f}")
    print(f"Mean = {sum_R:.6f} / {n}")
    print(f"Mean = {mean_R:.6f} bit/s")

    print("\n2. Standard deviation")
    print(f"Sum squared = {sum_squared:.6f}")
    print(f"Variance = {sum_squared:.6f} / {n-1}")
    print(f"Variance = {variance:.6f}")
    print(f"Std = sqrt({variance:.6f})")
    print(f"Std = {std_R:.6f} bit/s")

    print("\n3. Coefficient of variation")
    print(f"CV = {std_R:.6f} / {mean_R:.6f} * 100")
    print(f"CV = {cv:.6f} %")

    print("\n4. 95th percentile")
    print(f"P95 = {p95:.6f} bit/s")

    print("\n5. Packet loss")
    print(f"Lost packets = {lost}")
    print(f"Total packets = {total}")
    print(f"PL = {lost} / {total} * 100")
    print(f"PL = {loss:.6f} %")

    print("\n6. Mean jitter")
    print(f"Jitter samples = {nj}")
    print(f"Sum jitter = {sum_jitter:.6f}")
    print(f"Mean jitter = {sum_jitter:.6f} / {nj}")
    print(f"Mean jitter = {mean_jitter:.6f} ms")

    print("\n7. Target rate deviation")
    print(f"Error = abs({mean_R:.6f} - {target})")
    print(f"        / {target} * 100")
    print(f"Error = {error:.6f} %")

print("\nMATHEMATICAL CALCULATION COMPLETED")

