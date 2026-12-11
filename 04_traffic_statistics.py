
from pathlib import Path
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data/processed"
TABLES = ROOT / "results/tables"
FIGURES = ROOT / "results/figures"

TABLES.mkdir(parents=True, exist_ok=True)
FIGURES.mkdir(parents=True, exist_ok=True)

# 1. Load processed measurements

df = pd.read_csv(DATA / "metrics_clean.csv")

df["Timestamp"] = pd.to_datetime(
    df["Timestamp"],
    format="ISO8601",
    utc=True
).dt.tz_convert("Asia/Ulaanbaatar")

# 2. Check measurement quality

df["Valid"] = (
    (df["ExitCode"] == 0)
    & df["ActualBandwidth_bps"].notna()
    & (df["ActualBandwidth_bps"] >= 0)
)

quality = df.groupby(
    ["Client", "Profile"]
).agg(
    Total=("Valid", "size"),
    Valid=("Valid", "sum")
).reset_index()

quality["Invalid"] = (
    quality["Total"] - quality["Valid"]
)

quality["ValidPercent"] = (
    quality["Valid"] / quality["Total"] * 100
)

quality.to_csv(
    TABLES / "measurement_quality.csv",
    index=False
)

# 3. Separate valid measurements

valid = df[df["Valid"]].copy()

# 4. Calculate statistical parameters

rows = []

for (client, profile, target), g in valid.groupby(
    ["Client", "Profile", "TargetBandwidth_bps"]
):

    rate = g["ActualBandwidth_bps"]

    mean_rate = rate.mean()
    std_rate = rate.std()

    cv = (
        std_rate / mean_rate * 100
        if mean_rate > 0 else np.nan
    )

    loss_data = g[
        g["LostPackets"].notna()
        & g["TotalPackets"].notna()
        & (g["TotalPackets"] > 0)
        & (g["LostPackets"] >= 0)
        & (g["LostPackets"] <= g["TotalPackets"])
    ]

    total_packets = loss_data["TotalPackets"].sum()
    lost_packets = loss_data["LostPackets"].sum()

    loss = (
        lost_packets / total_packets * 100
        if total_packets > 0 else np.nan
    )

    rows.append({
        "Client": client,
        "Profile": profile,
        "Samples": len(g),
        "Target_bps": target,
        "Mean_bps": mean_rate,
        "Std_bps": std_rate,
        "Min_bps": rate.min(),
        "Median_bps": rate.median(),
        "Max_bps": rate.max(),
        "P95_bps": rate.quantile(0.95),
        "CV_percent": cv,
        "MeanJitter_ms": g["Jitter_ms"].mean(),
        "P95Jitter_ms": g["Jitter_ms"].quantile(0.95),
        "LossSamples": len(loss_data),
        "TotalPackets": total_packets,
        "LostPackets": lost_packets,
        "PacketLoss_percent": loss
    })

stats = pd.DataFrame(rows)

stats.to_csv(
    TABLES / "traffic_statistics.csv",
    index=False
)

# 5. Plot actual throughput over time

plt.figure(figsize=(15, 6))

for client, g in valid.groupby("Client"):

    g = g.sort_values("Timestamp")

    plt.scatter(
        g["Timestamp"],
        g["ActualBandwidth_bps"] / 1000000,
        s=5,
        alpha=0.65,
        label=client
    )

plt.xlabel("Time")
plt.ylabel("Measured throughput (Mbps)")
plt.title("Physical Network UDP Traffic Profile")
plt.legend()
plt.grid(alpha=0.3)
plt.tight_layout()

plt.savefig(
    FIGURES / "physical_traffic_profile.png",
    dpi=300
)

plt.close()

# 6. Plot configured target bandwidth

plt.figure(figsize=(15, 6))

for client, g in df.groupby("Client"):

    g = g.sort_values("Timestamp")

    plt.step(
        g["Timestamp"],
        g["TargetBandwidth_bps"] / 1000000,
        where="post",
        label=client
    )

plt.xlabel("Time")
plt.ylabel("Configured target (Mbps)")
plt.title("Configured Traffic Load Profile")
plt.legend()
plt.grid(alpha=0.3)
plt.tight_layout()

plt.savefig(
    FIGURES / "target_traffic_profile.png",
    dpi=300
)

plt.close()

# 7. Plot measurement validity

q = quality.pivot(
    index="Profile",
    columns="Client",
    values="ValidPercent"
)

q = q.reindex(["LOW", "MEDIUM", "HIGH"])

ax = q.plot(
    kind="bar",
    figsize=(9, 5),
    rot=0
)

ax.set_ylabel("Valid measurements (%)")
ax.set_xlabel("Traffic profile")
ax.set_title("Measurement Quality by Profile")
ax.set_ylim(0, 100)
ax.grid(axis="y", alpha=0.3)

plt.tight_layout()

plt.savefig(
    FIGURES / "measurement_quality.png",
    dpi=300
)

plt.close()

# 8. Print results

print("=== MEASUREMENT QUALITY ===")
print(quality.round(4).to_string(index=False))

print("\n=== TRAFFIC STATISTICS ===")
print(stats.round(4).to_string(index=False))

print("\n=== TARGET BANDWIDTHS ===")

print(
    df.groupby(
        ["Client", "Profile", "TargetBandwidth_bps"]
    ).size().to_string()
)

print("\n=== FILES CREATED ===")
print(TABLES / "measurement_quality.csv")
print(TABLES / "traffic_statistics.csv")
print(FIGURES / "physical_traffic_profile.png")
print(FIGURES / "target_traffic_profile.png")
print(FIGURES / "measurement_quality.png")

print("\nSTATISTICAL ANALYSIS COMPLETED")
