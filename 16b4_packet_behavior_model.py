
from pathlib import Path
from datetime import datetime
import hashlib
import json

import pandas as pd
import numpy as np

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

BASE = Path(__file__).resolve().parents[1]

RAW = BASE / "data/raw/traffic.csv"
BASELINE = BASE / "model/packet_behavior.csv"

RUN_ID = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

REPORT = (
    BASE / "results"
    / "packet_behavior_model"
    / RUN_ID
)

REPORT.mkdir(parents=True, exist_ok=False)


def sha256_file(path):

    digest = hashlib.sha256()

    with path.open("rb") as file:
        for block in iter(
            lambda: file.read(1024 * 1024), b""
        ):
            digest.update(block)

    return digest.hexdigest()


print("=" * 65)
print("16b.4 - PACKET BEHAVIORAL MODEL")
print("=" * 65)

protected = [
    RAW,
    BASELINE,
    BASE / "data/processed/packet_timeseries.csv",
    BASE / "scripts/06_packet_analysis.py"
]

before = {
    str(path): sha256_file(path)
    for path in protected
}

# 1. Load physical packet observations

df = pd.read_csv(
    RAW,
    usecols=[
        "No.", "Time", "Source",
        "Destination", "Protocol", "Length"
    ],
    low_memory=False
)

raw_count = len(df)

for col in ["No.", "Time", "Length"]:
    df[col] = pd.to_numeric(
        df[col], errors="coerce"
    )

df = df.dropna().copy()

df = df[
    (df["Time"] >= 0)
    & (df["Length"] > 0)
    & np.isfinite(df["Time"])
    & np.isfinite(df["Length"])
    & np.isfinite(df["No."])
    & (df["Length"] % 1 == 0)
].copy()

df = df.sort_values(
    "Time", kind="stable"
).reset_index(drop=True)

df["Length"] = df["Length"].astype(int)

N = len(df)
B = int(df["Length"].sum())

assert N > 1

T = float(
    df["Time"].max() - df["Time"].min()
)

assert T > 0

duplicates = int(df["No."].duplicated().sum())

print("\n=== PHYSICAL DATA ===")
print("Raw records:", raw_count)
print("Valid packets:", N)
print("Invalid records:", raw_count - N)
print("Duplicate packet numbers:", duplicates)
print("Capture duration:", T)
print("Total bytes:", B)
print("Mean traffic bps:", 8 * B / T)
print("Mean packet rate:", N / T)

# 2. Separate monitoring traffic

df["TrafficClass"] = np.where(
    df["Protocol"].str.upper().str.strip() == "SNMP",
    "SNMP",
    "NON_SNMP"
)

groups = {
    "ALL": df,
    "SNMP": df[df["TrafficClass"] == "SNMP"],
    "NON_SNMP": df[
        df["TrafficClass"] == "NON_SNMP"
    ]
}

statistics = []
length_models = []
iat_models = []

# 3. Empirical packet distributions

for name, group in groups.items():

    if len(group) < 2:
        continue

    lengths = group["Length"]

    # IAT within the selected traffic class
    iat = (
        group["Time"].diff().dropna() * 1000
    )

    packets = len(group)
    volume = int(lengths.sum())

    statistics.append({
        "TrafficClass": name,
        "Packets": packets,
        "Bytes": volume,
        "PacketShare_pct": 100 * packets / N,
        "ByteShare_pct": 100 * volume / B,
        "Rate_bps": 8 * volume / T,
        "PacketRate_pps": packets / T,
        "MinLength_bytes": int(lengths.min()),
        "MeanLength_bytes": lengths.mean(),
        "StdLength_bytes": lengths.std(),
        "MedianLength_bytes": lengths.median(),
        "P95Length_bytes": lengths.quantile(0.95),
        "MaxLength_bytes": int(lengths.max()),
        "MeanIAT_ms": iat.mean(),
        "StdIAT_ms": iat.std(),
        "MedianIAT_ms": iat.median(),
        "P95IAT_ms": iat.quantile(0.95),
        "P99IAT_ms": iat.quantile(0.99),
        "ZeroIAT_count": int((iat == 0).sum())
    })

    # Discrete empirical PMF and CDF

    length_dist = (
        lengths.value_counts()
        .sort_index()
        .rename_axis("Length_bytes")
        .reset_index(name="Count")
    )

    length_dist["Probability"] = (
        length_dist["Count"] / packets
    )

    length_dist["CDF"] = (
        length_dist["Probability"].cumsum()
    )

    length_dist.insert(
        0, "TrafficClass", name
    )

    assert np.isclose(
        length_dist["Probability"].sum(), 1
    )

    length_models.append(length_dist)

    # Empirical IAT quantile model

    probabilities = np.linspace(0, 1, 1001)

    iat_model = pd.DataFrame({
        "TrafficClass": name,
        "Probability": probabilities,
        "IAT_ms": np.quantile(
            iat.to_numpy(), probabilities
        )
    })

    iat_models.append(iat_model)


stats = pd.DataFrame(statistics)

length_model = pd.concat(
    length_models, ignore_index=True
)

iat_model = pd.concat(
    iat_models, ignore_index=True
)

# 4. Protocol-specific behavioral model

protocol_rows = []

for protocol, group in df.groupby("Protocol"):

    lengths = group["Length"]
    iat = group["Time"].diff().dropna() * 1000

    protocol_rows.append({
        "Protocol": protocol,
        "Packets": len(group),
        "Bytes": int(lengths.sum()),
        "PacketShare_pct": 100 * len(group) / N,
        "ByteShare_pct": 100 * lengths.sum() / B,
        "Rate_bps": 8 * lengths.sum() / T,
        "PacketRate_pps": len(group) / T,
        "MeanLength_bytes": lengths.mean(),
        "MedianLength_bytes": lengths.median(),
        "P95Length_bytes": lengths.quantile(0.95),
        "MeanIAT_ms": iat.mean(),
        "P95IAT_ms": iat.quantile(0.95)
    })

protocol_model = pd.DataFrame(
    protocol_rows
).sort_values(
    "Packets", ascending=False
)

# 5. Observed directional flow model

flows = df.groupby(
    ["Source", "Destination", "Protocol"]
).agg(
    Packets=("Length", "size"),
    Bytes=("Length", "sum"),
    MeanLength_bytes=("Length", "mean")
).reset_index()

flows["Rate_bps"] = 8 * flows["Bytes"] / T
flows["PacketRate_pps"] = flows["Packets"] / T

flows = flows.sort_values(
    "Bytes", ascending=False
)

# 6. Data conservation and baseline validation

baseline = pd.read_csv(BASELINE).iloc[0]

all_stats = stats[
    stats["TrafficClass"] == "ALL"
].iloc[0]

checks = {
    "packet_numbers_unique": duplicates == 0,

    "baseline_packet_count": (
        N == int(baseline["Packets"])
    ),

    "baseline_byte_count": (
        B == int(baseline["Bytes"])
    ),

    "baseline_duration": bool(
        np.isclose(T, baseline["Duration_s"])
    ),

    "baseline_mean_rate": bool(
        np.isclose(
            8 * B / T,
            baseline["MeanRate_bps"]
        )
    ),

    "baseline_mean_iat": bool(
        np.isclose(
            all_stats["MeanIAT_ms"],
            baseline["MeanIAT_ms"]
        )
    ),

    "protocol_packet_conservation": (
        int(protocol_model["Packets"].sum()) == N
    ),

    "protocol_byte_conservation": (
        int(protocol_model["Bytes"].sum()) == B
    ),

    "flow_packet_conservation": (
        int(flows["Packets"].sum()) == N
    ),

    "flow_byte_conservation": (
        int(flows["Bytes"].sum()) == B
    ),

    "traffic_class_packet_conservation": (
        len(groups["SNMP"])
        + len(groups["NON_SNMP"]) == N
    ),

    "traffic_class_byte_conservation": (
        int(groups["SNMP"]["Length"].sum())
        + int(groups["NON_SNMP"]["Length"].sum())
        == B
    )
}

# 7. Save model parameters

stats.to_csv(
    REPORT / "packet_class_statistics.csv",
    index=False
)

length_model.to_csv(
    REPORT / "packet_length_model.csv",
    index=False
)

iat_model.to_csv(
    REPORT / "packet_iat_quantile_model.csv",
    index=False
)

protocol_model.to_csv(
    REPORT / "protocol_behavior_model.csv",
    index=False
)

flows.to_csv(
    REPORT / "observed_flow_model.csv",
    index=False
)

# 8. Packet length PMF and CDF

fig, axes = plt.subplots(
    2, 1, figsize=(12, 9)
)

for name in groups:

    subset = length_model[
        length_model["TrafficClass"] == name
    ]

    axes[0].plot(
        subset["Length_bytes"],
        subset["Probability"],
        label=name,
        alpha=0.8
    )

    axes[1].step(
        subset["Length_bytes"],
        subset["CDF"],
        where="post",
        label=name
    )

axes[0].set_title(
    "Empirical Packet Length PMF"
)
axes[0].set_xlabel("Packet length (bytes)")
axes[0].set_ylabel("Probability")

axes[1].set_title(
    "Empirical Packet Length CDF"
)
axes[1].set_xlabel("Packet length (bytes)")
axes[1].set_ylabel("Cumulative probability")

for ax in axes:
    ax.legend()
    ax.grid(alpha=0.3)

fig.tight_layout()

fig.savefig(
    REPORT / "packet_length_distribution.png",
    dpi=200
)

plt.close(fig)

# 9. IAT quantile curves

fig, ax = plt.subplots(figsize=(11, 5))

for name in groups:

    subset = iat_model[
        iat_model["TrafficClass"] == name
    ]

    subset = subset[
        subset["Probability"] <= 0.99
    ]

    ax.plot(
        subset["Probability"] * 100,
        subset["IAT_ms"],
        label=name
    )

ax.set_title(
    "Empirical Inter-arrival Time Quantiles"
)

ax.set_xlabel("Percentile (%)")
ax.set_ylabel("Inter-arrival time (ms)")
ax.legend()
ax.grid(alpha=0.3)

fig.tight_layout()

fig.savefig(
    REPORT / "packet_iat_distribution.png",
    dpi=200
)

plt.close(fig)

# 10. Protocol distribution

top = protocol_model.head(12)

x = np.arange(len(top))

fig, ax = plt.subplots(figsize=(12, 6))

ax.bar(
    x - 0.2,
    top["PacketShare_pct"],
    width=0.4,
    label="Packet share"
)

ax.bar(
    x + 0.2,
    top["ByteShare_pct"],
    width=0.4,
    label="Byte share"
)

ax.set_xticks(x)
ax.set_xticklabels(
    top["Protocol"],
    rotation=45,
    ha="right"
)

ax.set_ylabel("Share (%)")
ax.set_title("Physical Protocol Behavior")
ax.legend()
ax.grid(axis="y", alpha=0.3)

fig.tight_layout()

fig.savefig(
    REPORT / "protocol_behavior_profile.png",
    dpi=200
)

plt.close(fig)

# 11. Verify original source integrity

after = {
    str(path): sha256_file(path)
    for path in protected
}

preserved = before == after

checks["source_files_preserved"] = preserved

passed = sum(bool(v) for v in checks.values())

status = (
    "PASS"
    if passed == len(checks)
    else "FAIL"
)

summary = {
    "run_id": RUN_ID,
    "model_type": "empirical_packet_behavior",
    "source": "data/raw/traffic.csv",
    "raw_records": raw_count,
    "valid_packets": N,
    "total_bytes": B,
    "capture_duration_s": T,
    "mean_rate_bps": 8 * B / T,
    "protocol_count": len(protocol_model),
    "observed_flows": len(flows),
    "traffic_classes": list(groups),
    "packet_length_model": "empirical_discrete_pmf",
    "iat_model": "empirical_quantile_table",
    "iat_quantile_points": 1001,
    "assumed_parametric_distribution": None,
    "capture_scope_verified": False,
    "aligned_with_snmp_observation": False,
    "aligned_with_iperf_observation": False,
    "checks": checks,
    "checks_passed": passed,
    "checks_total": len(checks),
    "source_files_preserved": preserved,
    "traffic_generated": False,
    "device_commands_executed": False,
    "configuration_modified": False,
    "status": status,
    "limitations": [
        "NON_SNMP is not necessarily application traffic.",
        "IAT is not network latency.",
        "Packet loss cannot be inferred from this CSV alone.",
        "Capture scope is not verified.",
        "Capture timestamps are relative.",
        "Length and IAT models are marginal distributions.",
        "The IAT quantile table is an approximation.",
        "Physical and virtual accuracy is not yet validated."
    ]
}

(REPORT / "packet_behavior_model.json").write_text(
    json.dumps(summary, indent=4),
    encoding="utf-8"
)

# 12. Terminal report

print("\n=== TRAFFIC CLASS STATISTICS ===")

print(
    stats[[
        "TrafficClass",
        "Packets",
        "PacketShare_pct",
        "ByteShare_pct",
        "Rate_bps",
        "MeanLength_bytes",
        "MeanIAT_ms",
        "P95IAT_ms"
    ]].round(3).to_string(index=False)
)

print("\n=== PROTOCOL BEHAVIOR ===")

print(
    protocol_model.round(3)
    .to_string(index=False)
)

print("\n=== TOP 15 OBSERVED FLOWS ===")

print(
    flows.head(15).round(3)
    .to_string(index=False)
)

print("\n=== MODEL VALIDATION ===")

for name, result in checks.items():

    print(
        name,
        "|",
        "PASS" if result else "FAIL"
    )

print("=" * 65)
print("PACKET BEHAVIORAL MODEL COMPLETED")
print("=" * 65)
print("Physical packets:", N)
print("Protocol count:", len(protocol_model))
print("Observed flows:", len(flows))
print("Checks passed:", passed, "/", len(checks))
print("Source files preserved:", preserved)
print("Traffic generated: NO")
print("Device commands executed: NO")
print("Configuration modified: NO")
print("Final status:", status)
print("Report directory:", REPORT)
print("=" * 65)

if status != "PASS":
    raise SystemExit(1)
