from pathlib import Path
from datetime import datetime

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import hashlib
import json

BASE = Path(__file__).resolve().parent.parent

SOURCE = BASE / "data/raw/traffic.csv"

RUN_ID = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

OUTPUT = (
    BASE / "results/packet_temporal_model" / RUN_ID
)

OUTPUT.mkdir(parents=True, exist_ok=False)


def file_hash(path):

    h = hashlib.sha256()

    with path.open("rb") as f:

        for block in iter(
            lambda: f.read(1024 * 1024), b""
        ):
            h.update(block)

    return h.hexdigest()


source_hash_before = file_hash(SOURCE)

print("=" * 65)
print("15a.12 - PACKET TEMPORAL MODEL")
print("=" * 65)

df = pd.read_csv(
    SOURCE,
    usecols=["Time", "Protocol", "Length"],
    low_memory=False
)

total_rows = len(df)

df["Time"] = pd.to_numeric(
    df["Time"], errors="coerce"
)

df["Length"] = pd.to_numeric(
    df["Length"], errors="coerce"
)

df = df.dropna().copy()

df = df[
    (df["Time"] >= 0)
    & (df["Length"] > 0)
].copy()

assert not df.empty

df["Time"] -= df["Time"].min()

duration = float(df["Time"].max())

assert duration >= 300

df["IsSNMP"] = (
    df["Protocol"]
    .astype(str)
    .str.upper()
    .eq("SNMP")
)

summary = {
    "run_id": RUN_ID,
    "model_type": "observed_packet_temporal_model",
    "source": str(SOURCE),
    "source_sha256": source_hash_before,
    "total_rows": total_rows,
    "valid_packets": len(df),
    "duration_seconds": duration,
    "capture_scope_verified": False,
    "possible_export_truncation": (
        total_rows == 1048575
    ),
    "interface_mapping_verified": False,
    "profiles": {}
}

profiles = {}

for interval in [1, 60, 300]:

    print("\n" + "=" * 65)
    print("INTERVAL:", interval, "seconds")
    print("=" * 65)

    bins = int(duration // interval)

    data = df[
        df["Time"] < bins * interval
    ].copy()

    data["Bin"] = (
        data["Time"] // interval
    ).astype(int)

    profile = pd.DataFrame({
        "bin_id": np.arange(bins),
        "start_seconds": np.arange(bins) * interval,
        "duration_seconds": interval
    })

    groups = {
        "all": data,
        "snmp": data[data["IsSNMP"]],
        "non_snmp": data[~data["IsSNMP"]]
    }

    statistics = {}

    for name, group in groups.items():

        agg = group.groupby("Bin").agg(
            Bytes=("Length", "sum"),
            Packets=("Length", "count")
        )

        agg = agg.reindex(
            range(bins),
            fill_value=0
        )

        profile[f"{name}_bytes"] = (
            agg["Bytes"].to_numpy()
        )

        profile[f"{name}_packets"] = (
            agg["Packets"].to_numpy()
        )

        profile[f"{name}_bps"] = (
            profile[f"{name}_bytes"]
            * 8 / interval
        )

        profile[f"{name}_pps"] = (
            profile[f"{name}_packets"]
            / interval
        )

        rates = profile[f"{name}_bps"]

        mean = float(rates.mean())
        std = float(rates.std(ddof=0))

        profile[f"{name}_load_factor"] = (
            rates / mean if mean > 0 else 0
        )

        statistics[name] = {
            "min_bps": float(rates.min()),
            "mean_bps": mean,
            "max_bps": float(rates.max()),
            "std_bps": std,
            "p95_bps": float(
                rates.quantile(0.95)
            ),
            "cv_percent": (
                std / mean * 100
                if mean > 0 else None
            ),
            "peak_to_mean": (
                float(rates.max()) / mean
                if mean > 0 else None
            )
        }

        print(
            f"{name.upper():10s} | "
            f"Mean={mean:.2f} bps | "
            f"Max={rates.max():.2f} bps"
        )

    # Validate packet and byte conservation.

    assert np.allclose(
        profile["all_bytes"],
        profile["snmp_bytes"]
        + profile["non_snmp_bytes"]
    )

    assert (
        profile["all_packets"]
        == profile["snmp_packets"]
        + profile["non_snmp_packets"]
    ).all()

    assert int(
        profile["all_packets"].sum()
    ) == len(data)

    assert np.isclose(
        profile["all_bytes"].sum(),
        data["Length"].sum()
    )

    output_file = (
        OUTPUT / f"packet_profile_{interval}s.csv"
    )

    profile.to_csv(
        output_file,
        index=False
    )

    profiles[interval] = profile

    summary["profiles"][str(interval)] = {
        "interval_seconds": interval,
        "complete_bins": bins,
        "included_packets": len(data),
        "excluded_tail_packets": len(df) - len(data),
        "excluded_tail_seconds": (
            duration - bins * interval
        ),
        "statistics": statistics,
        "file": output_file.name,
        "conservation_verified": True
    }

    print("[PASS] Packet conservation")
    print("[PASS] Byte conservation")
    print("[PASS] Profile saved:", output_file.name)


# Generate time-series figures.

fig, axes = plt.subplots(
    3, 1,
    figsize=(15, 11),
    sharex=True
)

for ax, interval in zip(
    axes, [1, 60, 300]
):

    profile = profiles[interval]

    hours = (
        profile["start_seconds"] / 3600
    )

    for name in [
        "all", "snmp", "non_snmp"
    ]:

        ax.plot(
            hours,
            profile[f"{name}_bps"] / 1000,
            label=name.upper(),
            linewidth=0.8
        )

    ax.set_title(
        f"Observed traffic - {interval}s interval"
    )

    ax.set_ylabel("Traffic (Kbps)")
    ax.grid(alpha=0.25)
    ax.legend()

axes[-1].set_xlabel(
    "Elapsed capture time (hours)"
)

fig.tight_layout()

fig.savefig(
    OUTPUT / "packet_traffic_profile.png",
    dpi=200
)

plt.close(fig)

source_hash_after = file_hash(SOURCE)

summary["source_records_preserved"] = (
    source_hash_before == source_hash_after
)

summary["device_commands_executed"] = False
summary["deployment_performed"] = False

summary["status"] = (
    "PASS"
    if summary["source_records_preserved"]
    else "FAIL"
)

with (
    OUTPUT / "packet_profile_summary.json"
).open("w") as f:

    json.dump(
        summary,
        f,
        indent=4,
        allow_nan=False
    )

print("\n" + "=" * 65)
print("PACKET TEMPORAL MODEL RESULT")
print("=" * 65)

print("Profiles generated:", len(profiles))
print("Source packets:", len(df))
print("Capture duration:", duration)

print(
    "Source records preserved:",
    summary["source_records_preserved"]
)

print("Device commands executed: NO")
print("Deployment performed: NO")
print("FINAL STATUS:", summary["status"])
print("Report directory:", OUTPUT)
