
from pathlib import Path
from datetime import datetime
import hashlib
import json
import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

BASE = Path(__file__).resolve().parents[1]

RUN_ID = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

REPORT = (
    BASE / "results"
    / "temporal_behavior_model"
    / RUN_ID
)

EVENTS = (
    BASE / "results/integrated_behavioral_model"
    / "20261201_042756_012303"
    / "integrated_replay_events.csv"
)

INTERFACES = (
    BASE / "results/interface_behavior_model"
    / "20261201_054633_880249"
    / "interface_behavior_model.json"
)

SCHEDULE = BASE / "model/traffic_schedule.csv"
CHANGES = BASE / "model/observed_profile_changes.csv"

SOURCES = [
    EVENTS,
    INTERFACES,
    SCHEDULE,
    CHANGES
]

OBSERVATION_SECONDS = 94500
OBSERVATION_START = pd.Timestamp(
    "2026-11-08 18:00:00+08:00"
)


def sha256(path):
    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


print("=" * 65)
print("16b.3 - TEMPORAL BEHAVIOR MODEL")
print("=" * 65)

for path in SOURCES:
    if not path.is_file():
        raise FileNotFoundError(path)

before = {
    str(path): sha256(path)
    for path in SOURCES
}

events = pd.read_csv(EVENTS)

interfaces = json.loads(
    INTERFACES.read_text()
)

schedule = pd.read_csv(SCHEDULE)
changes = pd.read_csv(CHANGES)

required = [
    "Node",
    "Start_s",
    "Duration_s",
    "Target_bps"
]

assert set(required).issubset(events.columns)
assert len(events) == 2073
assert set(events["Node"]) == {"HR", "FIN"}

for col in required[1:]:
    events[col] = pd.to_numeric(
        events[col], errors="raise"
    )
    assert np.isfinite(events[col]).all()

assert (events["Start_s"] >= 0).all()
assert (events["Duration_s"] > 0).all()
assert (events["Target_bps"] > 0).all()

events["End_s"] = (
    events["Start_s"]
    + events["Duration_s"]
)

assert (
    events["End_s"] <= OBSERVATION_SECONDS
).all()

print("\n=== SOURCE DATA ===")
print("Physical sessions:", len(events))
print("Observation seconds:", OBSERVATION_SECONDS)
print("Profile changes:", len(changes))
print("SNMP directions:", len(interfaces["interfaces"]))

# One-second time bins.
# Fractional session boundaries are preserved.

series = pd.DataFrame({
    "Time_s": np.arange(OBSERVATION_SECONDS)
})

statistics = []

for node in ["HR", "FIN"]:

    subset = events[
        events["Node"] == node
    ].sort_values("Start_s")

    rate = np.zeros(
        OBSERVATION_SECONDS,
        dtype=float
    )

    active = np.zeros(
        OBSERVATION_SECONDS,
        dtype=float
    )

    previous_end = -1

    for event in subset.itertuples(index=False):

        start = float(event.Start_s)
        end = float(event.End_s)
        bandwidth = float(event.Target_bps)

        if start < previous_end:
            raise ValueError(
                f"Overlapping sessions: {node}"
            )

        previous_end = end

        first = int(np.floor(start))
        last = int(np.ceil(end))

        bins = np.arange(first, last)

        overlap = np.maximum(
            0,
            np.minimum(bins + 1, end)
            - np.maximum(bins, start)
        )

        rate[bins] += bandwidth * overlap
        active[bins] += overlap

    expected_bits = float(
        (
            subset["Target_bps"]
            * subset["Duration_s"]
        ).sum()
    )

    modeled_bits = float(rate.sum())

    assert np.isclose(
        expected_bits,
        modeled_bits,
        rtol=1e-9
    )

    active_seconds = float(active.sum())

    series[f"{node}_target_bps"] = rate
    series[f"{node}_active_fraction"] = active

    statistics.append({
        "node": node,
        "sessions": int(len(subset)),
        "active_seconds": active_seconds,
        "idle_seconds": (
            OBSERVATION_SECONDS - active_seconds
        ),
        "duty_cycle_percent": (
            active_seconds
            / OBSERVATION_SECONDS * 100
        ),
        "mean_target_bps": float(rate.mean()),
        "peak_target_bps": float(rate.max()),
        "std_target_bps": float(rate.std()),
        "p95_target_bps": float(
            np.percentile(rate, 95)
        ),
        "expected_target_bits": expected_bits,
        "modeled_target_bits": modeled_bits,
        "volume_conservation": True
    })

series["Total_target_bps"] = (
    series["HR_target_bps"]
    + series["FIN_target_bps"]
)

series["Timestamp"] = (
    OBSERVATION_START
    + pd.to_timedelta(
        series["Time_s"], unit="s"
    )
)

stats = pd.DataFrame(statistics)

print("\n=== TEMPORAL STATISTICS ===")

print(
    stats[
        [
            "node",
            "sessions",
            "active_seconds",
            "idle_seconds",
            "duty_cycle_percent",
            "mean_target_bps",
            "peak_target_bps"
        ]
    ].round(3).to_string(index=False)
)

REPORT.mkdir(parents=True, exist_ok=False)

series.to_csv(
    REPORT / "temporal_profile_1s.csv",
    index=False
)

stats.to_csv(
    REPORT / "temporal_statistics.csv",
    index=False
)

profiles = {}

for interval in [60, 300]:

    assert OBSERVATION_SECONDS % interval == 0

    grouped = series.groupby(
        series["Time_s"] // interval
    )

    profile = grouped[
        [
            "HR_target_bps",
            "FIN_target_bps",
            "Total_target_bps"
        ]
    ].mean().reset_index(drop=True)

    profile.insert(
        0,
        "Time_s",
        np.arange(len(profile)) * interval
    )

    profile["Timestamp"] = (
        OBSERVATION_START
        + pd.to_timedelta(
            profile["Time_s"], unit="s"
        )
    )

    profile.to_csv(
        REPORT / f"temporal_profile_{interval}s.csv",
        index=False
    )

    profiles[interval] = profile

    assert np.isclose(
        profile["Total_target_bps"].sum() * interval,
        series["Total_target_bps"].sum(),
        rtol=1e-9
    )

fig, axes = plt.subplots(
    3, 1,
    figsize=(15, 10),
    sharex=True
)

for ax, interval in zip(axes, [1, 60, 300]):

    profile = (
        series if interval == 1
        else profiles[interval]
    )

    hours = profile["Time_s"] / 3600

    for column, label in [
        ("HR_target_bps", "HR"),
        ("FIN_target_bps", "FINANCE"),
        ("Total_target_bps", "Total")
    ]:

        ax.plot(
            hours,
            profile[column] / 1000,
            label=label,
            linewidth=0.8
        )

    ax.set_title(
        f"Session-derived target profile ({interval}s)"
    )

    ax.set_ylabel("Traffic (Kbps)")
    ax.grid(alpha=0.25)
    ax.legend(loc="upper right")

axes[-1].set_xlabel(
    "Hours since observation start"
)

fig.tight_layout()

fig.savefig(
    REPORT / "temporal_behavior_profile.png",
    dpi=200
)

plt.close(fig)

model = {
    "model_name": "SME Temporal Behavioral Model",
    "version": "1.0",
    "mode": "offline_session_derived_model",
    "observation_start": OBSERVATION_START.isoformat(),
    "observation_seconds": OBSERVATION_SECONDS,
    "total_sessions": int(len(events)),
    "time_resolution_seconds": [1, 60, 300],
    "client_statistics": statistics,
    "total_mean_target_bps": float(
        series["Total_target_bps"].mean()
    ),
    "total_peak_target_bps": float(
        series["Total_target_bps"].max()
    ),
    "traffic_schedule": schedule.to_dict(
        orient="records"
    ),
    "observed_profile_changes": changes.to_dict(
        orient="records"
    ),
    "source_hashes": before,
    "limitations": [
        "Session target rates are not measured throughput",
        "Intra-session packet variation is not reconstructed",
        "Original SNMP time series is unavailable",
        "Only known HR and FIN to DMZ flows are modeled",
        "No unobserved flows are invented"
    ],
    "traffic_generated": False,
    "device_commands_executed": False,
    "configuration_modified": False
}

(REPORT / "temporal_behavior_model.json").write_text(
    json.dumps(
        model,
        indent=4,
        ensure_ascii=False,
        allow_nan=False
    ),
    encoding="utf-8"
)

after = {
    str(path): sha256(path)
    for path in SOURCES
}

assert before == after

print("\n" + "=" * 65)
print("TEMPORAL BEHAVIOR MODEL COMPLETED")
print("=" * 65)

print("Physical sessions:", len(events))
print("Observation duration:", OBSERVATION_SECONDS)
print("1-second bins:", len(series))
print("60-second bins:", len(profiles[60]))
print("300-second bins:", len(profiles[300]))

print(
    "Total mean target bps:",
    round(series["Total_target_bps"].mean(), 3)
)

print(
    "Total peak target bps:",
    round(series["Total_target_bps"].max(), 3)
)

print("Volume conservation: PASS")
print("Source files preserved: YES")
print("Traffic generated: NO")
print("Device commands executed: NO")
print("Configuration modified: NO")
print("Report directory:", REPORT)
print("=" * 65)
