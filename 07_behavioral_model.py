
from pathlib import Path
import pandas as pd
import numpy as np
import json

BASE = Path(__file__).resolve().parents[1]

DATA = BASE / "data" / "processed"
TABLES = BASE / "results" / "tables"
MODEL = BASE / "model"

MODEL.mkdir(parents=True, exist_ok=True)

print("=" * 60)
print("NETWORK DIGITAL TWIN - BEHAVIORAL MODEL")
print("=" * 60)

# 1. Load physical measurements

df = pd.read_csv(DATA / "metrics_clean.csv")

df["Timestamp"] = pd.to_datetime(df["Timestamp"])

df = df.sort_values(
    ["Client", "Timestamp"]
)

valid_mask = (
    df["ValidMeasurement"]
    .astype(str)
    .str.lower()
    .eq("true")
)

valid = df.loc[valid_mask].copy()

# 2. Client behavioral model

records = []

groups = valid.groupby([
    "Client",
    "Profile",
    "TargetBandwidth_bps"
])

for (client, profile, target), g in groups:

    rates = g["ActualBandwidth_bps"].dropna()

    mean_rate = rates.mean()
    std_rate = rates.std(ddof=1)

    cv = (
        std_rate / mean_rate * 100
        if mean_rate > 0 else np.nan
    )

    lost = g["LostPackets"].sum(min_count=1)
    total = g["TotalPackets"].sum(min_count=1)

    loss = (
        lost / total * 100
        if total > 0 else np.nan
    )

    records.append({
        "Client": client,
        "Profile": profile,
        "Target_bps": target,
        "Samples": len(rates),
        "Mean_bps": mean_rate,
        "Std_bps": std_rate,
        "CV_percent": cv,
        "Min_bps": rates.min(),
        "Max_bps": rates.max(),
        "P95_bps": rates.quantile(0.95),
        "Jitter_ms": g["Jitter_ms"].mean(),
        "Loss_percent": loss
    })

behavior = pd.DataFrame(records)

behavior.to_csv(
    MODEL / "client_behavior.csv",
    index=False
)

print("\n=== CLIENT BEHAVIOR ===")
print(behavior.round(4).to_string(index=False))

# 3. Extract observed profile changes

changes = []

for client, g in df.groupby("Client"):

    changed = (
        g["Profile"].ne(g["Profile"].shift())
        | g["TargetBandwidth_bps"].ne(
            g["TargetBandwidth_bps"].shift()
        )
    )

    selected = g.loc[changed, [
        "Timestamp",
        "Client",
        "Profile",
        "TargetBandwidth_bps"
    ]]

    changes.append(selected)

observed = pd.concat(changes)

observed.to_csv(
    MODEL / "observed_profile_changes.csv",
    index=False
)

# 4. Normalized daily traffic schedule

schedule = pd.DataFrame([
    ["00:00", "08:00", "LOW", 128000, 64000],
    ["08:00", "12:00", "HIGH", 2000000, 1000000],
    ["12:00", "13:00", "LOW", 256000, 128000],
    ["13:00", "17:00", "HIGH", 2000000, 1000000],
    ["17:00", "18:00", "MEDIUM", 512000, 256000],
    ["18:00", "24:00", "LOW", 128000, 64000]
], columns=[
    "Start",
    "End",
    "Profile",
    "PC1_bps",
    "PC2_bps"
])

schedule["Total_bps"] = (
    schedule["PC1_bps"]
    + schedule["PC2_bps"]
)

schedule.to_csv(
    MODEL / "traffic_schedule.csv",
    index=False
)

print("\n=== TRAFFIC SCHEDULE ===")
print(schedule.to_string(index=False))

# 5. Interface behavioral model

interfaces = pd.read_csv(
    DATA / "zabbix_traffic_summary.csv"
)

interfaces["avg_kbps"] = (
    interfaces["avg_bps"] / 1000
)

interfaces["max_kbps"] = (
    interfaces["max_bps"] / 1000
)

interfaces["peak_to_mean"] = (
    interfaces["max_bps"]
    / interfaces["avg_bps"].replace(0, np.nan)
)

interfaces.to_csv(
    MODEL / "interface_behavior.csv",
    index=False
)

print("\n=== INTERFACE BEHAVIOR ===")
print(interfaces.round(3).to_string(index=False))

# 6. Packet behavioral model

packet = pd.read_csv(
    TABLES / "packet_math_summary.csv"
)

packet.to_csv(
    MODEL / "packet_behavior.csv",
    index=False
)

print("\n=== PACKET BEHAVIOR ===")
print(packet.round(4).to_string(index=False))

# 7. Measurement quality

quality = (
    df.assign(Valid=valid_mask)
    .groupby("Client")["Valid"]
    .agg(["count", "sum"])
    .reset_index()
)

quality.columns = [
    "Client", "Total", "Valid"
]

quality["Invalid"] = (
    quality["Total"] - quality["Valid"]
)

quality["ValidPercent"] = (
    quality["Valid"] / quality["Total"] * 100
)

quality.to_csv(
    MODEL / "measurement_quality.csv",
    index=False
)

# 8. Integrated JSON model

twin = {
    "model_name": "SME Network Digital Twin",
    "version": "1.0",
    "mode": "offline_behavioral_model",
    "traffic_schedule_type": "normalized_daily_target",
    "client_behavior": json.loads(
        behavior.to_json(orient="records")
    ),
    "traffic_schedule": json.loads(
        schedule.to_json(orient="records")
    ),
    "interface_behavior": json.loads(
        interfaces.to_json(orient="records")
    ),
    "packet_behavior": json.loads(
        packet.to_json(orient="records")
    ),
    "measurement_quality": json.loads(
        quality.to_json(orient="records")
    )
}

with open(
    MODEL / "behavioral_model.json",
    "w",
    encoding="utf-8"
) as f:
    json.dump(
        twin,
        f,
        indent=4,
        ensure_ascii=False,
        allow_nan=False
    )

print("\n" + "=" * 60)
print("BEHAVIORAL MODEL COMPLETED")
print("=" * 60)

for name in [
    "client_behavior.csv",
    "observed_profile_changes.csv",
    "traffic_schedule.csv",
    "interface_behavior.csv",
    "packet_behavior.csv",
    "measurement_quality.csv",
    "behavioral_model.json"
]:
    print(MODEL / name)
