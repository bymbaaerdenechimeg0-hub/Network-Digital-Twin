
from pathlib import Path
import json
import shlex
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

# ==========================================
# 1. Project paths
# ==========================================

BASE = Path(__file__).resolve().parents[1]

DATA = BASE / "data" / "processed"
MODEL = BASE / "model"
TABLES = BASE / "results" / "tables"
FIGURES = BASE / "results" / "figures"
CONFIGS = BASE / "configs"

for folder in [TABLES, FIGURES, CONFIGS]:
    folder.mkdir(parents=True, exist_ok=True)

TIME_SCALE = 24

print("=" * 60)
print("NETWORK DIGITAL TWIN - TRAFFIC REPLAY ENGINE")
print("=" * 60)

# ==========================================
# 2. Load physical network model
# ==========================================

schedule = pd.read_csv(
    MODEL / "traffic_schedule.csv"
)

sessions = pd.read_csv(
    DATA / "iperf_sessions.csv"
)

metrics = pd.read_csv(
    DATA / "metrics_clean.csv"
)

with open(
    MODEL / "traffic_generation_parameters.json",
    encoding="utf-8"
) as f:
    generation_model = json.load(f)

sessions["Timestamp"] = pd.to_datetime(
    sessions["Timestamp"],
    utc=True,
    format="mixed"
).dt.tz_convert("Asia/Ulaanbaatar")

metrics["Timestamp"] = pd.to_datetime(
    metrics["Timestamp"],
    utc=True,
    format="mixed"
).dt.tz_convert("Asia/Ulaanbaatar")

# ==========================================
# 3. Client configuration
# ==========================================

clients = {
    "PC1": {
        "node": "HR",
        "source_ip": "192.168.10.10",
        "server_ip": "192.168.50.10",
        "physical_port": 5201,
        "controlled_port": 5201
    },
    "PC2": {
        "node": "FIN",
        "source_ip": "192.168.20.10",
        "server_ip": "192.168.50.10",
        "physical_port": 5201,
        "controlled_port": 5202
    }
}

BLOCK_SIZE = 1380
REPORT_INTERVAL = 5
TEST_DURATION = 40

# ==========================================
# 4. Utility functions
# ==========================================

def time_to_seconds(value):
    h, m = map(int, value.split(":"))
    return h * 3600 + m * 60


def iperf_command(
    client,
    rate,
    duration,
    mode="controlled"
):
    config = clients[client]

    port = (
        config["physical_port"]
        if mode == "physical"
        else config["controlled_port"]
    )

    args = [
        "iperf3",
        "-c", config["server_ip"],
        "-B", config["source_ip"],
        "-p", str(port),
        "-u",
        "-b", str(int(rate)),
        "-l", str(BLOCK_SIZE),
        "-t", str(int(duration)),
        "-i", str(REPORT_INTERVAL),
        "-P", "1",
        "-J"
    ]

    return shlex.join(args)


# ==========================================
# 5. Schedule-based replay
# ==========================================

schedule_records = []

for index, row in schedule.iterrows():

    physical_start = time_to_seconds(row["Start"])
    physical_end = time_to_seconds(row["End"])

    physical_duration = (
        physical_end - physical_start
    )

    virtual_start = physical_start / TIME_SCALE

    virtual_duration = (
        physical_duration / TIME_SCALE
    )

    for client in ["PC1", "PC2"]:

        rate = int(row[f"{client}_bps"])

        pps = rate / (8 * BLOCK_SIZE)

        schedule_records.append({
            "EventID": f"S{index + 1}_{client}",
            "Client": client,
            "Node": clients[client]["node"],
            "Profile": row["Profile"],
            "PhysicalStart": row["Start"],
            "PhysicalEnd": row["End"],
            "PhysicalDuration_s": physical_duration,
            "VirtualStart_s": virtual_start,
            "VirtualDuration_s": virtual_duration,
            "Target_bps": rate,
            "BlockSize_bytes": BLOCK_SIZE,
            "TheoreticalPPS": pps,
            "TheoreticalIAT_ms": 1000 / pps,
            "ExpectedPackets": pps * virtual_duration,
            "ExpectedBytes": rate * virtual_duration / 8,
            "Command": iperf_command(
                client,
                rate,
                virtual_duration,
                mode="controlled"
            )
        })

schedule_df = pd.DataFrame(schedule_records)

schedule_df.to_csv(
    MODEL / "schedule_replay.csv",
    index=False
)

# ==========================================
# 6. Session-based replay
# ==========================================

sessions = sessions.sort_values("Timestamp")

origin = sessions["Timestamp"].min()

session_records = []

for index, row in sessions.iterrows():

    client = row["Client"]
    rate = int(row["Target_bps"])
    duration = int(row["Duration_s"])

    start_offset = (
        row["Timestamp"] - origin
    ).total_seconds()

    session_records.append({
        "EventID": f"SESSION_{index}",
        "SessionID": row["SessionID"],
        "Client": client,
        "Node": clients[client]["node"],
        "PhysicalTimestamp": row["Timestamp"],
        "ReplayStart_s": start_offset,
        "Duration_s": duration,
        "Target_bps": rate,
        "PhysicalSender_bps": row["Sender_bps"],
        "PhysicalReceiver_bps": row["Receiver_bps"],
        "PhysicalJitter_ms": row["Jitter_ms"],
        "PhysicalLossPercent": row["LossPercent"],
        "Command": iperf_command(
            client,
            rate,
            duration,
            mode="physical"
        )
    })

session_df = pd.DataFrame(session_records)

session_df.to_csv(
    MODEL / "session_replay.csv",
    index=False
)

# ==========================================
# 7. Attempt-based replay
# ==========================================

metrics = metrics.sort_values("Timestamp")

attempt_origin = metrics["Timestamp"].min()

attempt_records = []

for index, row in metrics.iterrows():

    client = row["Client"]
    rate = row["TargetBandwidth_bps"]

    if client not in clients:
        continue

    if pd.isna(rate) or rate <= 0:
        continue

    start_offset = (
        row["Timestamp"] - attempt_origin
    ).total_seconds()

    valid = (
        str(row["ValidMeasurement"]).lower()
        == "true"
    )

    attempt_records.append({
        "EventID": f"ATTEMPT_{index}",
        "Client": client,
        "Node": clients[client]["node"],
        "PhysicalTimestamp": row["Timestamp"],
        "ReplayStart_s": start_offset,
        "Profile": row["Profile"],
        "Target_bps": int(rate),
        "RequestedDuration_s": TEST_DURATION,
        "PhysicalExitCode": row["ExitCode"],
        "PhysicalSuccess": valid,
        "Command": iperf_command(
            client,
            rate,
            TEST_DURATION,
            mode="physical"
        )
    })

attempt_df = pd.DataFrame(attempt_records)

attempt_df.to_csv(
    MODEL / "attempt_replay.csv",
    index=False
)

# ==========================================
# 8. Replay configuration
# ==========================================

config = {
    "model_name": "SME Network Digital Twin",
    "mode": "plan_only",
    "time_scale": TIME_SCALE,
    "physical_day_seconds": 86400,
    "virtual_day_seconds": 86400 / TIME_SCALE,
    "clients": clients,
    "iperf": {
        "protocol": "UDP",
        "block_size_bytes": BLOCK_SIZE,
        "report_interval_seconds": REPORT_INTERVAL,
        "session_duration_seconds": TEST_DURATION,
        "streams": 1,
        "reverse": 0
    },
    "replay_modes": {
        "schedule": "model/schedule_replay.csv",
        "session": "model/session_replay.csv",
        "attempt": "model/attempt_replay.csv"
    }
}

with open(
    CONFIGS / "replay_config.json",
    "w",
    encoding="utf-8"
) as f:
    json.dump(config, f, indent=4)

# ==========================================
# 9. Summary statistics
# ==========================================

summary = schedule_df.groupby("Client").agg(
    Events=("EventID", "count"),
    Duration_s=("VirtualDuration_s", "sum"),
    ExpectedPackets=("ExpectedPackets", "sum"),
    ExpectedBytes=("ExpectedBytes", "sum")
).reset_index()

summary["ExpectedMB"] = (
    summary["ExpectedBytes"] / 1e6
)

summary["MeanTarget_bps"] = (
    summary["ExpectedBytes"] * 8
    / summary["Duration_s"]
)

summary.to_csv(
    TABLES / "replay_summary.csv",
    index=False
)

# ==========================================
# 10. Schedule replay figure
# ==========================================

plt.figure(figsize=(13, 6))

for client, group in schedule_df.groupby("Client"):

    group = group.sort_values("VirtualStart_s")

    x = group["VirtualStart_s"].tolist()

    x.append(
        group["VirtualStart_s"].iloc[-1]
        + group["VirtualDuration_s"].iloc[-1]
    )

    y = group["Target_bps"].tolist()
    y.append(y[-1])

    plt.step(
        [v / 60 for v in x],
        [v / 1e6 for v in y],
        where="post",
        label=client,
        linewidth=2
    )

plt.xlabel("Virtual time (minutes)")
plt.ylabel("Target bandwidth (Mbps)")
plt.title("Digital Twin Traffic Replay Schedule")
plt.legend()
plt.grid(alpha=0.3)
plt.tight_layout()

plt.savefig(
    FIGURES / "traffic_replay_schedule.png",
    dpi=300
)

plt.close()

# ==========================================
# 11. Session replay figure
# ==========================================

plt.figure(figsize=(13, 6))

for client, group in session_df.groupby("Client"):

    plt.scatter(
        group["ReplayStart_s"] / 3600,
        group["Target_bps"] / 1e6,
        s=5,
        alpha=0.6,
        label=client
    )

plt.xlabel("Replay time (hours)")
plt.ylabel("Target bandwidth (Mbps)")
plt.title("Physical Successful Session Replay")
plt.legend()
plt.grid(alpha=0.3)
plt.tight_layout()

plt.savefig(
    FIGURES / "session_replay_profile.png",
    dpi=300
)

plt.close()

# ==========================================
# 12. Final report
# ==========================================

report = [
    "NETWORK DIGITAL TWIN REPLAY REPORT",
    "=" * 60,
    "",
    f"Time scale: {TIME_SCALE}",
    f"Virtual day: {86400 / TIME_SCALE / 60} minutes",
    f"Schedule events: {len(schedule_df)}",
    f"Successful session events: {len(session_df)}",
    f"Attempt events: {len(attempt_df)}",
    "",
    "SCHEDULE REPLAY SUMMARY",
    summary.round(4).to_string(index=False),
    "",
    "SCHEDULE EVENTS",
    schedule_df[
        [
            "EventID",
            "Client",
            "Profile",
            "VirtualStart_s",
            "VirtualDuration_s",
            "Target_bps",
            "TheoreticalPPS"
        ]
    ].round(4).to_string(index=False),
    "",
    "Mode: PLAN ONLY",
    "No traffic has been transmitted."
]

report_text = "\n".join(report)

(TABLES / "traffic_replay_report.txt").write_text(
    report_text,
    encoding="utf-8"
)

print(report_text)

print("\n" + "=" * 60)
print("TRAFFIC REPLAY PLAN COMPLETED")
print("=" * 60)
