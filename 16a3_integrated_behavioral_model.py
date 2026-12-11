from pathlib import Path
from datetime import datetime
import hashlib
import json
import pandas as pd

BASE = Path(__file__).resolve().parents[1]

SNMP = BASE / "data/processed/zabbix_traffic_summary.csv"
SESSIONS = BASE / "data/processed/iperf_sessions.csv"
REPLAY = BASE / "model/session_replay.csv"
PROFILES = BASE / "model/observed_profile_changes.csv"

CALIBRATION = (
    BASE / "results/snmp_session_calibration"
    / "20261201_042534_739855"
    / "snmp_session_calibration.csv"
)

sources = [
    SNMP,
    SESSIONS,
    REPLAY,
    PROFILES,
    CALIBRATION
]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


before = {str(p): sha256(p) for p in sources}

print("=" * 65)
print("16a.3 - INTEGRATED BEHAVIORAL MODEL")
print("=" * 65)

snmp = pd.read_csv(SNMP)
sessions = pd.read_csv(SESSIONS)
replay = pd.read_csv(REPLAY)
profiles = pd.read_csv(PROFILES)
calibration = pd.read_csv(CALIBRATION)

START = pd.Timestamp(
    "2026-11-08 18:00:00",
    tz="Asia/Ulaanbaatar"
)

T = 94500

END = START + pd.Timedelta(seconds=T)

sessions["Timestamp"] = pd.to_datetime(
    sessions["Timestamp"],
    utc=True,
    format="mixed"
).dt.tz_convert("Asia/Ulaanbaatar")

assert len(snmp) == 10
assert len(sessions) == 2073
assert len(replay) == 2073

assert sessions["SessionID"].is_unique
assert replay["SessionID"].is_unique

assert set(sessions["SessionID"]) == set(
    replay["SessionID"]
)

assert (sessions["Duration_s"] > 0).all()
assert (sessions["Target_bps"] > 0).all()
assert (sessions["BlockSize_bytes"] > 0).all()

assert sessions["Protocol"].str.upper().eq("UDP").all()
assert sessions["Reverse"].eq(0).all()

assert sessions["Client"].isin(
    ["PC1", "PC2"]
).all()

assert sessions["DestinationIP"].eq(
    "192.168.50.10"
).all()

assert sessions.loc[
    sessions["Client"] == "PC1", "SourceIP"
].eq("192.168.10.10").all()

assert sessions.loc[
    sessions["Client"] == "PC2", "SourceIP"
].eq("192.168.20.10").all()

print("\n=== SOURCE DATA ===")
print("SNMP interface directions:", len(snmp))
print("Physical sessions:", len(sessions))
print("Profile changes:", len(profiles))

# Preserve the complete observation window.
sessions["Start_s"] = (
    sessions["Timestamp"] - START
).dt.total_seconds()

sessions["End_s"] = (
    sessions["Start_s"]
    + sessions["Duration_s"]
)

assert sessions["Start_s"].ge(0).all()
assert sessions["End_s"].le(T).all()

sessions["Node"] = sessions["Client"].map({
    "PC1": "HR",
    "PC2": "FIN"
})

sessions["DestinationNode"] = "DMZ"

# Separate server ports avoid iperf3 server contention.
# Physical destination ports are preserved separately.
sessions["VirtualPort"] = sessions["Client"].map({
    "PC1": 5201,
    "PC2": 5202
})

sessions["TheoreticalPayloadPPS"] = (
    sessions["Target_bps"]
    / (8 * sessions["BlockSize_bytes"])
)

sessions["TheoreticalIAT_ms"] = (
    1000 / sessions["TheoreticalPayloadPPS"]
)

sessions = sessions.sort_values(
    "Start_s"
).reset_index(drop=True)

# Calculate actual occupied time and overlaps.
def occupancy(df):

    intervals = sorted(
        zip(df["Start_s"], df["End_s"])
    )

    merged = []
    overlap_events = 0

    for start, end in intervals:

        if not merged or start >= merged[-1][1]:
            merged.append([start, end])

        else:
            overlap_events += 1
            merged[-1][1] = max(
                merged[-1][1], end
            )

    active = sum(
        end - start
        for start, end in merged
    )

    return active, overlap_events


client_rows = []

print("\n=== CLIENT BEHAVIOR ===")

for client, df in sessions.groupby("Client"):

    active, overlaps = occupancy(df)

    payload_bps = (
        df["SenderBytes"].sum() * 8 / T
    )

    duty = active / T

    row = {
        "client": client,
        "node": df["Node"].iloc[0],
        "sessions": len(df),
        "active_seconds": float(active),
        "idle_seconds": float(T - active),
        "duty_cycle_percent": float(duty * 100),
        "overlap_events": int(overlaps),
        "payload_average_bps": float(payload_bps),
        "mean_jitter_ms": float(df["Jitter_ms"].mean()),
        "reported_lost_packets": int(
            df["LostPackets"].sum()
        )
    }

    client_rows.append(row)

    print("\nClient:", client)
    print("Sessions:", len(df))
    print("Active seconds:", round(active, 3))
    print("Idle seconds:", round(T - active, 3))
    print("Duty cycle %:", round(duty * 100, 3))
    print("Overlapping events:", overlaps)
    print("Payload average bps:", round(payload_bps, 3))

# Build a planned replay event table.
events = sessions[[
    "SessionID",
    "Timestamp",
    "Client",
    "Node",
    "DestinationNode",
    "SourceIP",
    "DestinationIP",
    "DestinationPort",
    "VirtualPort",
    "Protocol",
    "Start_s",
    "End_s",
    "Duration_s",
    "Target_bps",
    "BlockSize_bytes",
    "ReportInterval_s",
    "TheoreticalPayloadPPS",
    "TheoreticalIAT_ms",
    "SenderBytes",
    "ReceiverBytes",
    "Sender_bps",
    "Receiver_bps",
    "Jitter_ms",
    "LossPercent"
]].copy()

events["Command"] = events.apply(
    lambda r: (
        f"iperf3 -c {r['DestinationIP']} "
        f"-B {r['SourceIP']} "
        f"-p {int(r['VirtualPort'])} "
        f"-u -b {int(r['Target_bps'])} "
        f"-l {int(r['BlockSize_bytes'])} "
        f"-t {int(r['Duration_s'])} "
        f"-i {int(r['ReportInterval_s'])} "
        "-P 1 -J"
    ),
    axis=1
)

print("\n=== REPLAY MODEL ===")
print("Events:", len(events))
print("First event seconds:", events["Start_s"].min())
print("Last event seconds:", events["End_s"].max())
print("Observation duration:", T)
print("Time compression: NONE")
print("HR virtual port: 5201")
print("FIN virtual port: 5202")

after = {str(p): sha256(p) for p in sources}

assert before == after

run_id = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

out = BASE / "results/integrated_behavioral_model" / run_id
out.mkdir(parents=True, exist_ok=False)

events.to_csv(
    out / "integrated_replay_events.csv",
    index=False
)

snmp.to_csv(
    out / "snmp_interface_targets.csv",
    index=False
)

pd.DataFrame(client_rows).to_csv(
    out / "client_temporal_behavior.csv",
    index=False
)

calibration.to_csv(
    out / "physical_calibration_reference.csv",
    index=False
)

profiles.to_csv(
    out / "observed_profile_changes.csv",
    index=False
)

model = {
    "run_id": run_id,
    "model_type": "SNMP-driven behavioral model",
    "primary_data_source": "SNMP/Zabbix",
    "replay_data_source": "Physical iperf3 sessions",
    "observation_start": str(START),
    "observation_end": str(END),
    "observation_seconds": T,
    "observation_window_assumed_from_graph": True,
    "interface_directions": len(snmp),
    "replay_events": len(events),
    "time_scale": 1.0,
    "clients": client_rows,
    "virtual_servers": [
        {
            "node": "DMZ",
            "ip": "192.168.50.10",
            "port": 5201,
            "client": "HR"
        },
        {
            "node": "DMZ",
            "ip": "192.168.50.10",
            "port": 5202,
            "client": "FIN"
        }
    ],
    "source_sha256": before,
    "source_files_preserved": before == after,
    "traffic_generated": False,
    "connectivity_verified": False,
    "device_commands_executed": False,
    "configuration_modified": False,
    "limitations": [
        "Original SNMP time-series unavailable",
        "SNMP statistics are calibration targets",
        "Only known UDP flows are reconstructed",
        "Other interface traffic is not yet reconstructed",
        "Protocol overhead not yet calibrated",
        "Virtual destination port changed for FIN",
        "Same-client overlaps require review",
        "Runtime validation pending"
    ],
    "status": "MODEL_BUILT_PENDING_VALIDATION"
}

(out / "integrated_behavioral_model.json").write_text(
    json.dumps(model, indent=4),
    encoding="utf-8"
)

print("\n" + "=" * 65)
print("INTEGRATED BEHAVIORAL MODEL COMPLETED")
print("=" * 65)
print("SNMP targets:", len(snmp))
print("Replay events:", len(events))
print("Source files preserved: YES")
print("Traffic generated: NO")
print("Device commands executed: NO")
print("Configuration modified: NO")
print("Report directory:", out)
print("=" * 65)
