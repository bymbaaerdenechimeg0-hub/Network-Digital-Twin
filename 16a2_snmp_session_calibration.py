from pathlib import Path
from datetime import datetime
import hashlib
import json
import pandas as pd

BASE = Path(__file__).resolve().parents[1]

SNMP_FILE = BASE / "data/processed/zabbix_traffic_summary.csv"
SESSION_FILE = BASE / "data/processed/iperf_sessions.csv"
REPLAY_FILE = BASE / "model/session_replay.csv"
ATTEMPT_FILE = BASE / "model/attempt_replay.csv"

sources = [
    SNMP_FILE,
    SESSION_FILE,
    REPLAY_FILE,
    ATTEMPT_FILE
]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


before = {str(p): sha256(p) for p in sources}

print("=" * 65)
print("16a.2 - SNMP SESSION CALIBRATION")
print("=" * 65)

snmp = pd.read_csv(SNMP_FILE)
sessions = pd.read_csv(SESSION_FILE)
replay = pd.read_csv(REPLAY_FILE)
attempts = pd.read_csv(ATTEMPT_FILE)

# Zabbix observation window: 26 hours 15 minutes
T = 94500

start = pd.Timestamp(
    "2026-11-08 18:00:00",
    tz="Asia/Ulaanbaatar"
)

end = start + pd.Timedelta(seconds=T)

sessions["Timestamp"] = pd.to_datetime(
    sessions["Timestamp"],
    utc=True,
    format="mixed"
).dt.tz_convert("Asia/Ulaanbaatar")

assert sessions["SessionID"].is_unique
assert replay["SessionID"].is_unique

assert set(sessions["SessionID"]) == set(
    replay["SessionID"]
)

assert sessions["Timestamp"].ge(start).all()

session_end = sessions["Timestamp"] + pd.to_timedelta(
    sessions["Duration_s"], unit="s"
)

assert session_end.le(end).all()

assert (
    sessions["Protocol"].str.upper() == "UDP"
).all()

assert (sessions["Reverse"] == 0).all()

assert (
    sessions[["SenderBytes", "ReceiverBytes",
              "Duration_s", "Target_bps"]] >= 0
).all().all()

print("\n=== OBSERVATION WINDOW ===")
print("Start:", start)
print("End:", end)
print("Duration seconds:", T)

print("\n=== SESSION DATA ===")
print("Valid sessions:", len(sessions))
print("Replay events:", len(replay))
print("Attempt records:", len(attempts))

rows = []


def snmp_target(zone, direction):
    values = snmp.loc[
        (snmp["zone"] == zone)
        & (snmp["direction"] == direction),
        "avg_bps"
    ]

    assert len(values) == 1

    return float(values.iloc[0])


for client, zone in [
    ("PC1", "HR"),
    ("PC2", "FINANCE")
]:

    df = sessions[
        sessions["Client"] == client
    ].copy()

    assert len(df) > 0

    sender_bytes = int(df["SenderBytes"].sum())
    receiver_bytes = int(df["ReceiverBytes"].sum())

    payload_bps = sender_bytes * 8 / T

    target_bps = snmp_target(zone, "IN")

    active_seconds = float(
        df["Duration_s"].sum()
    )

    rows.append({
        "zone": zone,
        "direction": "IN",
        "client": client,
        "sessions": len(df),
        "observation_seconds": T,
        "session_seconds_sum": active_seconds,
        "sender_bytes": sender_bytes,
        "receiver_bytes": receiver_bytes,
        "iperf_payload_avg_bps": payload_bps,
        "snmp_avg_bps": target_bps,
        "payload_to_snmp_percent":
            payload_bps / target_bps * 100,
        "signed_gap_bps":
            target_bps - payload_bps
    })

# DMZ receives traffic sent by both clients.
dmz_bytes = int(sessions["ReceiverBytes"].sum())
dmz_payload_bps = dmz_bytes * 8 / T
dmz_target_bps = snmp_target("DMZ", "OUT")

rows.append({
    "zone": "DMZ",
    "direction": "OUT",
    "client": "PC1+PC2",
    "sessions": len(sessions),
    "observation_seconds": T,
    "session_seconds_sum": None,
    "sender_bytes": None,
    "receiver_bytes": dmz_bytes,
    "iperf_payload_avg_bps": dmz_payload_bps,
    "snmp_avg_bps": dmz_target_bps,
    "payload_to_snmp_percent":
        dmz_payload_bps / dmz_target_bps * 100,
    "signed_gap_bps":
        dmz_target_bps - dmz_payload_bps
})

result = pd.DataFrame(rows)

print("\n=== SNMP VS IPERF PAYLOAD ===")

print(
    result[[
        "zone",
        "direction",
        "sessions",
        "iperf_payload_avg_bps",
        "snmp_avg_bps",
        "payload_to_snmp_percent",
        "signed_gap_bps"
    ]].round(3).to_string(index=False)
)

print("\n=== CLIENT SESSION STATISTICS ===")

for client, df in sessions.groupby("Client"):

    print("\nClient:", client)
    print("Sessions:", len(df))
    print("Sender bytes:", int(df["SenderBytes"].sum()))
    print("Receiver bytes:", int(df["ReceiverBytes"].sum()))
    print("Total lost packets:", int(df["LostPackets"].sum()))
    print("Mean jitter ms:", df["Jitter_ms"].mean())

after = {str(p): sha256(p) for p in sources}

assert before == after

run_id = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

out = BASE / "results/snmp_session_calibration" / run_id
out.mkdir(parents=True, exist_ok=False)

result.to_csv(
    out / "snmp_session_calibration.csv",
    index=False
)

summary = {
    "run_id": run_id,
    "primary_model": "SNMP/Zabbix interface statistics",
    "secondary_model": "Physical iperf3 sessions",
    "observation_seconds": T,
    "observation_window_assumed_from_graph": True,
    "valid_sessions": len(sessions),
    "attempt_records": len(attempts),
    "source_files_preserved": before == after,
    "traffic_generated": False,
    "device_commands_executed": False,
    "configuration_modified": False,
    "limitations": [
        "SNMP time-series unavailable",
        "iperf payload and SNMP counters differ in scope",
        "protocol overhead not included",
        "signed gap is not measured background traffic",
        "only known HR/FIN to DMZ flows compared",
        "session overlap not evaluated"
    ],
    "status": "ANALYSIS_COMPLETED"
}

(out / "calibration_summary.json").write_text(
    json.dumps(summary, indent=4),
    encoding="utf-8"
)

print("\n" + "=" * 65)
print("CALIBRATION ANALYSIS COMPLETED")
print("=" * 65)
print("Source files preserved: YES")
print("Traffic generated: NO")
print("Device commands executed: NO")
print("Configuration modified: NO")
print("Report directory:", out)
print("=" * 65)
