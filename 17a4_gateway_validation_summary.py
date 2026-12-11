from pathlib import Path
from datetime import datetime
import pandas as pd
import json
import hashlib

BASE = Path(__file__).resolve().parents[1]

SOURCE = (
    BASE / "results/gateway_connectivity"
    / "20261201_043459_596119"
)

source_report = SOURCE / "gateway_connectivity.json"

original = json.loads(
    source_report.read_text()
)

assert original["vnc_connected"] == 3
assert original["commands_sent"] == 18
assert original["source_files_preserved"]

rows = [
    {
        "node": "HR",
        "hostname": "hr",
        "ip": "192.168.10.10/24",
        "gateway": "192.168.10.1",
        "interface": "eth0",
        "interface_status": "UP",
        "sent": 5,
        "received": 5,
        "rtt_min_ms": 17.610,
        "rtt_avg_ms": 32.892,
        "rtt_max_ms": 79.877
    },
    {
        "node": "FIN",
        "hostname": "finance",
        "ip": "192.168.20.10/24",
        "gateway": "192.168.20.1",
        "interface": "eth0",
        "interface_status": "UP",
        "sent": 5,
        "received": 5,
        "rtt_min_ms": 4.236,
        "rtt_avg_ms": 16.145,
        "rtt_max_ms": 36.702
    },
    {
        "node": "DMZ",
        "hostname": "dmz",
        "ip": "192.168.50.10/24",
        "gateway": "192.168.50.1",
        "interface": "eth0",
        "interface_status": "UP",
        "sent": 5,
        "received": 5,
        "rtt_min_ms": 4.779,
        "rtt_avg_ms": 26.827,
        "rtt_max_ms": 78.731
    }
]

for row in rows:

    image = SOURCE / (
        row["node"] + "_gateway_test.png"
    )

    assert image.is_file()

    row["evidence_file"] = str(
        image.relative_to(BASE)
    )

    row["evidence_sha256"] = (
        hashlib.sha256(
            image.read_bytes()
        ).hexdigest()
    )

    row["packet_loss_percent"] = (
        (row["sent"] - row["received"])
        / row["sent"] * 100
    )

    row["status"] = (
        "PASS"
        if row["packet_loss_percent"] == 0
        and row["interface_status"] == "UP"
        else "FAIL"
    )

df = pd.DataFrame(rows)

run_id = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

out = (
    BASE / "results"
    / "gateway_validation_summary"
    / run_id
)

out.mkdir(parents=True, exist_ok=False)

df.to_csv(
    out / "gateway_validation.csv",
    index=False
)

sent = int(df["sent"].sum())
received = int(df["received"].sum())

passed = int(
    (df["status"] == "PASS").sum()
)

summary = {
    "run_id": run_id,
    "stage": "gateway_validation",
    "verification_method": "manual_screenshot_review",
    "automated_command_execution": True,
    "automated_result_extraction": False,
    "source_run": SOURCE.name,
    "total_devices": len(rows),
    "passed_devices": passed,
    "total_packets_sent": sent,
    "total_packets_received": received,
    "packet_loss_percent": (
        (sent - received) / sent * 100
    ),
    "gateway_connectivity_verified": passed == 3,
    "application_connectivity_verified": False,
    "behavioral_replay_executed": False,
    "device_commands_executed_by_summary": False,
    "configuration_modified": False,
    "devices": rows,
    "status": "PASS" if passed == 3 else "FAIL"
}

(out / "gateway_validation_summary.json").write_text(
    json.dumps(summary, indent=4),
    encoding="utf-8"
)

print("=" * 65)
print("17a.4 - GATEWAY VALIDATION SUMMARY")
print("=" * 65)

print(df[[
    "node",
    "ip",
    "gateway",
    "sent",
    "received",
    "packet_loss_percent",
    "rtt_avg_ms",
    "status"
]].to_string(index=False))

print("=" * 65)
print("Devices passed:", passed, "/", len(rows))
print("Packets sent:", sent)
print("Packets received:", received)
print("Packet loss:", summary["packet_loss_percent"], "%")
print("Gateway connectivity verified: YES"
      if passed == 3 else
      "Gateway connectivity verified: NO")
print("Application connectivity verified: NO")
print("Device commands executed: NO")
print("Configuration modified: NO")
print("FINAL STATUS:", summary["status"])
print("Report directory:", out)
print("=" * 65)
