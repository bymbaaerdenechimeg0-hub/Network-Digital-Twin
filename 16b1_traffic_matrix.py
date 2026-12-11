from pathlib import Path
from datetime import datetime
import hashlib
import json

import pandas as pd
import matplotlib.pyplot as plt

BASE = Path(__file__).resolve().parents[1]

MODEL_DIR = (
    BASE / "results/integrated_behavioral_model"
    / "20261201_042756_012303"
)

EVENTS = MODEL_DIR / "integrated_replay_events.csv"
TARGETS = MODEL_DIR / "snmp_interface_targets.csv"
MODEL = MODEL_DIR / "integrated_behavioral_model.json"

sources = [EVENTS, TARGETS, MODEL]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


before = {str(p): sha256(p) for p in sources}

print("=" * 65)
print("16b.1 - TRAFFIC MATRIX AND INTERFACE MAPPING")
print("=" * 65)

events = pd.read_csv(EVENTS)
targets = pd.read_csv(TARGETS)
model = json.loads(MODEL.read_text())

T = model["observation_seconds"]

assert T == 94500
assert len(events) == 2073
assert len(targets) == 10
assert events["SessionID"].is_unique
assert events["Protocol"].str.upper().eq("UDP").all()
assert events["BlockSize_bytes"].eq(1380).all()

# IPv4 + UDP header approximation.
IP_HEADER = 20
UDP_HEADER = 8
OVERHEAD = IP_HEADER + UDP_HEADER

flow_rows = []

print("\n=== KNOWN PHYSICAL FLOWS ===")

for node, df in events.groupby("Node"):

    sender_bytes = int(df["SenderBytes"].sum())
    receiver_bytes = int(df["ReceiverBytes"].sum())

    sender_packets = (
        df["SenderBytes"] / df["BlockSize_bytes"]
    ).apply("ceil") if False else None

    # Approximate packet count per session.
    import numpy as np

    tx_packets = int(
        np.ceil(
            df["SenderBytes"] /
            df["BlockSize_bytes"]
        ).sum()
    )

    rx_packets = int(
        np.ceil(
            df["ReceiverBytes"] /
            df["BlockSize_bytes"]
        ).sum()
    )

    tx_payload_bps = sender_bytes * 8 / T
    rx_payload_bps = receiver_bytes * 8 / T

    tx_l3_bps = (
        sender_bytes + tx_packets * OVERHEAD
    ) * 8 / T

    rx_l3_bps = (
        receiver_bytes + rx_packets * OVERHEAD
    ) * 8 / T

    row = {
        "source": node,
        "destination": "DMZ",
        "protocol": "UDP",
        "sessions": len(df),
        "sender_bytes": sender_bytes,
        "receiver_bytes": receiver_bytes,
        "estimated_tx_packets": tx_packets,
        "estimated_rx_packets": rx_packets,
        "tx_payload_bps": tx_payload_bps,
        "rx_payload_bps": rx_payload_bps,
        "estimated_tx_l3_bps": tx_l3_bps,
        "estimated_rx_l3_bps": rx_l3_bps,
        "observation_seconds": T
    }

    flow_rows.append(row)

    print(
        node, "-> DMZ",
        "| Sessions:", len(df),
        "| Payload bps:", round(tx_payload_bps, 3),
        "| Estimated L3 bps:", round(tx_l3_bps, 3)
    )

flows = pd.DataFrame(flow_rows)

hr = flows.loc[flows["source"] == "HR"].iloc[0]
fin = flows.loc[flows["source"] == "FIN"].iloc[0]

# Known forward UDP data paths only.
# Reverse TCP control and other traffic are not included.
mapping = {
    ("HR", "IN"): {
        "interface": "GigabitEthernet0/1.10",
        "flows": "HR -> DMZ",
        "payload": hr["tx_payload_bps"],
        "l3": hr["estimated_tx_l3_bps"]
    },
    ("FINANCE", "IN"): {
        "interface": "GigabitEthernet0/1.20",
        "flows": "FIN -> DMZ",
        "payload": fin["tx_payload_bps"],
        "l3": fin["estimated_tx_l3_bps"]
    },
    ("Trunk", "IN"): {
        "interface": "GigabitEthernet0/1",
        "flows": "HR + FIN -> DMZ",
        "payload": flows["tx_payload_bps"].sum(),
        "l3": flows["estimated_tx_l3_bps"].sum()
    },
    ("DMZ", "OUT"): {
        "interface": "GigabitEthernet0/2",
        "flows": "HR + FIN -> DMZ",
        "payload": flows["rx_payload_bps"].sum(),
        "l3": flows["estimated_rx_l3_bps"].sum()
    }
}

interfaces = {
    "Outside": "GigabitEthernet0/0",
    "Trunk": "GigabitEthernet0/1",
    "HR": "GigabitEthernet0/1.10",
    "FINANCE": "GigabitEthernet0/1.20",
    "DMZ": "GigabitEthernet0/2"
}

rows = []

print("\n=== INTERFACE TRAFFIC MAPPING ===")

for _, target in targets.iterrows():

    zone = str(target["zone"])
    direction = str(target["direction"])

    # Match zone names without case sensitivity.
    zone = next(
        (
            z for z in interfaces
            if z.lower() == zone.lower()
        ),
        zone
    )

    direction = direction.upper()

    key = (zone, direction)

    target_bps = float(target["avg_bps"])

    assert target_bps > 0

    known = mapping.get(key)

    if known is not None:

        payload = float(known["payload"])
        l3 = float(known["l3"])

        ratio = payload / target_bps * 100
        l3_ratio = l3 / target_bps * 100
        gap = target_bps - l3

        status = "KNOWN_FLOW_PARTIAL_MODEL"

    else:

        payload = None
        l3 = None
        ratio = None
        l3_ratio = None
        gap = None

        status = "NOT_YET_MODELED"

    rows.append({
        "zone": zone,
        "interface": interfaces.get(zone),
        "direction": direction,
        "snmp_avg_bps": target_bps,
        "known_flows": (
            known["flows"] if known else None
        ),
        "known_payload_bps": payload,
        "estimated_l3_bps": l3,
        "payload_to_snmp_percent": ratio,
        "estimated_l3_to_snmp_percent": l3_ratio,
        "signed_l3_gap_bps": gap,
        "status": status
    })

comparison = pd.DataFrame(rows)

known = comparison[
    comparison["status"] == "KNOWN_FLOW_PARTIAL_MODEL"
].copy()

assert len(known) == 4

print(
    comparison[[
        "zone",
        "direction",
        "snmp_avg_bps",
        "known_payload_bps",
        "estimated_l3_bps",
        "status"
    ]].round(3).to_string(index=False)
)

# Unknown flows remain NaN, not zero.
nodes = ["HR", "FIN", "DMZ", "Outside"]

matrix = pd.DataFrame(
    float("nan"),
    index=nodes,
    columns=nodes
)

for _, flow in flows.iterrows():

    matrix.loc[
        flow["source"],
        flow["destination"]
    ] = flow["tx_payload_bps"]

matrix.index.name = "source"

print("\n=== KNOWN TRAFFIC MATRIX (bps) ===")
print(matrix.round(3).to_string())

run_id = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

out = BASE / "results/traffic_matrix" / run_id
out.mkdir(parents=True, exist_ok=False)

flows.to_csv(
    out / "known_traffic_flows.csv",
    index=False
)

matrix.to_csv(
    out / "traffic_matrix_bps.csv"
)

comparison.to_csv(
    out / "interface_traffic_mapping.csv",
    index=False
)

# Plot only interfaces with known forward flows.
labels = (
    known["zone"] + " " + known["direction"]
)

x = np.arange(len(known))
width = 0.25

fig, ax = plt.subplots(figsize=(11, 6))

ax.bar(
    x - width,
    known["snmp_avg_bps"] / 1000,
    width,
    label="Physical SNMP"
)

ax.bar(
    x,
    known["known_payload_bps"] / 1000,
    width,
    label="Known UDP payload"
)

ax.bar(
    x + width,
    known["estimated_l3_bps"] / 1000,
    width,
    label="Estimated IPv4/UDP traffic"
)

ax.set_xticks(x)
ax.set_xticklabels(labels)
ax.set_ylabel("Traffic (Kbps)")
ax.set_title("Physical SNMP vs Known Traffic Flows")
ax.legend()
ax.grid(axis="y", alpha=0.25)

fig.tight_layout()

fig.savefig(
    out / "interface_traffic_mapping.png",
    dpi=200
)

plt.close(fig)

after = {str(p): sha256(p) for p in sources}

assert before == after

summary = {
    "run_id": run_id,
    "primary_reference": "Physical SNMP/Zabbix",
    "known_flows": len(flows),
    "physical_sessions": len(events),
    "interface_directions": len(comparison),
    "mapped_interface_directions": len(known),
    "unmodeled_interface_directions":
        len(comparison) - len(known),
    "observation_seconds": T,
    "ipv4_header_bytes_assumed": IP_HEADER,
    "udp_header_bytes": UDP_HEADER,
    "source_files_preserved": before == after,
    "traffic_generated": False,
    "device_commands_executed": False,
    "configuration_modified": False,
    "limitations": [
        "Traffic matrix contains known UDP flows only",
        "Unknown traffic is not assumed to be zero",
        "Packet counts are estimated from block size",
        "IPv4 header assumed to be 20 bytes",
        "Ethernet and VLAN overhead not included",
        "Reverse TCP control traffic not modeled",
        "SNMP counter scope not fully verified",
        "Signed gap is not measured background traffic",
        "Original SNMP time-series unavailable",
        "Runtime validation pending"
    ],
    "status": "PARTIAL_TRAFFIC_MATRIX_BUILT"
}

(out / "traffic_matrix_summary.json").write_text(
    json.dumps(summary, indent=4),
    encoding="utf-8"
)

print("\n" + "=" * 65)
print("TRAFFIC MATRIX COMPLETED")
print("=" * 65)
print("Known flows:", len(flows))
print("Physical sessions:", len(events))
print("SNMP directions:", len(comparison))
print("Mapped directions:", len(known))
print("Unmodeled directions:", len(comparison) - len(known))
print("Source files preserved: YES")
print("Traffic generated: NO")
print("Device commands executed: NO")
print("Configuration modified: NO")
print("Report directory:", out)
print("=" * 65)
