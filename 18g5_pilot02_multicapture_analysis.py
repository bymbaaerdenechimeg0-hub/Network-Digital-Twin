#!/usr/bin/env python3

import json
import hashlib
import subprocess
from collections import defaultdict, deque
from datetime import datetime
from decimal import Decimal
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path.home() / "Desktop/Network_Digital_Twin"

SOURCE = ROOT / "results/pilot_replay/20261202_003553_730535"
RUNTIME = ROOT / "results/pilot_runtime/collected_pilot02"

PCAP = RUNTIME / "pilot02"
VERIFIED = RUNTIME / "pilot02_verified"

OUT = ROOT / "results/pilot02_multicapture_analysis" / datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)
OUT.mkdir(parents=True, exist_ok=False)

checks = []

def check(name, condition, detail=""):
    passed = bool(condition)
    checks.append({
        "Check": name,
        "Status": "PASS" if passed else "FAIL",
        "Detail": str(detail)
    })
    print(f"{'PASS' if passed else 'FAIL'}: {name} {detail}")
    return passed

def require(name, condition, detail=""):
    if not check(name, condition, detail):
        pd.DataFrame(checks).to_csv(
            OUT / "analysis_checks.csv", index=False
        )
        raise RuntimeError(name)

def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

# --------------------------------------------------
# 1. Source integrity
# --------------------------------------------------

print("\n=== SOURCE INTEGRITY ===")

manifest = VERIFIED / "SHA256SUMS"
entries = manifest.read_text().splitlines()

require("Runtime manifest entries", len(entries) == 22)

for line in entries:
    expected, relative = line.split(maxsplit=1)
    path = VERIFIED / relative.lstrip("*")

    require(
        f"SHA256 {relative}",
        path.is_file() and sha256(path) == expected
    )

expected_pcaps = {
    "HR": "47b9aeabaf870731808d8044f3241ba578814b2dd115cd933d1bf04f25350e73",
    "FINANCE": "90878c7a08fe4513f365076903d9ce4ebacced4f70b01f30ae1406a86e6139e8",
    "DMZ": "650e0c0bf6b162f6d1061d913ecb39f1897463469da57e0dc70a8cf035e00c0a"
}

for node, expected in expected_pcaps.items():
    require(
        f"{node} PCAP SHA256",
        sha256(PCAP / f"{node}.pcap") == expected
    )

    log = (PCAP / f"{node}_capture.log").read_text()

    require(
        f"{node} kernel capture drops",
        "0 packets dropped by kernel" in log
    )

events = pd.read_csv(SOURCE / "pilot_events.csv")
baseline = pd.read_csv(SOURCE / "physical_baseline.csv")

require("Physical pilot sessions", len(events) == 10)
require("Unique pilot IDs", events.PilotID.is_unique)

events["Node"] = events["Node"].replace({"FIN": "FINANCE"})
baseline["Node"] = baseline["Node"].replace({"FIN": "FINANCE"})

# --------------------------------------------------
# 2. Extract UDP data packets
# --------------------------------------------------

print("\n=== PCAP EXTRACTION ===")

fields = [
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ip.id",
    "udp.srcport",
    "udp.dstport",
    "udp.length",
    "udp.payload"
]

def read_pcap(node):
    cmd = [
        "tshark", "-r", str(PCAP / f"{node}.pcap"),
        "-Y",
        "udp.length == 1388 && "
        "ip.dst == 192.168.50.10 && "
        "(udp.dstport == 5201 || udp.dstport == 5202)",
        "-T", "fields"
    ]

    for field in fields:
        cmd.extend(["-e", field])

    result = subprocess.run(
        cmd, capture_output=True, text=True, check=True
    )

    packets = []

    for line in result.stdout.splitlines():
        parts = line.split("\t")

        if len(parts) != len(fields):
            raise RuntimeError(f"Malformed PCAP row: {node}")

        frame, timestamp, src, dst, ipid, sport, dport, length, payload = parts

        raw = bytes.fromhex(payload.replace(":", ""))

        if len(raw) != 1380:
            raise RuntimeError("Unexpected UDP payload length")

        digest = hashlib.sha256(raw).hexdigest()

        packets.append({
            "Capture": node,
            "Frame": int(frame),
            "Time": Decimal(timestamp),
            "SourceIP": src,
            "DestinationIP": dst,
            "IP_ID": ipid,
            "SourcePort": int(sport),
            "DestinationPort": int(dport),
            "UDP_Length": int(length),
            "PayloadBytes": len(raw),
            "Sequence": int.from_bytes(raw[8:12], "big"),
            "PayloadSHA256": digest,
            "Key": (src, dst, int(sport), int(dport), digest)
        })

    print(node, "UDP data packets:", len(packets))
    return packets

captures = {
    node: read_pcap(node)
    for node in ["HR", "FINANCE", "DMZ"]
}

require("HR sender count", len(captures["HR"]) == 2320)
require("FINANCE sender count", len(captures["FINANCE"]) == 1160)
require("DMZ receiver count", len(captures["DMZ"]) == 2428)

# --------------------------------------------------
# 3. Associate sessions using sender flows
# --------------------------------------------------

print("\n=== SESSION IDENTIFICATION ===")

session_packets = {}

for node in ["HR", "FINANCE"]:

    node_events = events[
        events.Node == node
    ].sort_values("PilotStart_s")

    flows = defaultdict(list)

    for packet in captures[node]:
        flow = (
            packet["SourceIP"],
            packet["DestinationIP"],
            packet["SourcePort"],
            packet["DestinationPort"]
        )
        flows[flow].append(packet)

    ordered_flows = sorted(
        flows.values(),
        key=lambda packets: packets[0]["Time"]
    )

    require(
        f"{node} session flow count",
        len(ordered_flows) == len(node_events)
    )

    for (_, event), packets in zip(
        node_events.iterrows(), ordered_flows
    ):
        sid = event.PilotID

        require(
            f"{sid} source/destination mapping",
            all(
                p["SourceIP"] == event.SourceIP
                and p["DestinationIP"] == event.DestinationIP
                and p["DestinationPort"] == event.VirtualPort
                for p in packets
            )
        )

        require(
            f"{sid} UDP sequence",
            [p["Sequence"] for p in packets]
            == list(range(1, len(packets) + 1))
        )

        session_packets[sid] = packets

# --------------------------------------------------
# 4. Match sender and receiver packets
# --------------------------------------------------

print("\n=== PACKET MATCHING ===")

receiver_index = defaultdict(deque)

for packet in captures["DMZ"]:
    receiver_index[packet["Key"]].append(packet)

packet_rows = []
session_rows = []
warning_rows = []

for _, event in events.sort_values("PilotStart_s").iterrows():

    sid = event.PilotID
    node = event.Node

    folder = VERIFIED / node / "pilot_pilot02"

    data = json.loads(
        (folder / f"{sid}.json").read_text()
    )

    require(f"{sid} JSON error absent", not data.get("error"))

    test = data["start"]["test_start"]
    sent = data["end"]["sum_sent"]
    received = data["end"]["sum_received"]

    require(
        f"{sid} replay parameters",
        test["protocol"] == "UDP"
        and test["blksize"] == int(event.BlockSize_bytes)
        and test["duration"] == int(event.Duration_s)
        and test["target_bitrate"] == int(event.Target_bps)
        and test["num_streams"] == 1
        and test["interval"] == int(event.ReportInterval_s)
        and test["reverse"] == 0
    )

    execution = pd.read_csv(folder / "execution.csv")
    selected = execution[execution.session == sid]

    require(f"{sid} execution row", len(selected) == 1)

    execution_row = selected.iloc[0]

    require(
        f"{sid} exit code",
        execution_row.exit_code == 0
    )

    warning = (folder / f"{sid}.err").read_text().strip()

    if warning:
        warning_rows.append({
            "Session": sid,
            "Node": node,
            "Message": warning
        })

    tx_packets = session_packets[sid]

    matched = 0
    delays = []
    first_rx = None
    last_rx = None

    for tx in tx_packets:

        queue = receiver_index.get(tx["Key"])
        rx = queue.popleft() if queue else None

        delay = None

        if rx is not None:
            matched += 1
            delay = float(
                (rx["Time"] - tx["Time"]) * Decimal(1000)
            )
            delays.append(delay)

            if first_rx is None:
                first_rx = rx["Time"]

            last_rx = rx["Time"]

        packet_rows.append({
            "Session": sid,
            "Node": node,
            "Sequence": tx["Sequence"],
            "SourcePort": tx["SourcePort"],
            "DestinationPort": tx["DestinationPort"],
            "PayloadSHA256": tx["PayloadSHA256"],
            "TX_Frame": tx["Frame"],
            "RX_Frame": rx["Frame"] if rx else None,
            "TX_Time": str(tx["Time"]),
            "RX_Time": str(rx["Time"]) if rx else None,
            "TX_IP_ID": tx["IP_ID"],
            "RX_IP_ID": rx["IP_ID"] if rx else None,
            "Matched": rx is not None,
            "Delay_ms": delay
        })

    tx_count = len(tx_packets)
    lost = tx_count - matched

    json_tx = int(sent["packets"])
    json_rx = int(received["bytes"]) // int(event.BlockSize_bytes)

    check(f"{sid} TX PCAP vs JSON", tx_count == json_tx)
    check(f"{sid} RX PCAP vs JSON", matched == json_rx)
    check(
        f"{sid} loss PCAP vs JSON",
        lost == int(received["lost_packets"])
    )
    check(
        f"{sid} nonnegative delay",
        all(d >= 0 for d in delays)
    )

    session_rows.append({
        "Session": sid,
        "Node": node,
        "PhysicalSessionID": event.PhysicalSessionID,
        "Target_bps": event.Target_bps,
        "Scheduled_s": event.PilotStart_s,
        "ActualLocal_s": execution_row.actual_s,
        "LocalSchedulingError_s":
            execution_row.actual_s - event.PilotStart_s,
        "PhysicalSenderBytes": event.PhysicalSenderBytes,
        "VirtualSenderBytes": sent["bytes"],
        "PhysicalReceiverBytes": event.PhysicalReceiverBytes,
        "VirtualReceiverBytes": received["bytes"],
        "PhysicalSender_bps": event.PhysicalSender_bps,
        "VirtualSender_bps": sent["bits_per_second"],
        "PhysicalReceiver_bps": event.PhysicalReceiver_bps,
        "VirtualReceiver_bps": received["bits_per_second"],
        "PhysicalJitter_ms": event.PhysicalJitter_ms,
        "VirtualJitter_ms": received["jitter_ms"],
        "PhysicalLossPercent": event.PhysicalLossPercent,
        "VirtualLossPercent": received["lost_percent"],
        "PhysicalEstimatedTXPackets":
            event.PhysicalSenderBytes / event.BlockSize_bytes,
        "PhysicalEstimatedRXPackets":
            event.PhysicalReceiverBytes / event.BlockSize_bytes,
        "PCAP_TXPackets": tx_count,
        "PCAP_RXPackets": matched,
        "PCAP_LostPackets": lost,
        "PCAP_LossPercent": 100 * lost / tx_count,
        "JSON_TXPackets": json_tx,
        "JSON_RXPackets": json_rx,
        "MeanDelay_ms": np.mean(delays) if delays else np.nan,
        "MedianDelay_ms": np.median(delays) if delays else np.nan,
        "MinDelay_ms": np.min(delays) if delays else np.nan,
        "MaxDelay_ms": np.max(delays) if delays else np.nan,
        "P95Delay_ms": np.percentile(delays, 95) if delays else np.nan,
        "StdDelay_ms": np.std(delays) if delays else np.nan,
        "FirstTX_epoch": str(tx_packets[0]["Time"]),
        "LastTX_epoch": str(tx_packets[-1]["Time"]),
        "FirstRX_epoch": str(first_rx) if first_rx else None,
        "LastRX_epoch": str(last_rx) if last_rx else None
    })

sessions = pd.DataFrame(session_rows)
packets = pd.DataFrame(packet_rows)

unmatched_rx = sum(len(q) for q in receiver_index.values())

check("Unmatched receiver data packets", unmatched_rx == 0)
check("Total sender packets", len(packets) == 3480)
check("Total matched packets", packets.Matched.sum() == 2428)

sessions.to_csv(OUT / "session_comparison.csv", index=False)
packets.to_csv(OUT / "packet_matching.csv", index=False)

pd.DataFrame(warning_rows).to_csv(
    OUT / "session_warnings.csv", index=False
)

# --------------------------------------------------
# 5. Global timeline validation
# --------------------------------------------------

origin = min(
    Decimal(value) for value in sessions.FirstTX_epoch
)

sessions["ActualGlobal_s"] = [
    float(Decimal(value) - origin)
    for value in sessions.FirstTX_epoch
]

sessions["GlobalSchedulingError_s"] = (
    sessions.ActualGlobal_s - sessions.Scheduled_s
)

sessions[[
    "Session", "Node", "Scheduled_s",
    "ActualLocal_s", "ActualGlobal_s",
    "LocalSchedulingError_s", "GlobalSchedulingError_s"
]].to_csv(OUT / "timeline_validation.csv", index=False)

sessions.to_csv(OUT / "session_comparison.csv", index=False)

# --------------------------------------------------
# 6. Loss and delay statistics
# --------------------------------------------------

sessions[[
    "Session", "Node",
    "PCAP_TXPackets", "PCAP_RXPackets",
    "PCAP_LostPackets", "PCAP_LossPercent",
    "VirtualLossPercent"
]].to_csv(OUT / "packet_loss_localization.csv", index=False)

sessions[[
    "Session", "Node", "PCAP_RXPackets",
    "MeanDelay_ms", "MedianDelay_ms",
    "MinDelay_ms", "MaxDelay_ms",
    "P95Delay_ms", "StdDelay_ms"
]].to_csv(OUT / "delay_statistics.csv", index=False)

node_rows = []

for node, group in sessions.groupby("Node"):

    physical = baseline[baseline.Node == node].iloc[0]

    tx = int(group.PCAP_TXPackets.sum())
    rx = int(group.PCAP_RXPackets.sum())

    delays = packets.loc[
        (packets.Node == node) & packets.Matched,
        "Delay_ms"
    ].dropna()

    node_rows.append({
        "Node": node,
        "Sessions": len(group),
        "PhysicalEstimatedTXPackets":
            physical.EstimatedSenderPackets,
        "PhysicalEstimatedRXPackets":
            physical.EstimatedReceiverPackets,
        "VirtualTXPackets": tx,
        "VirtualRXPackets": rx,
        "LostPackets": tx - rx,
        "LossPercent": 100 * (tx - rx) / tx,
        "PhysicalMeanSender_bps":
            physical.MeanSender_bps,
        "VirtualMeanSender_bps":
            group.VirtualSender_bps.mean(),
        "PhysicalMeanReceiver_bps":
            physical.MeanReceiver_bps,
        "VirtualMeanReceiver_bps":
            group.VirtualReceiver_bps.mean(),
        "PhysicalMeanJitter_ms":
            physical.MeanJitter_ms,
        "VirtualMeanJitter_ms":
            group.VirtualJitter_ms.mean(),
        "MeanDelay_ms": delays.mean(),
        "P95Delay_ms": delays.quantile(0.95),
        "MaxDelay_ms": delays.max()
    })

nodes = pd.DataFrame(node_rows)
nodes.to_csv(OUT / "node_summary.csv", index=False)

# --------------------------------------------------
# 7. Physical vs virtual error metrics
# --------------------------------------------------

metrics = [
    "SenderBytes",
    "ReceiverBytes",
    "Sender_bps",
    "Receiver_bps",
    "Jitter_ms",
    "LossPercent"
]

errors = []

groups = [
    ("ALL", sessions),
    *list(sessions.groupby("Node"))
]

for node, group in groups:

    for metric in metrics:

        p = group[f"Physical{metric}"].to_numpy(dtype=float)
        v = group[f"Virtual{metric}"].to_numpy(dtype=float)

        error = v - p
        valid = p != 0

        errors.append({
            "Node": node,
            "Metric": metric,
            "Samples": len(group),
            "PhysicalMean": p.mean(),
            "VirtualMean": v.mean(),
            "Bias": error.mean(),
            "MAE": np.abs(error).mean(),
            "RMSE": np.sqrt(np.mean(error ** 2)),
            "MAPE_percent":
                np.mean(np.abs(error[valid] / p[valid])) * 100
                if valid.any() else np.nan,
            "MAPE_ValidSamples": int(valid.sum())
        })

pd.DataFrame(errors).to_csv(
    OUT / "error_metrics.csv", index=False
)

# --------------------------------------------------
# 8. Graphs
# --------------------------------------------------

print("\n=== GRAPH GENERATION ===")

plt.rcParams.update({
    "figure.dpi": 150,
    "font.size": 10
})

def save(name):
    plt.tight_layout()
    plt.savefig(OUT / name, dpi=180, bbox_inches="tight")
    plt.close()

x = np.arange(len(sessions))

for metric in metrics:

    plt.figure(figsize=(11, 5))

    plt.bar(
        x - 0.2,
        sessions[f"Physical{metric}"],
        width=0.4, label="Physical"
    )

    plt.bar(
        x + 0.2,
        sessions[f"Virtual{metric}"],
        width=0.4, label="Virtual"
    )

    plt.xticks(x, sessions.Session, rotation=30)
    plt.xlabel("Session")
    plt.ylabel(metric)
    plt.title(f"Physical vs Virtual: {metric}")
    plt.legend()
    plt.grid(axis="y", alpha=0.25)

    save(f"{metric}_comparison.png")

plt.figure(figsize=(11, 5))

plt.bar(
    x - 0.2, sessions.PCAP_TXPackets,
    width=0.4, label="Sender capture"
)

plt.bar(
    x + 0.2, sessions.PCAP_RXPackets,
    width=0.4, label="DMZ capture"
)

plt.xticks(x, sessions.Session, rotation=30)
plt.ylabel("UDP packets")
plt.title("Packet count at sender and receiver")
plt.legend()
plt.grid(axis="y", alpha=0.25)

save("packet_count_comparison.png")

plt.figure(figsize=(11, 5))

plt.bar(
    sessions.Session,
    sessions.PCAP_LossPercent
)

plt.xticks(rotation=30)
plt.ylabel("Packet loss (%)")
plt.title("Packet loss from multi-point capture")
plt.grid(axis="y", alpha=0.25)

save("packet_loss_localization.png")

plt.figure(figsize=(11, 5))

plt.plot(
    sessions.Session, sessions.MeanDelay_ms,
    marker="o", label="Mean delay"
)

plt.plot(
    sessions.Session, sessions.P95Delay_ms,
    marker="s", label="P95 delay"
)

plt.xticks(rotation=30)
plt.ylabel("Delay (ms)")
plt.title("Virtual network path delay")
plt.legend()
plt.grid(alpha=0.25)

save("delay_comparison.png")

plt.figure(figsize=(10, 5))

for node in ["HR", "FINANCE"]:

    values = packets.loc[
        (packets.Node == node) & packets.Matched,
        "Delay_ms"
    ].dropna().sort_values().to_numpy()

    if len(values):
        plt.step(
            values,
            np.arange(1, len(values) + 1) / len(values),
            label=node
        )

plt.xlabel("Delay (ms)")
plt.ylabel("Empirical cumulative probability")
plt.title("Packet delay distribution")
plt.legend()
plt.grid(alpha=0.25)

save("delay_cdf.png")

plt.figure(figsize=(11, 5))

plt.plot(
    sessions.Session,
    sessions.LocalSchedulingError_s,
    marker="o", label="Local error"
)

plt.plot(
    sessions.Session,
    sessions.GlobalSchedulingError_s,
    marker="s", label="Global capture error"
)

plt.axhline(0, linestyle="--", color="black")
plt.xticks(rotation=30)
plt.ylabel("Scheduling error (s)")
plt.title("Local and cross-node scheduling validation")
plt.legend()
plt.grid(alpha=0.25)

save("scheduling_error.png")

plt.figure(figsize=(13, 5))

for _, row in sessions.iterrows():

    level = 1 if row.Node == "HR" else 0

    plt.broken_barh(
        [(row.Scheduled_s, 40)],
        (level + 0.05, 0.30),
        facecolors="tab:blue"
    )

    duration = float(
        Decimal(row.LastTX_epoch)
        - Decimal(row.FirstTX_epoch)
    )

    plt.broken_barh(
        [(row.ActualGlobal_s, duration)],
        (level + 0.40, 0.30),
        facecolors="tab:orange"
    )

plt.yticks(
    [0.2, 0.55, 1.2, 1.55],
    ["FIN physical", "FIN virtual",
     "HR physical", "HR virtual"]
)

plt.xlabel("Time relative to first packet (s)")
plt.title("Physical schedule vs captured virtual timeline")
plt.grid(axis="x", alpha=0.25)

save("timeline_comparison.png")

# --------------------------------------------------
# 9. Final summary
# --------------------------------------------------

check_df = pd.DataFrame(checks)

check_df.to_csv(
    OUT / "analysis_checks.csv", index=False
)

tx_total = int(sessions.PCAP_TXPackets.sum())
rx_total = int(sessions.PCAP_RXPackets.sum())

summary = {
    "Status": "ANALYSIS_COMPLETED_PENDING_MODEL_ACCEPTANCE",
    "Sessions": len(sessions),
    "SenderPackets": tx_total,
    "ReceiverPackets": rx_total,
    "LostPackets": tx_total - rx_total,
    "LossPercent": 100 * (tx_total - rx_total) / tx_total,
    "UnmatchedReceiverPackets": unmatched_rx,
    "SessionsWithLoss":
        int((sessions.PCAP_LostPackets > 0).sum()),
    "LocalSchedulingMAE_s":
        float(sessions.LocalSchedulingError_s.abs().mean()),
    "GlobalSchedulingMAE_s":
        float(sessions.GlobalSchedulingError_s.abs().mean()),
    "GlobalSchedulingRMSE_s":
        float(np.sqrt(np.mean(
            sessions.GlobalSchedulingError_s ** 2
        ))),
    "TotalChecks": len(check_df),
    "PassedChecks": int((check_df.Status == "PASS").sum()),
    "FailedChecks": int((check_df.Status == "FAIL").sum()),
    "ASAvLicenseLimit_bps": 100000,
    "PhysicalSourceModified": False,
    "NetworkConfigurationModified": False,
    "FullReplayExecuted": False,
    "PhysicalOneWayDelayAvailable": False,
    "ModelAccepted": False
}

(OUT / "validation_summary.json").write_text(
    json.dumps(summary, indent=2)
)

print("\n=== NODE SUMMARY ===")
print(nodes.to_string(index=False))

print("\n=== VALIDATION SUMMARY ===")
print(json.dumps(summary, indent=2))

print("\nOUTPUT:", OUT)

