#!/usr/bin/env python3

import json
import hashlib
import subprocess
from pathlib import Path
from datetime import datetime
from decimal import Decimal
from collections import defaultdict

import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path.home() / "Desktop/Network_Digital_Twin"

BASE = ROOT / "results/pilot_replay/20261202_003553_730535"
RUN = ROOT / "results/pilot_runtime/collected_pilot03"

PCAP = RUN / "pilot03"
VERIFIED = RUN / "pilot03_verified"

OUT = (
    ROOT / "results/pilot03_multicapture_analysis"
    / datetime.now().strftime("%Y%m%d_%H%M%S_%f")
)

OUT.mkdir(parents=True, exist_ok=False)

checks = []

def check(name, condition):
    status = "PASS" if condition else "FAIL"
    checks.append({"Check": name, "Status": status})
    print(f"{status}: {name}")
    return condition

def require(name, condition):
    if not check(name, condition):
        pd.DataFrame(checks).to_csv(
            OUT / "analysis_checks.csv", index=False
        )
        raise RuntimeError(name)

def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def verify_manifest(folder, expected):
    lines = (folder / "SHA256SUMS").read_text().splitlines()

    require(
        f"{folder.name} manifest count",
        len(lines) == expected
    )

    for line in lines:
        digest, filename = line.split(maxsplit=1)
        filename = filename.lstrip("*")
        path = folder / filename

        require(
            f"SHA256 {filename}",
            path.is_file() and sha256(path) == digest
        )

print("\n=== SOURCE INTEGRITY ===")

verify_manifest(PCAP, 3)
verify_manifest(VERIFIED, 22)

for node in ["HR", "FINANCE", "DMZ"]:
    log = (PCAP / f"{node}_capture.log").read_text()

    require(
        f"{node} kernel capture drops",
        "0 packets dropped by kernel" in log
    )

events = pd.read_csv(BASE / "pilot_events.csv")

events["Node"] = events["Node"].replace(
    {"FIN": "FINANCE"}
)

require("Physical pilot sessions", len(events) == 10)
require("Unique session IDs", events.PilotID.is_unique)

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
    "udp.payload",
    "frame.len"
]

def extract(node):
    command = [
        "tshark",
        "-r", str(PCAP / f"{node}.pcap"),
        "-Y",
        "udp.length == 1388 && "
        "(udp.dstport == 5201 || udp.dstport == 5202)",
        "-T", "fields"
    ]

    for field in fields:
        command += ["-e", field]

    output = subprocess.check_output(
        command, text=True
    )

    packets = []

    for line in output.splitlines():
        p = line.split("\t")

        if len(p) != 10:
            raise RuntimeError("Invalid tshark row")

        payload = bytes.fromhex(p[8].replace(":", ""))

        if len(payload) != 1380:
            raise RuntimeError("Unexpected UDP payload size")

        packet = {
            "Capture": node,
            "Frame": int(p[0]),
            "Time": Decimal(p[1]),
            "SourceIP": p[2],
            "DestinationIP": p[3],
            "IP_ID": p[4],
            "SourcePort": int(p[5]),
            "DestinationPort": int(p[6]),
            "UDPLength": int(p[7]),
            "PayloadHash": hashlib.sha256(payload).hexdigest(),
            "Sequence": int.from_bytes(payload[8:12], "big"),
            "FrameLength": int(p[9])
        }

        packets.append(packet)

    packets.sort(key=lambda x: x["Time"])

    print(node, "UDP packets:", len(packets))
    return packets

captures = {
    node: extract(node)
    for node in ["HR", "FINANCE", "DMZ"]
}

require("HR packet count", len(captures["HR"]) == 2320)
require("FINANCE packet count", len(captures["FINANCE"]) == 1160)
require("DMZ packet count", len(captures["DMZ"]) == 3006)

def packet_key(p):
    return (
        p["SourceIP"],
        p["DestinationIP"],
        p["SourcePort"],
        p["DestinationPort"],
        p["PayloadHash"]
    )

rx_index = defaultdict(list)

for p in captures["DMZ"]:
    rx_index[packet_key(p)].append(p)

used_rx = set()
sessions = []
matching = []
timelines = []
sequence_rows = []
delay_rows = []

origin = captures["HR"][0]["Time"]

print("\n=== SESSION AND PACKET MATCHING ===")

for node in ["HR", "FINANCE"]:

    node_events = events[
        events.Node == node
    ].sort_values("PilotStart_s")

    groups = defaultdict(list)

    for packet in captures[node]:
        key = (
            packet["SourceIP"],
            packet["DestinationIP"],
            packet["SourcePort"],
            packet["DestinationPort"]
        )
        groups[key].append(packet)

    flows = sorted(
        groups.values(),
        key=lambda x: x[0]["Time"]
    )

    require(
        f"{node} flow count",
        len(flows) == len(node_events) == 5
    )

    folder = VERIFIED / node / "pilot_pilot03"

    execution = pd.read_csv(folder / "execution.csv")

    for (_, event), tx in zip(
        node_events.iterrows(), flows
    ):

        sid = event.PilotID
        block = int(event.BlockSize_bytes)

        data = json.loads(
            (folder / f"{sid}.json").read_text()
        )

        require(
            f"{sid} JSON valid",
            not data.get("error")
        )

        test = data["start"]["test_start"]

        require(
            f"{sid} replay parameters",
            test["protocol"] == "UDP"
            and test["blksize"] == block
            and test["duration"] == int(event.Duration_s)
            and test["target_bitrate"] == int(event.Target_bps)
            and test["num_streams"] == 1
        )

        require(
            f"{sid} source/destination",
            all(
                p["SourceIP"] == event.SourceIP
                and p["DestinationIP"] == event.DestinationIP
                and p["DestinationPort"] == int(event.VirtualPort)
                for p in tx
            )
        )

        sent = data["end"]["sum_sent"]
        received = data["end"]["sum_received"]

        exe = execution[execution.session == sid]

        require(f"{sid} execution row", len(exe) == 1)

        exe = exe.iloc[0]

        require(f"{sid} exit code", exe.exit_code == 0)

        tx_sequences = {p["Sequence"] for p in tx}

        require(
            f"{sid} sender sequence",
            len(tx_sequences) == len(tx)
            and tx_sequences == set(range(1, len(tx) + 1))
        )

        delays = []
        rx_sequences = set()
        missing = []
        matched_rx = []

        for p in tx:

            candidates = [
                r for r in rx_index[packet_key(p)]
                if r["Frame"] not in used_rx
            ]

            require_unique = len(candidates) <= 1

            if not require_unique:
                raise RuntimeError(
                    f"Ambiguous packet match: {sid}"
                )

            if candidates:
                r = candidates[0]
                used_rx.add(r["Frame"])

                delay = float(
                    (r["Time"] - p["Time"]) * 1000
                )

                delays.append(delay)
                rx_sequences.add(p["Sequence"])
                matched_rx.append(r)

                matching.append({
                    "Session": sid,
                    "Node": node,
                    "Sequence": p["Sequence"],
                    "TXFrame": p["Frame"],
                    "RXFrame": r["Frame"],
                    "TXTime": str(p["Time"]),
                    "RXTime": str(r["Time"]),
                    "Delay_ms": delay,
                    "Status": "MATCHED"
                })

            else:
                missing.append(p["Sequence"])

                matching.append({
                    "Session": sid,
                    "Node": node,
                    "Sequence": p["Sequence"],
                    "TXFrame": p["Frame"],
                    "RXFrame": None,
                    "TXTime": str(p["Time"]),
                    "RXTime": None,
                    "Delay_ms": None,
                    "Status": "NOT_OBSERVED_AT_DMZ"
                })

        tx_count = len(tx)
        rx_count = len(matched_rx)
        lost = tx_count - rx_count
        loss_pct = 100 * lost / tx_count

        require(
            f"{sid} TX PCAP vs JSON",
            tx_count == sent["packets"]
        )

        require(
            f"{sid} RX PCAP vs JSON bytes",
            rx_count * block == received["bytes"]
        )

        check(
            f"{sid} nonnegative delay",
            all(d >= 0 for d in delays)
        )

        rx_max = max(rx_sequences, default=0)
        tx_max = max(tx_sequences)

        trailing_loss = tx_max - rx_max

        json_loss = int(received["lost_packets"])
        json_reported = int(received["packets"])

        if lost == json_loss:
            loss_status = "EXACT"

        elif (
            lost - json_loss == trailing_loss
            and json_reported == rx_max
            and json_loss == rx_max - rx_count
        ):
            loss_status = "EXPLAINED_TRAILING_LOSS"

        else:
            loss_status = "UNEXPLAINED"

        check(
            f"{sid} loss reconciliation",
            loss_status != "UNEXPLAINED"
        )

        sequence_rows.append({
            "Session": sid,
            "Node": node,
            "TXMaxSequence": tx_max,
            "RXMaxSequence": rx_max,
            "TrailingLostPackets": trailing_loss,
            "PCAPLostPackets": lost,
            "JSONLostPackets": json_loss,
            "Difference": lost - json_loss,
            "FinalPacketLost": tx_max not in rx_sequences,
            "MissingSequences": ",".join(map(str, missing)),
            "Status": loss_status
        })

        tx_times = np.array([
            float(p["Time"] - tx[0]["Time"])
            for p in tx
        ])

        tx_iat = np.diff(tx_times) * 1000

        matched_rx.sort(key=lambda x: x["Time"])

        rx_times = np.array([
            float(p["Time"] - matched_rx[0]["Time"])
            for p in matched_rx
        ]) if matched_rx else np.array([])

        rx_iat = np.diff(rx_times) * 1000

        actual_global = float(tx[0]["Time"] - origin)

        local_error = (
            float(exe.actual_s) - float(event.PilotStart_s)
        )

        global_error = (
            actual_global - float(event.PilotStart_s)
        )

        timelines.append({
            "Session": sid,
            "Node": node,
            "Scheduled_s": event.PilotStart_s,
            "ActualLocal_s": exe.actual_s,
            "ActualGlobal_s": actual_global,
            "LocalSchedulingError_s": local_error,
            "GlobalSchedulingError_s": global_error
        })

        delay_rows.append({
            "Session": sid,
            "Node": node,
            "MatchedPackets": len(delays),
            "MeanDelay_ms": np.mean(delays) if delays else np.nan,
            "MedianDelay_ms": np.median(delays) if delays else np.nan,
            "P95Delay_ms": np.percentile(delays, 95) if delays else np.nan,
            "MaxDelay_ms": max(delays) if delays else np.nan
        })

        sessions.append({
            "Session": sid,
            "PhysicalSessionID": event.PhysicalSessionID,
            "Node": node,
            "Target_bps": event.Target_bps,
            "BlockSize_bytes": block,

            "PhysicalTXPackets": event.PhysicalSenderBytes / block,
            "PhysicalRXPackets": event.PhysicalReceiverBytes / block,

            "PCAP_TXPackets": tx_count,
            "PCAP_RXPackets": rx_count,
            "PCAP_LostPackets": lost,
            "PCAP_LossPercent": loss_pct,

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
            "JSONLossPercent": received["lost_percent"],

            "PhysicalDuration_s": event.Duration_s,
            "VirtualDuration_s": sent["seconds"],

            "MeanTXFrameLength_bytes": np.mean(
                [p["FrameLength"] for p in tx]
            ),

            "MeanTXIAT_ms": np.mean(tx_iat) if len(tx_iat) else np.nan,
            "MeanRXIAT_ms": np.mean(rx_iat) if len(rx_iat) else np.nan,

            "MeanDelay_ms": np.mean(delays) if delays else np.nan,
            "P95Delay_ms": np.percentile(delays, 95) if delays else np.nan,

            "FirstTX_epoch": str(tx[0]["Time"]),
            "LastTX_epoch": str(tx[-1]["Time"]),

            "LossReconciliation": loss_status
        })

df = pd.DataFrame(sessions).sort_values("Session")
timeline = pd.DataFrame(timelines).sort_values("Session")
matches = pd.DataFrame(matching)
delays_df = pd.DataFrame(delay_rows)

check("Total sender packets", df.PCAP_TXPackets.sum() == 3480)
check("Total matched packets", df.PCAP_RXPackets.sum() == 3006)
check("Unmatched receiver packets", len(used_rx) == len(captures["DMZ"]))

df.to_csv(OUT / "session_comparison.csv", index=False)
timeline.to_csv(OUT / "timeline_validation.csv", index=False)
matches.to_csv(OUT / "packet_matching.csv", index=False)

pd.DataFrame(sequence_rows).to_csv(
    OUT / "udp_sequence_validation.csv", index=False
)

delays_df.to_csv(
    OUT / "delay_statistics.csv", index=False
)

df[[
    "Session", "Node",
    "PCAP_TXPackets", "PCAP_RXPackets",
    "PCAP_LostPackets", "PCAP_LossPercent",
    "JSONLossPercent", "LossReconciliation"
]].to_csv(
    OUT / "packet_loss_localization.csv", index=False
)

print("\n=== SESSION OVERLAP ===")

overlap_rows = []

for _, h in df[df.Node == "HR"].iterrows():

    for _, f in df[df.Node == "FINANCE"].iterrows():

        start = max(
            Decimal(h.FirstTX_epoch),
            Decimal(f.FirstTX_epoch)
        )

        end = min(
            Decimal(h.LastTX_epoch),
            Decimal(f.LastTX_epoch)
        )

        overlap = max(Decimal(0), end - start)

        if overlap > 0:
            overlap_rows.append({
                "HRSession": h.Session,
                "FINSession": f.Session,
                "Overlap_s": float(overlap)
            })

overlap_df = pd.DataFrame(
    overlap_rows,
    columns=["HRSession", "FINSession", "Overlap_s"]
)

overlap_df.to_csv(
    OUT / "session_overlap.csv", index=False
)

total_overlap = float(overlap_df.Overlap_s.sum())

print("Total observed overlap:", total_overlap, "s")

print("\n=== NODE SUMMARY ===")

node_rows = []

for node, g in df.groupby("Node"):

    tx = int(g.PCAP_TXPackets.sum())
    rx = int(g.PCAP_RXPackets.sum())

    node_delays = matches[
        (matches.Node == node)
        & (matches.Status == "MATCHED")
    ].Delay_ms.dropna()

    node_rows.append({
        "Node": node,
        "Sessions": len(g),
        "PhysicalTXPackets": g.PhysicalTXPackets.sum(),
        "PhysicalRXPackets": g.PhysicalRXPackets.sum(),
        "VirtualTXPackets": tx,
        "VirtualRXPackets": rx,
        "LostPackets": tx - rx,
        "LossPercent": 100 * (tx - rx) / tx,

        "PhysicalMeanSender_bps": g.PhysicalSender_bps.mean(),
        "VirtualMeanSender_bps": g.VirtualSender_bps.mean(),
        "PhysicalMeanReceiver_bps": g.PhysicalReceiver_bps.mean(),
        "VirtualMeanReceiver_bps": g.VirtualReceiver_bps.mean(),

        "PhysicalMeanJitter_ms": g.PhysicalJitter_ms.mean(),
        "VirtualMeanJitter_ms": g.VirtualJitter_ms.mean(),

        "MeanDelay_ms": node_delays.mean(),
        "P95Delay_ms": node_delays.quantile(0.95),
        "MaxDelay_ms": node_delays.max()
    })

nodes = pd.DataFrame(node_rows)
nodes.to_csv(OUT / "node_summary.csv", index=False)

print(nodes.to_string(index=False))

print("\n=== ERROR METRICS ===")

metrics = [
    ("SenderThroughput", "PhysicalSender_bps", "VirtualSender_bps", "bps"),
    ("ReceiverThroughput", "PhysicalReceiver_bps", "VirtualReceiver_bps", "bps"),
    ("SenderBytes", "PhysicalSenderBytes", "VirtualSenderBytes", "bytes"),
    ("ReceiverBytes", "PhysicalReceiverBytes", "VirtualReceiverBytes", "bytes"),
    ("TXPackets", "PhysicalTXPackets", "PCAP_TXPackets", "packets"),
    ("RXPackets", "PhysicalRXPackets", "PCAP_RXPackets", "packets"),
    ("Jitter", "PhysicalJitter_ms", "VirtualJitter_ms", "ms"),
    ("Loss", "PhysicalLossPercent", "PCAP_LossPercent", "percentage points")
]

errors = []

for node, g in list(df.groupby("Node")) + [("ALL", df)]:

    for metric, physical, virtual, unit in metrics:

        p = g[physical].to_numpy(dtype=float)
        v = g[virtual].to_numpy(dtype=float)

        error = v - p
        nonzero = p != 0

        errors.append({
            "Node": node,
            "Metric": metric,
            "Unit": unit,
            "MAE": np.mean(np.abs(error)),
            "RMSE": np.sqrt(np.mean(error ** 2)),
            "Bias": np.mean(error),
            "MAPE_percent": (
                np.mean(
                    np.abs(error[nonzero] / p[nonzero])
                ) * 100
                if nonzero.any() else np.nan
            ),
            "RelativeErrorValidSessions": int(nonzero.sum())
        })

pd.DataFrame(errors).to_csv(
    OUT / "error_metrics.csv", index=False
)

print("\n=== FIREWALL COUNTERS ===")

counter_data = [
    ("RateExceeded", 1587, 2080),
    ("DMZDroppedPackets", 1587, 2072),
    ("ACLDrop", 2071, 2085),
    ("DMZInputPackets", 1726, 2032),
    ("DMZOutputPackets", 7074, 10385),
    ("DMZInputErrors", 70, 89),
    ("DMZOutputErrors", 0, 0)
]

counters = pd.DataFrame(
    counter_data,
    columns=["Counter", "Before", "After"]
)

counters["Delta"] = counters.After - counters.Before

counters.to_csv(
    OUT / "firewall_counter_delta.csv", index=False
)

print(counters.to_string(index=False))

print("\n=== GRAPH GENERATION ===")

x = np.arange(len(df))

for metric, physical, virtual, unit in metrics:

    fig, ax = plt.subplots(figsize=(12, 5))

    ax.bar(
        x - 0.2, df[physical], 0.4,
        label="Physical"
    )

    ax.bar(
        x + 0.2, df[virtual], 0.4,
        label="Virtual"
    )

    ax.set_xticks(x)
    ax.set_xticklabels(df.Session, rotation=45)
    ax.set_ylabel(unit)
    ax.set_title(f"Pilot 03 - {metric}")
    ax.legend()
    ax.grid(axis="y", alpha=0.25)

    fig.tight_layout()
    fig.savefig(OUT / f"{metric}_comparison.png", dpi=200)
    plt.close(fig)

fig, ax = plt.subplots(figsize=(12, 5))

ax.plot(
    timeline.Session,
    timeline.LocalSchedulingError_s,
    marker="o", label="Local error"
)

ax.plot(
    timeline.Session,
    timeline.GlobalSchedulingError_s,
    marker="s", label="Global error"
)

ax.axhline(0, linestyle="--")
ax.set_ylabel("Scheduling error (s)")
ax.tick_params(axis="x", rotation=45)
ax.legend()
ax.grid(alpha=0.25)

fig.tight_layout()
fig.savefig(OUT / "scheduling_error.png", dpi=200)
plt.close(fig)

fig, ax = plt.subplots(figsize=(13, 5))

for _, row in df.iterrows():

    plan = events[
        events.PilotID == row.Session
    ].iloc[0]

    actual = timeline[
        timeline.Session == row.Session
    ].iloc[0]

    y = 3 if row.Node == "HR" else 1

    ax.barh(
        y,
        plan.Duration_s,
        left=plan.PilotStart_s,
        height=0.35
    )

    ax.barh(
        y - 0.45,
        float(
            Decimal(row.LastTX_epoch)
            - Decimal(row.FirstTX_epoch)
        ),
        left=actual.ActualGlobal_s,
        height=0.35
    )

ax.set_yticks([3, 2.55, 1, 0.55])
ax.set_yticklabels([
    "HR physical", "HR virtual",
    "FIN physical", "FIN virtual"
])

ax.set_xlabel("Relative time (s)")
ax.set_title("Physical vs virtual session timeline")
ax.grid(axis="x", alpha=0.25)

fig.tight_layout()
fig.savefig(OUT / "timeline_comparison.png", dpi=200)
plt.close(fig)

pilot_comparison = pd.DataFrame([
    {
        "Pilot": "Physical",
        "TX": 3480, "RX": 3480,
        "HRLossPercent": 0,
        "FINLossPercent": 0,
        "GlobalMAE_s": np.nan,
        "Overlap_s": 0
    },
    {
        "Pilot": "Pilot01",
        "TX": 3480, "RX": 3005,
        "HRLossPercent": 475 / 2320 * 100,
        "FINLossPercent": 0,
        "GlobalMAE_s": np.nan,
        "Overlap_s": np.nan
    },
    {
        "Pilot": "Pilot02",
        "TX": 3480, "RX": 2428,
        "HRLossPercent": 655 / 2320 * 100,
        "FINLossPercent": 397 / 1160 * 100,
        "GlobalMAE_s": 30.9987956,
        "Overlap_s": 97.211
    },
    {
        "Pilot": "Pilot03",
        "TX": int(df.PCAP_TXPackets.sum()),
        "RX": int(df.PCAP_RXPackets.sum()),
        "HRLossPercent": float(
            nodes[nodes.Node == "HR"].LossPercent.iloc[0]
        ),
        "FINLossPercent": float(
            nodes[nodes.Node == "FINANCE"].LossPercent.iloc[0]
        ),
        "GlobalMAE_s": float(
            timeline.GlobalSchedulingError_s.abs().mean()
        ),
        "Overlap_s": total_overlap
    }
])

pilot_comparison["LostPackets"] = (
    pilot_comparison.TX - pilot_comparison.RX
)

pilot_comparison["TotalLossPercent"] = (
    pilot_comparison.LostPackets / pilot_comparison.TX * 100
)

pilot_comparison.to_csv(
    OUT / "pilot_comparison.csv", index=False
)

ax = pilot_comparison.set_index("Pilot")[
    ["HRLossPercent", "FINLossPercent", "TotalLossPercent"]
].plot.bar(figsize=(10, 5))

ax.set_ylabel("Packet loss (%)")
ax.set_title("Physical and pilot packet loss comparison")
ax.tick_params(axis="x", rotation=0)
ax.grid(axis="y", alpha=0.25)

plt.tight_layout()
plt.savefig(OUT / "pilot_loss_comparison.png", dpi=200)
plt.close()

local_mae = float(
    timeline.LocalSchedulingError_s.abs().mean()
)

global_mae = float(
    timeline.GlobalSchedulingError_s.abs().mean()
)

global_rmse = float(np.sqrt(
    np.mean(timeline.GlobalSchedulingError_s ** 2)
))

check("Global scheduling MAE below 1s", global_mae < 1)
check("No observed UDP session overlap", total_overlap == 0)

checks_df = pd.DataFrame(checks)

checks_df.to_csv(
    OUT / "analysis_checks.csv", index=False
)

summary = {
    "Status": "ANALYSIS_COMPLETED_PENDING_MODEL_ACCEPTANCE",
    "Sessions": len(df),
    "SenderPackets": int(df.PCAP_TXPackets.sum()),
    "ReceiverPackets": int(df.PCAP_RXPackets.sum()),
    "LostPackets": int(df.PCAP_LostPackets.sum()),
    "LossPercent": float(
        100 * df.PCAP_LostPackets.sum()
        / df.PCAP_TXPackets.sum()
    ),
    "UnmatchedReceiverPackets": len(captures["DMZ"]) - len(used_rx),
    "LocalSchedulingMAE_s": local_mae,
    "GlobalSchedulingMAE_s": global_mae,
    "GlobalSchedulingRMSE_s": global_rmse,
    "ObservedSessionOverlap_s": total_overlap,
    "PhysicalExpectedOverlap_s": 0,
    "SchedulingTargetMet": global_mae < 1 and total_overlap == 0,
    "RateExceededDelta": 493,
    "DMZDropDelta": 485,
    "ASAvLicenseLimit_bps": 100000,
    "PhysicalOneWayDelayAvailable": False,
    "FullReplayExecuted": False,
    "PhysicalSourceModified": False,
    "NetworkConfigurationModified": False,
    "ModelAccepted": False,
    "TotalChecks": len(checks_df),
    "PassedChecks": int((checks_df.Status == "PASS").sum()),
    "FailedChecks": int((checks_df.Status == "FAIL").sum())
}

(OUT / "validation_summary.json").write_text(
    json.dumps(summary, indent=2)
)

print("\n=== PILOT COMPARISON ===")
print(pilot_comparison.to_string(index=False))

print("\n=== VALIDATION SUMMARY ===")
print(json.dumps(summary, indent=2))

print("\nOUTPUT:", OUT)

