#!/usr/bin/env python3

import json
import subprocess
import hashlib
from pathlib import Path
from datetime import datetime

import numpy as np
import pandas as pd

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path.home() / "Desktop/Network_Digital_Twin"

SOURCE = ROOT / "results/pilot_replay/20261202_003553_730535"

RUNTIME = ROOT / "results/pilot_runtime/collected_pilot01"

OUT = ROOT / "results/pilot_validation" / datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

OUT.mkdir(parents=True, exist_ok=False)

PCAP = RUNTIME / "DMZ/pilot01.pcap"

checks = []

def check(name, condition):
    status = "PASS" if condition else "FAIL"
    checks.append({"Check": name, "Status": status})
    print(f"{status}: {name}")
    if not condition:
        raise RuntimeError(name)

print("=== SOURCE VERIFICATION ===")

subprocess.run(
    ["sha256sum", "-c", "SHA256SUMS"],
    cwd=RUNTIME,
    check=True
)

pcap_hash = hashlib.sha256(PCAP.read_bytes()).hexdigest()

check(
    "Original PCAP hash",
    pcap_hash ==
    "2b2938027e1e9caa755ed5cec4a62e6a9f4bffe276cb82f1c5fb0a15a1f5987e"
)

physical = pd.read_csv(SOURCE / "pilot_events.csv")

check("Physical sessions = 10", len(physical) == 10)
check("Unique physical session IDs", physical.PilotID.is_unique)

print("\n=== JSON AND EXECUTION ANALYSIS ===")

rows = []
warnings = []

for folder, node in [("HR", "HR"), ("FINANCE", "FIN")]:
    path = RUNTIME / folder / "pilot_pilot01"

    execution = pd.read_csv(path / "execution.csv")

    check(f"{node} execution count = 5", len(execution) == 5)
    check(f"{node} unique sessions", execution.session.is_unique)
    check(f"{node} exit codes", execution.exit_code.eq(0).all())

    for _, e in execution.iterrows():

        sid = e["session"]

        p = physical.loc[physical.PilotID == sid]

        check(f"{sid} physical mapping", len(p) == 1)

        p = p.iloc[0]

        data = json.loads((path / f"{sid}.json").read_text())

        check(f"{sid} JSON error", not data.get("error"))

        start = data["start"]
        test = start["test_start"]
        connection = start["connected"][0]

        sent = data["end"]["sum_sent"]
        recv = data["end"]["sum_received"]

        check(
            f"{sid} replay parameters",
            test["protocol"] == p.Protocol
            and test["blksize"] == p.BlockSize_bytes
            and test["duration"] == p.Duration_s
            and test["target_bitrate"] == p.Target_bps
            and connection["local_host"] == p.SourceIP
            and connection["remote_host"] == p.DestinationIP
            and connection["remote_port"] == p.VirtualPort
            and test["num_streams"] == 1
            and test["reverse"] == 0
        )

        err = (path / f"{sid}.err").read_text().strip()

        warnings.append({
            "Session": sid,
            "Node": node,
            "Message": err
        })

        block = int(test["blksize"])

        rows.append({
            "Session": sid,
            "PhysicalSessionID": p.PhysicalSessionID,
            "Node": node,
            "SourceIP": connection["local_host"],
            "DestinationIP": connection["remote_host"],
            "SourcePort": connection["local_port"],
            "DestinationPort": connection["remote_port"],
            "Target_bps": p.Target_bps,
            "BlockSize_bytes": block,

            "PhysicalSender_bps": p.PhysicalSender_bps,
            "VirtualSender_bps": sent["bits_per_second"],

            "PhysicalReceiver_bps": p.PhysicalReceiver_bps,
            "VirtualReceiver_bps": recv["bits_per_second"],

            "PhysicalSenderBytes": p.PhysicalSenderBytes,
            "VirtualSenderBytes": sent["bytes"],

            "PhysicalReceiverBytes": p.PhysicalReceiverBytes,
            "VirtualReceiverBytes": recv["bytes"],

            "PhysicalSenderPackets_est": p.PhysicalSenderBytes / block,
            "PhysicalReceiverPackets_est": p.PhysicalReceiverBytes / block,

            "VirtualSenderPackets": sent["packets"],
            "VirtualReceiverPackets_est": recv["bytes"] / block,
            "IperfReceiverReportedPackets": recv["packets"],
            "VirtualLostPackets": recv["lost_packets"],

            "PhysicalLossPercent": p.PhysicalLossPercent,
            "VirtualLossPercent": recv["lost_percent"],

            "PhysicalJitter_ms": p.PhysicalJitter_ms,
            "VirtualJitter_ms": recv["jitter_ms"],

            "PhysicalDuration_s": p.Duration_s,
            "VirtualDuration_s": sent["seconds"],

            "Scheduled_s": e.scheduled_s,
            "Actual_s": e.actual_s,
            "End_s": e.end_s,
            "SchedulingError_s": e.actual_s - e.scheduled_s,

            "ClientCPU_percent":
                data["end"]["cpu_utilization_percent"]["host_total"],

            "ServerCPU_percent":
                data["end"]["cpu_utilization_percent"]["remote_total"],

            "ExitCode": e.exit_code
        })

df = pd.DataFrame(rows).sort_values("Session").reset_index(drop=True)

check("Virtual sessions = 10", len(df) == 10)
check("Unique virtual sessions", df.Session.is_unique)

pd.DataFrame(warnings).to_csv(
    OUT / "session_warnings.csv", index=False
)

print("\n=== PCAP ANALYSIS ===")

fields = [
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "ip.src",
    "ip.dst",
    "udp.srcport",
    "udp.dstport",
    "udp.length"
]

cmd = [
    "tshark", "-n", "-r", str(PCAP),
    "-Y", "udp && ip",
    "-T", "fields",
    "-E", "header=y",
    "-E", "separator=,",
    "-E", "occurrence=f"
]

for field in fields:
    cmd.extend(["-e", field])

packet_file = OUT / "udp_packets.csv"

with packet_file.open("w") as f:
    subprocess.run(cmd, stdout=f, check=True)

packets = pd.read_csv(packet_file)

print("Total captured UDP frames:", len(packets))

packet_rows = []
matched_frames = set()

for _, r in df.iterrows():

    # Match exact session flow and full-size UDP data.
    flow = packets[
        (packets["ip.src"] == r.SourceIP)
        & (packets["ip.dst"] == r.DestinationIP)
        & (packets["udp.srcport"] == r.SourcePort)
        & (packets["udp.dstport"] == r.DestinationPort)
        & (packets["udp.length"] == r.BlockSize_bytes + 8)
    ].sort_values("frame.time_epoch")

    frame_ids = set(flow["frame.number"])

    check(
        f"{r.Session} non-overlapping PCAP mapping",
        not bool(frame_ids & matched_frames)
    )

    matched_frames.update(frame_ids)

    times = flow["frame.time_epoch"].to_numpy(dtype=float)
    iat = np.diff(times) * 1000

    count = len(flow)

    packet_rows.append({
        "Session": r.Session,
        "Node": r.Node,
        "PCAP_DataPackets": count,

        "PCAP_PayloadBytes":
            int((flow["udp.length"] - 8).sum()),

        "PCAP_MeanFrameLength_bytes":
            flow["frame.len"].mean(),

        "PCAP_MeanIAT_ms":
            np.mean(iat) if len(iat) else np.nan,

        "PCAP_P95IAT_ms":
            np.percentile(iat, 95) if len(iat) else np.nan,

        "PCAP_FirstPacketEpoch":
            times[0] if count else np.nan,

        "PCAP_LastPacketEpoch":
            times[-1] if count else np.nan,

        "PCAP_DataSpan_s":
            times[-1] - times[0] if count > 1 else np.nan,

        "PCAP_vs_IperfReceiverPacketDifference":
            count - r.VirtualReceiverPackets_est
    })

packet_stats = pd.DataFrame(packet_rows)

packet_stats.to_csv(
    OUT / "packet_statistics.csv", index=False
)

df = df.merge(
    packet_stats.drop(columns=["Node"]),
    on="Session",
    validate="one_to_one"
)

# Common DMZ capture clock, relative to first HR data packet.
origin = df.loc[
    df.Session == "pilot_01", "PCAP_FirstPacketEpoch"
].iloc[0]

df["PCAP_RelativeStart_s"] = df.PCAP_FirstPacketEpoch - origin

df["PCAP_TimelineError_s"] = (
    df.PCAP_RelativeStart_s - df.Scheduled_s
)

print("\n=== PHYSICAL VS VIRTUAL ===")

metrics = [
    "Sender_bps",
    "Receiver_bps",
    "SenderBytes",
    "ReceiverBytes",
    "Jitter_ms",
    "LossPercent",
    "Duration_s"
]

for metric in metrics:

    p = df[f"Physical{metric}"]
    v = df[f"Virtual{metric}"]

    df[f"AE_{metric}"] = (v - p).abs()

    df[f"RE_{metric}_percent"] = (
        df[f"AE_{metric}"]
        .div(p.abs().replace(0, np.nan)) * 100
    )

df.to_csv(
    OUT / "session_comparison.csv",
    index=False
)

error_rows = []
summary_rows = []

for node in ["HR", "FIN", "ALL"]:

    group = df if node == "ALL" else df[df.Node == node]

    for metric in metrics:

        p = group[f"Physical{metric}"]
        v = group[f"Virtual{metric}"]

        error = v - p

        relative = group[f"RE_{metric}_percent"]

        error_rows.append({
            "Node": node,
            "Metric": metric,
            "Samples": len(group),
            "PhysicalMean": p.mean(),
            "VirtualMean": v.mean(),
            "MAE": error.abs().mean(),
            "RMSE": np.sqrt(np.mean(error ** 2)),
            "MAPE_percent": relative.mean(),
            "RelativeErrorValidSamples": relative.notna().sum()
        })

    summary_rows.append({
        "Node": node,
        "Sessions": len(group),

        "PhysicalSenderMean_bps":
            group.PhysicalSender_bps.mean(),

        "VirtualSenderMean_bps":
            group.VirtualSender_bps.mean(),

        "PhysicalReceiverMean_bps":
            group.PhysicalReceiver_bps.mean(),

        "VirtualReceiverMean_bps":
            group.VirtualReceiver_bps.mean(),

        "PhysicalMeanJitter_ms":
            group.PhysicalJitter_ms.mean(),

        "VirtualMeanJitter_ms":
            group.VirtualJitter_ms.mean(),

        "PhysicalMeanLoss_percent":
            group.PhysicalLossPercent.mean(),

        "VirtualMeanLoss_percent":
            group.VirtualLossPercent.mean(),

        "VirtualWeightedLoss_percent":
            group.VirtualLostPackets.sum()
            / group.VirtualSenderPackets.sum() * 100,

        "PhysicalSenderBytes":
            group.PhysicalSenderBytes.sum(),

        "VirtualSenderBytes":
            group.VirtualSenderBytes.sum(),

        "PhysicalReceiverBytes":
            group.PhysicalReceiverBytes.sum(),

        "VirtualReceiverBytes":
            group.VirtualReceiverBytes.sum(),

        "VirtualSenderPackets":
            group.VirtualSenderPackets.sum(),

        "VirtualLostPackets":
            group.VirtualLostPackets.sum(),

        "PCAP_DataPackets":
            group.PCAP_DataPackets.sum(),

        "SchedulingMAE_s":
            group.SchedulingError_s.abs().mean(),

        "SchedulingRMSE_s":
            np.sqrt(np.mean(group.SchedulingError_s ** 2)),

        "SchedulingMaxAE_s":
            group.SchedulingError_s.abs().max(),

        "PCAP_TimelineMAE_s":
            group.PCAP_TimelineError_s.abs().mean(),

        "PCAP_TimelineMaxAE_s":
            group.PCAP_TimelineError_s.abs().max()
    })

errors = pd.DataFrame(error_rows)
summary = pd.DataFrame(summary_rows)

errors.to_csv(OUT / "error_metrics.csv", index=False)
summary.to_csv(OUT / "node_summary.csv", index=False)

print("\n=== GENERATING GRAPHS ===")

labels = df.Session.str.replace("pilot_", "S", regex=False)
x = np.arange(len(df))
width = 0.38

plots = [
    ("Sender_bps", "Sender throughput", "kbps", 1000),
    ("Receiver_bps", "Receiver throughput", "kbps", 1000),
    ("Jitter_ms", "Jitter", "ms", 1),
    ("LossPercent", "Packet loss", "%", 1),
    ("ReceiverBytes", "Received payload", "kB", 1000)
]

for metric, title, unit, scale in plots:

    fig, ax = plt.subplots(figsize=(11, 5))

    ax.bar(
        x - width / 2,
        df[f"Physical{metric}"] / scale,
        width,
        label="Physical"
    )

    ax.bar(
        x + width / 2,
        df[f"Virtual{metric}"] / scale,
        width,
        label="Virtual"
    )

    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_title(title + ": Physical vs Virtual")
    ax.set_ylabel(unit)
    ax.set_xlabel("Pilot session")
    ax.grid(axis="y", alpha=0.25)
    ax.legend()

    fig.tight_layout()

    fig.savefig(
        OUT / f"{metric}_comparison.png",
        dpi=200
    )

    plt.close(fig)

fig, ax = plt.subplots(figsize=(12, 5))

ax.plot(
    x, df.Scheduled_s,
    "o-", label="Physical schedule"
)

ax.plot(
    x, df.PCAP_RelativeStart_s,
    "s--", label="Virtual DMZ packet arrival"
)

ax.set_xticks(x)
ax.set_xticklabels(labels)
ax.set_ylabel("Relative time (s)")
ax.set_xlabel("Pilot session")
ax.set_title("Physical vs Virtual session timeline")
ax.grid(alpha=0.25)
ax.legend()
fig.tight_layout()
fig.savefig(OUT / "timeline_comparison.png", dpi=200)
plt.close(fig)

fig, ax = plt.subplots(figsize=(11, 5))

ax.bar(
    x - width / 2,
    df.SchedulingError_s,
    width,
    label="Local scheduling error"
)

ax.bar(
    x + width / 2,
    df.PCAP_TimelineError_s,
    width,
    label="Common capture timeline error"
)

ax.axhline(0, color="black", linewidth=0.8)
ax.set_xticks(x)
ax.set_xticklabels(labels)
ax.set_ylabel("Error (s)")
ax.set_title("Session timing errors")
ax.legend()
ax.grid(axis="y", alpha=0.25)
fig.tight_layout()
fig.savefig(OUT / "scheduling_error.png", dpi=200)
plt.close(fig)

fig, ax = plt.subplots(figsize=(11, 5))

ax.bar(
    x - width / 2,
    df.PhysicalReceiverPackets_est,
    width,
    label="Physical estimated"
)

ax.bar(
    x + width / 2,
    df.PCAP_DataPackets,
    width,
    label="Virtual DMZ capture"
)

ax.set_xticks(x)
ax.set_xticklabels(labels)
ax.set_ylabel("UDP data packets")
ax.set_title("Received packet count")
ax.legend()
ax.grid(axis="y", alpha=0.25)
fig.tight_layout()
fig.savefig(OUT / "packet_count_comparison.png", dpi=200)
plt.close(fig)

pd.DataFrame(checks).to_csv(
    OUT / "analysis_checks.csv", index=False
)

report = {
    "Status": "ANALYSIS_COMPLETED_PENDING_MODEL_ACCEPTANCE",
    "Sessions": len(df),
    "SuccessfulExitCodes": int(df.ExitCode.eq(0).sum()),
    "PCAP_UDPFrames": len(packets),
    "MatchedUDPDataFrames": len(matched_frames),
    "UnmatchedUDPFrames": len(packets) - len(matched_frames),
    "PCAP_SHA256": pcap_hash,
    "SessionsWithLoss": int(df.VirtualLossPercent.gt(0).sum()),
    "SessionsWithoutPCAPMatch": int(df.PCAP_DataPackets.eq(0).sum()),
    "PacketCountMismatchSessions": int(
        df.PCAP_vs_IperfReceiverPacketDifference.ne(0).sum()
    ),
    "LocalSchedulingMAE_s":
        float(df.SchedulingError_s.abs().mean()),
    "LocalSchedulingRMSE_s":
        float(np.sqrt(np.mean(df.SchedulingError_s ** 2))),
    "PhysicalSourceModified": False,
    "NetworkConfigurationModified": False,
    "FullReplayExecuted": False,
    "ModelAccepted": False
}

(OUT / "validation_summary.json").write_text(
    json.dumps(report, indent=2)
)

print("\n=== SESSION RESULTS ===")

print(df[[
    "Session",
    "Node",
    "PhysicalReceiver_bps",
    "VirtualReceiver_bps",
    "PhysicalJitter_ms",
    "VirtualJitter_ms",
    "VirtualLossPercent",
    "VirtualLostPackets",
    "PCAP_DataPackets",
    "PCAP_vs_IperfReceiverPacketDifference",
    "SchedulingError_s",
    "PCAP_TimelineError_s"
]].round(3).to_string(index=False))

print("\n=== NODE SUMMARY ===")
print(summary.round(4).to_string(index=False))

print("\n=== ERROR METRICS ===")
print(errors.round(4).to_string(index=False))

print("\n=== VALIDATION SUMMARY ===")
print(json.dumps(report, indent=2))

print("\n=== OUTPUT FILES ===")

for file in sorted(OUT.iterdir()):
    print(file.name, file.stat().st_size, "bytes")

print("\nANALYSIS COMPLETED")
print("Output:", OUT)
