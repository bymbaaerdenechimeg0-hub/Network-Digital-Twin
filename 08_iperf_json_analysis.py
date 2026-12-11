
from pathlib import Path
from collections import Counter
import json
import pandas as pd
import numpy as np
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

# ==========================================
# 1. Project paths
# ==========================================

BASE = Path(__file__).resolve().parents[1]

RAW = BASE / "data" / "raw" / "iperf"
DATA = BASE / "data" / "processed"
MODEL = BASE / "model"
TABLES = BASE / "results" / "tables"
FIGURES = BASE / "results" / "figures"

for folder in [DATA, MODEL, TABLES, FIGURES]:
    folder.mkdir(parents=True, exist_ok=True)

sessions = []
intervals = []
errors = []
quality = []

print("=" * 60)
print("IPERF3 JSON ANALYSIS")
print("=" * 60)

# ==========================================
# 2. Read and classify JSON files
# ==========================================

for folder, client in [
    ("client1", "PC1"),
    ("client2", "PC2")
]:

    counts = Counter()

    files = sorted(
        (RAW / folder).rglob("*.json")
    )

    for path in files:

        counts["Total"] += 1

        source = str(path.relative_to(RAW))

        error_record = {
            "Client": client,
            "SourceFile": source
        }

        try:
            raw = path.read_bytes()

            if not raw:
                counts["Empty"] += 1

                errors.append({
                    **error_record,
                    "ErrorType": "Empty",
                    "Error": "Empty file"
                })

                continue

            # Automatic Unicode detection
            data = json.loads(raw)

        except (ValueError, OSError) as e:

            counts["Invalid_JSON"] += 1

            errors.append({
                **error_record,
                "ErrorType": "Invalid_JSON",
                "Error": str(e)
            })

            continue

        if not isinstance(data, dict):

            counts["Incomplete"] += 1

            errors.append({
                **error_record,
                "ErrorType": "Incomplete",
                "Error": "Unexpected JSON structure"
            })

            continue

        # iperf3 connection errors
        if data.get("error"):

            counts["iperf_error"] += 1

            message = str(data["error"])
            lower = message.lower()

            if "connection reset" in lower:
                category = "Connection reset"

            elif "server is busy" in lower:
                category = "Server busy"

            elif "connection abort" in lower:
                category = "Connection abort"

            elif "no route to host" in lower:
                category = "No route to host"

            else:
                category = "Other"

            errors.append({
                **error_record,
                "ErrorType": category,
                "Error": message
            })

            continue

        # ==================================
        # 3. Extract test parameters
        # ==================================

        start = data.get("start", {})
        test = start.get("test_start", {})
        end = data.get("end", {})

        sent = end.get("sum_sent", {})
        received = end.get("sum_received", {})

        connected = start.get("connected", [])

        required = [
            test.get("protocol") == "UDP",
            bool(connected),
            bool(data.get("intervals")),
            sent.get("bits_per_second") is not None,
            received.get("bits_per_second") is not None,
            received.get("jitter_ms") is not None,
            received.get("lost_packets") is not None,
            received.get("packets", 0) > 0,
            test.get("blksize", 0) > 0,
            test.get("duration", 0) > 0
        ]

        target = test.get(
            "target_bitrate",
            start.get("target_bitrate")
        )

        if not all(required) or not target or target <= 0:

            counts["Incomplete"] += 1

            errors.append({
                **error_record,
                "ErrorType": "Incomplete",
                "Error": "Missing required UDP fields"
            })

            continue

        counts["Success"] += 1

        connection = connected[0]

        block_size = test["blksize"]
        duration = test["duration"]

        stamp = start.get("timestamp", {})

        if stamp.get("timemillisecs") is not None:

            timestamp = pd.to_datetime(
                stamp["timemillisecs"],
                unit="ms",
                utc=True
            )

        else:

            timestamp = pd.to_datetime(
                stamp.get("timesecs"),
                unit="s",
                utc=True
            )

        if pd.notna(timestamp):
            timestamp = timestamp.tz_convert(
                "Asia/Ulaanbaatar"
            )

        # ==================================
        # 4. Mathematical model
        # ==================================

        theoretical_pps = target / (8 * block_size)

        theoretical_iat_ms = (
            1000 / theoretical_pps
        )

        theoretical_packets = (
            theoretical_pps * duration
        )

        sender_bps = sent["bits_per_second"]
        receiver_bps = received["bits_per_second"]

        target_error = (
            abs(receiver_bps - target)
            / target * 100
        )

        total_packets = received["packets"]
        lost_packets = received["lost_packets"]

        loss_percent = (
            lost_packets / total_packets * 100
        )

        session_id = f"{client}/{source}"

        sessions.append({
            "SessionID": session_id,
            "Client": client,
            "Timestamp": timestamp,
            "SourceFile": source,
            "SourceIP": connection.get("local_host"),
            "DestinationIP": connection.get("remote_host"),
            "DestinationPort": connection.get("remote_port"),
            "Protocol": test.get("protocol"),
            "Duration_s": duration,
            "BlockSize_bytes": block_size,
            "ReportInterval_s": test.get("interval"),
            "Streams": test.get("num_streams"),
            "Reverse": test.get("reverse"),
            "Target_bps": target,
            "Sender_bps": sender_bps,
            "Receiver_bps": receiver_bps,
            "SenderBytes": sent.get("bytes"),
            "ReceiverBytes": received.get("bytes"),
            "SenderDuration_s": sent.get("seconds"),
            "ReceiverDuration_s": received.get("seconds"),
            "SentPackets": sent.get("packets"),
            "TotalPackets": total_packets,
            "LostPackets": lost_packets,
            "LossPercent": loss_percent,
            "Jitter_ms": received["jitter_ms"],
            "TheoreticalPPS": theoretical_pps,
            "TheoreticalIAT_ms": theoretical_iat_ms,
            "TheoreticalPackets": theoretical_packets,
            "TargetError_percent": target_error
        })

        # ==================================
        # 5. Extract interval time series
        # ==================================

        for i, item in enumerate(
            data.get("intervals", [])
        ):

            summary = item.get("sum", {})

            if not summary:
                continue

            offset = summary.get("start", 0)

            interval_timestamp = (
                timestamp
                + pd.to_timedelta(offset, unit="s")
            )

            seconds = summary.get("seconds")
            packets = summary.get("packets")

            packet_rate = (
                packets / seconds
                if packets is not None
                and seconds
                and seconds > 0
                else np.nan
            )

            intervals.append({
                "SessionID": session_id,
                "Client": client,
                "Timestamp": interval_timestamp,
                "Target_bps": target,
                "Interval": i + 1,
                "Start_s": offset,
                "End_s": summary.get("end"),
                "Duration_s": seconds,
                "Bytes": summary.get("bytes"),
                "Rate_bps": summary.get(
                    "bits_per_second"
                ),
                "Packets": packets,
                "PacketRate_pps": packet_rate,
                "Sender": summary.get("sender"),
                "Jitter_ms": summary.get("jitter_ms"),
                "LostPackets": summary.get(
                    "lost_packets"
                )
            })

    quality.append({
        "Client": client,
        "Total": counts["Total"],
        "Success": counts["Success"],
        "iperf_error": counts["iperf_error"],
        "Empty": counts["Empty"],
        "Invalid_JSON": counts["Invalid_JSON"],
        "Incomplete": counts["Incomplete"]
    })

# ==========================================
# 6. Save processed datasets
# ==========================================

session_df = pd.DataFrame(sessions)
interval_df = pd.DataFrame(intervals)
error_df = pd.DataFrame(errors)
quality_df = pd.DataFrame(quality)

quality_df["SuccessPercent"] = (
    quality_df["Success"]
    / quality_df["Total"] * 100
)

quality_df.to_csv(
    TABLES / "iperf_json_quality.csv",
    index=False
)

error_df.to_csv(
    DATA / "iperf_errors.csv",
    index=False
)

if session_df.empty:
    raise SystemExit("No valid UDP sessions found")

session_df = session_df.sort_values(
    ["Client", "Timestamp"]
)

interval_df = interval_df.sort_values(
    ["Client", "Timestamp"]
)

session_df.to_csv(
    DATA / "iperf_sessions.csv",
    index=False
)

interval_df.to_csv(
    DATA / "iperf_intervals.csv",
    index=False
)

# ==========================================
# 7. Statistical model
# ==========================================

stats = session_df.groupby([
    "Client", "Target_bps"
]).agg(
    Samples=("Receiver_bps", "count"),
    MeanSender_bps=("Sender_bps", "mean"),
    MeanReceiver_bps=("Receiver_bps", "mean"),
    StdReceiver_bps=("Receiver_bps", "std"),
    MinReceiver_bps=("Receiver_bps", "min"),
    MaxReceiver_bps=("Receiver_bps", "max"),
    MeanJitter_ms=("Jitter_ms", "mean"),
    TotalLostPackets=("LostPackets", "sum"),
    TotalPackets=("TotalPackets", "sum"),
    MeanTargetError_percent=(
        "TargetError_percent", "mean"
    ),
    TheoreticalPPS=("TheoreticalPPS", "mean"),
    TheoreticalIAT_ms=(
        "TheoreticalIAT_ms", "mean"
    )
).reset_index()

stats["WeightedLossPercent"] = (
    stats["TotalLostPackets"]
    / stats["TotalPackets"] * 100
)

stats["CV_percent"] = (
    stats["StdReceiver_bps"]
    / stats["MeanReceiver_bps"] * 100
)

stats.to_csv(
    TABLES / "iperf_statistics.csv",
    index=False
)

# ==========================================
# 8. Traffic generation parameters
# ==========================================

parameter_columns = [
    "Client",
    "SourceIP",
    "DestinationIP",
    "DestinationPort",
    "Protocol",
    "Duration_s",
    "BlockSize_bytes",
    "ReportInterval_s",
    "Streams",
    "Reverse",
    "Target_bps"
]

parameters = (
    session_df.groupby(
        parameter_columns,
        dropna=False
    )
    .size()
    .reset_index(name="Samples")
)

parameters.to_csv(
    TABLES / "iperf_test_parameters.csv",
    index=False
)

generation_model = {
    "model_name": "Physical UDP Traffic Model",
    "version": "1.0",
    "source": "Physical iperf3 JSON measurements",
    "timezone": "Asia/Ulaanbaatar",
    "valid_sessions": len(session_df),
    "parameters": json.loads(
        parameters.to_json(orient="records")
    ),
    "statistics": json.loads(
        stats.to_json(orient="records")
    )
}

with open(
    MODEL / "traffic_generation_parameters.json",
    "w",
    encoding="utf-8"
) as f:

    json.dump(
        generation_model,
        f,
        indent=4,
        ensure_ascii=False,
        allow_nan=False
    )

# ==========================================
# 9. Error statistics
# ==========================================

error_stats = (
    error_df.groupby([
        "Client", "ErrorType"
    ])
    .size()
    .reset_index(name="Count")
)

error_stats.to_csv(
    TABLES / "iperf_error_statistics.csv",
    index=False
)

# ==========================================
# 10. Generate figures
# ==========================================

plt.style.use("ggplot")

# Figure 1: Measurement quality

ax = quality_df.set_index("Client")[
    [
        "Success",
        "iperf_error",
        "Empty",
        "Invalid_JSON",
        "Incomplete"
    ]
].plot(
    kind="bar",
    stacked=True,
    figsize=(9, 5),
    color=[
        "seagreen",
        "indianred",
        "gray",
        "orange",
        "purple"
    ]
)

ax.set_title("iperf3 Measurement Quality")
ax.set_ylabel("Number of files")
ax.set_xlabel("Client")

plt.xticks(rotation=0)
plt.tight_layout()

plt.savefig(
    FIGURES / "iperf_session_quality.png",
    dpi=300
)

plt.close()

# Figure 2: Error distribution

ax = error_df["ErrorType"].value_counts().plot(
    kind="barh",
    figsize=(10, 5),
    color="steelblue"
)

ax.set_title("iperf3 Error Distribution")
ax.set_xlabel("Number of files")

plt.tight_layout()

plt.savefig(
    FIGURES / "iperf_error_distribution.png",
    dpi=300
)

plt.close()

# Figure 3: Throughput

plt.figure(figsize=(13, 5))

for client, g in session_df.groupby("Client"):

    plt.scatter(
        g["Timestamp"],
        g["Receiver_bps"] / 1e6,
        s=5,
        alpha=0.7,
        label=client
    )

plt.title("Physical UDP Receiver Throughput")
plt.xlabel("Time")
plt.ylabel("Throughput (Mbps)")
plt.legend()
plt.xticks(rotation=30)
plt.tight_layout()

plt.savefig(
    FIGURES / "iperf_throughput.png",
    dpi=300
)

plt.close()

# Figure 4: Jitter

plt.figure(figsize=(13, 5))

for client, g in session_df.groupby("Client"):

    plt.scatter(
        g["Timestamp"],
        g["Jitter_ms"],
        s=5,
        alpha=0.7,
        label=client
    )

plt.title("Physical UDP Jitter")
plt.xlabel("Time")
plt.ylabel("Jitter (ms)")
plt.legend()
plt.xticks(rotation=30)
plt.tight_layout()

plt.savefig(
    FIGURES / "iperf_jitter.png",
    dpi=300
)

plt.close()

# Figure 5: Packet loss

plt.figure(figsize=(13, 5))

for client, g in session_df.groupby("Client"):

    plt.scatter(
        g["Timestamp"],
        g["LossPercent"],
        s=6,
        alpha=0.7,
        label=client
    )

plt.title("Physical UDP Packet Loss")
plt.xlabel("Time")
plt.ylabel("Packet Loss (%)")
plt.legend()
plt.xticks(rotation=30)
plt.tight_layout()

plt.savefig(
    FIGURES / "iperf_packet_loss.png",
    dpi=300
)

plt.close()

# Figure 6: Theoretical packet rate

plt.figure(figsize=(9, 5))

for client, g in stats.groupby("Client"):

    plt.plot(
        g["Target_bps"] / 1000,
        g["TheoreticalPPS"],
        marker="o",
        label=client
    )

plt.title("Theoretical Packet Generation Rate")
plt.xlabel("Target bandwidth (Kbps)")
plt.ylabel("Packets per second")
plt.legend()
plt.tight_layout()

plt.savefig(
    FIGURES / "iperf_theoretical_pps.png",
    dpi=300
)

plt.close()

# ==========================================
# 11. Final report
# ==========================================

report = [
    "IPERF3 JSON ANALYSIS REPORT",
    "=" * 60,
    "",
    "FILE QUALITY",
    quality_df.to_string(index=False),
    "",
    "ERROR STATISTICS",
    error_stats.to_string(index=False),
    "",
    "TEST PARAMETERS",
    parameters.to_string(index=False),
    "",
    "TRAFFIC STATISTICS",
    stats.round(6).to_string(index=False),
    "",
    f"Valid sessions: {len(session_df)}",
    f"Interval records: {len(interval_df)}",
    f"Error records: {len(error_df)}",
    "",
    "Receiver throughput is used for validation.",
    "Interval direction is preserved in Sender.",
    "Failed sessions are not treated as packet loss."
]

report_text = "\n".join(report)

(TABLES / "iperf_analysis_report.txt").write_text(
    report_text,
    encoding="utf-8"
)

print(report_text)

print("\n" + "=" * 60)
print("IPERF3 JSON ANALYSIS COMPLETED")
print("=" * 60)
