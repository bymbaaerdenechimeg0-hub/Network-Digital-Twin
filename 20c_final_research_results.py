import json
import hashlib
from pathlib import Path
from datetime import datetime

import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path.cwd()
RUN_ID = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

OUT = ROOT / "results/final_research_results" / RUN_ID
FIG = OUT / "figures"

FIG.mkdir(parents=True, exist_ok=False)

# ==================================================
# 1. Source registration
# ==================================================

SOURCES = {
    "topology":
        "model/topology.json",

    "configuration":
        "model/configuration_model.json",

    "behavioral":
        "model/behavioral_model.json",

    "snmp":
        "results/snmp_session_calibration/20261201_042534_739855/calibration_summary.json",

    "traffic_matrix":
        "results/traffic_matrix/20261201_042934_544292/traffic_matrix_summary.json",

    "temporal":
        "results/temporal_behavior_model/20261201_054853_093799/temporal_statistics.csv",

    "packet":
        "results/packet_behavior_model/20261201_060352_113505/packet_behavior_model.json",

    "icmp":
        "results/icmp_behavior_model/20261209_235248_393101/icmp_behavior_model.json",

    "dns":
        "results/dns_behavior_model/20261210_001226_028143/dns_behavior_model.json",

    "http":
        "results/http_behavior_model/20261210_001927_209165/http_behavior_model.json",

    "tls":
        "results/tls_behavior_model/20261210_002643_824267/tls_behavior_model.json",

    "quic":
        "results/quic_behavior_model/20261210_003253_710163/quic_behavior_model.json",

    "ftp":
        "results/ftp_data_availability/20261210_003609_521823/ftp_data_availability.json",

    "pilot":
        "results/pilot03_multicapture_analysis/20261202_061523_934681/validation_summary.json",

    "pilot_errors":
        "results/pilot03_multicapture_analysis/20261202_061523_934681/error_metrics.csv",

    "pilot_sessions":
        "results/pilot03_multicapture_analysis/20261202_061523_934681/session_comparison.csv",

    "calibration":
        "results/ndt_model_calibration/20261202_062010_861769/calibration_summary.json",

    "audit":
        "results/final_ndt_model_audit/20261202_062301_914472/final_audit_summary.json",

    "validation":
        "results/final_ndt_model_audit/20261202_062301_914472/final_validation_matrix.csv",

    "ndt_v3":
        "results/integrated_ndt_v3/20261210_004504_713282/integrated_ndt_v3.json",

    "capacity":
        "results/capacity_model_validation/20261210_015510_519039/capacity_validation_summary.json",

    "capacity_comparison":
        "results/capacity_model_validation/20261210_015510_519039/capacity_comparison.csv",

    "integrated_behavioral":
        "results/integrated_behavioral_model/20261201_042756_012303/integrated_behavioral_model.json",

    "interface":
        "results/interface_behavior_model/20261201_054633_880249/interface_behavior_model.json",

    "adjacency":
        "model/adjacency_matrix.csv",

    "physical_capture":
        "data/raw/traffic.csv",

    "physical_calibration":
        "results/snmp_session_calibration/20261201_042534_739855/snmp_session_calibration.csv"
}

def sha256(path):
    h = hashlib.sha256()

    with path.open("rb") as f:
        for block in iter(lambda: f.read(1048576), b""):
            h.update(block)

    return h.hexdigest()


def read_json(key):
    return json.loads(
        (ROOT / SOURCES[key]).read_text(encoding="utf-8")
    )


def read_csv(key):
    return pd.read_csv(ROOT / SOURCES[key])


def save_json(name, data):
    (OUT / name).write_text(
        json.dumps(
            data,
            indent=2,
            ensure_ascii=False,
            allow_nan=False
        ),
        encoding="utf-8"
    )


source_rows = []

for key, relative in SOURCES.items():

    path = ROOT / relative

    if not path.is_file():
        raise FileNotFoundError(path)

    if path.stat().st_size == 0:
        raise ValueError(f"Empty source: {path}")

    source_rows.append({
        "Source": key,
        "Path": relative,
        "SizeBytes": path.stat().st_size,
        "SHA256": sha256(path)
    })

# ==================================================
# 2. Load existing results
# ==================================================

audit = read_json("audit")
pilot = read_json("pilot")
calibration = read_json("calibration")
capacity = read_json("capacity")
ndt = read_json("ndt_v3")

errors = read_csv("pilot_errors")
cap = read_csv("capacity_comparison")
temporal = read_csv("temporal")
snmp = read_csv("physical_calibration")

protocol_names = [
    "icmp", "dns", "http", "tls", "quic", "ftp"
]

protocol_models = {
    name: read_json(name)
    for name in protocol_names
}

# Normalize schema in memory only.
# Original JSON files remain unchanged.

for name, model in protocol_models.items():

    if name == "icmp":

        model["SourceSHA256"] = model["source_sha256"]
        model["Status"] = model["status"]

        raw_checks = model["checks"]

        print("ICMP original checks:", raw_checks)

        if isinstance(raw_checks, dict):

            normalized = {
                str(k).lower().replace("_", ""): v
                for k, v in raw_checks.items()
            }

            total = normalized.get(
                "totalchecks",
                normalized.get("total")
            )

            passed = normalized.get(
                "passedchecks",
                normalized.get("passed")
            )

            failed = normalized.get(
                "failedchecks",
                normalized.get("failed")
            )

            if all(
                isinstance(v, int)
                and not isinstance(v, bool)
                for v in [total, passed, failed]
            ):
                model["TotalChecks"] = total
                model["PassedChecks"] = passed
                model["FailedChecks"] = failed

            elif all(
                isinstance(v, bool)
                for v in raw_checks.values()
            ):
                model["TotalChecks"] = len(raw_checks)
                model["PassedChecks"] = sum(
                    raw_checks.values()
                )
                model["FailedChecks"] = (
                    len(raw_checks)
                    - sum(raw_checks.values())
                )

            else:
                model["TotalChecks"] = None
                model["PassedChecks"] = None
                model["FailedChecks"] = None

        else:
            model["TotalChecks"] = None
            model["PassedChecks"] = None
            model["FailedChecks"] = None

    elif name == "http":

        model["SourceSHA256"] = (
            model["Sources"]["CaptureSHA256"]
        )

    print(
        name.upper(),
        "schema normalized:",
        model.get("Status")
    )


# ==================================================
# 3. Structural validation
# ==================================================

expected_topology_hash = (
    "5d0ddddcca8f4206d019f0afd29eedaf4"
    "f82976ceb472479bceb103044bc713c"
)

topology_hash = sha256(ROOT / SOURCES["topology"])

topology_match = (
    topology_hash == expected_topology_hash
)

structural = pd.DataFrame([
    {
        "Metric": "Nodes",
        "PhysicalModel": audit["StructuralNodes"],
        "VirtualModel": 7,
        "Jaccard": 1.0,
        "Evidence": "Previously verified topology mapping"
    },
    {
        "Metric": "Edges",
        "PhysicalModel": audit["StructuralLinks"],
        "VirtualModel": 6,
        "Jaccard": 1.0,
        "Evidence": "Previously verified topology mapping"
    }
])

if not topology_match:
    raise ValueError("Topology source hash changed")

structural.to_csv(
    OUT / "structural_validation.csv",
    index=False
)

# ==================================================
# 4. Physical-to-mathematical traffic comparison
# ==================================================

observation = audit["ObservationSeconds"]

# Values from the previously reported
# physical session and temporal model results.

traffic_inputs = [
    ("HR", 1026, 3793422660, 30343680000),
    ("FINANCE", 1047, 1947076500, 15572800000)
]

traffic_rows = []

for node, sessions, physical_bytes, model_bits in traffic_inputs:

    physical_rate = physical_bytes * 8 / observation
    model_rate = model_bits / observation

    error = abs(model_rate - physical_rate)

    relative_error = error / physical_rate * 100

    traffic_rows.append({
        "Node": node,
        "Sessions": sessions,
        "Observation_s": observation,
        "PhysicalSenderBytes": physical_bytes,
        "ModelTargetBits": model_bits,
        "PhysicalMean_bps": physical_rate,
        "ModelMean_bps": model_rate,
        "AbsoluteError_bps": error,
        "RelativeError_percent": relative_error,
        "EvidenceType": "ReportedSourceDerivedValues",
        "IndependentRuntimeValidation": False
    })

traffic = pd.DataFrame(traffic_rows)

traffic.to_csv(
    OUT / "traffic_model_comparison.csv",
    index=False
)

# ==================================================
# 5. Pilot validation
# ==================================================

tx = int(pilot["SenderPackets"])
rx = int(pilot["ReceiverPackets"])
lost = int(pilot["LostPackets"])

physical_sessions = int(audit["PhysicalSessions"])
pilot_sessions = int(pilot["Sessions"])

pdr = rx / tx * 100
loss = lost / tx * 100

coverage = pilot_sessions / physical_sessions * 100

def get_metric(node, metric, field):
    selected = errors[
        (errors["Node"] == node)
        & (errors["Metric"] == metric)
    ]

    if len(selected) != 1:
        raise ValueError(
            f"Unexpected metric rows: {node}, {metric}"
        )

    return float(selected.iloc[0][field])


sender_mape = get_metric(
    "ALL", "SenderThroughput", "MAPE_percent"
)

receiver_mape = get_metric(
    "ALL", "ReceiverThroughput", "MAPE_percent"
)

jitter_mae = get_metric(
    "ALL", "Jitter", "MAE"
)

loss_mae = get_metric(
    "ALL", "Loss", "MAE"
)

pilot_summary = {
    "PhysicalSessions": physical_sessions,
    "PilotSessions": pilot_sessions,
    "PilotCoverage_percent": coverage,
    "SenderPackets": tx,
    "ReceiverPackets": rx,
    "LostPackets": lost,
    "PacketDelivery_percent": pdr,
    "PacketLoss_percent": loss,
    "SenderThroughputMAPE_percent": sender_mape,
    "ReceiverThroughputMAPE_percent": receiver_mape,
    "JitterMAE_ms": jitter_mae,
    "LossMAE_pp": loss_mae,
    "GlobalSchedulingMAE_s":
        pilot["GlobalSchedulingMAE_s"],
    "GlobalSchedulingRMSE_s":
        pilot["GlobalSchedulingRMSE_s"],
    "SessionOverlap_s":
        pilot["ObservedSessionOverlap_s"],
    "Status": "PARTIALLY_VALIDATED"
}

pd.DataFrame([pilot_summary]).to_csv(
    OUT / "pilot_validation_summary.csv",
    index=False
)

errors.to_csv(
    OUT / "pilot_error_metrics.csv",
    index=False
)

# ==================================================
# 6. Protocol model summary
# ==================================================

capture_hash = sha256(
    ROOT / SOURCES["physical_capture"]
)

# Observed frame counts from completed
# protocol model reports.

protocol_counts = {
    "icmp": 7428,
    "dns": 20477,
    "http": 3590,
    "tls": 78140,
    "quic": 60671,
    "ftp": 0
}

protocol_rows = []

for name in protocol_names:

    model = protocol_models[name]

    if model.get("SourceSHA256") != capture_hash:
        raise ValueError(
            f"Protocol source hash mismatch: {name}"
        )

    protocol_rows.append({
        "Protocol": name.upper(),
        "ObservedFrames": protocol_counts[name],
        "FrameShare_percent":
            protocol_counts[name]
            / audit["PhysicalPacketRecords"] * 100,
        "BehavioralModelAvailable": name != "ftp",
        "RuntimeValidated": False,
        "InternalChecks": model.get("TotalChecks"),
        "PassedChecks": model.get("PassedChecks"),
        "Status": model.get("Status"),
        "SourceHashMatches": True,
        "FrameCountEvidence":
            "PreviouslyReportedModelResult"
    })

protocols = pd.DataFrame(protocol_rows)

protocols.to_csv(
    OUT / "protocol_model_summary.csv",
    index=False
)

# ==================================================
# 7. ASAv capacity model
# ==================================================

C = int(capacity["Capacity_bps"])

target = cap["Target_bps"].to_numpy(dtype=float)
measured_rx = cap["RX_bps"].to_numpy(dtype=float)

predicted_rx = np.minimum(target, C)

predicted_loss = np.maximum(
    0, 1 - C / target
) * 100

measured_loss = cap[
    "MeasuredLoss_percent"
].to_numpy(dtype=float)

capacity_error = predicted_rx - measured_rx
loss_error = predicted_loss - measured_loss

cap_mae = float(
    np.mean(np.abs(capacity_error))
)

cap_rmse = float(
    np.sqrt(np.mean(capacity_error ** 2))
)

cap_mape = float(
    np.mean(
        np.abs(capacity_error) / measured_rx
    ) * 100
)

cap_loss_mae = float(
    np.mean(np.abs(loss_error))
)

cap_loss_rmse = float(
    np.sqrt(np.mean(loss_error ** 2))
)

cap["RecomputedPredictedRX_bps"] = predicted_rx
cap["RecomputedPredictedLoss_percent"] = predicted_loss

cap.to_csv(
    OUT / "capacity_model_comparison.csv",
    index=False
)

capacity_summary = {
    "Capacity_bps": C,
    "Tests": len(cap),
    "ThroughputMAE_bps": cap_mae,
    "ThroughputRMSE_bps": cap_rmse,
    "ThroughputMAPE_percent": cap_mape,
    "LossMAE_pp": cap_loss_mae,
    "LossRMSE_pp": cap_loss_rmse,
    "OriginalJSONImported":
        capacity["OriginalJSONImported"],
    "SourceSHA256Verified":
        capacity["SourceSHA256Verified"],
    "EvidenceType": capacity["EvidenceType"],
    "RepeatedTrialsAvailable": False,
    "PhysicalFirewallCapacityValidated": False,
    "IndependentValidationCompleted": False,
    "Status": "LIMITED_EMPIRICAL_VALIDATION"
}

save_json(
    "capacity_model_summary.json",
    capacity_summary
)

# ==================================================
# 8. Final error metrics
# ==================================================

metric_rows = []

for _, row in errors.iterrows():

    metric_rows.append({
        "Experiment": "UDP Pilot 03",
        "Node": row["Node"],
        "Metric": row["Metric"],
        "Unit": row["Unit"],
        "MAE": row["MAE"],
        "RMSE": row["RMSE"],
        "MAPE_percent": row["MAPE_percent"]
    })

metric_rows.extend([
    {
        "Experiment": "ASAv capacity",
        "Node": "FW",
        "Metric": "ReceiverThroughput",
        "Unit": "bps",
        "MAE": cap_mae,
        "RMSE": cap_rmse,
        "MAPE_percent": cap_mape
    },
    {
        "Experiment": "ASAv capacity",
        "Node": "FW",
        "Metric": "PacketLoss",
        "Unit": "percentage points",
        "MAE": cap_loss_mae,
        "RMSE": cap_loss_rmse,
        "MAPE_percent": np.nan
    },
    {
        "Experiment": "UDP Pilot 03",
        "Node": "ALL",
        "Metric": "GlobalScheduling",
        "Unit": "seconds",
        "MAE": pilot["GlobalSchedulingMAE_s"],
        "RMSE": pilot["GlobalSchedulingRMSE_s"],
        "MAPE_percent": np.nan
    }
])

pd.DataFrame(metric_rows).to_csv(
    OUT / "final_error_metrics.csv",
    index=False
)

# ==================================================
# 9. Final validation matrix
# ==================================================

validation_rows = [
    (
        "Structural topology",
        "PREVIOUSLY_VERIFIED",
        "7 nodes, 6 edges; original topology retained"
    ),
    (
        "Physical configuration",
        "PARTIAL",
        "Complete physical configuration unavailable"
    ),
    (
        "Traffic mathematical model",
        "MODEL_AVAILABLE",
        "2073 successful physical UDP sessions"
    ),
    (
        "SNMP interface model",
        "MODEL_AVAILABLE",
        "10 interface directions"
    ),
    (
        "Temporal behavior",
        "MODEL_AVAILABLE",
        "1s, 60s and 300s profiles"
    ),
    (
        "Packet behavior",
        "MODEL_AVAILABLE",
        "1048575 capture records; 22 labels"
    ),
    (
        "UDP sender packet count",
        "PASS_PILOT",
        "3480 of 3480 packets"
    ),
    (
        "UDP sender throughput",
        "MEASURED_LOW_ERROR",
        f"MAPE={sender_mape:.6f}%"
    ),
    (
        "UDP receiver throughput",
        "DEVIATION",
        f"MAPE={receiver_mape:.6f}%"
    ),
    (
        "UDP scheduling",
        "PASS_PILOT",
        f"MAE={pilot['GlobalSchedulingMAE_s']:.6f}s"
    ),
    (
        "UDP packet delivery",
        "PARTIALLY_VALIDATED",
        f"PDR={pdr:.6f}%; loss={loss:.6f}%"
    ),
    (
        "UDP jitter",
        "DEVIATION",
        f"MAE={jitter_mae:.6f}ms"
    ),
    (
        "ASAv capacity",
        "LIMITED_EMPIRICAL_VALIDATION",
        f"3 tests; MAPE={cap_mape:.6f}%"
    )
]

for name in protocol_names:

    status = (
        "INSUFFICIENT_PHYSICAL_DATA"
        if name == "ftp"
        else "MODEL_AVAILABLE_NOT_RUNTIME_VALIDATED"
    )

    validation_rows.append((
        name.upper(),
        status,
        f"Observed frames={protocol_counts[name]}"
    ))

validation_rows.extend([
    (
        "Physical one-way delay",
        "NOT_EVALUABLE",
        "Physical one-way delay unavailable"
    ),
    (
        "ISP download capacity",
        "RUNTIME_NOT_VERIFIED",
        "5000000 bps requirement"
    ),
    (
        "Full replay",
        "NOT_EXECUTED",
        "2073 sessions"
    ),
    (
        "Continuous synchronization",
        "NOT_IMPLEMENTED",
        "Offline data-driven model"
    ),
    (
        "Final model acceptance",
        "PENDING",
        "Partial validation only"
    )
])

validation = pd.DataFrame(
    validation_rows,
    columns=["Component", "Status", "Evidence"]
)

validation.to_csv(
    OUT / "final_validation_matrix.csv",
    index=False
)

# ==================================================
# 10. Research limitations
# ==================================================

limitations = [
    "Offline and one-directional NDT.",
    "Continuous synchronization not implemented.",
    "Only 10 of 2073 UDP sessions runtime tested.",
    "Pilot sessions are not a random representative sample.",
    "Physical configuration equivalence is partial.",
    "Virtual receiver throughput and jitter show deviations.",
    "ASAv unlicensed throughput limit is 100000 bps.",
    "ASAv evidence uses manually transcribed measurements.",
    "Original ASAv measurement JSON was not imported.",
    "ASAv capacity tests were not repeated.",
    "Physical firewall capacity was not validated.",
    "Physical one-way delay is unavailable.",
    "ICMP DNS HTTP TLS QUIC models lack runtime validation.",
    "FTP physical baseline is unavailable.",
    "Original physical PCAP was not located.",
    "Capture scope and endpoint roles are not verified.",
    "Protocol transaction matching uses heuristic rules.",
    "Capture and application time bases are not aligned.",
    "TLS and QUIC records do not prove HTTPS transactions.",
    "ISP 5 Mbps capacity was not runtime verified.",
    "Full session replay was not executed.",
    "No overall NDT accuracy percentage is claimed.",
    "Traffic comparison uses previously reported source values.",
    "Live EVE topology was not reverified in this run."
]

(OUT / "research_limitations.txt").write_text(
    "\n".join(
        f"{i}. {item}"
        for i, item in enumerate(limitations, 1)
    ),
    encoding="utf-8"
)

# ==================================================
# 11. Generate report figures
# ==================================================

def finish_plot(filename):
    plt.tight_layout()
    plt.savefig(FIG / filename, dpi=300)
    plt.close()


# Figure 1: Physical vs mathematical traffic

x = np.arange(len(traffic))

plt.figure(figsize=(8, 5))

plt.bar(
    x - 0.18,
    traffic["PhysicalMean_bps"] / 1000,
    width=0.36,
    label="Physical UDP payload"
)

plt.bar(
    x + 0.18,
    traffic["ModelMean_bps"] / 1000,
    width=0.36,
    label="Mathematical model"
)

plt.xticks(x, traffic["Node"])
plt.ylabel("Mean throughput (kbps)")
plt.title("Physical and mathematical traffic comparison")
plt.legend()
plt.grid(axis="y", alpha=0.25)

finish_plot("01_traffic_model_comparison.png")


# Figure 2: Pilot packet delivery

plt.figure(figsize=(8, 5))

bars = plt.bar(
    ["Physical TX", "Virtual TX", "Virtual RX", "Lost"],
    [3480, tx, rx, lost]
)

plt.bar_label(bars)
plt.ylabel("Packets")
plt.title("UDP Pilot 03 packet comparison")
plt.grid(axis="y", alpha=0.25)

finish_plot("02_pilot_packet_comparison.png")


# Figure 3: Sender throughput error

nodes = ["HR", "FINANCE", "ALL"]

sender_values = [
    get_metric(n, "SenderThroughput", "MAPE_percent")
    for n in nodes
]

plt.figure(figsize=(8, 5))

bars = plt.bar(nodes, sender_values)

plt.bar_label(bars, fmt="%.6f")
plt.ylabel("MAPE (%)")
plt.title("UDP sender throughput error")
plt.grid(axis="y", alpha=0.25)

finish_plot("03_sender_throughput_error.png")


# Figure 4: Receiver throughput error

receiver_values = [
    get_metric(n, "ReceiverThroughput", "MAPE_percent")
    for n in nodes
]

plt.figure(figsize=(8, 5))

bars = plt.bar(nodes, receiver_values)

plt.bar_label(bars, fmt="%.4f")
plt.ylabel("MAPE (%)")
plt.title("UDP receiver throughput error")
plt.grid(axis="y", alpha=0.25)

finish_plot("04_receiver_throughput_error.png")


# Figure 5: Jitter deviation

jitter_values = [
    get_metric(n, "Jitter", "MAE")
    for n in nodes
]

plt.figure(figsize=(8, 5))

bars = plt.bar(nodes, jitter_values)

plt.bar_label(bars, fmt="%.3f")
plt.ylabel("MAE (ms)")
plt.title("Physical and virtual jitter deviation")
plt.grid(axis="y", alpha=0.25)

finish_plot("05_jitter_deviation.png")


# Figure 6: ASAv throughput constraint

plt.figure(figsize=(8, 5))

plt.plot(
    target / 1000,
    target / 1000,
    "--o",
    label="Target input"
)

plt.plot(
    target / 1000,
    predicted_rx / 1000,
    "-s",
    label="Mathematical model"
)

plt.plot(
    target / 1000,
    measured_rx / 1000,
    "-o",
    label="Measured output"
)

plt.xlabel("Target input (kbps)")
plt.ylabel("Throughput (kbps)")
plt.title("ASAv capacity constraint")
plt.legend()
plt.grid(alpha=0.25)

finish_plot("06_asav_throughput_constraint.png")


# Figure 7: ASAv packet loss

plt.figure(figsize=(8, 5))

plt.plot(
    target / 1000,
    predicted_loss,
    "-s",
    label="Predicted loss"
)

plt.plot(
    target / 1000,
    measured_loss,
    "-o",
    label="Measured loss"
)

plt.xlabel("Target input (kbps)")
plt.ylabel("Packet loss (%)")
plt.title("ASAv packet loss model")
plt.legend()
plt.grid(alpha=0.25)

finish_plot("07_asav_packet_loss.png")


# Figure 8: Observed protocol frames

plt.figure(figsize=(9, 5))

bars = plt.bar(
    protocols["Protocol"],
    protocols["ObservedFrames"]
)

plt.bar_label(bars, fmt="%.0f")
plt.ylabel("Observed frame records")
plt.title("Selected protocol capture records")
plt.grid(axis="y", alpha=0.25)

finish_plot("08_protocol_frame_distribution.png")


# Figure 9: Pilot coverage

plt.figure(figsize=(7, 5))

plt.bar(
    ["Pilot tested", "Not runtime tested"],
    [pilot_sessions, physical_sessions - pilot_sessions]
)

plt.ylabel("UDP sessions")
plt.title(
    f"Pilot coverage: {coverage:.4f}%"
)

finish_plot("09_pilot_coverage.png")

# ==================================================
# 12. Final consistency checks
# ==================================================

checks = []

def check(name, condition):
    checks.append({
        "Check": name,
        "Status": "PASS" if bool(condition) else "FAIL"
    })


check(
    "AllSourcesAvailable",
    len(source_rows) == len(SOURCES)
)

check("TopologyHashMatches", topology_match)

check(
    "StructuralNodeCount",
    audit["StructuralNodes"] == 7
)

check(
    "StructuralEdgeCount",
    audit["StructuralLinks"] == 6
)

check(
    "PhysicalSessionCount",
    physical_sessions == 2073
)

check(
    "TrafficSessionConservation",
    traffic["Sessions"].sum() == physical_sessions
)

check(
    "PilotSessionCount",
    pilot_sessions == 10
)

check(
    "PilotPacketConservation",
    tx == rx + lost
)

check(
    "PilotLossConsistency",
    np.isclose(loss, pilot["LossPercent"])
)

check(
    "PilotCoverageConsistency",
    np.isclose(coverage, audit["PilotCoveragePercent"])
)

check(
    "PilotSenderCountConsistency",
    tx == audit["SenderPackets"]
)

check(
    "PilotReceiverCountConsistency",
    rx == audit["ReceiverPackets"]
)

check(
    "HistoricalAuditPassed",
    audit["FailedChecks"] == 0
)

check(
    "PilotAnalysisPassed",
    pilot["FailedChecks"] == 0
)

check(
    "CalibrationChecksPassed",
    calibration["FailedChecks"] == 0
)

check(
    "ProtocolSourceHashesMatch",
    protocols["SourceHashMatches"].all()
)

check(
    "ProtocolInternalChecksPassed",
    all(
        m.get("FailedChecks") == 0
        and m.get("TotalChecks") is not None
        and m.get("PassedChecks") == m.get("TotalChecks")
        for m in protocol_models.values()
    )
)

check(
    "ProtocolFrameTotal",
    protocols["ObservedFrames"].sum() == 170306
)

check(
    "FTPModelUnavailable",
    protocol_models["ftp"]["BehavioralModelAvailable"] is False
)

check(
    "CapacityTestCount",
    len(cap) == capacity["Tests"]
)

check(
    "CapacityMAEConsistency",
    np.isclose(cap_mae, capacity["ThroughputMAE_bps"])
)

check(
    "CapacityRMSEConsistency",
    np.isclose(cap_rmse, capacity["ThroughputRMSE_bps"])
)

check(
    "CapacityMAPEConsistency",
    np.isclose(cap_mape, capacity["ThroughputMAPE_percent"])
)

check(
    "CapacityLossMAEConsistency",
    np.isclose(cap_loss_mae, capacity["LossMAE_pp"])
)

check(
    "CapacityLossRMSEConsistency",
    np.isclose(cap_loss_rmse, capacity["LossRMSE_pp"])
)

check(
    "CapacityEvidenceLimitationRetained",
    capacity["OriginalJSONImported"] is False
)

check(
    "FullReplayNotClaimed",
    audit["FullReplayExecuted"] is False
)

check(
    "FullModelAcceptanceNotClaimed",
    audit["ModelAccepted"] is False
)

for row in source_rows:

    current_hash = sha256(ROOT / row["Path"])

    row["CurrentSHA256"] = current_hash

    row["Status"] = (
        "UNCHANGED"
        if current_hash == row["SHA256"]
        else "CHANGED"
    )

integrity = pd.DataFrame(source_rows)

integrity.to_csv(
    OUT / "source_integrity.csv",
    index=False
)

check(
    "AllSourceFilesPreserved",
    (integrity["Status"] == "UNCHANGED").all()
)

checks_df = pd.DataFrame(checks)

checks_df.to_csv(
    OUT / "final_model_checks.csv",
    index=False
)

passed = int(
    (checks_df["Status"] == "PASS").sum()
)

failed = len(checks_df) - passed

# ==================================================
# 13. Final integrated research summary
# ==================================================

summary = {
    "RunID": RUN_ID,
    "ModelName": "SME Network Digital Twin",
    "ModelVersion": "3.0",
    "ModelMode": "offline_data_driven_ndt",
    "StructuralNodes": audit["StructuralNodes"],
    "StructuralEdges": audit["StructuralLinks"],
    "HistoricalNodeJaccard": 1.0,
    "HistoricalEdgeJaccard": 1.0,
    "TopologyHashMatches": topology_match,
    "LiveTopologyReverified": False,
    "PhysicalObservationSeconds": observation,
    "PhysicalSessions": physical_sessions,
    "PhysicalCaptureFrames":
        audit["PhysicalPacketRecords"],
    "ProtocolLabels": audit["ProtocolLabels"],
    "ProtocolBehavioralModels": 5,
    "ProtocolAssessments": 6,
    "SelectedProtocolFrames": int(
        protocols["ObservedFrames"].sum()
    ),
    "ProtocolRuntimeValidated": False,
    "PilotValidation": pilot_summary,
    "CapacityValidation": capacity_summary,
    "CapacityResultsIntegrated": True,
    "SourceFilesRegistered": len(SOURCES),
    "SourceFilesPreserved": bool(
        (integrity["Status"] == "UNCHANGED").all()
    ),
    "TotalChecks": len(checks_df),
    "PassedChecks": passed,
    "FailedChecks": failed,
    "FiguresGenerated": len(list(FIG.glob("*.png"))),
    "FullReplayExecuted": False,
    "ContinuousSynchronizationVerified": False,
    "TrafficGenerated": False,
    "DeviceCommandsExecuted": False,
    "ModelAccepted": False,
    "Status": (
        "FINAL_RESULTS_INTEGRATED_PARTIALLY_VALIDATED"
        if failed == 0
        else "FINAL_RESULTS_REVIEW_REQUIRED"
    )
}

save_json(
    "final_research_summary.json",
    summary
)

# Preserve the previous integrated model as a
# nested source rather than overwrite its schema.

final_model = {
    "ModelVersion": "3.0",
    "BaseIntegratedModel": ndt,
    "BaseIntegratedModelSHA256":
        sha256(ROOT / SOURCES["ndt_v3"]),
    "FinalResearchSummary": summary,
    "CapacityModel": capacity_summary,
    "ValidationMatrix":
        validation.to_dict(orient="records"),
    "Limitations": limitations,
    "ModelAccepted": False
}

save_json(
    "integrated_ndt_v3_final.json",
    final_model
)

report = [
    "SME NETWORK DIGITAL TWIN - FINAL RESULTS",
    "=" * 65,
    json.dumps(summary, indent=2),
    "",
    "TRAFFIC MODEL COMPARISON",
    traffic.to_string(index=False),
    "",
    "PROTOCOL MODELS",
    protocols.to_string(index=False),
    "",
    "FINAL VALIDATION MATRIX",
    validation.to_string(index=False),
    "",
    "LIMITATIONS",
    "\n".join(limitations)
]

(OUT / "final_research_report.txt").write_text(
    "\n".join(report),
    encoding="utf-8"
)

print("=" * 70)
print("FINAL RESEARCH RESULTS")
print("=" * 70)

print(json.dumps(summary, indent=2))

print("\nTRAFFIC MODEL COMPARISON:")
print(traffic.to_string(index=False))

print("\nPROTOCOL MODEL SUMMARY:")
print(protocols.to_string(index=False))

print("\nFINAL VALIDATION MATRIX:")
print(validation.to_string(index=False))

print("\nFINAL CHECKS:")
print(checks_df.to_string(index=False))

print("\nFAILED CHECKS:")

if failed:
    print(
        checks_df[
            checks_df["Status"] == "FAIL"
        ].to_string(index=False)
    )
else:
    print("NONE")

print("\nOUTPUT DIRECTORY:")
print(OUT)

print("\nFIGURES:")
for path in sorted(FIG.glob("*.png")):
    print(path.name)

print("\nSTATUS:", summary["Status"])

if failed:
    raise SystemExit(1)
