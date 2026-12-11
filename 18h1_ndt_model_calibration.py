from pathlib import Path
from datetime import datetime
import hashlib
import json
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path.cwd()

MODEL = ROOT / (
    "results/integrated_ndt_model/"
    "20261201_061510_098035"
)

PILOT = ROOT / (
    "results/pilot03_multicapture_analysis/"
    "20261202_061523_934681"
)

RUN_ID = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

OUT = ROOT / "results/ndt_model_calibration" / RUN_ID

checks = []

def check(name, condition):
    passed = bool(condition)
    checks.append({
        "Check": name,
        "Status": "PASS" if passed else "FAIL"
    })
    print(f"{'PASS' if passed else 'FAIL'}: {name}")
    if not passed:
        raise RuntimeError(name)

def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def load_json(path):
    return json.loads(path.read_text())

def save_json(path, data):
    path.write_text(
        json.dumps(data, indent=2, allow_nan=False),
        encoding="utf-8"
    )

def records(df):
    return json.loads(df.to_json(orient="records"))

print("\n=== SOURCE PRECHECK ===")

sources = [
    MODEL / "integrated_ndt_model.json",
    MODEL / "integration_summary.json",
    MODEL / "model_artifact_manifest.csv",
    PILOT / "validation_summary.json",
    PILOT / "session_comparison.csv",
    PILOT / "node_summary.csv",
    PILOT / "error_metrics.csv",
    PILOT / "delay_statistics.csv",
    PILOT / "udp_sequence_validation.csv",
    PILOT / "timeline_validation.csv",
    PILOT / "firewall_counter_delta.csv",
    PILOT / "pilot_comparison.csv"
]

for path in sources:
    check(f"Source exists: {path.name}", path.is_file())

original_hashes = {
    str(p.relative_to(ROOT)): sha256(p)
    for p in sources
}

model = load_json(sources[0])
integration = load_json(sources[1])
validation = load_json(sources[3])

sessions = pd.read_csv(sources[4])
nodes = pd.read_csv(sources[5])
errors = pd.read_csv(sources[6])
delays = pd.read_csv(sources[7])
sequences = pd.read_csv(sources[8])
timeline = pd.read_csv(sources[9])
firewall = pd.read_csv(sources[10])
pilots = pd.read_csv(sources[11])

print("\n=== DATA CONSISTENCY ===")

check("Integrated model is a JSON object",
      isinstance(model, dict))

check("Integrated model checks",
      integration["passed"] == 28
      and integration["failed"] == 0)

check("Pilot checks",
      validation["PassedChecks"] == 142
      and validation["FailedChecks"] == 0)

check("Physical session count",
      integration["physical_sessions"] == 2073)

check("Pilot session count",
      len(sessions) == 10)

check("Unique pilot sessions",
      sessions["Session"].nunique() == 10)

check("Unique physical session mapping",
      sessions["PhysicalSessionID"].nunique() == 10)

check("Sender packet count",
      sessions["PCAP_TXPackets"].sum() == 3480)

check("Receiver packet count",
      sessions["PCAP_RXPackets"].sum() == 3006)

check("Lost packet count",
      sessions["PCAP_LostPackets"].sum() == 474)

check("Packet conservation",
      (
          sessions["PCAP_TXPackets"]
          - sessions["PCAP_RXPackets"]
          == sessions["PCAP_LostPackets"]
      ).all())

check("Sender packet equivalence",
      (
          sessions["PhysicalTXPackets"]
          == sessions["PCAP_TXPackets"]
      ).all())

check("Sender byte equivalence",
      (
          sessions["PhysicalSenderBytes"]
          == sessions["VirtualSenderBytes"]
      ).all())

check("UDP sequence reconciliation",
      sequences["Status"].isin([
          "EXACT",
          "EXPLAINED_TRAILING_LOSS"
      ]).all())

check("Trailing loss difference",
      sequences["Difference"].sum() == 3)

check("Global scheduling target",
      validation["GlobalSchedulingMAE_s"] < 1.0)

check("No session overlap",
      validation["ObservedSessionOverlap_s"] == 0)

check("No unmatched receiver packets",
      validation["UnmatchedReceiverPackets"] == 0)

check("ASAv limit recorded",
      validation["ASAvLicenseLimit_bps"] == 100000)

check("Physical source unchanged",
      validation["PhysicalSourceModified"] is False)

check("Network configuration unchanged",
      validation["NetworkConfigurationModified"] is False)

check("Full replay not executed",
      validation["FullReplayExecuted"] is False)

check("Model acceptance not asserted",
      validation["ModelAccepted"] is False)

OUT.mkdir(parents=True, exist_ok=False)

print("\n=== CALIBRATION METRICS ===")

calibration_rows = []

for _, row in nodes.iterrows():
    node = row["Node"]

    subset = errors[
        (errors["Node"] == node)
        & (errors["Metric"] == "SenderThroughput")
    ]

    sender_mape = float(subset.iloc[0]["MAPE_percent"])

    physical_tx = float(row["PhysicalTXPackets"])
    virtual_tx = int(row["VirtualTXPackets"])
    virtual_rx = int(row["VirtualRXPackets"])

    physical_receiver = float(
        row["PhysicalMeanReceiver_bps"]
    )

    virtual_receiver = float(
        row["VirtualMeanReceiver_bps"]
    )

    calibration_rows.append({
        "Node": node,
        "Sessions": int(row["Sessions"]),
        "SenderThroughputMAPE_percent": sender_mape,
        "TXPacketAgreement_percent":
            100 * virtual_tx / physical_tx,
        "ObservedDeliveryRatio":
            virtual_rx / virtual_tx,
        "ObservedLossPercent":
            float(row["LossPercent"]),
        "ReceiverThroughputRatio":
            virtual_receiver / physical_receiver,
        "JitterBias_ms":
            float(row["VirtualMeanJitter_ms"])
            - float(row["PhysicalMeanJitter_ms"]),
        "MeanCapturePathDelay_ms":
            float(row["MeanDelay_ms"]),
        "P95CapturePathDelay_ms":
            float(row["P95Delay_ms"]),
        "PhysicalBaselineModified": False,
        "PredictiveCorrectionApplied": False
    })

calibration = pd.DataFrame(calibration_rows)

calibration.to_csv(
    OUT / "calibration_parameters.csv",
    index=False
)

print(calibration.to_string(index=False))

print("\n=== VALIDATION STATUS MATRIX ===")

status_rows = [
    (
        "Structural model",
        "INTEGRATED",
        "7 nodes and 6 links registered"
    ),
    (
        "Physical configuration equivalence",
        "PARTIAL",
        "Complete physical configuration evidence unavailable"
    ),
    (
        "Physical data integrity",
        "PASS",
        "Source artifacts preserved"
    ),
    (
        "UDP sender packet count",
        "PASS_PILOT",
        "3480 of 3480 packets"
    ),
    (
        "UDP sender byte volume",
        "PASS_PILOT",
        "Exact physical and virtual agreement"
    ),
    (
        "UDP sender throughput",
        "MEASURED_LOW_ERROR",
        "Overall MAPE approximately 0.01227 percent"
    ),
    (
        "Global temporal scheduling",
        "PASS_PILOT",
        "MAE below 1 second"
    ),
    (
        "Session overlap",
        "PASS_PILOT",
        "Zero observed overlap"
    ),
    (
        "HR receiver behavior",
        "DEVIATION",
        "474 packets lost; ASAv limitation supported"
    ),
    (
        "FINANCE receiver behavior",
        "PASS_PILOT_PACKET_DELIVERY",
        "1160 of 1160 packets delivered"
    ),
    (
        "Jitter equivalence",
        "DEVIATION",
        "Virtual jitter exceeds physical baseline"
    ),
    (
        "Physical one-way delay equivalence",
        "NOT_EVALUABLE",
        "Physical one-way delay unavailable"
    ),
    (
        "ASAv throughput capacity",
        "ENVIRONMENT_LIMITATION",
        "Unlicensed platform limited to 100000 bps"
    ),
    (
        "ISP download capacity",
        "CONFIGURED_NOT_RUNTIME_VERIFIED",
        "5000000 bps requirement"
    ),
    (
        "Full physical session replay",
        "NOT_EXECUTED",
        "2073 sessions"
    ),
    (
        "ICMP HTTP HTTPS FTP DNS scenarios",
        "NOT_VALIDATED",
        "Protocol-specific experiments pending"
    ),
    (
        "Final model acceptance",
        "PENDING",
        "Pilot validation only"
    )
]

matrix = pd.DataFrame(
    status_rows,
    columns=["Component", "Status", "Evidence"]
)

matrix.to_csv(
    OUT / "model_validation_matrix.csv",
    index=False
)

print(matrix.to_string(index=False))

print("\n=== ENVIRONMENT LIMITATIONS ===")

limitations = {
    "firewall": {
        "platform": "Cisco ASAv",
        "license_state": "Unlicensed",
        "throughput_limit_bps": 100000,
        "rate_exceeded_delta":
            validation["RateExceededDelta"],
        "dmz_drop_delta":
            validation["DMZDropDelta"],
        "observed_udp_loss_packets": 474,
        "assessment":
            "License limit strongly supported as a major "
            "cause of HR loss; counters include other traffic."
    },
    "virtualization": {
        "jitter_deviation_observed": True,
        "individual_causes_isolated": False
    },
    "delay": {
        "measurement_scope":
            "EVE-NG host capture-point to capture-point",
        "physical_one_way_delay_available": False
    },
    "pilot_scope": {
        "sessions_tested": 10,
        "total_physical_sessions": 2073,
        "session_coverage_percent": 100 * 10 / 2073,
        "tested_rates_bps": [64000, 128000],
        "representative_of_all_load_levels": False,
        "protocol": "UDP",
        "full_replay_executed": False
    }
}

save_json(
    OUT / "environment_limitations.json",
    limitations
)

print("\n=== MODEL INTEGRATION ===")

check("Calibration layer does not already exist",
      "runtime_calibration" not in model)

model["runtime_calibration"] = {
    "run_id": RUN_ID,
    "status": "PARTIALLY_VALIDATED",
    "method": "Physical baseline versus virtual runtime",
    "source_pilot": "pilot03",
    "source_model_run": integration["run_id"],
    "physical_baseline_preserved": True,
    "predictive_correction_applied": False,
    "model_accepted": False,
    "pilot_validation": validation,
    "calibration_parameters": records(calibration),
    "node_statistics": records(nodes),
    "error_metrics": records(errors),
    "delay_statistics": records(delays),
    "firewall_counters": records(firewall),
    "pilot_comparison": records(pilots),
    "validation_matrix": records(matrix),
    "environment_limitations": limitations,
    "source_artifact_hashes": original_hashes
}

save_json(
    OUT / "calibrated_ndt_model.json",
    model
)

print("\n=== GRAPH GENERATION ===")

def compare_plot(physical, virtual, ylabel, filename):
    ax = nodes.set_index("Node")[
        [physical, virtual]
    ].rename(columns={
        physical: "Physical",
        virtual: "Virtual"
    }).plot(
        kind="bar",
        figsize=(8, 5),
        rot=0
    )
    ax.set_ylabel(ylabel)
    ax.set_xlabel("Network node")
    ax.grid(axis="y", alpha=0.25)
    plt.tight_layout()
    plt.savefig(OUT / filename, dpi=200)
    plt.close()

compare_plot(
    "PhysicalMeanSender_bps",
    "VirtualMeanSender_bps",
    "Throughput (bps)",
    "sender_throughput_validation.png"
)

compare_plot(
    "PhysicalMeanReceiver_bps",
    "VirtualMeanReceiver_bps",
    "Throughput (bps)",
    "receiver_throughput_validation.png"
)

compare_plot(
    "PhysicalMeanJitter_ms",
    "VirtualMeanJitter_ms",
    "Jitter (ms)",
    "jitter_validation.png"
)

compare_plot(
    "PhysicalRXPackets",
    "VirtualRXPackets",
    "Received packets",
    "packet_delivery_validation.png"
)

ax = pilots.set_index("Pilot")[
    ["HRLossPercent", "FINLossPercent"]
].plot(kind="bar", figsize=(9, 5), rot=0)

ax.set_ylabel("Packet loss (%)")
ax.grid(axis="y", alpha=0.25)
plt.tight_layout()
plt.savefig(
    OUT / "pilot_loss_comparison.png",
    dpi=200
)
plt.close()

plt.figure(figsize=(9, 5))
plt.bar(
    timeline["Session"],
    timeline["GlobalSchedulingError_s"]
)
plt.axhline(0, linewidth=0.8)
plt.axhline(1, linestyle="--")
plt.axhline(-1, linestyle="--")
plt.ylabel("Scheduling error (s)")
plt.xticks(rotation=45)
plt.tight_layout()
plt.savefig(
    OUT / "global_scheduling_validation.png",
    dpi=200
)
plt.close()

print("\n=== SOURCE PRESERVATION ===")

for relative_path, expected in original_hashes.items():
    check(
        f"Source preserved: {relative_path}",
        sha256(ROOT / relative_path) == expected
    )

saved = load_json(
    OUT / "calibrated_ndt_model.json"
)

check(
    "Original model content preserved",
    {
        k: v for k, v in saved.items()
        if k != "runtime_calibration"
    } == load_json(sources[0])
)

check(
    "Runtime calibration attached",
    "runtime_calibration" in saved
)

summary = {
    "Status": "CALIBRATION_EVIDENCE_INTEGRATED",
    "ModelStatus": "PARTIALLY_VALIDATED",
    "PhysicalSessions": 2073,
    "ValidatedPilotSessions": 10,
    "PilotSessionCoveragePercent": 100 * 10 / 2073,
    "SenderPackets": 3480,
    "ReceiverPackets": 3006,
    "LostPackets": 474,
    "GlobalSchedulingMAE_s":
        validation["GlobalSchedulingMAE_s"],
    "ObservedOverlap_s": 0.0,
    "ASAvLimit_bps": 100000,
    "ISPDownloadRequirement_bps": 5000000,
    "ISPDownloadRuntimeVerified": False,
    "PhysicalOneWayDelayAvailable": False,
    "PhysicalSourceModified": False,
    "OriginalModelModified": False,
    "PredictiveCorrectionApplied": False,
    "NetworkConfigurationModified": False,
    "FullReplayExecuted": False,
    "ModelAccepted": False,
    "TotalChecks": len(checks),
    "PassedChecks": sum(
        x["Status"] == "PASS" for x in checks
    ),
    "FailedChecks": sum(
        x["Status"] == "FAIL" for x in checks
    )
}

pd.DataFrame(checks).to_csv(
    OUT / "calibration_checks.csv",
    index=False
)

save_json(
    OUT / "calibration_summary.json",
    summary
)

print("\n=== CALIBRATION SUMMARY ===")
print(json.dumps(summary, indent=2))
print("\nOUTPUT:", OUT)
