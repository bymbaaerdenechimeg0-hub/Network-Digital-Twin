import json
import hashlib
from pathlib import Path
from datetime import datetime

import numpy as np
import pandas as pd

ROOT = Path.cwd()

SOURCE = (
    ROOT / "results/final_research_results"
    / "20261210_020740_905995"
)

RUN_ID = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

OUT = ROOT / "results/final_research_audit" / RUN_ID
OUT.mkdir(parents=True, exist_ok=False)

checks = []

def check(name, condition, evidence=""):
    checks.append({
        "Check": name,
        "Status": "PASS" if bool(condition) else "FAIL",
        "Evidence": str(evidence)
    })

def sha256(path):
    h = hashlib.sha256()

    with path.open("rb") as f:
        for block in iter(
            lambda: f.read(1048576), b""
        ):
            h.update(block)

    return h.hexdigest()

def load_json(name):
    return json.loads(
        (SOURCE / name).read_text(
            encoding="utf-8"
        )
    )

def load_csv(name):
    return pd.read_csv(SOURCE / name)

# ==================================================
# 1. Required artifacts
# ==================================================

required = [
    "final_research_summary.json",
    "integrated_ndt_v3_final.json",
    "structural_validation.csv",
    "traffic_model_comparison.csv",
    "pilot_validation_summary.csv",
    "pilot_error_metrics.csv",
    "protocol_model_summary.csv",
    "capacity_model_comparison.csv",
    "capacity_model_summary.json",
    "final_validation_matrix.csv",
    "source_integrity.csv",
    "final_error_metrics.csv",
    "final_model_checks.csv",
    "research_limitations.txt",
    "final_research_report.txt"
]

for name in required:

    p = SOURCE / name

    check(
        "Artifact:" + name,
        p.is_file() and p.stat().st_size > 0
    )

if any(c["Status"] == "FAIL" for c in checks):
    pd.DataFrame(checks).to_csv(
        OUT / "audit_checks.csv",
        index=False
    )
    raise RuntimeError(
        "Required artifacts missing"
    )

# ==================================================
# 2. Load integrated results
# ==================================================

summary = load_json(
    "final_research_summary.json"
)

model = load_json(
    "integrated_ndt_v3_final.json"
)

capacity = load_json(
    "capacity_model_summary.json"
)

pilot = summary["PilotValidation"]

integrity = load_csv("source_integrity.csv")
previous_checks = load_csv("final_model_checks.csv")
traffic = load_csv("traffic_model_comparison.csv")
protocols = load_csv("protocol_model_summary.csv")
cap = load_csv("capacity_model_comparison.csv")

# ==================================================
# 3. Source integrity
# ==================================================

for _, row in integrity.iterrows():

    p = ROOT / row["Path"]

    current = sha256(p) if p.is_file() else None

    check(
        "Source:" + row["Source"],
        current == row["SHA256"],
        row["Path"]
    )

check(
    "SourceCount",
    len(integrity) == 27
)

check(
    "PreviousChecksPassed",
    len(previous_checks) == 29
    and (previous_checks["Status"] == "PASS").all()
)

check(
    "IntegratedSummaryConsistency",
    model["FinalResearchSummary"] == summary
)

# ==================================================
# 4. Mathematical consistency
# ==================================================

check(
    "StructuralNodes",
    summary["StructuralNodes"] == 7
)

check(
    "StructuralEdges",
    summary["StructuralEdges"] == 6
)

check(
    "PhysicalSessions",
    summary["PhysicalSessions"] == 2073
)

check(
    "TrafficSessionConservation",
    traffic["Sessions"].sum()
    == summary["PhysicalSessions"]
)

check(
    "ObservationDuration",
    summary["PhysicalObservationSeconds"] == 94500
)

physical_rate = (
    traffic["PhysicalSenderBytes"] * 8
    / traffic["Observation_s"]
)

model_rate = (
    traffic["ModelTargetBits"]
    / traffic["Observation_s"]
)

relative_error = (
    abs(physical_rate - model_rate)
    / physical_rate * 100
)

check(
    "PhysicalMeanRateConsistency",
    np.allclose(
        physical_rate,
        traffic["PhysicalMean_bps"]
    )
)

check(
    "ModelMeanRateConsistency",
    np.allclose(
        model_rate,
        traffic["ModelMean_bps"]
    )
)

check(
    "TrafficRelativeErrorConsistency",
    np.allclose(
        relative_error,
        traffic["RelativeError_percent"]
    )
)

tx = pilot["SenderPackets"]
rx = pilot["ReceiverPackets"]
lost = pilot["LostPackets"]

check(
    "PilotPacketConservation",
    tx == rx + lost
)

check(
    "PilotPacketLossConsistency",
    np.isclose(
        lost / tx * 100,
        pilot["PacketLoss_percent"]
    )
)

check(
    "PilotDeliveryConsistency",
    np.isclose(
        rx / tx * 100,
        pilot["PacketDelivery_percent"]
    )
)

check(
    "PilotCoverageConsistency",
    np.isclose(
        pilot["PilotSessions"]
        / summary["PhysicalSessions"] * 100,
        pilot["PilotCoverage_percent"]
    )
)

# ==================================================
# 5. Capacity model verification
# ==================================================

target = cap["Target_bps"].to_numpy(float)
measured = cap["RX_bps"].to_numpy(float)

C = capacity["Capacity_bps"]

predicted = np.minimum(target, C)

predicted_loss = np.maximum(
    0, 1 - C / target
) * 100

measured_loss = cap[
    "MeasuredLoss_percent"
].to_numpy(float)

error = predicted - measured
loss_error = predicted_loss - measured_loss

check(
    "CapacityThroughputMAE",
    np.isclose(
        np.mean(abs(error)),
        capacity["ThroughputMAE_bps"]
    )
)

check(
    "CapacityThroughputRMSE",
    np.isclose(
        np.sqrt(np.mean(error ** 2)),
        capacity["ThroughputRMSE_bps"]
    )
)

check(
    "CapacityThroughputMAPE",
    np.isclose(
        np.mean(abs(error) / measured) * 100,
        capacity["ThroughputMAPE_percent"]
    )
)

check(
    "CapacityLossMAE",
    np.isclose(
        np.mean(abs(loss_error)),
        capacity["LossMAE_pp"]
    )
)

check(
    "CapacityLossRMSE",
    np.isclose(
        np.sqrt(np.mean(loss_error ** 2)),
        capacity["LossRMSE_pp"]
    )
)

# ==================================================
# 6. Protocol evidence
# ==================================================

check(
    "ProtocolAssessments",
    len(protocols) == 6
)

check(
    "ProtocolFrameConservation",
    protocols["ObservedFrames"].sum() == 170306
)

check(
    "ProtocolChecksPassed",
    (
        protocols["InternalChecks"]
        == protocols["PassedChecks"]
    ).all()
)

check(
    "ProtocolModelCount",
    protocols["BehavioralModelAvailable"]
    .astype(str).str.lower().eq("true").sum() == 5
)

check(
    "ProtocolRuntimeNotClaimed",
    summary["ProtocolRuntimeValidated"] is False
)

# ==================================================
# 7. Limitations preserved
# ==================================================

for field in [
    "FullReplayExecuted",
    "ContinuousSynchronizationVerified",
    "LiveTopologyReverified",
    "TrafficGenerated",
    "DeviceCommandsExecuted",
    "ModelAccepted"
]:

    check(
        "Limitation:" + field,
        summary[field] is False
    )

for field in [
    "OriginalJSONImported",
    "SourceSHA256Verified",
    "RepeatedTrialsAvailable",
    "PhysicalFirewallCapacityValidated",
    "IndependentValidationCompleted"
]:

    check(
        "CapacityLimitation:" + field,
        capacity[field] is False
    )

# ==================================================
# 8. Figure verification
# ==================================================

figures = sorted(
    (SOURCE / "figures").glob("*.png")
)

check(
    "FigureCount",
    len(figures) == 9
)

for p in figures:

    with p.open("rb") as f:
        signature = f.read(8)

    check(
        "Figure:" + p.name,
        signature == b"\x89PNG\r\n\x1a\n"
        and p.stat().st_size > 8
    )

# ==================================================
# 9. Final audit result
# ==================================================

df = pd.DataFrame(checks)

passed = int(
    (df["Status"] == "PASS").sum()
)

failed = len(df) - passed

df.to_csv(
    OUT / "audit_checks.csv",
    index=False
)

result = {
    "AuditRunID": RUN_ID,
    "SourceRunID": summary["RunID"],
    "ModelVersion": summary["ModelVersion"],
    "ModelStatus": "PARTIALLY_VALIDATED",
    "AuditScope": "ArtifactIntegrityAndConsistency",
    "SourceFilesChecked": len(integrity),
    "RequiredArtifacts": len(required),
    "FiguresChecked": len(figures),
    "TotalChecks": len(df),
    "PassedChecks": passed,
    "FailedChecks": failed,
    "NewTrafficGenerated": False,
    "NewNetworkExperimentExecuted": False,
    "FullReplayExecuted": False,
    "ProtocolRuntimeValidated": False,
    "ModelAccepted": False,
    "Status": (
        "FINAL_RESEARCH_AUDIT_PASS"
        if failed == 0
        else "FINAL_RESEARCH_AUDIT_REVIEW_REQUIRED"
    )
}

(OUT / "final_audit_summary.json").write_text(
    json.dumps(result, indent=2),
    encoding="utf-8"
)

print("=" * 70)
print("FINAL RESEARCH AUDIT")
print("=" * 70)

print(json.dumps(result, indent=2))

print("\nFAILED CHECKS:")

if failed:
    print(
        df[df["Status"] == "FAIL"]
        .to_string(index=False)
    )
else:
    print("NONE")

print("\nOUTPUT DIRECTORY:")
print(OUT)

print("\nSTATUS:", result["Status"])

if failed:
    raise SystemExit(1)
