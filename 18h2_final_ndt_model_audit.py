#!/usr/bin/env python3

import json
import hashlib
from pathlib import Path
from datetime import datetime

import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path.cwd()

CAL = ROOT / (
    "results/ndt_model_calibration/"
    "20261202_062010_861769"
)

ORIGINAL = ROOT / (
    "results/integrated_ndt_model/"
    "20261201_061510_098035/"
    "integrated_ndt_model.json"
)

RUN_ID = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

OUT = ROOT / "results/final_ndt_model_audit" / RUN_ID

OUT.mkdir(parents=True, exist_ok=False)

checks = []
manifest = []

def load_json(path):
    return json.loads(path.read_text())

def save_json(path, data):
    path.write_text(
        json.dumps(data, indent=2, allow_nan=False),
        encoding="utf-8"
    )

def sha256(path):
    h = hashlib.sha256()

    with path.open("rb") as f:
        for block in iter(lambda: f.read(1048576), b""):
            h.update(block)

    return h.hexdigest()

def check(name, condition, detail=""):
    status = "PASS" if bool(condition) else "FAIL"

    checks.append({
        "Check": name,
        "Status": status,
        "Detail": detail
    })

    print(f"{status}: {name} {detail}")

def verify_sources(group, hashes):

    for relative, expected in hashes.items():

        path = ROOT / relative

        actual = sha256(path) if path.is_file() else None

        valid = actual == expected

        check(
            f"{group}: {relative}",
            valid
        )

        manifest.append({
            "Group": group,
            "Path": relative,
            "ExpectedSHA256": expected,
            "ActualSHA256": actual,
            "Status": "PASS" if valid else "FAIL"
        })

print("\n=== MODEL LOADING ===")

model_path = CAL / "calibrated_ndt_model.json"

model_hash = sha256(model_path)

model = load_json(model_path)

original = load_json(ORIGINAL)

summary = load_json(
    CAL / "calibration_summary.json"
)

runtime = model["runtime_calibration"]

pilot = runtime["pilot_validation"]

limits = runtime["environment_limitations"]

print("\n=== COMPONENT AUDIT ===")

required = [
    "structural_model",
    "configuration_model",
    "behavioral_baseline",
    "calibration_model",
    "integrated_behavioral_model",
    "interface_behavior_model",
    "traffic_matrix_model",
    "temporal_behavior_model",
    "packet_behavior_model"
]

components = []

for name in required:

    present = isinstance(
        model.get(name), dict
    ) and bool(model[name])

    check(
        f"Component: {name}",
        present
    )

    components.append({
        "Component": name,
        "Present": present,
        "Status": "REGISTERED" if present else "MISSING"
    })

check(
    "Nine source models",
    len(model["source_models"]) == 9
)

check(
    "Nineteen registered artifacts",
    len(model["model_artifacts"]) == 19
)

check(
    "Original model content preserved",
    {
        k: v for k, v in model.items()
        if k != "runtime_calibration"
    } == original
)

print("\n=== SOURCE HASH AUDIT ===")

verify_sources(
    "Integrated source",
    model["source_sha256"]
)

verify_sources(
    "Runtime source",
    runtime["source_artifact_hashes"]
)

print("\n=== STRUCTURAL AUDIT ===")

structure = model["structural_model"]

check(
    "Structural nodes",
    len(structure["nodes"]) == 7
)

check(
    "Structural links",
    len(structure["edges"]) == 6
)

print("\n=== BEHAVIORAL AUDIT ===")

behavior = model["integrated_behavioral_model"]

temporal = model["temporal_behavior_model"]

packet = model["packet_behavior_model"]

matrix = model["traffic_matrix_model"]

check(
    "Physical sessions",
    summary["PhysicalSessions"] == 2073
)

check(
    "Temporal sessions",
    temporal["total_sessions"] == 2073
)

check(
    "Observation duration",
    temporal["observation_seconds"] == 94500
)

check(
    "Time scale unchanged",
    behavior["time_scale"] == 1.0
)

check(
    "Physical packet records",
    packet["valid_packets"] == 1048575
)

check(
    "Observed protocol labels",
    packet["protocol_count"] == 22
)

check(
    "Observed packet flows",
    packet["observed_flows"] == 305
)

check(
    "Known traffic matrix flows",
    matrix["known_flows"] == 2
)

check(
    "Interface directions",
    matrix["interface_directions"] == 10
)

check(
    "Mapped interface directions",
    matrix["mapped_interface_directions"] == 4
)

check(
    "Unmodeled interface directions",
    matrix["unmodeled_interface_directions"] == 6
)

print("\n=== FULL REPLAY DATA AUDIT ===")

events_path = ROOT / (
    "results/integrated_behavioral_model/"
    "20261201_042756_012303/"
    "integrated_replay_events.csv"
)

events = pd.read_csv(events_path)

check(
    "Replay event count",
    len(events) == 2073
)

check(
    "Unique physical session IDs",
    events["SessionID"].nunique() == 2073
)

check(
    "Positive session durations",
    (events["Duration_s"] > 0).all()
)

check(
    "Positive target rates",
    (events["Target_bps"] > 0).all()
)

check(
    "Valid observation start",
    (events["Start_s"] >= 0).all()
)

check(
    "Valid observation end",
    (events["End_s"] <= 94500).all()
)

check(
    "Duration consistency",
    (
        (
            events["End_s"]
            - events["Start_s"]
            - events["Duration_s"]
        ).abs() < 0.001
    ).all()
)

check(
    "UDP replay protocol",
    events["Protocol"].str.upper().eq("UDP").all()
)

client_rows = []

for node, group in events.groupby("Node"):

    group = group.sort_values("Start_s")

    active = float(group["Duration_s"].sum())

    overlaps = 0

    previous_end = None

    for _, row in group.iterrows():

        if (
            previous_end is not None
            and row["Start_s"] < previous_end
        ):
            overlaps += 1

        previous_end = (
            row["End_s"]
            if previous_end is None
            else max(previous_end, row["End_s"])
        )

    check(
        f"{node} no internal session overlap",
        overlaps == 0
    )

    client_rows.append({
        "Node": node,
        "Sessions": len(group),
        "ActiveSeconds": active,
        "IdleSeconds": 94500 - active,
        "DutyCyclePercent": 100 * active / 94500,
        "MinimumTarget_bps":
            float(group["Target_bps"].min()),
        "MaximumTarget_bps":
            float(group["Target_bps"].max()),
        "SenderBytes":
            int(group["SenderBytes"].sum()),
        "ReceiverBytes":
            int(group["ReceiverBytes"].sum()),
        "InternalOverlaps": overlaps
    })

clients = pd.DataFrame(client_rows)

print(clients.to_string(index=False))

print("\n=== RUNTIME AUDIT ===")

check(
    "Calibration checks",
    summary["PassedChecks"] == 50
    and summary["FailedChecks"] == 0
)

check(
    "Pilot analysis checks",
    pilot["PassedChecks"] == 142
    and pilot["FailedChecks"] == 0
)

check(
    "Pilot sessions",
    summary["ValidatedPilotSessions"] == 10
)

check(
    "Sender packet count",
    summary["SenderPackets"] == 3480
)

check(
    "Receiver packet count",
    summary["ReceiverPackets"] == 3006
)

check(
    "Packet conservation",
    summary["SenderPackets"]
    - summary["ReceiverPackets"]
    == summary["LostPackets"]
)

check(
    "Global scheduling MAE target",
    summary["GlobalSchedulingMAE_s"] < 1
)

check(
    "Zero pilot session overlap",
    summary["ObservedOverlap_s"] == 0
)

check(
    "ASAv limitation recorded",
    limits["firewall"]["throughput_limit_bps"]
    == 100000
)

check(
    "ISP download requirement",
    summary["ISPDownloadRequirement_bps"]
    == 5000000
)

check(
    "ISP runtime status preserved",
    summary["ISPDownloadRuntimeVerified"] is False
)

check(
    "Full replay status preserved",
    summary["FullReplayExecuted"] is False
)

check(
    "Physical delay availability preserved",
    summary["PhysicalOneWayDelayAvailable"] is False
)

check(
    "No predictive correction",
    runtime["predictive_correction_applied"] is False
)

check(
    "Physical baseline preserved",
    runtime["physical_baseline_preserved"] is True
)

check(
    "No unsupported final acceptance",
    runtime["model_accepted"] is False
)

check(
    "Calibrated source unchanged",
    sha256(model_path) == model_hash
)

print("\n=== FINAL VALIDATION MATRIX ===")

validation = pd.DataFrame(
    runtime["validation_matrix"]
)

validation.to_csv(
    OUT / "final_validation_matrix.csv",
    index=False
)

print(validation.to_string(index=False))

print("\n=== AUDIT REPORT ===")

failed = sum(
    row["Status"] == "FAIL"
    for row in checks
)

passed = len(checks) - failed

audit = {
    "AuditRunID": RUN_ID,
    "Status": (
        "AUDIT_PASS"
        if failed == 0
        else "AUDIT_FAILED"
    ),
    "ModelName": model["model_name"],
    "ModelMode": model["mode"],
    "CurrentModelStatus": "PARTIALLY_VALIDATED",
    "SourceModelVersion": model["version"],
    "SourceModelSHA256": model_hash,
    "StructuralNodes": len(structure["nodes"]),
    "StructuralLinks": len(structure["edges"]),
    "SourceModels": len(model["source_models"]),
    "RegisteredArtifacts": len(model["model_artifacts"]),
    "PhysicalSessions": len(events),
    "ValidatedPilotSessions": 10,
    "PilotCoveragePercent": 100 * 10 / len(events),
    "ObservationSeconds": 94500,
    "PhysicalPacketRecords": packet["valid_packets"],
    "ProtocolLabels": packet["protocol_count"],
    "SenderPackets": summary["SenderPackets"],
    "ReceiverPackets": summary["ReceiverPackets"],
    "LostPackets": summary["LostPackets"],
    "GlobalSchedulingMAE_s":
        summary["GlobalSchedulingMAE_s"],
    "ASAvLimit_bps": 100000,
    "ISPDownloadRequirement_bps": 5000000,
    "ISPDownloadRuntimeVerified": False,
    "FullReplayExecuted": False,
    "ContinuousSynchronizationVerified": False,
    "PhysicalOneWayDelayAvailable": False,
    "ModelAccepted": False,
    "TotalChecks": len(checks),
    "PassedChecks": passed,
    "FailedChecks": failed
}

pd.DataFrame(checks).to_csv(
    OUT / "final_audit_checks.csv",
    index=False
)

pd.DataFrame(manifest).to_csv(
    OUT / "source_integrity_manifest.csv",
    index=False
)

pd.DataFrame(components).to_csv(
    OUT / "component_inventory.csv",
    index=False
)

clients.to_csv(
    OUT / "full_replay_client_summary.csv",
    index=False
)

save_json(
    OUT / "final_audit_summary.json",
    audit
)

if failed == 0:

    model["final_audit"] = audit

    model["current_status"] = {
        "status": "PARTIALLY_VALIDATED",
        "historical_status_preserved": True,
        "offline_data_driven": True,
        "pilot_validation_completed": True,
        "full_runtime_validation_completed": False,
        "continuous_synchronization_verified": False,
        "model_accepted": False
    }

    save_json(
        OUT / "audited_ndt_model.json",
        model
    )

    print("PASS: Audited NDT model exported")

else:
    print("STOP: Audit failures require investigation")
    print("Audited model was not exported")

print("\n=== GRAPH GENERATION ===")

ax = clients.set_index("Node")[
    ["ActiveSeconds", "IdleSeconds"]
].plot(
    kind="bar",
    stacked=True,
    figsize=(8, 5),
    rot=0
)

ax.set_ylabel("Observation time (s)")
ax.set_title("Physical traffic activity")
ax.grid(axis="y", alpha=0.25)

plt.tight_layout()

plt.savefig(
    OUT / "physical_activity_summary.png",
    dpi=200
)

plt.close()

plt.figure(figsize=(8, 5))

plt.bar(
    ["Pilot validated", "Not yet replayed"],
    [10, len(events) - 10]
)

plt.ylabel("Physical sessions")
plt.title("Runtime validation coverage")

plt.tight_layout()

plt.savefig(
    OUT / "runtime_validation_coverage.png",
    dpi=200
)

plt.close()

print("\n=== FINAL AUDIT SUMMARY ===")

print(json.dumps(audit, indent=2))

print("\nOUTPUT:", OUT)

if failed:
    raise SystemExit(1)
