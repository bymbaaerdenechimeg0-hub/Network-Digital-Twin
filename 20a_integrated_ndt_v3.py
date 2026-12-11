
#!/usr/bin/env python3

import json
import hashlib
import copy
import math
from pathlib import Path
from datetime import datetime

import pandas as pd


ROOT = Path.cwd()

RUN_ID = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

OUT = (
    ROOT / "results"
    / "integrated_ndt_v3"
    / RUN_ID
)

# ==========================================================
# 1. SOURCE COMPONENTS
# ==========================================================

SOURCES = {
    "ndt2": (
        "results/integrated_ndt_model/"
        "20261201_061510_098035/"
        "integrated_ndt_model.json"
    ),

    "calibrated": (
        "results/ndt_model_calibration/"
        "20261202_062010_861769/"
        "calibrated_ndt_model.json"
    ),

    "calibration": (
        "results/ndt_model_calibration/"
        "20261202_062010_861769/"
        "calibration_summary.json"
    ),

    "audit": (
        "results/final_ndt_model_audit/"
        "20261202_062301_914472/"
        "final_audit_summary.json"
    ),

    "protocol": (
        "results/integrated_protocol_model/"
        "20261210_004048_846216/"
        "integrated_protocol_model.json"
    ),

    "pilot03": (
        "results/pilot03_multicapture_analysis/"
        "20261202_061523_934681/"
        "validation_summary.json"
    )
}

EXPECTED_HASHES = {
    "ndt2":
        "3c678bd27118f2737cdcf2ea81b36dc335374342c2fd797ec97be72826660fa4",

    "calibrated":
        "73bd51ea39e2c0e6225bc669584acee86b44660bd76ed24e6eb5f53703f04710",

    "calibration":
        "846759e9e245c7e98fac4cf483d1ead691b042addb8acf5a9780032f3a8b0b66",

    "audit":
        "fe50dd20fdcef04a41b5192c434259b287272c222a8b22082f7b857f55e7bc70",

    "protocol":
        "475ccd626126bee1aad42f00b4a5e1da8391e12700bf58f29599493a46b42bc1",

    "pilot03":
        "3f77bea3eb0b49329d2dabacf6f3f7abcd853246ca7afd375b16b4caf1f2c5f2"
}


def sha256(path):

    h = hashlib.sha256()

    with open(path, "rb") as f:
        for chunk in iter(
            lambda: f.read(1024 * 1024),
            b""
        ):
            h.update(chunk)

    return h.hexdigest()


def read_json(path):

    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_json(path, data):

    with open(
        path,
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            data,
            f,
            indent=2,
            ensure_ascii=False,
            allow_nan=False
        )


checks = []
warnings = []
inventory = []


def check(name, condition, detail=""):

    checks.append({
        "Check": name,
        "Status": "PASS" if condition else "FAIL",
        "Detail": str(detail)
    })


def warn(name, detail):

    warnings.append({
        "Warning": name,
        "Detail": str(detail)
    })


# ==========================================================
# 2. LOAD AND VERIFY SOURCE MODELS
# ==========================================================

loaded = {}
source_hashes = {}

for name, relative in SOURCES.items():

    path = ROOT / relative

    if not path.is_file():
        raise FileNotFoundError(path)

    digest = sha256(path)

    if digest != EXPECTED_HASHES[name]:
        raise RuntimeError(
            f"Source hash mismatch: {name}"
        )

    loaded[name] = read_json(path)
    source_hashes[relative] = digest

    check(
        f"{name}_SourceHashMatches",
        digest == EXPECTED_HASHES[name]
    )

    inventory.append({
        "Component": name,
        "Path": relative,
        "SHA256": digest,
        "Bytes": path.stat().st_size
    })


ndt2 = loaded["ndt2"]
calibrated = loaded["calibrated"]
calibration = loaded["calibration"]
audit = loaded["audit"]
protocol = loaded["protocol"]
pilot = loaded["pilot03"]


check(
    "OriginalModelVersion",
    str(ndt2["version"]) == "2.0"
)

check(
    "CalibratedModelVersion",
    str(calibrated["version"]) == "2.0"
)

check(
    "AuditCalibratedHashMatches",
    audit["SourceModelSHA256"]
    == EXPECTED_HASHES["calibrated"]
)

check(
    "OriginalRunIDMatches",
    ndt2["run_id"] == calibrated["run_id"]
)


# ==========================================================
# 3. ORIGINAL NINE COMPONENTS
# ==========================================================

BASE_COMPONENTS = [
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

for name in BASE_COMPONENTS:

    check(
        f"BaseComponent_{name}",
        name in ndt2 and name in calibrated
    )

    check(
        f"BasePreserved_{name}",
        ndt2.get(name) == calibrated.get(name)
    )


# ==========================================================
# 4. STRUCTURAL MODEL VERIFICATION
# ==========================================================

current_topology_path = (
    ROOT / "model/topology.json"
)

current_topology = read_json(
    current_topology_path
)

embedded_topology = ndt2["structural_model"]

expected_topology_hash = (
    ndt2["source_sha256"]
    .get("model/topology.json")
)

current_topology_hash = sha256(
    current_topology_path
)

source_hashes["model/topology.json"] = (
    current_topology_hash
)


def node_set(data):

    return {
        str(node["id"])
        for node in data["nodes"]
    }


def edge_set(data):

    return {
        tuple(sorted([
            str(edge["source"]),
            str(edge["target"])
        ]))
        for edge in data["edges"]
    }


original_nodes = node_set(
    embedded_topology
)

current_nodes = node_set(
    current_topology
)

original_edges = edge_set(
    embedded_topology
)

current_edges = edge_set(
    current_topology
)


def jaccard(a, b):

    union = a | b

    if not union:
        return 1.0

    return len(a & b) / len(union)


node_similarity = jaccard(
    original_nodes,
    current_nodes
)

edge_similarity = jaccard(
    original_edges,
    current_edges
)

topology_hash_matches = (
    expected_topology_hash
    == current_topology_hash
)

topology_content_matches = (
    current_topology == embedded_topology
)

check(
    "StructuralNodeCount",
    len(original_nodes) == 7
)

check(
    "StructuralEdgeCount",
    len(original_edges) == 6
)

check(
    "CurrentNodeSetMatches",
    original_nodes == current_nodes
)

check(
    "CurrentEdgeSetMatches",
    original_edges == current_edges
)

if not topology_hash_matches:

    warn(
        "TopologyHashChanged",
        "Current topology differs at file level."
    )

if not topology_content_matches:

    warn(
        "TopologyContentChanged",
        "Original embedded topology retained. "
        "Attribute-level equivalence is not assumed."
    )


topology_comparison = {
    "ExpectedSHA256": expected_topology_hash,
    "CurrentSHA256": current_topology_hash,
    "HashMatches": topology_hash_matches,
    "FullJSONContentMatches": topology_content_matches,
    "OriginalNodes": len(original_nodes),
    "CurrentNodes": len(current_nodes),
    "OriginalEdges": len(original_edges),
    "CurrentEdges": len(current_edges),
    "NodeJaccard": node_similarity,
    "EdgeJaccard": edge_similarity,
    "OriginalTopologyRetained": True,
    "LiveEVETopologyVerifiedThisRun": False
}


# ==========================================================
# 5. HISTORICAL SOURCE INTEGRITY
# ==========================================================

historical_integrity = []

for relative, expected in (
    ndt2["source_sha256"].items()
):

    path = ROOT / relative

    actual = (
        sha256(path)
        if path.is_file()
        else None
    )

    status = (
        "MATCH"
        if actual == expected
        else "MISSING"
        if actual is None
        else "CHANGED"
    )

    historical_integrity.append({
        "Path": relative,
        "ExpectedSHA256": expected,
        "ActualSHA256": actual,
        "Status": status
    })

    if status != "MATCH":

        warn(
            "HistoricalSource_" + status,
            relative
        )

    if actual is not None:
        source_hashes[relative] = actual


# ==========================================================
# 6. PHYSICAL DATA INTEGRITY
# ==========================================================

capture_path = ROOT / "data/raw/traffic.csv"

application_path = (
    ROOT / "data/processed/internet_clean.csv"
)

capture_hash = sha256(capture_path)
application_hash = sha256(application_path)

source_hashes[
    "data/raw/traffic.csv"
] = capture_hash

source_hashes[
    "data/processed/internet_clean.csv"
] = application_hash

check(
    "CaptureHashMatches",
    capture_hash
    == protocol["Sources"]["CaptureSHA256"]
)

check(
    "ApplicationHashMatches",
    application_hash
    == protocol["Sources"]["ApplicationSHA256"]
)

check(
    "CaptureFrameCountMatches",
    protocol["CaptureFrames"]
    == audit["PhysicalPacketRecords"]
    == ndt2["packet_behavior_model"]["valid_packets"]
)

check(
    "CaptureByteCountMatches",
    protocol["CaptureBytes"]
    == ndt2["packet_behavior_model"]["total_bytes"]
)

check(
    "CaptureDurationMatches",
    math.isclose(
        protocol["ObservationSeconds"],
        ndt2["packet_behavior_model"][
            "capture_duration_s"
        ],
        abs_tol=1e-6
    )
)


# ==========================================================
# 7. PROTOCOL MODEL INTEGRATION
# ==========================================================

check(
    "ProtocolComponentCount",
    protocol["ComponentCount"] == 6
)

check(
    "BehavioralProtocolCount",
    protocol["BehavioralModelCount"] == 5
)

check(
    "ProtocolNames",
    set(protocol["ComponentModels"]) == {
        "ICMP", "DNS", "HTTP",
        "TLS", "QUIC", "FTP"
    }
)

check(
    "ProtocolFrameConservation",
    protocol["SelectedProtocolFrames"]
    + protocol["OtherCaptureFrames"]
    == protocol["CaptureFrames"]
)

check(
    "ProtocolByteConservation",
    protocol["SelectedProtocolBytes"]
    + protocol["OtherCaptureBytes"]
    == protocol["CaptureBytes"]
)

check(
    "ProtocolInternalChecks",
    protocol["TotalChecks"]
    == protocol["PassedChecks"]
    and protocol["FailedChecks"] == 0
)

check(
    "ProtocolRuntimeDisabled",
    protocol["RuntimeEnabled"] is False
)

check(
    "FTPBehaviorUnavailable",
    protocol["ComponentModels"]["FTP"][
        "BehavioralModelAvailable"
    ] is False
)

check(
    "ProtocolTimebasesSeparated",
    protocol["IntegrationPolicy"][
        "ApplicationTimebaseKeptSeparate"
    ] is True
)

check(
    "UnalignedRatesNotAdded",
    protocol["IntegrationPolicy"][
        "UnalignedSNMPAndIPerfRatesNotAdded"
    ] is True
)

check(
    "TLSNotHTTPS",
    protocol["IntegrationPolicy"][
        "TLSNotEquivalentToHTTPS"
    ] is True
)

check(
    "QUICNotHTTP3",
    protocol["IntegrationPolicy"][
        "QUICNotEquivalentToHTTP3"
    ] is True
)


# ==========================================================
# 8. PILOT AND CALIBRATION VALIDATION
# ==========================================================

for name, data in [
    ("Calibration", calibration),
    ("Audit", audit),
    ("Pilot03", pilot)
]:

    check(
        name + "_ChecksPassed",
        data["TotalChecks"]
        == data["PassedChecks"]
        and data["FailedChecks"] == 0
    )


for key in [
    "SenderPackets",
    "ReceiverPackets",
    "LostPackets"
]:

    check(
        "PilotConsistency_" + key,
        pilot[key]
        == calibration[key]
        == audit[key]
    )


tx = pilot["SenderPackets"]
rx = pilot["ReceiverPackets"]
lost = pilot["LostPackets"]

loss_percent = 100 * lost / tx

check(
    "PilotPacketConservation",
    tx == rx + lost
)

check(
    "PilotLossCalculation",
    math.isclose(
        loss_percent,
        pilot["LossPercent"],
        abs_tol=1e-8
    )
)

check(
    "PilotSessionCountMatches",
    pilot["Sessions"]
    == audit["ValidatedPilotSessions"]
)

coverage = (
    100 * audit["ValidatedPilotSessions"]
    / audit["PhysicalSessions"]
)

check(
    "PilotCoverageCalculation",
    math.isclose(
        coverage,
        audit["PilotCoveragePercent"],
        abs_tol=1e-8
    )
)


# ==========================================================
# 9. CAPACITY LIMITATION MODEL
# ==========================================================

capacity = int(audit["ASAvLimit_bps"])

check(
    "ASAvCapacityConsistent",
    capacity
    == calibration["ASAvLimit_bps"]
    == pilot["ASAvLicenseLimit_bps"]
    == 100000
)

capacity_model = {
    "ModelType": "idealized_capacity_constraint",
    "Environment": "Unlicensed virtual ASAv",
    "Capacity_bps": capacity,
    "ThroughputEquation": "R_out=min(R_in,C)",
    "LossEquation":
        "100*max(0,1-C/R_in), for R_in>0",
    "PhysicalFirewallCapacityModel": False,
    "HistoricalPilotEvidenceAvailable": True,
    "AdditionalCapacityTestsExpected": [
        "T01_fin_64k.json",
        "T02_hr_128k.json",
        "T03_fin_256k.json"
    ],
    "AdditionalCapacityTestsIntegrated": False,
    "IndependentCapacityValidationCompleted": False,
    "Status": "ADDITIONAL_SOURCE_EVIDENCE_PENDING"
}

capacity_candidates = []

for directory in ["data", "model", "results"]:

    for filename in capacity_model[
        "AdditionalCapacityTestsExpected"
    ]:

        for path in (
            ROOT / directory
        ).rglob(filename):

            capacity_candidates.append(
                str(path.relative_to(ROOT))
            )

capacity_model["LocatedTestFiles"] = (
    sorted(set(capacity_candidates))
)

warn(
    "CapacityTestIntegrationPending",
    "T01-T03 require source JSON verification."
)


# ==========================================================
# 10. VALIDATION STATUS
# ==========================================================

validation_status = [
    {
        "Component": "Structural topology",
        "Status": "INTEGRATED",
        "RuntimeValidated": False
    },
    {
        "Component": "Physical configuration",
        "Status": "PARTIAL",
        "RuntimeValidated": False
    },
    {
        "Component": "UDP pilot",
        "Status": "PARTIALLY_VALIDATED",
        "RuntimeValidated": True
    },
    {
        "Component": "ICMP",
        "Status": "MODEL_AVAILABLE",
        "RuntimeValidated": False
    },
    {
        "Component": "DNS",
        "Status": "MODEL_AVAILABLE",
        "RuntimeValidated": False
    },
    {
        "Component": "HTTP",
        "Status": "MODEL_AVAILABLE",
        "RuntimeValidated": False
    },
    {
        "Component": "TLS",
        "Status": "MODEL_AVAILABLE",
        "RuntimeValidated": False
    },
    {
        "Component": "QUIC",
        "Status": "MODEL_AVAILABLE",
        "RuntimeValidated": False
    },
    {
        "Component": "FTP",
        "Status": "INSUFFICIENT_PHYSICAL_DATA",
        "RuntimeValidated": False
    },
    {
        "Component": "ASAv additional capacity tests",
        "Status": "SOURCE_EVIDENCE_PENDING",
        "RuntimeValidated": False
    },
    {
        "Component": "ISP 5 Mbps capacity",
        "Status": "RUNTIME_NOT_VERIFIED",
        "RuntimeValidated": False
    },
    {
        "Component": "Full session replay",
        "Status": "NOT_EXECUTED",
        "RuntimeValidated": False
    }
]


# ==========================================================
# 11. BUILD NDT VERSION 3
# ==========================================================

model = copy.deepcopy(calibrated)

model["version"] = "3.0"
model["run_id"] = RUN_ID
model["parent_version"] = "2.0"
model["parent_run_id"] = calibrated["run_id"]

model["status"] = (
    "NDT_V3_INTEGRATED_PARTIALLY_VALIDATED"
)

model["protocol_behavior_model"] = (
    copy.deepcopy(protocol)
)

model["environment_capacity_model"] = (
    capacity_model
)

model["structural_comparison_v3"] = (
    topology_comparison
)

model["historical_audit"] = (
    copy.deepcopy(audit)
)

model["pilot03_reference"] = (
    copy.deepcopy(pilot)
)

model["calibration_summary_reference"] = (
    copy.deepcopy(calibration)
)

model["v3_validation_status"] = (
    validation_status
)

model["v3_source_components"] = inventory

model["v3_integration_policy"] = {
    "OriginalModelsPreserved": True,
    "OriginalTopologyRetained": True,
    "PhysicalBaselinePreserved": True,
    "ProtocolModelsAreNestedExtensions": True,
    "ProtocolTrafficAddedToPacketModel": False,
    "UnalignedRatesAdded": False,
    "MissingParametersInvented": False,
    "FullReplayExecuted": False,
    "ContinuousSynchronizationVerified": False,
    "ModelAccepted": False,
    "RuntimeEnabled": False
}

model["v3_runtime_validation"] = {
    "PhysicalSessions": audit["PhysicalSessions"],
    "ValidatedPilotSessions":
        audit["ValidatedPilotSessions"],
    "PilotCoverage_percent": coverage,
    "SenderPackets": tx,
    "ReceiverPackets": rx,
    "LostPackets": lost,
    "Loss_percent": loss_percent,
    "GlobalSchedulingMAE_s":
        pilot["GlobalSchedulingMAE_s"],
    "FullRuntimeValidationCompleted": False,
    "ModelAccepted": False
}


# ==========================================================
# 12. FINAL SOURCE PRESERVATION CHECK
# ==========================================================

for relative, expected in source_hashes.items():

    check(
        "Preserved_" + relative,
        sha256(ROOT / relative) == expected
    )

failed = sum(
    row["Status"] == "FAIL"
    for row in checks
)

passed = len(checks) - failed

model["v3_integration_validation"] = {
    "TotalChecks": len(checks),
    "PassedChecks": passed,
    "FailedChecks": failed,
    "Warnings": warnings,
    "SourceFilesPreserved": all(
        sha256(ROOT / p) == h
        for p, h in source_hashes.items()
    )
}

model["v3_source_sha256"] = source_hashes

model["traffic_generated"] = False
model["device_commands_executed"] = False
model["configuration_modified"] = False


# ==========================================================
# 13. EXPORT
# ==========================================================

OUT.mkdir(parents=True, exist_ok=False)

pd.DataFrame(checks).to_csv(
    OUT / "integration_checks.csv",
    index=False
)

pd.DataFrame(
    warnings,
    columns=["Warning", "Detail"]
).to_csv(
    OUT / "integration_warnings.csv",
    index=False
)

pd.DataFrame(inventory).to_csv(
    OUT / "component_inventory.csv",
    index=False
)

pd.DataFrame(historical_integrity).to_csv(
    OUT / "historical_source_integrity.csv",
    index=False
)

pd.DataFrame(validation_status).to_csv(
    OUT / "validation_status.csv",
    index=False
)

write_json(
    OUT / "topology_comparison.json",
    topology_comparison
)

write_json(
    OUT / "capacity_model.json",
    capacity_model
)

summary = {
    "RunID": RUN_ID,
    "ModelVersion": "3.0",
    "BaseComponents": len(BASE_COMPONENTS),
    "ProtocolComponents":
        protocol["ComponentCount"],
    "ProtocolBehavioralModels":
        protocol["BehavioralModelCount"],
    "StructuralNodes": len(original_nodes),
    "StructuralEdges": len(original_edges),
    "TopologyHashMatches":
        topology_hash_matches,
    "TopologyContentMatches":
        topology_content_matches,
    "NodeJaccard": node_similarity,
    "EdgeJaccard": edge_similarity,
    "PhysicalSessions": audit["PhysicalSessions"],
    "ValidatedPilotSessions":
        audit["ValidatedPilotSessions"],
    "PilotCoverage_percent": coverage,
    "PhysicalCaptureFrames":
        protocol["CaptureFrames"],
    "SelectedProtocolFrames":
        protocol["SelectedProtocolFrames"],
    "CaptureScheduleEvents":
        protocol["CaptureScheduleEvents"],
    "ApplicationScheduleEvents":
        protocol["ApplicationScheduleEvents"],
    "ASAvCapacity_bps": capacity,
    "CapacityTestsIntegrated": False,
    "ProtocolRuntimeValidated": False,
    "FullReplayExecuted": False,
    "ModelAccepted": False,
    "TotalChecks": len(checks),
    "PassedChecks": passed,
    "FailedChecks": failed,
    "Warnings": len(warnings),
    "TrafficGenerated": False,
    "DeviceCommandsExecuted": False,
    "Status": (
        "NDT_V3_INTEGRATED_PARTIALLY_VALIDATED"
        if failed == 0
        else "INTEGRATION_FAILED"
    )
}

write_json(
    OUT / "integration_summary.json",
    summary
)

if failed == 0:

    write_json(
        OUT / "integrated_ndt_v3.json",
        model
    )


# ==========================================================
# 14. REPORT
# ==========================================================

print("\n" + "=" * 70)
print("NDT 3.0 INTEGRATED MODEL")
print("=" * 70)

print(
    json.dumps(
        summary,
        indent=2,
        ensure_ascii=False
    )
)

print("\nTOPOLOGY COMPARISON:")

print(
    json.dumps(
        topology_comparison,
        indent=2
    )
)

print("\nHISTORICAL SOURCE INTEGRITY:")

print(
    pd.DataFrame(historical_integrity)[
        ["Path", "Status"]
    ].to_string(index=False)
)

print("\nVALIDATION STATUS:")

print(
    pd.DataFrame(
        validation_status
    ).to_string(index=False)
)

print("\nWARNINGS:")

for item in warnings:
    print(
        item["Warning"],
        ":",
        item["Detail"]
    )

print("\nFAILED CHECKS:")

if failed:

    print(
        pd.DataFrame(checks)
        .query("Status == 'FAIL'")
        .to_string(index=False)
    )

else:
    print("NONE")

print("\nOUTPUT DIRECTORY:")
print(OUT)

if failed == 0:

    print("\nMODEL FILE:")
    print(OUT / "integrated_ndt_v3.json")

else:

    raise SystemExit(
        "Integration failed. "
        "Final model was not exported."
    )
