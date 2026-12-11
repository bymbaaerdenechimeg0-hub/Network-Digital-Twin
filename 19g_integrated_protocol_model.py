
#!/usr/bin/env python3

import json
import hashlib
import math
import pandas as pd
import numpy as np
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from pathlib import Path
from datetime import datetime

# ==================================================
# 1. Configuration
# ==================================================

ROOT = Path(__file__).resolve().parents[1]

SOURCE = ROOT / "data/raw/traffic.csv"
APP_SOURCE = ROOT / "data/processed/internet_clean.csv"

RUN_ID = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

OUT = ROOT / "results/integrated_protocol_model" / RUN_ID
OUT.mkdir(parents=True, exist_ok=False)

# Fixed, previously inspected model versions

MODEL_PATHS = {
    "ICMP": (
        "results/icmp_behavior_model/"
        "20261209_235248_393101/"
        "icmp_behavior_model.json"
    ),
    "DNS": (
        "results/dns_behavior_model/"
        "20261210_001226_028143/"
        "dns_behavior_model.json"
    ),
    "HTTP": (
        "results/http_behavior_model/"
        "20261210_001927_209165/"
        "http_behavior_model.json"
    ),
    "TLS": (
        "results/tls_behavior_model/"
        "20261210_002643_824267/"
        "tls_behavior_model.json"
    ),
    "QUIC": (
        "results/quic_behavior_model/"
        "20261210_003253_710163/"
        "quic_behavior_model.json"
    ),
    "FTP": (
        "results/ftp_data_availability/"
        "20261210_003609_521823/"
        "ftp_data_availability.json"
    )
}

EXPECTED_HASHES = {
    "ICMP": "b42e2148ae23f9cb1a9773fb6f5702343c3d12d3188949bdd1134718bc0874c4",
    "DNS": "c31dd60f1610d3f469d249b469e4f3076072d316e0833a8d2cc4378bc208ebc3",
    "HTTP": "8549c988fbcfe6e4fb1b6d403740492d929606d54e02a40c0769cf6e68e53a0b",
    "TLS": "256c7bfad07880fdd33d49f4728d04fd5036a766abbec9d59be401993ae1b6d8",
    "QUIC": "33dc35c786b56e2e037f15ae246e429c8f6a868e82963767a159ed8b93e2cd77",
    "FTP": "7a3436b82ba7f03156b9485aec9bc4e587172640e24280698d7c0a81b17bee6b"
}

EXPECTED_SOURCE_HASH = (
    "63e168737bad7e4a460ec7bd53431d835"
    "5d4152b33283218805c2296aaa59211"
)

EXPECTED_COUNTS = {
    "ICMP": 7428,
    "DNS": 20477,
    "HTTP": 3590,
    "TLS": 78140,
    "QUIC": 60671,
    "FTP": 0
}

EXPECTED_BYTES = {
    "ICMP": 727944,
    "DNS": 2743012,
    "HTTP": 1228939,
    "TLS": 15919286,
    "QUIC": 38558342,
    "FTP": 0
}

LABELS = {
    "ICMP": ["ICMP"],
    "DNS": ["DNS"],
    "HTTP": ["HTTP"],
    "TLS": ["TLSv1.2", "TLSv1.3"],
    "QUIC": ["QUIC"],
    "FTP": ["FTP", "FTP-DATA", "FTPS"]
}

# ==================================================
# 2. Utility functions
# ==================================================

def sha256(path):

    h = hashlib.sha256()

    with open(path, "rb") as f:
        for chunk in iter(
            lambda: f.read(1024 * 1024), b""
        ):
            h.update(chunk)

    return h.hexdigest()


def load_json(path):

    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save_json(path, data):

    with open(path, "w", encoding="utf-8") as f:

        json.dump(
            data,
            f,
            indent=2,
            ensure_ascii=False,
            allow_nan=False
        )


checks = []


def check(name, condition):

    checks.append({
        "Check": name,
        "Status": "PASS" if bool(condition) else "FAIL"
    })


def close(a, b):

    return math.isclose(
        float(a),
        float(b),
        rel_tol=1e-9,
        abs_tol=1e-8
    )


def normalize_model(protocol, model):

    if protocol == "ICMP":

        return {
            "Name": model["model_name"],
            "Type": model["model_type"],
            "SourceHash": model["source_sha256"],
            "Duration": model["capture_duration_s"],
            "TotalChecks": model["checks"]["total"],
            "PassedChecks": model["checks"]["passed"],
            "FailedChecks": model["checks"]["failed"],
            "Status": model["status"],
            "RuntimeValidated": model["replay"]["runtime_validated"],
            "TrafficGenerated": model["replay"]["traffic_generated"]
        }

    source_hash = (
        model["Sources"]["CaptureSHA256"]
        if protocol == "HTTP"
        else model["SourceSHA256"]
    )

    limitations = model.get("Limitations", {})

    return {
        "Name": model["ModelName"],
        "Type": model["ModelType"],
        "SourceHash": source_hash,
        "Duration": model["ObservationSeconds"],
        "TotalChecks": model["TotalChecks"],
        "PassedChecks": model["PassedChecks"],
        "FailedChecks": model["FailedChecks"],
        "Status": model["Status"],
        "RuntimeValidated": model.get(
            "RuntimeValidationCompleted",
            limitations.get("RuntimeValidationCompleted")
        ),
        "TrafficGenerated": model.get(
            "TrafficGenerated",
            limitations.get("TrafficGenerated")
        )
    }


# ==================================================
# 3. Verify original measurement
# ==================================================

source_hash = sha256(SOURCE)
app_hash = sha256(APP_SOURCE)

check(
    "OriginalCaptureHashMatches",
    source_hash == EXPECTED_SOURCE_HASH
)

df = pd.read_csv(
    SOURCE,
    usecols=["No.", "Time", "Protocol", "Length"]
)

N = len(df)
B = int(df["Length"].sum())

T0 = float(df["Time"].min())
T = float(df["Time"].max() - T0)

check("CaptureFrameCount", N == 1048575)
check("CaptureByteCount", B == 161891504)
check("ObservationDuration", close(T, 36959.31328))

check(
    "CaptureLengthsValid",
    np.isfinite(df["Length"]).all()
    and df["Length"].ge(0).all()
)

# ==================================================
# 4. Read and normalize six components
# ==================================================

models = {}
normalized = {}

inventory = []
artifact_inventory = []
protocol_rows = []
schedule_rows = []

selected_mask = pd.Series(False, index=df.index)

source_model_hashes = {}

for protocol, relative_path in MODEL_PATHS.items():

    path = ROOT / relative_path

    model = load_json(path)

    models[protocol] = model

    actual_hash = sha256(path)

    source_model_hashes[protocol] = actual_hash

    check(
        f"{protocol}_ModelHashMatches",
        actual_hash == EXPECTED_HASHES[protocol]
    )

    norm = normalize_model(protocol, model)
    normalized[protocol] = norm

    check(
        f"{protocol}_CaptureHashMatches",
        norm["SourceHash"] == source_hash
    )

    check(
        f"{protocol}_ObservationDurationMatches",
        close(norm["Duration"], T)
    )

    check(
        f"{protocol}_InternalChecksPassed",
        norm["TotalChecks"] == norm["PassedChecks"]
        and norm["FailedChecks"] == 0
    )

    expected_status = (
        "INSUFFICIENT_PHYSICAL_DATA"
        if protocol == "FTP"
        else "MODEL_GENERATED_PENDING_RUNTIME_VALIDATION"
    )

    check(
        f"{protocol}_ExpectedStatus",
        norm["Status"] == expected_status
    )

    check(
        f"{protocol}_RuntimeNotValidated",
        norm["RuntimeValidated"] is False
    )

    check(
        f"{protocol}_TrafficNotGenerated",
        norm["TrafficGenerated"] is False
    )

    # ICMP uses a different artifact schema.

    if protocol == "ICMP":

        declared = [
            "icmp_logical_requests.csv",
            "icmp_matched_pairs.csv",
            "icmp_sessions.csv",
            "icmp_replay_schedule.csv",
            "icmp_threshold_sensitivity.csv",
            "icmp_model_checks.csv",
            "icmp_rtt_cdf.png",
            "icmp_group_period.png",
            "icmp_request_timeline.png"
        ]

    else:

        declared = model["Artifacts"]

    missing = [
        name for name in declared
        if not (path.parent / name).is_file()
    ]

    check(
        f"{protocol}_DeclaredArtifactsExist",
        len(missing) == 0
    )

    check_file = path.parent / (
        "icmp_model_checks.csv"
        if protocol == "ICMP"
        else "model_checks.csv"
    )

    previous_checks = pd.read_csv(check_file)

    check(
        f"{protocol}_CheckCSVConsistent",
        len(previous_checks) == norm["TotalChecks"]
        and previous_checks["Status"].eq("PASS").all()
    )

    for artifact in sorted(path.parent.iterdir()):

        if artifact.is_file():

            artifact_inventory.append({
                "Protocol": protocol,
                "Path": str(artifact.relative_to(ROOT)),
                "Bytes": artifact.stat().st_size,
                "SHA256": sha256(artifact)
            })

    inventory.append({
        "Protocol": protocol,
        "ModelName": norm["Name"],
        "ModelPath": relative_path,
        "ModelSHA256": actual_hash,
        "SourceSHA256": norm["SourceHash"],
        "ObservationSeconds": norm["Duration"],
        "TotalChecks": norm["TotalChecks"],
        "PassedChecks": norm["PassedChecks"],
        "FailedChecks": norm["FailedChecks"],
        "Status": norm["Status"],
        "RuntimeValidated": False
    })

    # ==============================================
    # 5. Recalculate raw capture statistics
    # ==============================================

    mask = df["Protocol"].isin(LABELS[protocol])

    check(
        f"{protocol}_NoFrameOverlap",
        not (selected_mask & mask).any()
    )

    selected_mask |= mask

    subset = df.loc[mask]

    frames = len(subset)
    byte_count = int(subset["Length"].sum())

    check(
        f"{protocol}_ObservedFrameCount",
        frames == EXPECTED_COUNTS[protocol]
    )

    check(
        f"{protocol}_ObservedByteCount",
        byte_count == EXPECTED_BYTES[protocol]
    )

    # Compare model counts to the original capture.

    if protocol == "ICMP":

        model_frames = model["preprocessing"]["raw_icmp_packets"]
        model_bytes = None

    elif protocol == "HTTP":

        model_frames = model["PacketModel"]["Frames"]
        model_bytes = model["PacketModel"]["Bytes"]

    elif protocol == "FTP":

        model_frames = model["ObservedFTPFrames"]
        model_bytes = model["ObservedFTPBytes"]

    else:

        model_frames = model[f"{protocol}Frames"]
        model_bytes = model[f"{protocol}FrameBytes"]

    check(
        f"{protocol}_ModelFrameCountMatches",
        model_frames == frames
    )

    if model_bytes is not None:

        check(
            f"{protocol}_ModelByteCountMatches",
            model_bytes == byte_count
        )

    protocol_rows.append({
        "Protocol": protocol,
        "ObservedFrames": frames,
        "ObservedBytes": byte_count,
        "ObservationSeconds": T,
        "ObservedRate_bps": 8 * byte_count / T,
        "ObservedPPS": frames / T,
        "MeanFrameLength_B": (
            byte_count / frames if frames else None
        ),
        "CaptureFrameShare_percent": frames / N * 100,
        "CaptureByteShare_percent": byte_count / B * 100,
        "BehavioralModelAvailable": protocol != "FTP",
        "RuntimeValidated": False
    })

# ==================================================
# 6. Verify HTTP application measurement
# ==================================================

http = models["HTTP"]

check(
    "HTTP_ApplicationSourceHashMatches",
    http["Sources"]["ApplicationSHA256"] == app_hash
)

app = http["ApplicationModel"]

check(
    "HTTP_ApplicationAttempts",
    app["Attempts"] == 18440
)

check(
    "HTTP_NoSuccessfulDownloads",
    app["SuccessfulHTTPAttempts"] == 0
)

check(
    "HTTP_CaptureAlignmentNotVerified",
    app["CaptureAlignmentVerified"] is False
)

# ==================================================
# 7. Replay schedule registry
# ==================================================

schedule_specs = [
    ("ICMP", "icmp_replay_schedule.csv",
     "LogicalEchoRequest", 1858, "ICMP_FIRST_REQUEST"),

    ("DNS", "dns_replay_schedule.csv",
     "LogicalDNSQuery", 11631, "CAPTURE_START"),

    ("HTTP", "http_replay_schedule.csv",
     "HTTPRequest", 1797, "CAPTURE_START"),

    ("TLS", "tls_replay_schedule.csv",
     "TLSClientHello", 504, "SOURCE_MODEL_DEFINED"),

    ("QUIC", "quic_replay_schedule.csv",
     "ObservedQUICFrame", 60671, "CAPTURE_START"),

    ("HTTP", "curl_replay_schedule.csv",
     "CurlAttempt", 18440, "APPLICATION_TIMEBASE")
]

for protocol, filename, event_type, expected, origin in schedule_specs:

    path = (ROOT / MODEL_PATHS[protocol]).parent / filename

    schedule = pd.read_csv(path)

    check(
        f"Schedule_{event_type}_Count",
        len(schedule) == expected
    )

    schedule_rows.append({
        "Protocol": protocol,
        "EventType": event_type,
        "SchedulePath": str(path.relative_to(ROOT)),
        "SHA256": sha256(path),
        "Events": len(schedule),
        "TimeOrigin": origin,
        "TimeScale": 1.0,
        "EndpointMappingVerified": False,
        "RuntimeEnabled": False
    })

schedule_rows.append({
    "Protocol": "FTP",
    "EventType": None,
    "SchedulePath": None,
    "SHA256": None,
    "Events": 0,
    "TimeOrigin": None,
    "TimeScale": None,
    "EndpointMappingVerified": False,
    "RuntimeEnabled": False
})

# ==================================================
# 8. Response-time reference registry
# ==================================================

delay_specs = [
    (
        "ICMP",
        "EchoRTT",
        models["ICMP"]["physical_reference"]["rtt_ms"],
        models["ICMP"]["physical_reference"]["matched_pairs"]
    ),
    (
        "DNS",
        "EstimatedQueryResponseTime",
        models["DNS"]["ResponseTime_ms"],
        models["DNS"]["MatchedTransactions"]
    ),
    (
        "HTTP",
        "EstimatedRequestResponseTime",
        models["HTTP"]["ResponseModel"]["EstimatedResponseTime_ms"],
        models["HTTP"]["ResponseModel"]["MatchedTransactions"]
    ),
    (
        "TLS",
        "EstimatedHelloResponseTime",
        models["TLS"]["HelloResponseTime_ms"],
        models["TLS"]["MatchedHelloPairs"]
    )
]

delay_rows = []

for protocol, metric, stats, count in delay_specs:

    # ICMP statistics use lowercase names.

    lower = {
        str(k).lower(): v
        for k, v in stats.items()
    }

    delay_rows.append({
        "Protocol": protocol,
        "Metric": metric,
        "MatchedRecords": count,
        "Mean_ms": lower.get("mean"),
        "Median_ms": lower.get("median"),
        "P95_ms": lower.get("p95"),
        "StatisticsJSON": json.dumps(
            stats, ensure_ascii=False
        ),
        "RuntimeValidated": False
    })

for protocol in ["QUIC", "FTP"]:

    delay_rows.append({
        "Protocol": protocol,
        "Metric": None,
        "MatchedRecords": None,
        "Mean_ms": None,
        "Median_ms": None,
        "P95_ms": None,
        "StatisticsJSON": None,
        "RuntimeValidated": False
    })

# ==================================================
# 9. Integrated mathematical statistics
# ==================================================

protocol_df = pd.DataFrame(protocol_rows)
inventory_df = pd.DataFrame(inventory)
schedule_df = pd.DataFrame(schedule_rows)
delay_df = pd.DataFrame(delay_rows)
artifacts_df = pd.DataFrame(artifact_inventory)

selected_frames = int(
    protocol_df["ObservedFrames"].sum()
)

selected_bytes = int(
    protocol_df["ObservedBytes"].sum()
)

other_frames = N - selected_frames
other_bytes = B - selected_bytes

capture_events = int(
    schedule_df.loc[
        schedule_df["EventType"] != "CurlAttempt",
        "Events"
    ].sum()
)

application_events = int(
    schedule_df.loc[
        schedule_df["EventType"] == "CurlAttempt",
        "Events"
    ].sum()
)

check("AllSixComponentsLoaded", len(models) == 6)

check(
    "FiveBehavioralModels",
    protocol_df["BehavioralModelAvailable"].sum() == 5
)

check(
    "SelectedFrameCount",
    selected_frames == 170306
)

check(
    "SelectedByteCount",
    selected_bytes == 59177523
)

check(
    "SelectedFrameConservation",
    selected_frames == int(selected_mask.sum())
)

check(
    "SelectedByteConservation",
    selected_bytes == int(
        df.loc[selected_mask, "Length"].sum()
    )
)

check(
    "TotalFrameConservation",
    selected_frames + other_frames == N
)

check(
    "TotalByteConservation",
    selected_bytes + other_bytes == B
)

check(
    "RateConservation",
    close(
        protocol_df["ObservedRate_bps"].sum(),
        selected_bytes * 8 / T
    )
)

check(
    "PPSConservation",
    close(
        protocol_df["ObservedPPS"].sum(),
        selected_frames / T
    )
)

check(
    "PreviousChecksTotal",
    inventory_df["TotalChecks"].sum() == 131
)

check(
    "PreviousChecksAllPassed",
    inventory_df["PassedChecks"].sum() == 131
)

check("CaptureScheduleEvents", capture_events == 76461)
check("ApplicationScheduleEvents", application_events == 18440)

check(
    "FTPBehavioralModelUnavailable",
    models["FTP"]["BehavioralModelAvailable"] is False
)

check(
    "FTPParametersNotInvented",
    all(
        value is None
        for value in models["FTP"]["BehavioralParameters"].values()
    )
)

check(
    "QUICObservedPrimaryScenario",
    models["QUIC"]["PrimaryScenario"] == "OBSERVED"
)

check(
    "AllRuntimeSchedulesDisabled",
    not schedule_df["RuntimeEnabled"].any()
)

# ==================================================
# 10. Save tables and figures
# ==================================================

protocol_df.to_csv(
    OUT / "protocol_statistics.csv", index=False
)

inventory_df.to_csv(
    OUT / "component_inventory.csv", index=False
)

schedule_df.to_csv(
    OUT / "schedule_registry.csv", index=False
)

delay_df.to_csv(
    OUT / "response_time_reference.csv", index=False
)

artifacts_df.to_csv(
    OUT / "artifact_inventory.csv", index=False
)

for column, ylabel, filename in [
    (
        "ObservedFrames",
        "Observed frames",
        "protocol_frame_count.png"
    ),
    (
        "ObservedRate_bps",
        "Observed frame rate (bps)",
        "protocol_frame_rate.png"
    ),
    (
        "ObservedBytes",
        "Observed bytes",
        "protocol_byte_count.png"
    )
]:

    fig, ax = plt.subplots(figsize=(9, 5))

    ax.bar(
        protocol_df["Protocol"],
        protocol_df[column]
    )

    ax.set_ylabel(ylabel)
    ax.set_xlabel("Protocol")
    ax.grid(axis="y", alpha=0.25)

    fig.tight_layout()
    fig.savefig(OUT / filename, dpi=180)
    plt.close(fig)

fig, ax = plt.subplots(figsize=(7, 5))

ax.pie(
    [selected_frames, other_frames],
    labels=["Specialized protocols", "Other frames"],
    autopct="%1.2f%%"
)

fig.tight_layout()

fig.savefig(
    OUT / "protocol_capture_coverage.png",
    dpi=180
)

plt.close(fig)

# ==================================================
# 11. Source preservation
# ==================================================

check(
    "CaptureSourcePreserved",
    sha256(SOURCE) == source_hash
)

check(
    "ApplicationSourcePreserved",
    sha256(APP_SOURCE) == app_hash
)

check(
    "SourceModelsPreserved",
    all(
        sha256(ROOT / MODEL_PATHS[p]) == h
        for p, h in source_model_hashes.items()
    )
)

check(
    "SourceArtifactsPreserved",
    all(
        sha256(ROOT / row["Path"]) == row["SHA256"]
        for row in artifact_inventory
    )
)

checks_df = pd.DataFrame(checks)

checks_df.to_csv(
    OUT / "integration_checks.csv", index=False
)

passed = int(checks_df["Status"].eq("PASS").sum())
failed = len(checks_df) - passed

# ==================================================
# 12. Integrated model
# ==================================================

model = {
    "ModelName": "Integrated Protocol Behavior Model",
    "ModelVersion": "1.0",
    "ModelType": "offline_empirical_protocol_integration",

    "Sources": {
        "Capture": str(SOURCE.relative_to(ROOT)),
        "CaptureSHA256": source_hash,
        "Application": str(APP_SOURCE.relative_to(ROOT)),
        "ApplicationSHA256": app_hash
    },

    "ObservationStart_s": T0,
    "ObservationSeconds": T,

    "CaptureFrames": N,
    "CaptureBytes": B,

    "ComponentCount": len(models),
    "BehavioralModelCount": 5,
    "DataAvailabilityAssessmentCount": 1,

    "SelectedProtocolFrames": selected_frames,
    "SelectedProtocolBytes": selected_bytes,
    "SelectedProtocolRate_bps": selected_bytes * 8 / T,
    "SelectedProtocolPPS": selected_frames / T,

    "CaptureFrameCoverage_percent": (
        selected_frames / N * 100
    ),

    "CaptureByteCoverage_percent": (
        selected_bytes / B * 100
    ),

    "OtherCaptureFrames": other_frames,
    "OtherCaptureBytes": other_bytes,

    "CaptureScheduleEvents": capture_events,
    "ApplicationScheduleEvents": application_events,

    "Components": inventory,

    "ComponentModels": models,

    "Schedules": schedule_rows,

    "PreviousChecks": {
        "Total": 131,
        "Passed": 131,
        "Failed": 0
    },

    "IntegrationPolicy": {
        "OriginalCapturePreserved": True,
        "ObservedFramesPrimary": True,
        "ProtocolLabelsDisjoint": True,
        "ICMPLogicalAndRawCountsSeparated": True,
        "QUICStrictScenarioNotPrimary": True,
        "ApplicationTimebaseKeptSeparate": True,
        "UnalignedSNMPAndIPerfRatesNotAdded": True,
        "ScheduleEventTypesNotEquivalent": True,
        "MissingParametersNotInvented": True,
        "FTPAssessmentNotBehavioralModel": True,
        "TLSNotEquivalentToHTTPS": True,
        "QUICNotEquivalentToHTTP3": True
    },

    "Limitations": {
        "OriginalPCAPLocated": False,
        "CaptureScopeVerified": False,
        "EndpointMappingVerified": False,
        "AllProtocolLossEvaluated": False,
        "FullHTTPSBehaviorAvailable": False,
        "FullHTTP3BehaviorAvailable": False,
        "FTPBehavioralModelAvailable": False,
        "CommonApplicationCaptureTimebaseVerified": False,
        "RuntimeValidationCompleted": False
    },

    "TrafficGenerated": False,
    "DeviceCommandsExecuted": False,
    "RuntimeEnabled": False,

    "RegisteredSourceArtifacts": len(artifact_inventory),

    "TotalChecks": len(checks_df),
    "PassedChecks": passed,
    "FailedChecks": failed,

    "Status": (
        "PROTOCOL_MODELS_INTEGRATED_PENDING_RUNTIME_VALIDATION"
        if failed == 0
        else "INTEGRATION_FAILED"
    ),

    "Artifacts": sorted(
        p.name for p in OUT.iterdir()
        if p.is_file()
    )
}

save_json(
    OUT / "integrated_protocol_model.json",
    model
)

# ==================================================
# 13. Output
# ==================================================

summary = {
    key: value
    for key, value in model.items()
    if key not in ["ComponentModels", "Components", "Schedules"]
}

save_json(
    OUT / "integration_summary.json",
    summary
)

print("\n" + "=" * 65)
print("INTEGRATED PROTOCOL BEHAVIOR MODEL")
print("=" * 65)

print(json.dumps(
    summary,
    indent=2,
    ensure_ascii=False
))

print("\nPROTOCOL STATISTICS:")

print(
    protocol_df.to_string(index=False)
)

print("\nCOMPONENT INVENTORY:")

print(
    inventory_df[
        [
            "Protocol",
            "TotalChecks",
            "PassedChecks",
            "FailedChecks",
            "Status"
        ]
    ].to_string(index=False)
)

print("\nSCHEDULE REGISTRY:")

print(
    schedule_df[
        [
            "Protocol",
            "EventType",
            "Events",
            "TimeOrigin",
            "RuntimeEnabled"
        ]
    ].to_string(index=False)
)

print("\nRESPONSE TIME REFERENCES:")

print(
    delay_df.drop(
        columns=["StatisticsJSON"]
    ).to_string(index=False)
)

print("\nINTEGRATION CHECKS:")

print(checks_df.to_string(index=False))

print("\nOUTPUT DIRECTORY:")
print(OUT)

print("\nMODEL FILE:")
print(OUT / "integrated_protocol_model.json")

if failed:
    raise SystemExit(1)
