
#!/usr/bin/env python3

import pandas as pd
import numpy as np
import json
import hashlib

from pathlib import Path
from datetime import datetime

# ==================================================
# 1. Configuration
# ==================================================

ROOT = Path(__file__).resolve().parents[1]

SOURCE = ROOT / "data/raw/traffic.csv"

RUN_ID = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

OUT = ROOT / "results/quic_behavior_model" / RUN_ID

OUT.mkdir(parents=True, exist_ok=False)

HOST = "192.168.10.50"

THRESHOLD = 0.001

THRESHOLDS = [
    0.00001,
    0.0001,
    0.001,
    0.01
]


def sha256(path):

    h = hashlib.sha256()

    with open(path, "rb") as f:

        for chunk in iter(
            lambda: f.read(1024 * 1024), b""
        ):

            h.update(chunk)

    return h.hexdigest()


source_hash = sha256(SOURCE)

# ==================================================
# 2. Physical measurement
# ==================================================

df = pd.read_csv(SOURCE)

T0 = float(df["Time"].min())

T = float(df["Time"].max() - T0)

q = df[df["Protocol"] == "QUIC"].copy()

q["Info"] = q["Info"].fillna("").str.strip()

q = q.sort_values(
    ["Time", "No."]
).reset_index(drop=True)

N = len(q)

B = int(q["Length"].sum())

assert T > 0
assert N > 0
assert q["No."].is_unique
assert q["Time"].notna().all()
assert q["Length"].gt(0).all()

# ==================================================
# 3. Metadata extraction
# ==================================================

q["DCID"] = q["Info"].str.extract(
    r"\bDCID\s*=\s*([0-9a-fA-F]+)"
)[0]

q["SCID"] = q["Info"].str.extract(
    r"\bSCID\s*=\s*([0-9a-fA-F]+)"
)[0]

q["PacketNumber"] = q["Info"].str.extract(
    r"\b(?:PKN|PN|Packet Number)"
    r"\s*[:=]\s*(\d+)"
)[0]

q["PacketType"] = np.select(
    [
        q["Info"].str.startswith("Initial"),
        q["Info"].str.startswith("Handshake"),
        q["Info"].str.startswith("0-RTT"),
        q["Info"].str.startswith(
            "Protected Payload"
        ),
        q["Info"].str.startswith("Retry"),
        q["Info"].str.startswith(
            "Version Negotiation"
        )
    ],
    [
        "Initial",
        "Handshake",
        "0-RTT",
        "ProtectedPayload",
        "Retry",
        "VersionNegotiation"
    ],
    default="OTHER"
)

q["Direction"] = np.select(
    [
        (q["Source"] == HOST) &
        (q["Destination"] != HOST),

        (q["Destination"] == HOST) &
        (q["Source"] != HOST)
    ],
    ["TX", "RX"],
    default="OTHER"
)

q["IAT_ms"] = q["Time"].diff()*1000

q["ObservationOffset_s"] = q["Time"] - T0

q["MetadataComplete"] = q[
    ["DCID", "SCID", "PacketNumber"]
].notna().all(axis=1)

# ==================================================
# 4. Statistical functions
# ==================================================

def stats(values):

    x = pd.Series(values).dropna()

    if len(x) == 0:

        return {"Count": 0}

    return {
        "Count": int(len(x)),
        "Mean": float(x.mean()),
        "Std": (
            float(x.std())
            if len(x) > 1 else None
        ),
        "Min": float(x.min()),
        "Median": float(x.median()),
        "P95": float(x.quantile(.95)),
        "P99": float(x.quantile(.99)),
        "Max": float(x.max())
    }


def summarize(frame, keys):

    result = frame.groupby(
        keys, dropna=False
    ).agg(
        Frames=("No.", "count"),
        Bytes=("Length", "sum"),
        MeanLength=("Length", "mean")
    ).reset_index()

    result["FrameProbability"] = (
        result["Frames"]/len(frame)
    )

    result["Rate_bps"] = (
        result["Bytes"]*8/T
    )

    result["PPS"] = result["Frames"]/T

    return result


# ==================================================
# 5. Strict and weak candidate analysis
# ==================================================

known = q[q["MetadataComplete"]].copy()

unknown = q[~q["MetadataComplete"]].copy()

strict_keys = [
    "Source",
    "Destination",
    "PacketType",
    "DCID",
    "SCID",
    "PacketNumber",
    "Length",
    "Info"
]

weak_keys = [
    "Source",
    "Destination",
    "Length",
    "Info"
]

strict = known.sort_values(
    strict_keys + ["Time", "No."]
).copy()

strict["Gap_s"] = strict.groupby(
    strict_keys, dropna=False
)["Time"].diff()

weak = unknown.sort_values(
    weak_keys + ["Time", "No."]
).copy()

weak["Gap_s"] = weak.groupby(
    weak_keys, dropna=False
)["Time"].diff()

sensitivity = []

for threshold in THRESHOLDS:

    s = strict[
        strict["Gap_s"].between(
            0, threshold
        )
    ]

    w = weak[
        weak["Gap_s"].between(
            0, threshold
        )
    ]

    extra_n = len(s)

    extra_b = int(s["Length"].sum())

    sensitivity.append({
        "Threshold_s": threshold,
        "StrictExtraFrames": extra_n,
        "StrictExtraBytes": extra_b,
        "WeakCandidateFrames": len(w),
        "WeakCandidateBytes": int(
            w["Length"].sum()
        ),
        "StrictRetainedFrames": N-extra_n,
        "StrictRetainedBytes": B-extra_b,
        "StrictScenarioRate_bps": (
            (B-extra_b)*8/T
        )
    })

sensitivity_df = pd.DataFrame(sensitivity)

sensitivity_df.to_csv(
    OUT / "duplicate_sensitivity.csv",
    index=False
)

# ==================================================
# 6. Strict groups
# ==================================================

strict["NewGroup"] = (
    strict["Gap_s"].isna() |
    strict["Gap_s"].gt(THRESHOLD)
)

strict["GroupID"] = (
    strict["NewGroup"].cumsum()
)

groups = strict.groupby(
    "GroupID"
).agg(
    Copies=("No.", "count"),
    FirstTime=("Time", "min"),
    LastTime=("Time", "max"),
    FirstFrame=("No.", "first"),
    Length=("Length", "first")
).reset_index()

groups["Span_us"] = (
    groups["LastTime"] -
    groups["FirstTime"]
)*1e6

groups.to_csv(
    OUT / "strict_groups.csv",
    index=False
)

copy_distribution = groups[
    "Copies"
].value_counts().sort_index()

copy_distribution.rename(
    "Groups"
).to_csv(
    OUT / "strict_copy_distribution.csv"
)

strict_extra = strict[
    strict["Gap_s"].between(
        0, THRESHOLD
    )
].copy()

weak_candidates = weak[
    weak["Gap_s"].between(
        0, THRESHOLD
    )
].copy()

strict_extra.to_csv(
    OUT / "strict_extra_candidates.csv",
    index=False
)

weak_candidates.to_csv(
    OUT / "weak_candidates.csv",
    index=False
)

extra_ids = set(strict_extra["No."])

q["StrictExtraCandidate"] = (
    q["No."].isin(extra_ids)
)

# Primary observed model: all frames retained

observed = q.copy()

# Alternative sensitivity scenario only

alternative = q[
    ~q["StrictExtraCandidate"]
].copy()

alternative["IAT_ms"] = (
    alternative["Time"].diff()*1000
)

observed.to_csv(
    OUT / "quic_observed_frames.csv",
    index=False
)

alternative.to_csv(
    OUT / "quic_strict_scenario_frames.csv",
    index=False
)

# ==================================================
# 7. Type and direction models
# ==================================================

type_stats = summarize(
    observed, ["PacketType"]
)

direction_stats = summarize(
    observed, ["Direction"]
)

endpoint_stats = summarize(
    observed, ["Source", "Destination"]
)

conditional_stats = summarize(
    observed, ["PacketType", "Direction"]
)

type_stats.to_csv(
    OUT / "packet_type_statistics.csv",
    index=False
)

direction_stats.to_csv(
    OUT / "direction_statistics.csv",
    index=False
)

endpoint_stats.to_csv(
    OUT / "endpoint_statistics.csv",
    index=False
)

conditional_stats.to_csv(
    OUT / "type_direction_statistics.csv",
    index=False
)

summarize(
    alternative, ["PacketType"]
).to_csv(
    OUT / "strict_scenario_type_statistics.csv",
    index=False
)

# ==================================================
# 8. Empirical frame length PMF
# ==================================================

length_pmf = observed.groupby(
    ["PacketType", "Direction", "Length"]
).size().rename("Count").reset_index()

length_pmf["Probability"] = (
    length_pmf["Count"] /
    length_pmf.groupby(
        ["PacketType", "Direction"]
    )["Count"].transform("sum")
)

length_pmf.to_csv(
    OUT / "frame_length_pmf.csv",
    index=False
)

# ==================================================
# 9. Empirical IAT model
# ==================================================

quantiles = np.linspace(0, 1, 1001)

iat_rows = []

iat_groups = [
    ("ALL", observed)
]

iat_groups.extend(
    list(observed.groupby("PacketType"))
)

for name, g in iat_groups:

    iat = g.sort_values(
        ["Time", "No."]
    )["Time"].diff().dropna()*1000

    if len(iat) == 0:

        continue

    for p, value in zip(
        quantiles,
        iat.quantile(quantiles).values
    ):

        iat_rows.append({
            "Group": name,
            "Probability": p,
            "IAT_ms": value
        })

pd.DataFrame(iat_rows).to_csv(
    OUT / "iat_quantiles.csv",
    index=False
)

# ==================================================
# 10. Metadata availability
# ==================================================

metadata_rows = []

for name in [
    "DCID", "SCID", "PacketNumber"
]:

    count = int(q[name].notna().sum())

    metadata_rows.append({
        "Metadata": name,
        "Available": count,
        "Missing": N-count,
        "Coverage_percent": count/N*100,
        "UniqueValues": int(
            q[name].nunique()
        )
    })

metadata = pd.DataFrame(metadata_rows)

metadata.to_csv(
    OUT / "metadata_availability.csv",
    index=False
)

# ==================================================
# 11. Temporal behavior model
# ==================================================

def temporal_model(frame, label):

    x = frame.copy()

    bin_count = int(np.ceil(T/60))

    x["MinuteBin"] = np.minimum(
        np.floor(
            x["ObservationOffset_s"]/60
        ).astype(int),
        bin_count-1
    )

    result = x.groupby(
        ["MinuteBin", "Direction"]
    ).agg(
        Frames=("No.", "count"),
        Bytes=("Length", "sum")
    )

    index = pd.MultiIndex.from_product(
        [
            np.arange(bin_count),
            sorted(q["Direction"].unique())
        ],
        names=["MinuteBin", "Direction"]
    )

    result = result.reindex(
        index, fill_value=0
    ).reset_index()

    result["Start_s"] = (
        result["MinuteBin"]*60
    )

    result["Duration_s"] = np.minimum(
        60, T-result["Start_s"]
    )

    result["Rate_bps"] = (
        result["Bytes"]*8 /
        result["Duration_s"]
    )

    result["PPS"] = (
        result["Frames"] /
        result["Duration_s"]
    )

    result.to_csv(
        OUT / f"temporal_{label}_60s.csv",
        index=False
    )

    return result


temporal_observed = temporal_model(
    observed, "observed"
)

temporal_alternative = temporal_model(
    alternative, "strict_scenario"
)

# ==================================================
# 12. Offline frame event schedule
# ==================================================

schedule = observed[[
    "No.",
    "ObservationOffset_s",
    "Source",
    "Destination",
    "Direction",
    "PacketType",
    "Length",
    "StrictExtraCandidate"
]].copy()

schedule = schedule.rename(
    columns={
        "No.": "FrameID",
        "ObservationOffset_s": "Offset_s"
    }
)

schedule["EventType"] = (
    "OBSERVED_QUIC_FRAME"
)

schedule["VirtualSource"] = None

schedule["VirtualDestination"] = None

schedule["RuntimeEnabled"] = False

schedule.to_csv(
    OUT / "quic_replay_schedule.csv",
    index=False
)

# ==================================================
# 13. Scenario comparison
# ==================================================

scenario_rows = []

for name, frame in [
    ("OBSERVED", observed),
    ("STRICT_SENSITIVITY", alternative)
]:

    frames = len(frame)

    byte_count = int(frame["Length"].sum())

    scenario_rows.append({
        "Scenario": name,
        "Frames": frames,
        "Bytes": byte_count,
        "Rate_bps": byte_count*8/T,
        "PPS": frames/T,
        "MeanFrameLength": (
            byte_count/frames
        ),
        "FrameReduction_percent": (
            (N-frames)/N*100
        ),
        "ByteReduction_percent": (
            (B-byte_count)/B*100
        )
    })

scenario_df = pd.DataFrame(scenario_rows)

scenario_df.to_csv(
    OUT / "scenario_comparison.csv",
    index=False
)

# ==================================================
# 14. Model consistency checks
# ==================================================

checks = []


def check(name, condition):

    checks.append({
        "Check": name,
        "Status": (
            "PASS" if bool(condition)
            else "FAIL"
        )
    })


check(
    "SourcePreserved",
    sha256(SOURCE) == source_hash
)

check(
    "ObservedFrameConservation",
    len(observed) == N
)

check(
    "ObservedByteConservation",
    observed["Length"].sum() == B
)

check(
    "MetadataPartition",
    len(known)+len(unknown) == N
)

check(
    "StrictGroupConservation",
    groups["Copies"].sum() == len(known)
)

check(
    "StrictExtraConservation",
    (groups["Copies"]-1).sum()
    == len(strict_extra)
)

check(
    "ScenarioFrameConservation",
    len(alternative)+len(strict_extra) == N
)

check(
    "ScenarioByteConservation",
    alternative["Length"].sum() +
    strict_extra["Length"].sum() == B
)

check(
    "WeakFramesPreserved",
    set(unknown["No."]).issubset(
        set(alternative["No."])
    )
)

check(
    "TypeFrameConservation",
    type_stats["Frames"].sum() == N
)

check(
    "TypeByteConservation",
    type_stats["Bytes"].sum() == B
)

check(
    "TypeProbabilitySum",
    np.isclose(
        type_stats["FrameProbability"].sum(),
        1
    )
)

check(
    "DirectionFrameConservation",
    direction_stats["Frames"].sum() == N
)

check(
    "DirectionByteConservation",
    direction_stats["Bytes"].sum() == B
)

check(
    "DirectionProbabilitySum",
    np.isclose(
        direction_stats[
            "FrameProbability"
        ].sum(), 1
    )
)

check(
    "EndpointFrameConservation",
    endpoint_stats["Frames"].sum() == N
)

check(
    "EndpointByteConservation",
    endpoint_stats["Bytes"].sum() == B
)

check(
    "FrameLengthProbabilitySum",
    np.allclose(
        length_pmf.groupby(
            ["PacketType", "Direction"]
        )["Probability"].sum(),
        1
    )
)

check(
    "ObservedIATNonnegative",
    observed["IAT_ms"].dropna().ge(0).all()
)

check(
    "AlternativeIATNonnegative",
    alternative["IAT_ms"].dropna().ge(0).all()
)

check(
    "ObservedTemporalFrameConservation",
    temporal_observed["Frames"].sum() == N
)

check(
    "ObservedTemporalByteConservation",
    temporal_observed["Bytes"].sum() == B
)

check(
    "AlternativeTemporalFrameConservation",
    temporal_alternative["Frames"].sum()
    == len(alternative)
)

check(
    "AlternativeTemporalByteConservation",
    temporal_alternative["Bytes"].sum()
    == alternative["Length"].sum()
)

check(
    "TemporalDurationValid",
    temporal_observed["Duration_s"].gt(0).all()
)

check(
    "ScheduleCount",
    len(schedule) == N
)

check(
    "ScheduleTimeValid",
    schedule["Offset_s"].between(0, T).all()
)

check(
    "ScheduleTimeOrdered",
    schedule["Offset_s"].is_monotonic_increasing
)

check(
    "ScheduleFrameIDsUnique",
    schedule["FrameID"].is_unique
)

check(
    "RuntimeDisabled",
    not schedule["RuntimeEnabled"].any()
)

checks_df = pd.DataFrame(checks)

checks_df.to_csv(
    OUT / "model_checks.csv",
    index=False
)

passed = int(
    checks_df["Status"].eq("PASS").sum()
)

failed = len(checks_df)-passed

# ==================================================
# 15. Permanent QUIC model
# ==================================================

model = {
    "ModelName": "QUIC Behavioral Model",

    "ModelType": "offline_empirical_trace_driven",

    "SourceFile": "data/raw/traffic.csv",

    "SourceSHA256": source_hash,

    "ObservationStart_s": T0,

    "ObservationSeconds": T,

    "ObservedHost": HOST,

    "PrimaryScenario": "OBSERVED",

    "QUICFrames": N,

    "QUICFrameBytes": B,

    "MeanFrameRate_bps": B*8/T,

    "MeanPPS": N/T,

    "FrameLength": stats(
        observed["Length"]
    ),

    "IAT_ms": stats(
        observed["IAT_ms"]
    ),

    "ZeroIATCount": int(
        observed["IAT_ms"].eq(0).sum()
    ),

    "PacketTypeProbability": {
        str(k): float(v)
        for k, v in observed[
            "PacketType"
        ].value_counts(
            normalize=True
        ).items()
    },

    "DirectionStatistics": (
        direction_stats.to_dict("records")
    ),

    "EndpointGroupCount": len(endpoint_stats),

    "MetadataAvailability": (
        metadata.to_dict("records")
    ),

    "CompleteMetadataFrames": len(known),

    "IncompleteMetadataFrames": len(unknown),

    "StrictThreshold_s": THRESHOLD,

    "StrictGroups": len(groups),

    "StrictRepeatedGroups": int(
        groups["Copies"].gt(1).sum()
    ),

    "StrictExtraCandidates": len(strict_extra),

    "StrictExtraBytes": int(
        strict_extra["Length"].sum()
    ),

    "WeakCandidateFrames": len(weak_candidates),

    "WeakCandidatesRemoved": 0,

    "Scenarios": scenario_df.to_dict("records"),

    "ReplayScheduleEvents": len(schedule),

    "ReplayTimeScale": 1.0,

    "TemporalBinSeconds": 60,

    "Artifacts": sorted(
        p.name for p in OUT.glob("*.csv")
    ),

    "TotalChecks": len(checks_df),

    "PassedChecks": passed,

    "FailedChecks": failed,

    "Status": (
        "MODEL_GENERATED_PENDING_RUNTIME_VALIDATION"
        if failed == 0
        else "MODEL_CHECK_FAILED"
    ),

    "Limitations": {
        "OriginalPCAPLocated": False,
        "CaptureScopeVerified": False,
        "TransportPortsAvailable": False,
        "EndpointMappingVerified": False,
        "ConnectionCountVerified": False,
        "DuplicateCauseVerified": False,
        "PrimaryFrameRemovalApplied": False,
        "StrictScenarioIsHeuristic": True,
        "WeakFrameRemovalApplied": False,
        "QUICHandshakeDelayEvaluated": False,
        "HTTP3RequestCountEvaluated": False,
        "PacketLossEvaluated": False,
        "ApplicationGoodputEvaluated": False,
        "PayloadAvailable": False,
        "TrafficGenerated": False,
        "RuntimeValidationCompleted": False
    }
}

with open(
    OUT / "quic_behavior_model.json",
    "w",
    encoding="utf-8"
) as f:

    json.dump(
        model,
        f,
        indent=2,
        ensure_ascii=False,
        allow_nan=False
    )

print("\n" + "="*65)
print("QUIC BEHAVIOR MODEL")
print("="*65)

print(
    json.dumps(
        model,
        indent=2,
        ensure_ascii=False
    )
)

print("\nSCENARIO COMPARISON:")

print(
    scenario_df.to_string(index=False)
)

print("\nDUPLICATE SENSITIVITY:")

print(
    sensitivity_df.to_string(index=False)
)

print("\nMODEL CHECKS:")

print(
    checks_df.to_string(index=False)
)

print("\nOUTPUT DIRECTORY:")

print(OUT)

print("\nMODEL FILE:")

print(OUT / "quic_behavior_model.json")

if failed:

    raise SystemExit(1)
