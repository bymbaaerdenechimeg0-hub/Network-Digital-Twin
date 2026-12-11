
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

OUT = ROOT / "results/tls_behavior_model" / RUN_ID

OUT.mkdir(parents=True, exist_ok=False)

HOST = "192.168.10.50"

WINDOW = 0.5

WINDOWS = [0.1, 0.5, 1.0, 3.0, 5.0]

VERSIONS = ["TLSv1.2", "TLSv1.3"]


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
# 2. Read physical measurement
# ==================================================

df = pd.read_csv(SOURCE)

T = float(
    df["Time"].max() -
    df["Time"].min()
)

tls = df[
    df["Protocol"].isin(VERSIONS)
].copy()

tls["Info"] = (
    tls["Info"].fillna("").str.strip()
)

tls = tls.sort_values(
    ["Time", "No."]
).reset_index(drop=True)

N = len(tls)

B = int(tls["Length"].sum())

assert T > 0
assert N > 0

assert tls["No."].is_unique

assert tls["Time"].notna().all()

assert tls["Length"].gt(0).all()

# ==================================================
# 3. Correct message classification
# ==================================================

patterns = {
    "ClientHello": r"\bClient Hello\b",
    "ServerHello": r"\bServer Hello\b(?!\s+Done\b)",
    "ServerHelloDone": r"\bServer Hello Done\b",
    "Certificate": (
        r"\bCertificate\b"
        r"(?!\s+(?:Verify|Request|Status)\b)"
    ),
    "CertificateVerify": r"\bCertificate Verify\b",
    "CertificateRequest": r"\bCertificate Request\b",
    "CertificateStatus": r"\bCertificate Status\b",
    "ServerKeyExchange": r"\bServer Key Exchange\b",
    "ClientKeyExchange": r"\bClient Key Exchange\b",
    "ApplicationData": r"\bApplication Data\b",
    "ChangeCipherSpec": r"\bChange Cipher Spec\b",
    "EncryptedHandshake": r"\bEncrypted Handshake Message\b",
    "NewSessionTicket": r"\bNew Session Ticket\b",
    "ContinuationData": r"\bContinuation Data\b",
    "Finished": r"\bFinished\b",
    "Alert": r"\bAlert\b",
    "Retransmission": r"Retransmission",
    "OutOfOrder": r"Out-Of-Order",
    "Malformed": r"Malformed",
    "UnknownRecord": r"Ignored Unknown Record",
    "PreviousSegmentNotCaptured": (
        r"Previous segment not captured"
    )
}

for name, pattern in patterns.items():

    tls[name] = tls["Info"].str.contains(
        pattern,
        case=False,
        regex=True,
        na=False
    )

tls["IndicatorCount"] = (
    tls[list(patterns)].sum(axis=1)
)

tls["Direction"] = np.select(
    [
        (tls["Source"] == HOST) &
        (tls["Destination"] != HOST),

        (tls["Destination"] == HOST) &
        (tls["Source"] != HOST)
    ],
    ["TX", "RX"],
    default="OTHER"
)

tls["IAT_ms"] = (
    tls["Time"].diff() * 1000
)

tls.to_csv(
    OUT / "tls_frames.csv",
    index=False
)

# ==================================================
# 4. Statistical functions
# ==================================================

def stats(values):

    x = pd.Series(values).dropna()

    if len(x) == 0:

        return {
            "Count": 0,
            "Mean": None,
            "Std": None,
            "Min": None,
            "Median": None,
            "P95": None,
            "P99": None,
            "Max": None
        }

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


def probability(series):

    count = series.value_counts(
        dropna=False
    )

    result = count.rename(
        "Count"
    ).reset_index()

    result["Probability"] = (
        result["Count"] /
        result["Count"].sum()
    )

    return result


# ==================================================
# 5. Version and direction statistics
# ==================================================

version_probability = probability(
    tls["Protocol"]
)

version_probability.to_csv(
    OUT / "version_probability.csv",
    index=False
)

direction_probability = probability(
    tls["Direction"]
)

direction_probability.to_csv(
    OUT / "direction_probability.csv",
    index=False
)

version_rows = []

for version, g in tls.groupby("Protocol"):

    g = g.sort_values("Time")

    row = {
        "Protocol": version,
        "Frames": len(g),
        "Bytes": int(g["Length"].sum()),
        "Probability": len(g) / N,
        "Rate_bps": g["Length"].sum()*8/T,
        "PPS": len(g)/T
    }

    row.update({
        "Length_" + k: v
        for k, v in stats(
            g["Length"]
        ).items()
    })

    row.update({
        "IAT_ms_" + k: v
        for k, v in stats(
            g["Time"].diff()*1000
        ).items()
    })

    version_rows.append(row)

version_stats = pd.DataFrame(version_rows)

version_stats.to_csv(
    OUT / "version_statistics.csv",
    index=False
)

direction_stats = tls.groupby(
    "Direction"
).agg(
    Frames=("No.", "count"),
    Bytes=("Length", "sum")
).reset_index()

direction_stats["Rate_bps"] = (
    direction_stats["Bytes"]*8/T
)

direction_stats["PPS"] = (
    direction_stats["Frames"]/T
)

direction_stats.to_csv(
    OUT / "direction_statistics.csv",
    index=False
)

# ==================================================
# 6. Message indicator statistics
# ==================================================

indicator_rows = []

for version, g in tls.groupby("Protocol"):

    for indicator in patterns:

        count = int(g[indicator].sum())

        indicator_rows.append({
            "Protocol": version,
            "Indicator": indicator,
            "Frames": count,
            "Probability": count/len(g)
        })

indicator_stats = pd.DataFrame(
    indicator_rows
)

indicator_stats.to_csv(
    OUT / "message_indicators.csv",
    index=False
)

conditional_rows = []

for version, g in tls.groupby("Protocol"):

    for indicator in patterns:

        subset = g[g[indicator]]

        row = {
            "Protocol": version,
            "Indicator": indicator
        }

        row.update(
            stats(subset["Length"])
        )

        conditional_rows.append(row)

pd.DataFrame(conditional_rows).to_csv(
    OUT / "conditional_frame_statistics.csv",
    index=False
)

# ==================================================
# 7. Empirical frame-length distribution
# ==================================================

length_pmf = tls.groupby(
    ["Protocol", "Direction", "Length"]
).size().rename("Count").reset_index()

length_pmf["Probability"] = (
    length_pmf["Count"] /
    length_pmf.groupby(
        ["Protocol", "Direction"]
    )["Count"].transform("sum")
)

length_pmf.to_csv(
    OUT / "frame_length_pmf.csv",
    index=False
)

# ==================================================
# 8. Empirical IAT quantile model
# ==================================================

quantiles = np.linspace(0, 1, 1001)

iat_rows = []

groups = [("ALL", tls)]

groups.extend(
    list(tls.groupby("Protocol"))
)

for name, g in groups:

    iat = (
        g.sort_values("Time")["Time"]
        .diff().dropna()*1000
    )

    if len(iat) == 0:

        continue

    for q, value in zip(
        quantiles,
        iat.quantile(quantiles).values
    ):

        iat_rows.append({
            "Group": name,
            "Probability": q,
            "IAT_ms": value
        })

pd.DataFrame(iat_rows).to_csv(
    OUT / "iat_quantiles.csv",
    index=False
)

# ==================================================
# 9. Endpoint behavior
# ==================================================

endpoint_stats = tls.groupby(
    ["Protocol", "Source", "Destination"]
).agg(
    Frames=("No.", "count"),
    Bytes=("Length", "sum"),
    MeanLength=("Length", "mean")
).reset_index()

endpoint_stats["Rate_bps"] = (
    endpoint_stats["Bytes"]*8/T
)

endpoint_stats["PPS"] = (
    endpoint_stats["Frames"]/T
)

endpoint_stats.to_csv(
    OUT / "endpoint_statistics.csv",
    index=False
)

# ==================================================
# 10. Hello event preparation
# ==================================================

ch = tls[tls["ClientHello"]].copy()

sh = tls[tls["ServerHello"]].copy()

ch["SNI"] = ch["Info"].str.extract(
    r"\bSNI\s*=\s*([^\s,)]+)"
)[0]

ch["Client"] = ch["Source"]
ch["Server"] = ch["Destination"]

sh["Client"] = sh["Destination"]
sh["Server"] = sh["Source"]

ch["ClientHelloID"] = ch["No."]

sh["ServerHelloID"] = sh["No."]

flags = [
    "Retransmission",
    "OutOfOrder",
    "Malformed"
]

clean_ch = ch[
    ~ch[flags].any(axis=1)
].copy()

clean_sh = sh[
    ~sh[flags].any(axis=1)
].copy()

sni_probability = probability(
    ch["SNI"].fillna("UNKNOWN")
)

sni_probability.to_csv(
    OUT / "sni_probability.csv",
    index=False
)

ch.to_csv(
    OUT / "client_hello_events.csv",
    index=False
)

sh.to_csv(
    OUT / "server_hello_events.csv",
    index=False
)

# ==================================================
# 11. Hello candidate matching
# ==================================================

candidates = clean_ch[[
    "ClientHelloID", "Client", "Server",
    "Time", "Protocol", "Length", "SNI"
]].merge(
    clean_sh[[
        "ServerHelloID", "Client", "Server",
        "Time", "Protocol", "Length"
    ]],
    on=["Client", "Server"],
    suffixes=("_ch", "_sh")
)

candidates["Delay_s"] = (
    candidates["Time_sh"] -
    candidates["Time_ch"]
)

candidates = candidates[
    candidates["Delay_s"].between(
        0, max(WINDOWS)
    )
].copy()

candidates["SameVersionLabel"] = (
    candidates["Protocol_ch"] ==
    candidates["Protocol_sh"]
)


def match_unique(table):

    c = table.copy()

    qc = c.groupby(
        "ClientHelloID"
    ).size()

    rc = c.groupby(
        "ServerHelloID"
    ).size()

    c["ClientCandidates"] = (
        c["ClientHelloID"].map(qc)
    )

    c["ServerCandidates"] = (
        c["ServerHelloID"].map(rc)
    )

    m = c[
        (c["ClientCandidates"] == 1) &
        (c["ServerCandidates"] == 1)
    ].copy()

    m["HelloResponseTime_ms"] = (
        m["Delay_s"]*1000
    )

    return m, qc, rc


sensitivity = []

for w in WINDOWS:

    for method, source in [
        ("ENDPOINT_TIME", candidates),
        (
            "ENDPOINT_TIME_VERSION",
            candidates[
                candidates["SameVersionLabel"]
            ]
        )
    ]:

        c = source[
            source["Delay_s"] <= w
        ]

        m, qc, rc = match_unique(c)

        sensitivity.append({
            "Method": method,
            "Window_s": w,
            "Candidates": len(c),
            "Matched": len(m),
            "Coverage_percent": (
                len(m)/len(clean_ch)*100
            ),
            "AmbiguousClientHello": (
                int(qc.gt(1).sum())
            ),
            "AmbiguousServerHello": (
                int(rc.gt(1).sum())
            ),
            "Mean_ms": (
                m["HelloResponseTime_ms"].mean()
            ),
            "Median_ms": (
                m["HelloResponseTime_ms"].median()
            ),
            "P95_ms": (
                m["HelloResponseTime_ms"]
                .quantile(.95)
            )
        })

sensitivity_df = pd.DataFrame(sensitivity)

sensitivity_df.to_csv(
    OUT / "matching_window_sensitivity.csv",
    index=False
)

selected_candidates = candidates[
    candidates["SameVersionLabel"] &
    (candidates["Delay_s"] <= WINDOW)
]

matched, qc, rc = match_unique(
    selected_candidates
)

matched = matched.sort_values("Time_ch")

matched.to_csv(
    OUT / "matched_hello_pairs.csv",
    index=False
)

unmatched = ch[
    ~ch["ClientHelloID"].isin(
        matched["ClientHelloID"]
    )
]

unmatched.to_csv(
    OUT / "unmatched_client_hello.csv",
    index=False
)

# ==================================================
# 12. Hello response time model
# ==================================================

hello_stats = stats(
    matched["HelloResponseTime_ms"]
)

hello_rows = []

for version, g in matched.groupby(
    "Protocol_ch"
):

    row = {"Protocol": version}

    row.update(
        stats(g["HelloResponseTime_ms"])
    )

    hello_rows.append(row)

pd.DataFrame(hello_rows).to_csv(
    OUT / "hello_response_by_version.csv",
    index=False
)

sni_rows = []

for sni, g in matched.groupby("SNI"):

    row = {"SNI": sni}

    row.update(
        stats(g["HelloResponseTime_ms"])
    )

    sni_rows.append(row)

pd.DataFrame(sni_rows).to_csv(
    OUT / "hello_response_by_sni.csv",
    index=False
)

cdf = np.sort(
    matched["HelloResponseTime_ms"]
    .to_numpy()
)

pd.DataFrame({
    "HelloResponseTime_ms": cdf,
    "CDF": (
        np.arange(1, len(cdf)+1)/len(cdf)
    )
}).to_csv(
    OUT / "hello_response_cdf.csv",
    index=False
)

# ==================================================
# 13. Temporal behavior model
# ==================================================

observation_start = float(df["Time"].min())

tls["ObservationOffset_s"] = (
    tls["Time"] - observation_start
)

tls["MinuteBin"] = np.floor(
    tls["ObservationOffset_s"]/60
).astype(int)

temporal = tls.groupby(
    ["MinuteBin", "Direction"]
).agg(
    Frames=("No.", "count"),
    Bytes=("Length", "sum")
)

bins = np.arange(
    int(np.ceil(T/60))
)

directions = sorted(
    tls["Direction"].unique()
)

index = pd.MultiIndex.from_product(
    [bins, directions],
    names=["MinuteBin", "Direction"]
)

temporal = temporal.reindex(
    index, fill_value=0
).reset_index()

temporal["Start_s"] = (
    temporal["MinuteBin"]*60
)

temporal["Duration_s"] = np.minimum(
    60, T-temporal["Start_s"]
)

temporal["Rate_bps"] = (
    temporal["Bytes"]*8 /
    temporal["Duration_s"]
)

temporal["PPS"] = (
    temporal["Frames"] /
    temporal["Duration_s"]
)

temporal.to_csv(
    OUT / "temporal_behavior_60s.csv",
    index=False
)

# ==================================================
# 14. Offline event schedule
# ==================================================

schedule = ch[[
    "ClientHelloID",
    "Time",
    "Client",
    "Server",
    "Protocol",
    "Length",
    "SNI"
]].copy()

schedule = schedule.sort_values(
    ["Time", "ClientHelloID"]
)

schedule["Offset_s"] = (
    schedule["Time"] -
    observation_start
)

schedule["EventType"] = "TLS_CLIENT_HELLO"

schedule["VirtualClient"] = None

schedule["VirtualServer"] = None

schedule["RuntimeEnabled"] = False

schedule = schedule.merge(
    matched[[
        "ClientHelloID",
        "HelloResponseTime_ms"
    ]],
    on="ClientHelloID",
    how="left"
)

schedule.to_csv(
    OUT / "tls_replay_schedule.csv",
    index=False
)

# ==================================================
# 15. Model consistency checks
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
    "FrameConservation",
    version_stats["Frames"].sum() == N
)

check(
    "ByteConservation",
    version_stats["Bytes"].sum() == B
)

check(
    "VersionProbabilitySum",
    np.isclose(
        version_probability[
            "Probability"
        ].sum(), 1
    )
)

check(
    "DirectionProbabilitySum",
    np.isclose(
        direction_probability[
            "Probability"
        ].sum(), 1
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
            ["Protocol", "Direction"]
        )["Probability"].sum(),
        1
    )
)

check(
    "SNIProbabilitySum",
    np.isclose(
        sni_probability["Probability"].sum(),
        1
    )
)

check(
    "UniqueClientMatches",
    matched["ClientHelloID"].is_unique
)

check(
    "UniqueServerMatches",
    matched["ServerHelloID"].is_unique
)

check(
    "NonnegativeHelloResponseTime",
    matched["Delay_s"].ge(0).all()
)

check(
    "HelloResponseWindowValid",
    matched["Delay_s"].le(WINDOW).all()
)

check(
    "VersionLabelConsistent",
    matched["SameVersionLabel"].all()
)

check(
    "ClientHelloConservation",
    len(matched)+len(unmatched) == len(ch)
)

check(
    "TemporalFrameConservation",
    temporal["Frames"].sum() == N
)

check(
    "TemporalByteConservation",
    temporal["Bytes"].sum() == B
)

check(
    "TemporalDurationValid",
    temporal["Duration_s"].gt(0).all()
)

check(
    "ScheduleCount",
    len(schedule) == len(ch)
)

check(
    "ScheduleTimeValid",
    schedule["Offset_s"].between(
        0, T
    ).all()
)

check(
    "ScheduleTimeOrdered",
    schedule["Offset_s"]
    .is_monotonic_increasing
)

check(
    "RuntimeDisabled",
    not schedule["RuntimeEnabled"].any()
)

check(
    "HelloMatchesAvailable",
    len(matched) > 0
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
# 16. Permanent TLS model
# ==================================================

model = {
    "ModelName": "TLS Behavioral Model",

    "ModelType": "offline_empirical_trace_driven",

    "SourceFile": "data/raw/traffic.csv",

    "SourceSHA256": source_hash,

    "ObservationSeconds": T,

    "ObservedHost": HOST,

    "TLSFrames": N,

    "TLSFrameBytes": B,

    "MeanFrameRate_bps": B*8/T,

    "MeanPPS": N/T,

    "FrameLength": stats(tls["Length"]),

    "IAT_ms": stats(tls["IAT_ms"]),

    "VersionProbability": {
        str(k): float(v)
        for k, v in tls["Protocol"]
        .value_counts(normalize=True).items()
    },

    "DirectionStatistics": (
        direction_stats.to_dict("records")
    ),

    "MessageIndicators": {
        name: int(tls[name].sum())
        for name in patterns
    },

    "UnclassifiedFrames": int(
        tls["IndicatorCount"].eq(0).sum()
    ),

    "ClientHelloFrames": len(ch),

    "ServerHelloFrames": len(sh),

    "CleanClientHelloFrames": len(clean_ch),

    "CleanServerHelloFrames": len(clean_sh),

    "ClientHelloRate_per_s": len(ch)/T,

    "MatchingMethod": (
        "mutually_unique_endpoint_time_version"
    ),

    "MatchingWindow_s": WINDOW,

    "MatchedHelloPairs": len(matched),

    "MatchingCoverage_percent": (
        len(matched)/len(clean_ch)*100
    ),

    "UnmatchedClientHelloFrames": len(unmatched),

    "HelloResponseTime_ms": hello_stats,

    "ReplayScheduleEvents": len(schedule),

    "ReplayTimeScale": 1.0,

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
        "OriginalPCAPAvailable": False,
        "TCPStreamIdentifiersAvailable": False,
        "TransportPortsAvailable": False,
        "CaptureScopeVerified": False,
        "EndpointMappingVerified": False,
        "FrameDuplicateRemovalApplied": False,
        "HelloMatchingHeuristic": True,
        "FullTLSHandshakeEvaluated": False,
        "HTTPSRequestCountEvaluated": False,
        "ApplicationGoodputEvaluated": False,
        "PacketLossEvaluated": False,
        "QUICIncluded": False,
        "TrafficGenerated": False,
        "RuntimeValidationCompleted": False
    }
}

with open(
    OUT / "tls_behavior_model.json",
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
print("TLS BEHAVIOR MODEL")
print("="*65)

print(
    json.dumps(
        model,
        indent=2,
        ensure_ascii=False
    )
)

print("\nMODEL CHECKS:")

print(
    checks_df.to_string(index=False)
)

print("\nMATCHING WINDOW SENSITIVITY:")

print(
    sensitivity_df.to_string(index=False)
)

print("\nOUTPUT DIRECTORY:")

print(OUT)

print("\nMODEL FILE:")

print(OUT / "tls_behavior_model.json")

if failed:

    raise SystemExit(1)
