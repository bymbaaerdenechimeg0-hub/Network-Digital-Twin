
#!/usr/bin/env python3

import json
import hashlib
from pathlib import Path
from datetime import datetime

import pandas as pd
import numpy as np

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


# ==========================================
# 1. Paths and model configuration
# ==========================================

ROOT = Path(__file__).resolve().parents[1]

CAPTURE = ROOT / "data/raw/traffic.csv"
CURL = ROOT / "data/processed/internet_clean.csv"

RUN_ID = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

OUT = ROOT / "results/http_behavior_model" / RUN_ID
OUT.mkdir(parents=True, exist_ok=False)

checks = []


def check(name, condition):

    passed = bool(condition)

    checks.append({
        "Check": name,
        "Status": "PASS" if passed else "FAIL"
    })


def sha256(path):

    h = hashlib.sha256()

    with open(path, "rb") as f:

        for block in iter(
            lambda: f.read(1024 * 1024), b""
        ):
            h.update(block)

    return h.hexdigest()


def stats(values):

    x = pd.to_numeric(
        pd.Series(values),
        errors="coerce"
    )

    x = x[np.isfinite(x)]

    if len(x) == 0:
        return {"Count": 0}

    return {
        "Count": int(len(x)),
        "Mean": float(x.mean()),
        "Std": float(x.std()) if len(x) > 1 else 0.0,
        "Min": float(x.min()),
        "Median": float(x.median()),
        "P95": float(x.quantile(.95)),
        "P99": float(x.quantile(.99)),
        "Max": float(x.max())
    }


def probability(series):

    return (
        series.fillna("UNSPECIFIED")
        .value_counts(normalize=True)
        .to_dict()
    )


def save_probability(series, name, filename):

    s = series.fillna("UNSPECIFIED")

    table = s.value_counts().rename("Count").reset_index()

    table.columns = [name, "Count"]

    table["Probability"] = (
        table["Count"] / table["Count"].sum()
    )

    table.to_csv(OUT / filename, index=False)

    return table


# ==========================================
# 2. Read physical capture
# ==========================================

capture_hash = sha256(CAPTURE)
curl_hash = sha256(CURL)

df = pd.read_csv(CAPTURE)

T = float(df["Time"].max() - df["Time"].min())

http = df[df["Protocol"] == "HTTP"].copy()

http["Info"] = http["Info"].fillna("").str.strip()

http["TCPFlag"] = http["Info"].str.extract(
    r"^\[(TCP [^\]]+)\]"
)[0].fillna("NONE")

http["CleanInfo"] = http["Info"].str.replace(
    r"^(?:\[[^\]]+\]\s*)+",
    "",
    regex=True
)

fields = http["CleanInfo"].str.extract(
    r"^(GET|POST|HEAD|PUT|DELETE|OPTIONS|"
    r"PATCH|CONNECT|TRACE)\s+(\S+)"
    r"\s+(HTTP/\d(?:\.\d)?)"
)

fields.columns = ["Method", "URI", "Version"]

http = pd.concat([http, fields], axis=1)

http["StatusCode"] = http["CleanInfo"].str.extract(
    r"^HTTP/\d(?:\.\d)?\s+(\d{3})"
)[0]

http["ContentType"] = http["CleanInfo"].str.extract(
    r"\(([^()]+/[^()]+)\)"
)[0]

q = http[http["Method"].notna()].copy()

r = http[http["StatusCode"].notna()].copy()

other = http[
    http["Method"].isna() &
    http["StatusCode"].isna()
].copy()

flagged = http[
    http["TCPFlag"] != "NONE"
].copy()

clean_r = r[
    r["TCPFlag"] == "NONE"
].copy()

q = q.sort_values("Time")
r = r.sort_values("Time")

check("ObservationTimeValid", T > 0)

check("UniqueFrameNumbers", http["No."].is_unique)

check(
    "FiniteFrameTimes",
    np.isfinite(http["Time"]).all()
)

check(
    "FrameLengthValid",
    (http["Length"] > 0).all()
)

check(
    "FrameConservation",
    len(q) + len(r) + len(other) == len(http)
)

check("AllFramesClassified", len(other) == 0)

check(
    "DisjointClassification",
    not set(q["No."]).intersection(r["No."])
)

http.to_csv(
    OUT / "http_frames.csv", index=False
)

q.to_csv(
    OUT / "http_requests.csv", index=False
)

r.to_csv(
    OUT / "http_responses.csv", index=False
)

flagged.to_csv(
    OUT / "tcp_flagged_frames.csv", index=False
)


# ==========================================
# 3. Packet and probability models
# ==========================================

total_bytes = int(http["Length"].sum())

packet_model = {
    "Frames": int(len(http)),
    "Bytes": total_bytes,
    "MeanLength_bytes": float(http["Length"].mean()),
    "MeanRate_bps": float(8 * total_bytes / T),
    "PPS": float(len(http) / T),
    "CaptureShare_percent": float(
        len(http) / len(df) * 100
    ),
    "FrameLengthStatistics": stats(http["Length"]),
    "RequestLengthStatistics": stats(q["Length"]),
    "ResponseLengthStatistics": stats(r["Length"])
}

uri_prob = save_probability(
    q["URI"], "URI", "uri_probability.csv"
)

method_prob = save_probability(
    q["Method"], "Method", "method_probability.csv"
)

status_prob = save_probability(
    r["StatusCode"],
    "StatusCode",
    "status_probability.csv"
)

save_probability(
    r["ContentType"],
    "ContentType",
    "content_type_probability.csv"
)

check(
    "URIProbabilitySum",
    np.isclose(uri_prob["Probability"].sum(), 1)
)

check(
    "MethodProbabilitySum",
    np.isclose(method_prob["Probability"].sum(), 1)
)

check(
    "StatusProbabilitySum",
    np.isclose(status_prob["Probability"].sum(), 1)
)

uri_length = (
    q.groupby("URI")["Length"]
    .agg(["count", "mean", "std",
          "min", "median", "max"])
    .reset_index()
)

uri_length.to_csv(
    OUT / "uri_length_statistics.csv",
    index=False
)

response_length = (
    r.groupby(
        ["StatusCode", "ContentType"],
        dropna=False
    )["Length"]
    .agg(["count", "mean", "std",
          "min", "median", "max"])
    .reset_index()
)

response_length.to_csv(
    OUT / "response_length_statistics.csv",
    index=False
)

expected_length = float(
    (uri_length["count"] * uri_length["mean"]).sum()
    / len(q)
)

check(
    "RequestLengthExpectation",
    np.isclose(expected_length, q["Length"].mean())
)

length_pmf = (
    http.groupby("Length").size()
    .rename("Count")
    .reset_index()
)

length_pmf["Probability"] = (
    length_pmf["Count"] / len(http)
)

length_pmf.to_csv(
    OUT / "frame_length_probability.csv",
    index=False
)


# ==========================================
# 4. HTTP response matching
# ==========================================

q["Client"] = q["Source"]
q["Server"] = q["Destination"]

clean_r["Client"] = clean_r["Destination"]
clean_r["Server"] = clean_r["Source"]

q["QueryID"] = q["No."]
clean_r["ResponseID"] = clean_r["No."]

candidates = q[[
    "QueryID", "Client", "Server",
    "Time", "URI", "Length"
]].merge(
    clean_r[[
        "ResponseID", "Client", "Server",
        "Time", "StatusCode",
        "ContentType", "Length"
    ]],
    on=["Client", "Server"],
    suffixes=("_q", "_r")
)

candidates["Delay_s"] = (
    candidates["Time_r"] -
    candidates["Time_q"]
)

candidates = candidates[
    candidates["Delay_s"].between(0, 5)
].copy()

# Empirical compatibility hypotheses.
# Not verified TCP stream associations.

expected_status = {
    "/success.txt?ipv4": "200",
    "/canonical.html": "200",
    "/": "204"
}

expected_content = {
    "/success.txt?ipv4": "text/plain",
    "/canonical.html": "text/html",
    "/": "UNSPECIFIED"
}

window_map = {
    "/success.txt?ipv4": 0.1,
    "/canonical.html": 0.5,
    "/": 0.5
}

candidates["ExpectedStatus"] = (
    candidates["URI"].map(expected_status)
)

candidates["ExpectedContent"] = (
    candidates["URI"].map(expected_content)
)

candidates["Window_s"] = (
    candidates["URI"].map(window_map)
)

compatible = candidates[
    candidates["StatusCode"].eq(
        candidates["ExpectedStatus"]
    )
    &
    candidates["ContentType"].fillna(
        "UNSPECIFIED"
    ).eq(candidates["ExpectedContent"])
].copy()


def unique_matches(table):

    c = table.copy()

    qc = c.groupby("QueryID").size()
    rc = c.groupby("ResponseID").size()

    c["QueryCandidates"] = c["QueryID"].map(qc)
    c["ResponseCandidates"] = c["ResponseID"].map(rc)

    m = c[
        (c["QueryCandidates"] == 1) &
        (c["ResponseCandidates"] == 1)
    ].copy()

    m["ResponseTime_ms"] = m["Delay_s"] * 1000

    return m


sensitivity = []

for w in [0.1, 0.5, 1.0, 5.0]:

    for label, source in [
        ("ENDPOINT_TIME", candidates),
        ("SEMANTIC", compatible)
    ]:

        table = source[source["Delay_s"] <= w]

        m = unique_matches(table)

        sensitivity.append({
            "Method": label,
            "Window_s": w,
            "CandidatePairs": int(len(table)),
            "MatchedPairs": int(len(m)),
            "Coverage_percent": float(
                len(m) / len(q) * 100
            ),
            "MeanResponseTime_ms": (
                float(m["ResponseTime_ms"].mean())
                if len(m) else None
            )
        })

adaptive_candidates = compatible[
    compatible["Delay_s"] <= compatible["Window_s"]
].copy()

matched = unique_matches(adaptive_candidates)

matched = matched.sort_values("Time_q")

matched.to_csv(
    OUT / "matched_transactions.csv",
    index=False
)

pd.DataFrame(sensitivity).to_csv(
    OUT / "matching_sensitivity.csv",
    index=False
)

check(
    "UniqueQueryMatches",
    matched["QueryID"].is_unique
)

check(
    "UniqueResponseMatches",
    matched["ResponseID"].is_unique
)

check(
    "NonnegativeResponseTime",
    (matched["Delay_s"] >= 0).all()
)

check(
    "AdaptiveWindowValid",
    (
        matched["Delay_s"] <= matched["Window_s"]
    ).all()
)

check(
    "FlaggedResponsesExcludedFromMatching",
    not set(matched["ResponseID"]).intersection(
        flagged["No."]
    )
)

response_by_uri = []

for uri, g in matched.groupby("URI"):

    row = {"URI": uri}

    row.update(stats(g["ResponseTime_ms"]))

    row["TotalRequests"] = int(
        (q["URI"] == uri).sum()
    )

    row["Coverage_percent"] = (
        len(g) / row["TotalRequests"] * 100
    )

    response_by_uri.append(row)

pd.DataFrame(response_by_uri).to_csv(
    OUT / "response_time_by_uri.csv",
    index=False
)

unmatched_q = q[
    ~q["QueryID"].isin(matched["QueryID"])
].copy()

unmatched_q.to_csv(
    OUT / "unmatched_requests.csv",
    index=False
)


# ==========================================
# 5. Temporal behavior and offline schedule
# ==========================================

capture_origin = float(df["Time"].min())

q["Start_s"] = q["Time"] - capture_origin

q["IAT_s"] = q["Time"].diff()

schedule = q[[
    "QueryID", "Start_s", "Source",
    "Destination", "Method",
    "URI", "Version", "Length"
]].copy()

schedule = schedule.rename(
    columns={"Length": "ObservedFrameLength_bytes"}
)

schedule["EndpointMappingVerified"] = False

schedule["RuntimeEnabled"] = False

schedule.to_csv(
    OUT / "http_replay_schedule.csv",
    index=False
)

check(
    "CaptureScheduleCount",
    len(schedule) == len(q)
)

check(
    "CaptureScheduleTimeValid",
    schedule["Start_s"].between(0, T).all()
)

check(
    "CaptureScheduleSorted",
    schedule["Start_s"].is_monotonic_increasing
)

temporal_model = {
    "RequestRate_per_s": float(len(q) / T),
    "ResponseRate_per_s": float(len(r) / T),
    "RequestIAT_ms": stats(
        q["Time"].diff() * 1000
    ),
    "ResponseIAT_ms": stats(
        r["Time"].diff() * 1000
    ),
    "ScheduleEvents": int(len(schedule)),
    "TimeScale": 1.0,
    "ScheduleOrigin": "capture_start"
}

endpoint_stats = []

for (src, dst), g in q.groupby(
    ["Source", "Destination"]
):

    row = {
        "Source": src,
        "Destination": dst,
        "Requests": int(len(g)),
        "RequestRate_per_s": float(len(g) / T)
    }

    row.update(
        stats(g.sort_values("Time")["Time"].diff())
    )

    endpoint_stats.append(row)

pd.DataFrame(endpoint_stats).to_csv(
    OUT / "endpoint_temporal_statistics.csv",
    index=False
)


# ==========================================
# 6. Independent curl application model
# ==========================================

curl = pd.read_csv(CURL)

curl["Timestamp"] = pd.to_datetime(
    curl["Timestamp"],
    errors="coerce",
    utc=True
)

curl = curl.sort_values("Timestamp").copy()

curl["AttemptID"] = np.arange(1, len(curl) + 1)

curl["HTTPStatus"] = curl["HTTP"].apply(
    lambda x: str(int(x))
    if pd.notna(x) else "UNAVAILABLE"
)

curl["IAT_s"] = (
    curl.groupby("Client")["Timestamp"]
    .diff().dt.total_seconds()
)

curl_start = curl["Timestamp"].min()
curl_end = curl["Timestamp"].max()

curl["Start_s"] = (
    curl["Timestamp"] - curl_start
).dt.total_seconds()

curl_duration = float(
    (curl_end - curl_start).total_seconds()
)

client_mapping = {
    "PC1": "HR",
    "PC2": "FIN",
    "SERVER": "DMZ"
}

curl["ProposedVirtualNode"] = (
    curl["Client"].map(client_mapping)
)

curl["RuntimeEnabled"] = False

curl.to_csv(
    OUT / "curl_attempts.csv",
    index=False
)

curl_summary = (
    curl.groupby(
        ["Client", "Profile", "Rate"],
        dropna=False
    ).agg(
        Attempts=("Client", "size"),
        MeanBytes=("BYTES", "mean"),
        MeanSpeed=("SPEED", "mean"),
        MeanTime_s=("TIME", "mean"),
        MedianTime_s=("TIME", "median"),
        P95Time_s=("TIME",
                   lambda x: x.quantile(.95))
    ).reset_index()
)

curl_summary.to_csv(
    OUT / "curl_profile_statistics.csv",
    index=False
)

save_probability(
    curl["HTTPStatus"],
    "HTTPStatus",
    "curl_status_probability.csv"
)

curl_clients = []

for client, g in curl.groupby("Client"):

    row = {
        "Client": client,
        "Attempts": int(len(g)),
        "HTTP403": int((g["HTTP"] == 403).sum()),
        "UnavailableStatus": int(g["HTTP"].isna().sum())
    }

    row.update(stats(g["IAT_s"]))

    curl_clients.append(row)

pd.DataFrame(curl_clients).to_csv(
    OUT / "curl_client_temporal_statistics.csv",
    index=False
)

curl_schedule = curl[[
    "AttemptID", "Start_s", "Client",
    "ProposedVirtualNode", "Profile",
    "Rate", "HTTPStatus", "ExitCode",
    "BYTES", "SPEED", "TIME",
    "RuntimeEnabled"
]].copy()

curl_schedule.to_csv(
    OUT / "curl_replay_schedule.csv",
    index=False
)

success_count = int(
    curl["HTTP_Success"].astype(str)
    .str.lower().eq("true").sum()
)

application_model = {
    "ModelType": "observed_application_workload",
    "Attempts": int(len(curl)),
    "ObservationSeconds": curl_duration,
    "StartUTC": curl_start.isoformat(),
    "EndUTC": curl_end.isoformat(),
    "SuccessfulHTTPAttempts": success_count,
    "HTTP403": int((curl["HTTP"] == 403).sum()),
    "UnavailableStatus": int(curl["HTTP"].isna().sum()),
    "StatusProbability": probability(curl["HTTPStatus"]),
    "ExitCodeCounts": {
        str(k): int(v)
        for k, v in curl["ExitCode"].value_counts().items()
    },
    "ClientStatistics": curl_clients,
    "ConfiguredRateIsMeasuredThroughput": False,
    "CaptureAlignmentVerified": False,
    "SuccessfulDownloadModelAvailable": False
}

check(
    "CurlTimestampValid",
    curl["Timestamp"].notna().all()
)

check(
    "CurlAttemptCount",
    len(curl_schedule) == len(curl)
)

check(
    "CurlScheduleTimeValid",
    curl["Start_s"].between(0, curl_duration).all()
)

check(
    "CurlClientMappingComplete",
    curl["ProposedVirtualNode"].notna().all()
)

check(
    "CurlStatusConservation",
    curl["HTTPStatus"].value_counts().sum() == len(curl)
)

check(
    "CurlProfileConservation",
    curl_summary["Attempts"].sum() == len(curl)
)


# ==========================================
# 7. Figures
# ==========================================

plt.figure(figsize=(9, 5))

plt.bar(
    uri_prob["URI"],
    uri_prob["Probability"] * 100
)

plt.ylabel("Probability (%)")
plt.xlabel("HTTP request URI")
plt.title("Empirical HTTP request distribution")
plt.tight_layout()
plt.savefig(OUT / "http_uri_probability.png", dpi=200)
plt.close()


plt.figure(figsize=(9, 5))

for uri, g in matched.groupby("URI"):

    x = np.sort(g["ResponseTime_ms"].to_numpy())

    y = np.arange(1, len(x) + 1) / len(x)

    plt.step(x, y, where="post", label=uri)

plt.xlabel("Estimated response time (ms)")
plt.ylabel("Empirical CDF")
plt.title("HTTP response time by URI")

if len(matched):
    plt.legend()

plt.grid(alpha=.3)
plt.tight_layout()
plt.savefig(OUT / "http_response_time_cdf.png", dpi=200)
plt.close()


plt.figure(figsize=(10, 5))

bins = np.arange(0, T + 60, 60)

plt.hist(q["Start_s"], bins=bins)

plt.xlabel("Time since capture start (s)")
plt.ylabel("Requests per 60 seconds")
plt.title("HTTP request temporal behavior")
plt.tight_layout()
plt.savefig(OUT / "http_request_timeline.png", dpi=200)
plt.close()


plt.figure(figsize=(9, 5))

for client, g in curl.groupby("Client"):

    x = np.sort(g["IAT_s"].dropna().to_numpy())

    if len(x):

        y = np.arange(1, len(x) + 1) / len(x)

        plt.step(x, y, where="post", label=client)

plt.xlabel("Inter-attempt time (s)")
plt.ylabel("Empirical CDF")
plt.title("curl application temporal behavior")
plt.legend()
plt.grid(alpha=.3)
plt.tight_layout()
plt.savefig(OUT / "curl_iat_cdf.png", dpi=200)
plt.close()


# ==========================================
# 8. Integrity and model export
# ==========================================

check(
    "SourceFilesPreserved",
    sha256(CAPTURE) == capture_hash
    and sha256(CURL) == curl_hash
)

check(
    "RuntimeDisabled",
    not schedule["RuntimeEnabled"].any()
    and not curl_schedule["RuntimeEnabled"].any()
)

checks_df = pd.DataFrame(checks)

checks_df.to_csv(
    OUT / "model_checks.csv",
    index=False
)

passed = int(
    (checks_df["Status"] == "PASS").sum()
)

failed = int(
    (checks_df["Status"] == "FAIL").sum()
)

model = {
    "ModelName": "HTTP Behavioral Model",
    "ModelType": "offline_empirical_trace_driven",

    "Sources": {
        "Capture": str(CAPTURE.relative_to(ROOT)),
        "CaptureSHA256": capture_hash,
        "Application": str(CURL.relative_to(ROOT)),
        "ApplicationSHA256": curl_hash
    },

    "ObservationSeconds": T,

    "PacketModel": packet_model,

    "RequestModel": {
        "Requests": int(len(q)),
        "MethodProbability": probability(q["Method"]),
        "URIProbability": probability(q["URI"]),
        "ExpectedFrameLength_bytes": expected_length
    },

    "ResponseModel": {
        "ResponseFrames": int(len(r)),
        "CleanResponseFrames": int(len(clean_r)),
        "TCPFlaggedFrames": int(len(flagged)),
        "FrameStatusProbability": probability(
            r["StatusCode"]
        ),
        "ContentTypeProbability": probability(
            r["ContentType"]
        ),
        "MatchingMethod": (
            "endpoint_semantic_adaptive_window"
        ),
        "MatchingWindows_s": window_map,
        "ExpectedStatusByURI": expected_status,
        "ExpectedContentTypeByURI": expected_content,
        "MatchedTransactions": int(len(matched)),
        "MatchingCoverage_percent": float(
            len(matched) / len(q) * 100
        ),
        "UnmatchedRequests": int(len(unmatched_q)),
        "EstimatedResponseTime_ms": stats(
            matched["ResponseTime_ms"]
        ),
        "ResponseTimeByURI": response_by_uri,
        "MatchingIsHeuristic": True
    },

    "TemporalModel": temporal_model,

    "ApplicationModel": application_model,

    "TotalChecks": int(len(checks_df)),
    "PassedChecks": passed,
    "FailedChecks": failed,

    "Status": (
        "MODEL_GENERATED_PENDING_RUNTIME_VALIDATION"
        if failed == 0 else
        "MODEL_GENERATED_WITH_FAILED_CHECKS"
    ),

    "Limitations": {
        "OriginalPCAPAvailable": False,
        "TCPStreamIdentifiersAvailable": False,
        "TransportPortsAvailable": False,
        "CaptureScopeVerified": False,
        "EndpointMappingVerified": False,
        "ResponseMatchingVerified": False,
        "PacketLossEvaluated": False,
        "FrameLengthIsHTTPBodyLength": False,
        "CaptureAndCurlAligned": False,
        "TrafficGenerated": False,
        "RuntimeValidationCompleted": False
    }
}

model["Artifacts"] = sorted(
    p.name for p in OUT.iterdir()
    if p.is_file()
)

with open(
    OUT / "http_behavior_model.json",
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

print("\n" + "=" * 65)
print("HTTP BEHAVIOR MODEL")
print("=" * 65)

print(json.dumps(
    model,
    indent=2,
    ensure_ascii=False,
    allow_nan=False
))

print("\nMODEL CHECKS:")
print(checks_df.to_string(index=False))

print("\nOUTPUT DIRECTORY:")
print(OUT)

print("\nMODEL FILE:")
print(OUT / "http_behavior_model.json")

if failed:
    raise SystemExit(1)
