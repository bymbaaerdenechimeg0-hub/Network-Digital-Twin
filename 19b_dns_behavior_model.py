
#!/usr/bin/env python3

import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

import re
import json
import hashlib

from pathlib import Path
from datetime import datetime

# =====================================
# 1. Input and output
# =====================================

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "data/raw/traffic.csv"

RUN_ID = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

OUT = (
    ROOT / "results"
    / "dns_behavior_model"
    / RUN_ID
)

OUT.mkdir(parents=True, exist_ok=False)

EPSILON = 0.001
WINDOW = 1.0

CLIENT = "192.168.10.50"
SERVER = "10.0.80.8"

df = pd.read_csv(SOURCE)

T0 = float(df["Time"].min())
T1 = float(df["Time"].max())
T = T1 - T0

dns = df[df["Protocol"] == "DNS"].copy()

# =====================================
# 2. DNS message extraction
# =====================================

pattern = re.compile(
    r"Standard query(?:\s+response)?"
    r"\s+0x[0-9a-f]+",
    re.I
)

records = []

for row in dns.to_dict("records"):

    info = str(row["Info"])
    matches = list(pattern.finditer(info))

    for i, match in enumerate(matches):

        end = (
            matches[i+1].start()
            if i+1 < len(matches)
            else len(info)
        )

        segment = info[
            match.start():end
        ].strip(" ,")

        header = re.match(
            r"Standard query"
            r"(?P<Response>\s+response)?"
            r"\s+(?P<ID>0x[0-9a-f]+)"
            r"\s*(?P<Body>.*)",
            segment,
            re.I
        )

        if header is None:
            continue

        body = header.group("Body").strip()
        status = "UNSPECIFIED"

        for error in [
            "No such name",
            "Server failure",
            "Refused",
            "Format error",
            "Not implemented"
        ]:

            if body.lower().startswith(
                error.lower()
            ):
                status = error
                body = body[len(error):].strip()
                break

        question = re.match(
            r"^(?P<Type>[A-Za-z0-9_-]+)"
            r"\s+(?P<Name>[^\s,]+)",
            body
        )

        records.append({
            "Frame": row["No."],
            "MessageIndex": i+1,
            "Time": row["Time"],
            "Source": row["Source"],
            "Destination": row["Destination"],
            "FrameLength": row["Length"],
            "Kind": (
                "RESPONSE"
                if header.group("Response")
                else "QUERY"
            ),
            "ID": header.group("ID").lower(),
            "Type": (
                question.group("Type").upper()
                if question else None
            ),
            "Name": (
                question.group("Name").lower()
                if question else None
            ),
            "Status": status,
            "Malformed": (
                "malformed" in segment.lower()
            )
        })

messages = pd.DataFrame(records)

valid = messages[
    ~messages["Malformed"] &
    messages["Type"].notna() &
    messages["Name"].notna()
].copy()

q = valid[
    (valid["Kind"] == "QUERY") &
    (valid["Source"] == CLIENT)
].copy()

r = valid[
    (valid["Kind"] == "RESPONSE") &
    (valid["Destination"] == CLIENT)
].copy()

excluded = messages.loc[
    ~messages.index.isin(
        q.index.union(r.index)
    )
].copy()

# =====================================
# 3. Duplicate grouping
# =====================================

keys = [
    "Source", "Destination",
    "ID", "Type", "Name"
]

def cluster(table, threshold):

    x = table.sort_values(
        keys + [
            "Time", "Frame", "MessageIndex"
        ]
    ).copy()

    gap = x.groupby(keys)["Time"].diff()

    x["NewGroup"] = (
        gap.isna() | (gap > threshold)
    )

    x["Cluster"] = x.groupby(
        keys
    )["NewGroup"].cumsum()

    groups = x.groupby(
        keys + ["Cluster"]
    ).agg(
        Copies=("Frame", "size"),
        FirstTime=("Time", "min"),
        LastTime=("Time", "max"),
        FirstFrame=("Frame", "first"),
        FrameCount=("Frame", "nunique"),
        Status=("Status", "first"),
        StatusVariants=("Status", "nunique")
    ).reset_index()

    groups["Span_us"] = (
        groups["LastTime"] -
        groups["FirstTime"]
    ) * 1e6

    return groups

qg = cluster(q, EPSILON)
rg = cluster(r, EPSILON)

qg = qg.sort_values(
    "FirstTime"
).reset_index(drop=True)

rg = rg.sort_values(
    "FirstTime"
).reset_index(drop=True)

qg["QueryID"] = range(1, len(qg)+1)
rg["ResponseID"] = range(1, len(rg)+1)

# Threshold sensitivity

sensitivity = []

for eps in [0.0001, 0.001, 0.01]:

    qtest = cluster(q, eps)
    rtest = cluster(r, eps)

    sensitivity.append({
        "Threshold_ms": eps * 1000,
        "LogicalQueries": len(qtest),
        "LogicalResponses": len(rtest),
        "ExtraQueries": len(q)-len(qtest),
        "MaxQuerySpan_us":
            float(qtest["Span_us"].max()),
        "QueryConservation":
            bool(qtest["Copies"].sum() == len(q)),
        "ResponseConservation":
            bool(rtest["Copies"].sum() == len(r))
    })

sensitivity = pd.DataFrame(sensitivity)

# =====================================
# 4. Request-response matching
# =====================================

direct = qg[
    qg["Destination"] == SERVER
].copy()

responses = rg[
    rg["Source"] == SERVER
].copy()

direct["Client"] = direct["Source"]
direct["Server"] = direct["Destination"]

responses["Client"] = responses["Destination"]
responses["Server"] = responses["Source"]

match_keys = [
    "Client", "Server",
    "ID", "Type", "Name"
]

candidates = direct.merge(
    responses,
    on=match_keys,
    suffixes=("_q", "_r")
)

candidates["Delay_s"] = (
    candidates["FirstTime_r"] -
    candidates["FirstTime_q"]
)

candidates = candidates[
    candidates["Delay_s"] >= 0
].copy()

def match_window(window):

    c = candidates[
        candidates["Delay_s"] <= window
    ].copy()

    qc = c.groupby("QueryID").size()
    rc = c.groupby("ResponseID").size()

    c["QueryCandidates"] = c["QueryID"].map(qc)
    c["ResponseCandidates"] = (
        c["ResponseID"].map(rc)
    )

    m = c[
        (c["QueryCandidates"] == 1) &
        (c["ResponseCandidates"] == 1)
    ].copy()

    m["ResponseTime_ms"] = (
        m["Delay_s"] * 1000
    )

    return c, m, qc, rc

def stats(series):

    s = pd.Series(series).dropna()

    if len(s) == 0:
        return {"Count": 0}

    return {
        "Count": int(len(s)),
        "Mean": float(s.mean()),
        "Std": (
            float(s.std())
            if len(s) > 1 else None
        ),
        "Min": float(s.min()),
        "Median": float(s.median()),
        "P95": float(s.quantile(0.95)),
        "P99": float(s.quantile(0.99)),
        "Max": float(s.max())
    }

window_rows = []

for w in [0.1, 1.0, 5.0]:

    c, m, qc, rc = match_window(w)

    window_rows.append({
        "Window_s": w,
        "CandidatePairs": len(c),
        "MatchedPairs": len(m),
        "AmbiguousQueries":
            int(qc.gt(1).sum()),
        "AmbiguousResponses":
            int(rc.gt(1).sum()),
        "QueriesWithoutCandidate":
            len(direct)-len(qc),
        "ResponsesWithoutCandidate":
            len(responses)-len(rc),
        "Coverage_percent":
            len(m)/len(direct)*100,
        **stats(m["ResponseTime_ms"])
    })

window_stats = pd.DataFrame(window_rows)

c, matched, qc, rc = match_window(WINDOW)

matched = matched.sort_values(
    "FirstTime_q"
)

# =====================================
# 5. Probability model
# =====================================

type_model = (
    qg["Type"].value_counts()
    .rename_axis("Type")
    .reset_index(name="Count")
)

type_model["Probability"] = (
    type_model["Count"] / len(qg)
)

endpoint_type = qg.groupby(
    ["Destination", "Type"]
).size().reset_index(name="Count")

endpoint_type["Probability"] = (
    endpoint_type["Count"] /
    endpoint_type.groupby(
        "Destination"
    )["Count"].transform("sum")
)

name_model = qg.groupby(
    ["Destination", "Type", "Name"]
).size().reset_index(name="Count")

name_model["ConditionalProbability"] = (
    name_model["Count"] /
    name_model.groupby(
        ["Destination", "Type"]
    )["Count"].transform("sum")
)

status_model = (
    rg["Status"].value_counts()
    .rename_axis("Status")
    .reset_index(name="Count")
)

status_model["Probability"] = (
    status_model["Count"] / len(rg)
)

# =====================================
# 6. Temporal model
# =====================================

qg["Offset_s"] = qg["FirstTime"] - T0

qg["GlobalIAT_s"] = (
    qg["FirstTime"].diff()
)

qg["EndpointIAT_s"] = (
    qg.groupby("Destination")
    ["FirstTime"].diff()
)

endpoint_rows = []

for dest, g in qg.groupby("Destination"):

    endpoint_rows.append({
        "Destination": dest,
        "Queries": len(g),
        "QueryRate_per_s": len(g)/T,
        **stats(g["EndpointIAT_s"])
    })

endpoint_stats = pd.DataFrame(
    endpoint_rows
)

# =====================================
# 7. Response-time model
# =====================================

response_rows = []

for typ, g in matched.groupby("Type"):

    response_rows.append({
        "Type": typ,
        **stats(g["ResponseTime_ms"])
    })

response_stats = pd.DataFrame(
    response_rows
)

delay = np.sort(
    matched["ResponseTime_ms"].to_numpy()
)

cdf = pd.DataFrame({
    "ResponseTime_ms": delay,
    "CDF": np.arange(
        1, len(delay)+1
    ) / len(delay)
})

# =====================================
# 8. Offline replay schedule
# =====================================

schedule = qg[[
    "QueryID",
    "Offset_s",
    "Source",
    "Destination",
    "ID",
    "Type",
    "Name",
    "Copies"
]].copy()

observed = matched[[
    "QueryID",
    "ResponseTime_ms",
    "Status_r"
]].copy()

schedule = schedule.merge(
    observed,
    on="QueryID",
    how="left",
    validate="one_to_one"
)

schedule["MatchStatus"] = np.where(
    schedule["ResponseTime_ms"].notna(),
    "MATCHED",
    np.where(
        schedule["Destination"] == SERVER,
        "NOT_UNIQUELY_MATCHED_WITHIN_WINDOW",
        "ENDPOINT_NOT_EVALUATED"
    )
)

schedule["RuntimeEnabled"] = False

# =====================================
# 9. Model validation checks
# =====================================

checks = {
    "AllDNSFramesParsed":
        messages["Frame"].nunique() == len(dns),

    "MessageConservation":
        len(q)+len(r)+len(excluded)
        == len(messages),

    "QueryConservation":
        qg["Copies"].sum() == len(q),

    "ResponseConservation":
        rg["Copies"].sum() == len(r),

    "TypeProbabilitySum":
        np.isclose(
            type_model["Probability"].sum(), 1
        ),

    "StatusProbabilitySum":
        np.isclose(
            status_model["Probability"].sum(), 1
        ),

    "UniqueQueryMatches":
        matched["QueryID"].is_unique,

    "UniqueResponseMatches":
        matched["ResponseID"].is_unique,

    "NonnegativeResponseTime":
        matched["Delay_s"].ge(0).all(),

    "ResponseWindowValid":
        matched["Delay_s"].le(WINDOW).all(),

    "ScheduleCount":
        len(schedule) == len(qg),

    "ScheduleTimeValid":
        schedule["Offset_s"].between(
            0, T
        ).all(),

    "RuntimeDisabled":
        not schedule["RuntimeEnabled"].any(),

    "ResponseStatusConsistent":
        rg["StatusVariants"].eq(1).all()
}

checks = {
    k: bool(v) for k, v in checks.items()
}

check_table = pd.DataFrame([
    {
        "Check": k,
        "Status": "PASS" if v else "FAIL"
    }
    for k, v in checks.items()
])

# =====================================
# 10. Export CSV artifacts
# =====================================

tables = {
    "dns_messages": messages,
    "excluded_messages": excluded,
    "logical_queries": qg,
    "logical_responses": rg,
    "matched_transactions": matched,
    "duplicate_sensitivity": sensitivity,
    "matching_window_sensitivity": window_stats,
    "query_type_probability": type_model,
    "endpoint_type_probability": endpoint_type,
    "query_name_probability": name_model,
    "response_status_probability": status_model,
    "endpoint_temporal_statistics": endpoint_stats,
    "response_time_by_type": response_stats,
    "response_time_cdf": cdf,
    "dns_replay_schedule": schedule,
    "model_checks": check_table
}

for name, table in tables.items():

    table.to_csv(
        OUT / f"{name}.csv",
        index=False
    )

# =====================================
# 11. Export JSON model
# =====================================

source_hash = hashlib.sha256(
    SOURCE.read_bytes()
).hexdigest()

model = {
    "ModelName": "DNS Behavioral Model",
    "ModelType": "offline_empirical_trace_driven",
    "SourceFile": str(SOURCE.relative_to(ROOT)),
    "SourceSHA256": source_hash,

    "ObservationSeconds": T,

    "DNSFrames": int(len(dns)),
    "DNSFrameBytes": int(dns["Length"].sum()),

    "ExtractedMessages": int(len(messages)),
    "ExcludedMessages": int(len(excluded)),

    "RawQueries": int(len(q)),
    "LogicalQueries": int(len(qg)),
    "ExtraQueryRecords": int(len(q)-len(qg)),

    "LogicalResponses": int(len(rg)),

    "DuplicateThreshold_s": EPSILON,
    "MatchingWindow_s": WINDOW,

    "EvaluatedClient": CLIENT,
    "EvaluatedServer": SERVER,

    "DirectQueries": int(len(direct)),
    "DirectResponses": int(len(responses)),
    "MatchedTransactions": int(len(matched)),

    "MatchingCoverage_percent":
        len(matched)/len(direct)*100,

    "UnmatchedDirectQueries":
        int(len(direct)-len(matched)),

    "MeanQueryRate_per_s": len(qg)/T,

    "ResponseTime_ms":
        stats(matched["ResponseTime_ms"]),

    "QueryTypeProbability":
        type_model.set_index("Type")
        ["Probability"].to_dict(),

    "ResponseStatusProbability":
        status_model.set_index("Status")
        ["Probability"].to_dict(),

    "Artifacts": [
        f"{name}.csv" for name in tables
    ],

    "TotalChecks": len(checks),
    "PassedChecks": sum(checks.values()),
    "FailedChecks": len(checks)-sum(checks.values()),

    "Status": (
        "MODEL_GENERATED_PENDING_RUNTIME_VALIDATION"
        if all(checks.values())
        else "MODEL_CHECKS_FAILED"
    ),

    "Limitations": {
        "OriginalPCAPAvailable": False,
        "TransportPortsAvailable": False,
        "StreamIdentifiersAvailable": False,
        "CaptureScopeVerified": False,
        "EndpointMappingVerified": False,
        "DuplicateGroupingHeuristic": True,
        "PacketLossEvaluated": False,
        "TrafficGenerated": False,
        "RuntimeValidationCompleted": False
    }
}

with open(
    OUT / "dns_behavior_model.json",
    "w"
) as f:

    json.dump(
        model, f,
        indent=2,
        allow_nan=False
    )

# =====================================
# 12. Figures
# =====================================

plt.figure(figsize=(8, 5))

plt.bar(
    type_model["Type"],
    type_model["Probability"] * 100
)

plt.xlabel("DNS query type")
plt.ylabel("Probability (%)")
plt.title("DNS query type distribution")
plt.tight_layout()

plt.savefig(
    OUT / "query_type_distribution.png",
    dpi=200
)

plt.close()

plt.figure(figsize=(8, 5))

plt.step(
    cdf["ResponseTime_ms"],
    cdf["CDF"],
    where="post"
)

plt.xlabel("Response time (ms)")
plt.ylabel("Empirical CDF")
plt.title("DNS response time distribution")
plt.grid(alpha=0.3)
plt.tight_layout()

plt.savefig(
    OUT / "response_time_cdf.png",
    dpi=200
)

plt.close()

plt.figure(figsize=(8, 5))

plt.bar(
    window_stats["Window_s"].astype(str),
    window_stats["MatchedPairs"]
)

plt.xlabel("Matching window (s)")
plt.ylabel("Matched transactions")
plt.title("Matching window sensitivity")
plt.tight_layout()

plt.savefig(
    OUT / "matching_window_sensitivity.png",
    dpi=200
)

plt.close()

plt.figure(figsize=(10, 5))

bins = np.arange(
    0, T+60, 60
)

plt.hist(
    qg["Offset_s"],
    bins=bins
)

plt.xlabel("Observation time (s)")
plt.ylabel("Queries per 60-second window")
plt.title("DNS temporal behavior")
plt.tight_layout()

plt.savefig(
    OUT / "dns_temporal_behavior.png",
    dpi=200
)

plt.close()

# =====================================
# 13. Final summary
# =====================================

print("\n" + "="*65)
print("DNS BEHAVIOR MODEL")
print("="*65)

print(json.dumps(
    model,
    indent=2
))

print("\nMODEL CHECKS:")
print(check_table.to_string(index=False))

print("\nOUTPUT DIRECTORY:")
print(OUT)

print("\nMODEL FILE:")
print(OUT / "dns_behavior_model.json")

if not all(checks.values()):
    raise SystemExit(1)
