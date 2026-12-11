
import hashlib
import json
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


# 1. Paths and parameters

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "data/raw/traffic.csv"

RUN_ID = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

OUT = (
    ROOT / "results"
    / "icmp_behavior_model" / RUN_ID
)

THRESHOLD = 0.001

KEYS = [
    "Source", "Destination", "ID", "SEQ"
]

CHECKS = []


def sha256(path):
    h = hashlib.sha256()

    with path.open("rb") as f:
        for chunk in iter(
            lambda: f.read(1024 * 1024), b""
        ):
            h.update(chunk)

    return h.hexdigest()


def check(name, condition):
    CHECKS.append({
        "Check": name,
        "Status": "PASS" if condition else "FAIL"
    })

    if not condition:
        raise RuntimeError(name)


def statistics(series):
    x = pd.Series(series).dropna()

    if len(x) == 0:
        return {"count": 0}

    return {
        "count": int(len(x)),
        "mean": float(x.mean()),
        "std": float(x.std()) if len(x) > 1 else None,
        "min": float(x.min()),
        "median": float(x.median()),
        "p95": float(x.quantile(0.95)),
        "p99": float(x.quantile(0.99)),
        "max": float(x.max())
    }


# 2. Read source data

source_hash = sha256(SOURCE)

df = pd.read_csv(SOURCE)

check(
    "Unique frame numbers",
    df["No."].is_unique
)

check(
    "Valid capture timestamps",
    np.isfinite(df["Time"]).all()
)

capture_duration = float(
    df["Time"].max() - df["Time"].min()
)

check(
    "Positive capture duration",
    capture_duration > 0
)

icmp = df[
    df["Protocol"] == "ICMP"
].copy()

info = icmp["Info"].fillna("").str.strip()

req = icmp[
    info.str.match(
        r"^Echo\s+\(ping\)\s+request",
        case=False
    )
].copy()

rep = icmp[
    info.str.match(
        r"^Echo\s+\(ping\)\s+reply",
        case=False
    )
].copy()

check(
    "ICMP classification conservation",
    len(req) + len(rep) == len(icmp)
)


# 3. Extract identifiers and frame references

for table in [req, rep]:

    table["ID"] = table["Info"].str.extract(
        r"id=(0x[0-9a-fA-F]+)"
    )[0]

    table["SEQ"] = pd.to_numeric(
        table["Info"].str.extract(
            r"seq=(\d+)"
        )[0],
        errors="coerce"
    )

    table["ID"] = table["ID"].str.lower()

    check(
        "Identifier and sequence extraction "
        + str(len(table)),
        table[["ID", "SEQ"]]
        .notna().all().all()
    )

req["ReplyNo"] = pd.to_numeric(
    req["Info"].str.extract(
        r"reply in (\d+)"
    )[0],
    errors="coerce"
)

rep["RequestNo"] = pd.to_numeric(
    rep["Info"].str.extract(
        r"request in (\d+)"
    )[0],
    errors="coerce"
)


# 4. Match requests and replies

pairs = req.merge(
    rep,
    left_on="ReplyNo",
    right_on="No.",
    suffixes=("_req", "_rep")
)

pairs = pairs[
    (pairs["Source_req"]
     == pairs["Destination_rep"]) &

    (pairs["Destination_req"]
     == pairs["Source_rep"]) &

    (pairs["RequestNo"]
     == pairs["No._req"]) &

    (pairs["ID_req"]
     == pairs["ID_rep"]) &

    (pairs["SEQ_req"]
     == pairs["SEQ_rep"])
].copy()

pairs["RTT_ms"] = (
    pairs["Time_rep"] -
    pairs["Time_req"]
) * 1000

pairs = pairs[
    pairs["RTT_ms"] >= 0
].copy()

check(
    "Unique matched request frames",
    pairs["No._req"].is_unique
)

check(
    "Unique matched reply frames",
    pairs["No._rep"].is_unique
)


# 5. Duplicate grouping

def cluster_requests(threshold):

    x = req.sort_values(
        KEYS + ["Time", "No."]
    ).copy()

    gap = x.groupby(KEYS)["Time"].diff()

    x["NewGroup"] = (
        gap.isna() | (gap > threshold)
    )

    x["Cluster"] = x.groupby(
        KEYS
    )["NewGroup"].cumsum()

    x["Matched"] = x["No."].isin(
        pairs["No._req"]
    )

    g = x.groupby(
        KEYS + ["Cluster"]
    ).agg(
        Copies=("No.", "size"),
        FirstTime=("Time", "min"),
        LastTime=("Time", "max"),
        Length=("Length", "first"),
        LengthVariants=("Length", "nunique"),
        MatchedRequests=("Matched", "sum")
    ).reset_index()

    g["Span_us"] = (
        g["LastTime"] -
        g["FirstTime"]
    ) * 1e6

    return x, g


sensitivity = []

for threshold in [0.0001, 0.001, 0.01]:

    _, g = cluster_requests(threshold)

    sensitivity.append({
        "Threshold_ms": threshold * 1000,
        "LogicalRequests": len(g),
        "ExtraRecords": len(req) - len(g),
        "AnsweredGroups": int(
            g["MatchedRequests"].gt(0).sum()
        ),
        "UnansweredGroups": int(
            g["MatchedRequests"].eq(0).sum()
        )
    })

sensitivity = pd.DataFrame(sensitivity)

clustered, logical = cluster_requests(
    THRESHOLD
)

check(
    "Threshold sensitivity stability",
    sensitivity.iloc[1, 1:].equals(
        sensitivity.iloc[2, 1:]
    )
)

check(
    "Request record conservation",
    logical["Copies"].sum() == len(req)
)

check(
    "Consistent length within groups",
    logical["LengthVariants"].eq(1).all()
)

check(
    "At most one matched request per group",
    logical["MatchedRequests"].le(1).all()
)

check(
    "Matched pair conservation",
    logical["MatchedRequests"].sum()
    == len(pairs)
)


# 6. Add RTT to logical requests

mapping = clustered[
    ["No."] + KEYS + ["Cluster"]
].copy()

rtt_map = mapping.merge(
    pairs[["No._req", "RTT_ms"]],
    left_on="No.",
    right_on="No._req",
    how="inner"
)

logical = logical.merge(
    rtt_map[
        KEYS + ["Cluster", "RTT_ms"]
    ],
    on=KEYS + ["Cluster"],
    how="left",
    validate="one_to_one"
)

logical = logical.sort_values(
    "FirstTime"
).reset_index(drop=True)

logical["LogicalID"] = np.arange(
    1, len(logical) + 1
)

logical["IAT_s"] = (
    logical["FirstTime"].diff()
)

logical["Answered"] = (
    logical["MatchedRequests"] > 0
)


# 7. Identifier group analysis

SESSION_KEYS = [
    "Source", "Destination", "ID"
]

sessions = logical.groupby(
    SESSION_KEYS
).agg(
    Requests=("SEQ", "size"),
    UniqueSeq=("SEQ", "nunique"),
    MinSeq=("SEQ", "min"),
    MaxSeq=("SEQ", "max"),
    Start=("FirstTime", "min"),
    End=("FirstTime", "max")
).reset_index()

sessions["Duration_s"] = (
    sessions["End"] -
    sessions["Start"]
)

sessions["GroupType"] = "OTHER"

complete_mask = (
    (sessions["Requests"] == 3) &
    (sessions["UniqueSeq"] == 3) &
    (sessions["MinSeq"] == 0) &
    (sessions["MaxSeq"] == 2)
)

sessions.loc[
    complete_mask, "GroupType"
] = "TRIPLE"

sessions.loc[
    sessions["Requests"] == 1,
    "GroupType"
] = "SINGLE"

sessions = sessions.sort_values(
    "Start"
).reset_index(drop=True)

full = sessions[
    sessions["GroupType"] == "TRIPLE"
].copy()

single = sessions[
    sessions["GroupType"] == "SINGLE"
].copy()

full["Period_s"] = full["Start"].diff()
single["Period_s"] = single["Start"].diff()

inside = logical.merge(
    full[SESSION_KEYS],
    on=SESSION_KEYS
)

inside = inside.sort_values(
    SESSION_KEYS + ["FirstTime"]
)

inside["Gap_s"] = inside.groupby(
    SESSION_KEYS
)["FirstTime"].diff()

check(
    "Session request conservation",
    sessions["Requests"].sum()
    == len(logical)
)


# 8. Generate trace-driven replay schedule

origin = float(
    logical["FirstTime"].min()
)

schedule = logical[[
    "LogicalID",
    "Source",
    "Destination",
    "ID",
    "SEQ",
    "FirstTime",
    "Length"
]].copy()

schedule["Start_s"] = (
    schedule["FirstTime"] - origin
)

schedule["Protocol"] = "ICMP"

schedule["TimeScale"] = 1.0

schedule["VirtualSource"] = ""
schedule["VirtualDestination"] = ""

schedule["PayloadBytes"] = pd.NA

schedule["RuntimeStatus"] = (
    "PENDING_ENDPOINT_MAPPING"
)

check(
    "Replay event conservation",
    len(schedule) == len(logical)
)

check(
    "Nonnegative replay offsets",
    schedule["Start_s"].ge(0).all()
)

check(
    "Chronological replay schedule",
    schedule["Start_s"].is_monotonic_increasing
)


# 9. Calculate model parameters

answered = int(logical["Answered"].sum())

unanswered = len(logical) - answered

logical_bytes = int(
    logical["Length"].sum()
    + pairs["Length_rep"].sum()
)

logical_packets = int(
    len(logical) + len(pairs)
)

model = {
    "model_name": "ICMP Behavioral Model",
    "model_type": "empirical_trace_driven",
    "source_file": str(
        SOURCE.relative_to(ROOT)
    ),
    "source_sha256": source_hash,
    "capture_duration_s": capture_duration,

    "capture_scope": {
        "source": "192.168.10.50",
        "destination": "192.168.10.2",
        "endpoint_roles_verified": False,
        "capture_interface_verified": False
    },

    "preprocessing": {
        "threshold_ms": THRESHOLD * 1000,
        "raw_icmp_packets": int(len(icmp)),
        "raw_requests": int(len(req)),
        "raw_replies": int(len(rep)),
        "logical_requests": int(len(logical)),
        "extra_request_records": int(
            len(req) - len(logical)
        ),
        "grouping_assumption": (
            "Same endpoint pair, identifier "
            "and sequence within time threshold"
        ),
        "duplicate_cause_verified": False
    },

    "traffic_model": {
        "identifier_groups": int(len(sessions)),
        "triple_groups": int(len(full)),
        "single_groups": int(len(single)),
        "other_groups": int(
            len(sessions) - len(full) - len(single)
        ),
        "logical_packet_count": logical_packets,
        "logical_bytes": logical_bytes,
        "logical_rate_bps": (
            logical_bytes * 8 / capture_duration
        ),
        "logical_pps": (
            logical_packets / capture_duration
        ),
        "packet_length_bytes": statistics(
            logical["Length"]
        )
    },

    "temporal_model": {
        "request_iat_s": statistics(
            logical["IAT_s"]
        ),
        "triple_intra_gap_s": statistics(
            inside["Gap_s"]
        ),
        "triple_duration_s": statistics(
            full["Duration_s"]
        ),
        "triple_period_s": statistics(
            full["Period_s"]
        ),
        "single_period_s": statistics(
            single["Period_s"]
        )
    },

    "physical_reference": {
        "matched_pairs": int(len(pairs)),
        "answered_groups": answered,
        "unanswered_groups": unanswered,
        "observed_unanswered_percent": (
            unanswered / len(logical) * 100
        ),
        "true_network_loss_verified": False,
        "rtt_ms": statistics(
            pairs["RTT_ms"]
        )
    },

    "replay": {
        "events": int(len(schedule)),
        "origin_capture_time_s": origin,
        "last_offset_s": float(
            schedule["Start_s"].max()
        ),
        "time_scale": 1.0,
        "virtual_endpoint_mapping": None,
        "icmp_payload_bytes": None,
        "traffic_generated": False,
        "runtime_validated": False
    },

    "status": (
        "MODEL_GENERATED_PENDING_RUNTIME_VALIDATION"
    )
}


# 10. Verify observed dataset results

check(
    "Expected ICMP record count",
    len(icmp) == 7428
)

check(
    "Expected logical request count",
    len(logical) == 1858
)

check(
    "Expected matched pair count",
    len(pairs) == 1858
)

check(
    "Expected complete groups",
    len(full) == 616
)

check(
    "Expected single groups",
    len(single) == 10
)

check(
    "Expected observed endpoint pair",
    logical["Source"].eq("192.168.10.50").all()
    and logical["Destination"]
    .eq("192.168.10.2").all()
)


# 11. Save artifacts

OUT.mkdir(parents=True, exist_ok=False)

logical.to_csv(
    OUT / "icmp_logical_requests.csv",
    index=False
)

pairs.to_csv(
    OUT / "icmp_matched_pairs.csv",
    index=False
)

sessions.to_csv(
    OUT / "icmp_sessions.csv",
    index=False
)

schedule.to_csv(
    OUT / "icmp_replay_schedule.csv",
    index=False
)

sensitivity.to_csv(
    OUT / "icmp_threshold_sensitivity.csv",
    index=False
)


# 12. RTT empirical CDF

rtt = np.sort(
    pairs["RTT_ms"].to_numpy()
)

cdf = np.arange(
    1, len(rtt) + 1
) / len(rtt)

plt.figure(figsize=(9, 5))

plt.step(rtt, cdf, where="post")

plt.xlabel("RTT (ms)")
plt.ylabel("Empirical cumulative probability")
plt.title("Physical ICMP RTT distribution")
plt.grid(alpha=0.3)
plt.tight_layout()

plt.savefig(
    OUT / "icmp_rtt_cdf.png",
    dpi=180
)

plt.close()


# 13. Group period figure

plt.figure(figsize=(9, 5))

plt.plot(
    full["Period_s"].dropna().to_numpy()
)

plt.axhline(
    60,
    linestyle="--",
    label="60-second reference"
)

plt.xlabel("Group interval index")
plt.ylabel("Period (s)")
plt.title("ICMP triple-group period")
plt.legend()
plt.grid(alpha=0.3)
plt.tight_layout()

plt.savefig(
    OUT / "icmp_group_period.png",
    dpi=180
)

plt.close()


# 14. Request timeline

plt.figure(figsize=(12, 4))

plt.vlines(
    schedule["Start_s"] / 3600,
    0, 1,
    linewidth=0.5
)

plt.xlabel("Replay time (hours)")
plt.ylabel("Request event")
plt.title("Trace-driven ICMP request schedule")
plt.tight_layout()

plt.savefig(
    OUT / "icmp_request_timeline.png",
    dpi=180
)

plt.close()


# 15. Final integrity verification

check(
    "Source file preserved",
    sha256(SOURCE) == source_hash
)

model["source_file_preserved"] = True

model["checks"] = {
    "total": len(CHECKS),
    "passed": sum(
        x["Status"] == "PASS"
        for x in CHECKS
    ),
    "failed": sum(
        x["Status"] == "FAIL"
        for x in CHECKS
    )
}

pd.DataFrame(CHECKS).to_csv(
    OUT / "icmp_model_checks.csv",
    index=False
)

with (
    OUT / "icmp_behavior_model.json"
).open("w", encoding="utf-8") as f:

    json.dump(
        model, f,
        indent=4,
        allow_nan=False
    )

print("\n" + "=" * 65)
print("ICMP BEHAVIOR MODEL GENERATED")
print("=" * 65)

print(json.dumps(
    model,
    indent=4,
    allow_nan=False
))

print("\nOUTPUT DIRECTORY:", OUT)
print("TRAFFIC GENERATED: False")
print("RUNTIME VALIDATED: False")
