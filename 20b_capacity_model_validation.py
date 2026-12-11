import json
from pathlib import Path
from datetime import datetime

import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path.cwd()

RUN_ID = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

OUT = (
    ROOT / "results"
    / "capacity_model_validation"
    / RUN_ID
)

OUT.mkdir(parents=True, exist_ok=False)

C = 100000

# Previously observed measurement results.
# Manually transcribed from experiment output.
# Original JSON files remain on Alpine nodes.

records = [
    {
        "Test": "T01",
        "Client": "FINANCE",
        "Target_bps": 64000,
        "TX_bps": 64021.558083876524,
        "RX_bps": 64012.749765826673,
        "TXPackets": 232,
        "RXPackets": 232,
        "SenderBytes": 320160,
        "ReceiverBytes": 320160,
        "Jitter_ms": 4.563358371364364,
        "FirewallDropBefore": 1692,
        "FirewallDropAfter": 1692
    },
    {
        "Test": "T02",
        "Client": "HR",
        "Target_bps": 128000,
        "TX_bps": 128039.30441916017,
        "RX_bps": 101813.70024280774,
        "TXPackets": 464,
        "RXPackets": 369,
        "SenderBytes": 640320,
        "ReceiverBytes": 509220,
        "Jitter_ms": 1.6524081934289327,
        "FirewallDropBefore": 1692,
        "FirewallDropAfter": 1787
    },
    {
        "Test": "T03",
        "Client": "FINANCE",
        "Target_bps": 256000,
        "TX_bps": 256089.34331362683,
        "RX_bps": 102097.81414498629,
        "TXPackets": 928,
        "RXPackets": 370,
        "SenderBytes": 1280640,
        "ReceiverBytes": 510600,
        "Jitter_ms": 1.669637121057457,
        "FirewallDropBefore": 1787,
        "FirewallDropAfter": 2351
    }
]

df = pd.DataFrame(records)

df["Capacity_bps"] = C

df["LostPackets"] = (
    df["TXPackets"] - df["RXPackets"]
)

df["MeasuredLoss_percent"] = (
    100 * df["LostPackets"]
    / df["TXPackets"]
)

df["PredictedRX_bps"] = np.minimum(
    df["Target_bps"], C
)

df["PredictedLoss_percent"] = (
    np.maximum(
        0,
        1 - C / df["Target_bps"]
    ) * 100
)

df["ThroughputError_bps"] = abs(
    df["RX_bps"] - df["PredictedRX_bps"]
)

df["LossError_pp"] = abs(
    df["MeasuredLoss_percent"]
    - df["PredictedLoss_percent"]
)

df["FirewallDropDelta"] = (
    df["FirewallDropAfter"]
    - df["FirewallDropBefore"]
)

df["DropCounterDifference"] = (
    df["FirewallDropDelta"]
    - df["LostPackets"]
)

df["Delivery_percent"] = (
    100 * df["RXPackets"]
    / df["TXPackets"]
)

df["ThroughputRelativeError_percent"] = (
    100 * df["ThroughputError_bps"]
    / df["RX_bps"]
)

# Error metrics

throughput_mae = float(
    df["ThroughputError_bps"].mean()
)

throughput_rmse = float(
    np.sqrt(
        np.mean(
            df["ThroughputError_bps"] ** 2
        )
    )
)

throughput_mape = float(
    df["ThroughputRelativeError_percent"].mean()
)

loss_mae = float(
    df["LossError_pp"].mean()
)

loss_rmse = float(
    np.sqrt(
        np.mean(
            df["LossError_pp"] ** 2
        )
    )
)

# Internal consistency checks

checks = {
    "ThreeTestsAvailable": len(df) == 3,

    "PositiveTargetRates":
        bool((df["Target_bps"] > 0).all()),

    "PacketConservation":
        bool(
            (
                df["TXPackets"]
                == df["RXPackets"]
                + df["LostPackets"]
            ).all()
        ),

    "SenderByteConsistency":
        bool(
            (
                df["SenderBytes"]
                == df["TXPackets"] * 1380
            ).all()
        ),

    "ReceiverByteConsistency":
        bool(
            (
                df["ReceiverBytes"]
                == df["RXPackets"] * 1380
            ).all()
        ),

    "ValidLossRange":
        bool(
            df["MeasuredLoss_percent"]
            .between(0, 100).all()
        ),

    "PredictedCapacityConstraint":
        bool(
            (df["PredictedRX_bps"] <= C).all()
        ),

    "FirewallCountersNondecreasing":
        bool(
            (df["FirewallDropDelta"] >= 0).all()
        )
}

check_df = pd.DataFrame([
    {
        "Check": name,
        "Status": "PASS" if value else "FAIL"
    }
    for name, value in checks.items()
])

# Export tables

df.to_csv(
    OUT / "capacity_comparison.csv",
    index=False
)

check_df.to_csv(
    OUT / "model_checks.csv",
    index=False
)

# Throughput comparison

plt.figure(figsize=(9, 5))

plt.plot(
    df["Target_bps"] / 1000,
    df["TX_bps"] / 1000,
    "o--",
    label="Measured TX"
)

plt.plot(
    df["Target_bps"] / 1000,
    df["RX_bps"] / 1000,
    "s-",
    label="Measured RX"
)

plt.plot(
    df["Target_bps"] / 1000,
    df["PredictedRX_bps"] / 1000,
    "^-",
    label="Capacity model"
)

plt.axhline(
    C / 1000,
    linestyle=":",
    label="ASAv nominal limit"
)

plt.xlabel("Target rate (kbps)")
plt.ylabel("Throughput (kbps)")
plt.title("ASAv Capacity Model Validation")
plt.grid(alpha=0.3)
plt.legend()
plt.tight_layout()

plt.savefig(
    OUT / "throughput_comparison.png",
    dpi=200
)

plt.close()

# Packet loss comparison

x = np.arange(len(df))
width = 0.35

plt.figure(figsize=(9, 5))

plt.bar(
    x - width / 2,
    df["PredictedLoss_percent"],
    width,
    label="Mathematical model"
)

plt.bar(
    x + width / 2,
    df["MeasuredLoss_percent"],
    width,
    label="Measured"
)

plt.xticks(x, df["Test"])
plt.ylabel("Packet loss (%)")
plt.title("Predicted and Measured Packet Loss")
plt.legend()
plt.tight_layout()

plt.savefig(
    OUT / "loss_comparison.png",
    dpi=200
)

plt.close()

# Firewall counter comparison

plt.figure(figsize=(9, 5))

plt.bar(
    x - width / 2,
    df["LostPackets"],
    width,
    label="Lost UDP packets"
)

plt.bar(
    x + width / 2,
    df["FirewallDropDelta"],
    width,
    label="Firewall rate-exceeded delta"
)

plt.xticks(x, df["Test"])
plt.ylabel("Packets")
plt.title("UDP Loss and Firewall Drop Counters")
plt.legend()
plt.tight_layout()

plt.savefig(
    OUT / "firewall_drop_comparison.png",
    dpi=200
)

plt.close()

summary = {
    "RunID": RUN_ID,
    "ModelName": "ASAv Capacity Constraint",
    "Capacity_bps": C,
    "InputBasis": "TargetRate",
    "Tests": len(df),
    "TestDuration_s": 40,
    "UDPBlockSize_B": 1380,

    "ThroughputMAE_bps": throughput_mae,
    "ThroughputRMSE_bps": throughput_rmse,
    "ThroughputMAPE_percent": throughput_mape,

    "LossMAE_pp": loss_mae,
    "LossRMSE_pp": loss_rmse,

    "TotalTXPackets": int(df["TXPackets"].sum()),
    "TotalRXPackets": int(df["RXPackets"].sum()),
    "TotalLostPackets": int(df["LostPackets"].sum()),

    "TotalChecks": len(checks),
    "PassedChecks": sum(checks.values()),
    "FailedChecks": len(checks) - sum(checks.values()),

    "EvidenceType":
        "ManuallyTranscribedMeasurementOutput",

    "OriginalJSONImported": False,
    "SourceSHA256Verified": False,
    "RepeatedTrialsAvailable": False,
    "PhysicalFirewallCapacityValidated": False,
    "IndependentValidationCompleted": False,
    "FullCapacityCurveValidated": False,
    "TrafficGeneratedThisRun": False,
    "ConfigurationModified": False,

    "Status": (
        "LIMITED_EMPIRICAL_VALIDATION"
        if all(checks.values())
        else "INTERNAL_CHECK_FAILED"
    )
}

with open(
    OUT / "capacity_validation_summary.json",
    "w",
    encoding="utf-8"
) as f:
    json.dump(
        summary,
        f,
        indent=2,
        allow_nan=False
    )

print("=" * 70)
print("ASAV CAPACITY MODEL VALIDATION")
print("=" * 70)

print(json.dumps(summary, indent=2))

print("\nCOMPARISON:")

print(
    df[[
        "Test",
        "Target_bps",
        "TX_bps",
        "RX_bps",
        "PredictedRX_bps",
        "LostPackets",
        "MeasuredLoss_percent",
        "PredictedLoss_percent",
        "LossError_pp"
    ]].to_string(index=False)
)

print("\nFIREWALL COUNTERS:")

print(
    df[[
        "Test",
        "LostPackets",
        "FirewallDropDelta",
        "DropCounterDifference"
    ]].to_string(index=False)
)

print("\nMODEL CHECKS:")
print(check_df.to_string(index=False))

print("\nOUTPUT DIRECTORY:")
print(OUT)

