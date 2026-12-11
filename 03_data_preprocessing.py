
from pathlib import Path
import pandas as pd
import csv
import re

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data/raw"
OUT = ROOT / "data/processed"

OUT.mkdir(parents=True, exist_ok=True)


# 1. Read CSV or TAB-separated files
def read_log(path):
    with open(
        path, encoding="utf-8-sig", newline=""
    ) as f:
        first = f.readline()

    if "\t" in first:
        # Handle TAB data wrapped in a CSV column
        if first.startswith('"'):
            with open(
                path, encoding="utf-8-sig", newline=""
            ) as f:
                rows = [
                    row[0].split("\t")
                    for row in csv.reader(f)
                    if row and row[0]
                ]

            df = pd.DataFrame(
                rows[1:], columns=rows[0]
            )
        else:
            df = pd.read_csv(
                path, sep="\t", encoding="utf-8-sig"
            )
    else:
        df = pd.read_csv(
            path, encoding="utf-8-sig"
        )

    df.columns = df.columns.str.strip()
    df = df.loc[:, ~df.columns.str.startswith("Unnamed")]

    return df


# 2. Convert bandwidth to bit/s
def bandwidth_to_bps(value):
    match = re.fullmatch(
        r"(\d+(?:\.\d+)?)\s*([KMG]?)",
        str(value).strip().upper()
    )

    if not match:
        return float("nan")

    number, unit = match.groups()

    multiplier = {
        "": 1,
        "K": 1000,
        "M": 1000000,
        "G": 1000000000
    }

    return float(number) * multiplier[unit]


# 3. Process Metrics files
metrics_frames = []

for file in sorted(RAW.glob("Metrics*.csv")):

    df = read_log(file)

    df["Timestamp"] = pd.to_datetime(
        df["Timestamp"],
        format="ISO8601",
        errors="coerce",
        utc=True
    )

    df["Timestamp"] = (
        df["Timestamp"]
        .dt.tz_convert("Asia/Ulaanbaatar")
    )

    df["TargetBandwidth_bps"] = (
        df["TargetBandwidth"]
        .apply(bandwidth_to_bps)
    )

    numeric_columns = [
        "ActualBandwidth_bps",
        "Jitter_ms",
        "LostPackets",
        "TotalPackets",
        "LossPercent",
        "ExitCode"
    ]

    for col in numeric_columns:
        df[col] = pd.to_numeric(
            df[col], errors="coerce"
        )

    df["ValidMeasurement"] = (
        (df["ExitCode"] == 0)
        & df["ActualBandwidth_bps"].notna()
    )

    df["SourceFile"] = file.name

    metrics_frames.append(df)

metrics = pd.concat(
    metrics_frames, ignore_index=True
)

metrics = metrics.sort_values("Timestamp")

metrics.to_csv(
    OUT / "metrics_clean.csv", index=False
)


# 4. Process Internet files
internet_frames = []

for file in sorted(RAW.glob("Internet*.csv")):

    df = read_log(file)

    if "Client" not in df.columns:
        df["Client"] = "SERVER"

    df["Timestamp"] = pd.to_datetime(
        df["Timestamp"],
        format="ISO8601",
        errors="coerce",
        utc=True
    )

    df["Timestamp"] = (
        df["Timestamp"]
        .dt.tz_convert("Asia/Ulaanbaatar")
    )

    df["ExitCode"] = pd.to_numeric(
        df["ExitCode"], errors="coerce"
    )

    for key in ["HTTP", "BYTES", "SPEED", "TIME"]:

        extracted = df["Result"].astype(str).str.extract(
            rf"(?:^|;){key}=([^;]+)"
        )[0]

        df[key] = pd.to_numeric(
            extracted, errors="coerce"
        )

    df["HTTP_Success"] = (
        (df["ExitCode"] == 0)
        & df["HTTP"].between(200, 299)
    )

    df["SourceFile"] = file.name

    internet_frames.append(df)

internet = pd.concat(
    internet_frames, ignore_index=True
)

internet = internet.sort_values("Timestamp")

internet.to_csv(
    OUT / "internet_clean.csv", index=False
)


# 5. Print validation results
print("=== DATA PREPROCESSING ===")

print("\nMETRICS DATA")
print("Total records:", len(metrics))
print("Valid measurements:",
      metrics["ValidMeasurement"].sum())
print("Invalid measurements:",
      (~metrics["ValidMeasurement"]).sum())
print("Missing timestamps:",
      metrics["Timestamp"].isna().sum())
print("Start:", metrics["Timestamp"].min())
print("End:", metrics["Timestamp"].max())

print("\nMetrics profiles:")
print(metrics["Profile"].value_counts())

print("\nMetrics by client and profile:")
print(
    metrics.groupby(
        ["Client", "Profile"]
    ).size()
)

print("\nINTERNET DATA")
print("Total records:", len(internet))
print("Successful HTTP:",
      internet["HTTP_Success"].sum())
print("Unsuccessful HTTP:",
      (~internet["HTTP_Success"]).sum())
print("Missing timestamps:",
      internet["Timestamp"].isna().sum())
print("Start:", internet["Timestamp"].min())
print("End:", internet["Timestamp"].max())

print("\nHTTP status codes:")
print(
    internet["HTTP"].value_counts(
        dropna=False
    )
)

print("\nInternet profiles:")
print(internet["Profile"].value_counts())

print("\nFiles created:")
print(OUT / "metrics_clean.csv")
print(OUT / "internet_clean.csv")
