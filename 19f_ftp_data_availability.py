
#!/usr/bin/env python3

import pandas as pd
import json
import hashlib
import re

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

OUT = (
    ROOT /
    "results/ftp_data_availability" /
    RUN_ID
)

OUT.mkdir(parents=True, exist_ok=False)


def sha256(path):

    h = hashlib.sha256()

    with open(path, "rb") as f:

        for chunk in iter(
            lambda: f.read(1024 * 1024),
            b""
        ):

            h.update(chunk)

    return h.hexdigest()


source_hash = sha256(SOURCE)

# ==================================================
# 2. Physical measurement
# ==================================================

df = pd.read_csv(SOURCE)

df["Info"] = (
    df["Info"]
    .fillna("")
    .astype(str)
)

protocol = (
    df["Protocol"]
    .fillna("")
    .astype(str)
    .str.strip()
    .str.upper()
)

N = len(df)

T0 = float(df["Time"].min())

T = float(
    df["Time"].max() - T0
)

assert N > 0
assert T > 0

# ==================================================
# 3. Explicit FTP labels
# ==================================================

ftp = df[
    protocol.str.contains(
        r"\bFTP\b|\bFTPS\b",
        regex=True
    )
].copy()

ftp_frames = len(ftp)

ftp_bytes = int(
    ftp["Length"].sum()
)

# ==================================================
# 4. TCP port extraction
# ==================================================

tcp = df[protocol == "TCP"].copy()

ports = tcp["Info"].str.extract(
    r"^\s*(?:\[[^\]]+\]\s*)*"
    r"(\d+)\s*(?:→|->|>)\s*(\d+)"
)

tcp["SourcePort"] = pd.to_numeric(
    ports[0], errors="coerce"
)

tcp["DestinationPort"] = pd.to_numeric(
    ports[1], errors="coerce"
)

parsed = tcp[
    ["SourcePort", "DestinationPort"]
].notna().all(axis=1)

port_rows = []

port_candidates = {}

for port in [20, 21, 990]:

    candidates = tcp[
        tcp["SourcePort"].eq(port) |
        tcp["DestinationPort"].eq(port)
    ]

    port_candidates[str(port)] = len(
        candidates
    )

    port_rows.append({
        "Port": port,
        "CandidateFrames": len(candidates),
        "CandidateBytes": int(
            candidates["Length"].sum()
        )
    })

pd.DataFrame(port_rows).to_csv(
    OUT / "ftp_port_candidates.csv",
    index=False
)

# ==================================================
# 5. FTP command and response evidence
# ==================================================

command_pattern = (
    r"\b(?:USER|PASS|RETR|STOR|"
    r"PASV|EPSV|PORT|EPRT|"
    r"LIST|NLST|CWD|PWD|"
    r"QUIT|TYPE|SYST|FEAT)\b"
)

commands = df[
    df["Info"].str.contains(
        r"(?:Request|Command)\s*:\s*"
        + command_pattern,
        case=False,
        regex=True,
        na=False
    )
]

responses = df[
    df["Info"].str.contains(
        r"(?:Response|Reply)\s*:\s*"
        r"(?:150|220|226|230|"
        r"331|425|426|530|550)\b",
        case=False,
        regex=True,
        na=False
    )
]

text_candidates = df[
    df["Info"].str.contains(
        r"\bFTP\b|\bFTPS\b|"
        r"ftp://|ftps://",
        case=False,
        regex=True,
        na=False
    )
]

# ==================================================
# 6. Measurement file inventory
# ==================================================

ftp_files = []

capture_files = []

for folder in [
    ROOT / "data/raw",
    ROOT / "data/processed"
]:

    if not folder.exists():

        continue

    for path in folder.rglob("*"):

        if not path.is_file():

            continue

        relative_path = str(
            path.relative_to(ROOT)
        )

        if re.search(
            r"ftp|filezilla|vsftpd|proftpd",
            path.name,
            re.IGNORECASE
        ):

            ftp_files.append(relative_path)

        if path.name.lower().endswith(
            (
                ".pcap",
                ".pcapng",
                ".cap",
                ".pcap.gz",
                ".pcapng.gz"
            )
        ):

            capture_files.append(
                relative_path
            )

# ==================================================
# 7. Evidence summary
# ==================================================

evidence = [
    {
        "Indicator": "ExplicitFTPFrames",
        "Count": ftp_frames
    },
    {
        "Indicator": "TCPPort20",
        "Count": port_candidates["20"]
    },
    {
        "Indicator": "TCPPort21",
        "Count": port_candidates["21"]
    },
    {
        "Indicator": "TCPPort990",
        "Count": port_candidates["990"]
    },
    {
        "Indicator": "FTPCommandCandidates",
        "Count": len(commands)
    },
    {
        "Indicator": "FTPResponseCandidates",
        "Count": len(responses)
    },
    {
        "Indicator": "FTPTextCandidates",
        "Count": len(text_candidates)
    },
    {
        "Indicator": "FTPRelatedFiles",
        "Count": len(ftp_files)
    },
    {
        "Indicator": "CaptureFiles",
        "Count": len(capture_files)
    }
]

evidence_df = pd.DataFrame(evidence)

evidence_df.to_csv(
    OUT / "ftp_evidence_summary.csv",
    index=False
)

no_evidence = bool(
    evidence_df["Count"].eq(0).all()
)

# ==================================================
# 8. Consistency checks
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
    "ObservationDurationValid",
    T > 0
)

check(
    "CaptureFrameCountValid",
    N > 0
)

check(
    "TCPPortExtractionComplete",
    len(tcp) > 0 and parsed.all()
)

check(
    "NoExplicitFTPFrames",
    ftp_frames == 0
)

check(
    "NoStandardFTPPortCandidates",
    all(
        v == 0
        for v in port_candidates.values()
    )
)

check(
    "NoFTPCommandCandidates",
    len(commands) == 0
)

check(
    "NoFTPResponseCandidates",
    len(responses) == 0
)

check(
    "NoFTPTextCandidates",
    len(text_candidates) == 0
)

check(
    "NoFTPRelatedSourceFiles",
    len(ftp_files) == 0
)

check(
    "NoCaptureFilesInSearchedDirectories",
    len(capture_files) == 0
)

checks_df = pd.DataFrame(checks)

checks_df.to_csv(
    OUT / "model_checks.csv",
    index=False
)

passed = int(
    checks_df["Status"].eq("PASS").sum()
)

failed = len(checks_df) - passed

# ==================================================
# 9. FTP data availability record
# ==================================================

model = {
    "ModelName": "FTP Data Availability Assessment",

    "Protocol": "FTP",

    "ModelType": "physical_data_availability",

    "SourceFile": "data/raw/traffic.csv",

    "SourceSHA256": source_hash,

    "ObservationStart_s": T0,

    "ObservationSeconds": T,

    "TotalCaptureFrames": N,

    "TCPFrames": len(tcp),

    "ParsedTCPPortFrames": int(
        parsed.sum()
    ),

    "TCPPortCoverage_percent": (
        float(parsed.mean()*100)
        if len(tcp) else None
    ),

    "ObservedFTPFrames": ftp_frames,

    "ObservedFTPBytes": ftp_bytes,

    "ObservedFTPFrameShare": ftp_frames/N,

    "ObservedFTPFrameRate_bps": (
        ftp_bytes*8/T
    ),

    "ObservedFTPPPS": ftp_frames/T,

    "StandardPortCandidates": port_candidates,

    "FTPCommandCandidates": len(commands),

    "FTPResponseCandidates": len(responses),

    "FTPTextCandidates": len(text_candidates),

    "FTPRelatedFiles": ftp_files,

    "CaptureFilesInSearchedDirectories": (
        capture_files
    ),

    "SearchedDirectories": [
        "data/raw",
        "data/processed"
    ],

    "BehavioralParameters": {
        "ActualThroughput_bps": None,
        "MeanFrameLength_B": None,
        "FrameLengthDistribution": None,
        "IATDistribution": None,
        "Delay_ms": None,
        "Jitter_ms": None,
        "PacketLoss_percent": None,
        "FileTransferSize_B": None,
        "SessionDuration_s": None,
        "ReplaySchedule": None
    },

    "BehavioralModelAvailable": False,

    "PhysicalBaselineAvailable": False,

    "ReplayEnabled": False,

    "TrafficGenerated": False,

    "RuntimeValidationCompleted": False,

    "AdditionalPhysicalMeasurementRequired": True,

    "Artifacts": sorted(
        p.name for p in OUT.glob("*.csv")
    ),

    "TotalChecks": len(checks_df),

    "PassedChecks": passed,

    "FailedChecks": failed,

    "Status": (
        "INSUFFICIENT_PHYSICAL_DATA"
        if no_evidence and failed == 0
        else "REQUIRES_FURTHER_REVIEW"
    ),

    "Limitations": {
        "CaptureScopeVerified": False,
        "OriginalPCAPLocated": False,
        "NonstandardFTPPortsExcluded": False,
        "EncryptedFTPTrafficExcluded": False,
        "AbsenceFromPhysicalNetworkProven": False,
        "MissingParametersInvented": False
    }
}

with open(
    OUT / "ftp_data_availability.json",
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

# ==================================================
# 10. Output
# ==================================================

print("\n" + "="*65)
print("FTP DATA AVAILABILITY ASSESSMENT")
print("="*65)

print(
    json.dumps(
        model,
        indent=2,
        ensure_ascii=False
    )
)

print("\nEVIDENCE SUMMARY:")

print(
    evidence_df.to_string(index=False)
)

print("\nMODEL CHECKS:")

print(
    checks_df.to_string(index=False)
)

print("\nOUTPUT DIRECTORY:")

print(OUT)

print("\nMODEL FILE:")

print(
    OUT / "ftp_data_availability.json"
)

if failed:

    raise SystemExit(1)
