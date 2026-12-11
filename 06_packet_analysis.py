
from pathlib import Path
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent

RAW = ROOT / "data/raw/traffic.csv"
TABLES = ROOT / "results/tables"
FIGURES = ROOT / "results/figures"
PROCESSED = ROOT / "data/processed"

for folder in [TABLES, FIGURES, PROCESSED]:
    folder.mkdir(parents=True, exist_ok=True)

print("=== PACKET MATHEMATICAL ANALYSIS ===")

# 1. Read packet data
df = pd.read_csv(
    RAW,
    usecols=[
        "No.", "Time", "Source",
        "Destination", "Protocol", "Length"
    ]
)

raw_count = len(df)

# 2. Data validation
for col in ["No.", "Time", "Length"]:
    df[col] = pd.to_numeric(
        df[col], errors="coerce"
    )

df = df.dropna(
    subset=[
        "No.", "Time", "Length",
        "Source", "Destination", "Protocol"
    ]
)

df = df[
    (df["Length"] > 0)
    & (df["Time"] >= 0)
    & np.isfinite(df["Time"])
    & np.isfinite(df["Length"])
].copy()

df = df.sort_values("Time").reset_index(drop=True)

if len(df) < 2:
    raise ValueError("Insufficient packet data")

# 3. Mathematical parameters
N = len(df)
B = df["Length"].sum()

t_first = df["Time"].min()
t_last = df["Time"].max()
T = t_last - t_first

if T <= 0:
    raise ValueError("Invalid capture duration")

R = 8 * B / T
packet_rate = N / T
mean_length = B / N

df["InterArrival_s"] = df["Time"].diff()

iat = df["InterArrival_s"].dropna()

mean_iat = iat.mean()
std_iat = iat.std()
p95_iat = iat.quantile(0.95)

# 4. Mathematical calculation report
print("\n=== DATA QUALITY ===")
print("Raw records:", raw_count)
print("Valid packets:", N)
print("Invalid records:", raw_count - N)
print("Duplicate packet numbers:",
      df["No."].duplicated().sum())

print("\n=== OBSERVATION TIME ===")
print(f"T = {t_last} - {t_first}")
print(f"T = {T:.6f} seconds")
print(f"T = {T / 3600:.6f} hours")

print("\n=== TOTAL DATA VOLUME ===")
print(f"B = Sum(Length) = {B} bytes")
print(f"B = {B / 1e6:.6f} MB")

print("\n=== MEAN TRAFFIC RATE ===")
print(f"R = 8 * {B} / {T}")
print(f"R = {R:.6f} bit/s")
print(f"R = {R / 1000:.6f} kbps")

print("\n=== PACKET ARRIVAL RATE ===")
print(f"Lambda = {N} / {T}")
print(f"Lambda = {packet_rate:.6f} packets/s")

print("\n=== MEAN PACKET LENGTH ===")
print(f"L = {B} / {N}")
print(f"L = {mean_length:.6f} bytes")

print("\n=== INTER-ARRIVAL TIME ===")
print(f"Mean = {mean_iat * 1000:.6f} ms")
print(f"Std = {std_iat * 1000:.6f} ms")
print(f"P95 = {p95_iat * 1000:.6f} ms")

# 5. Protocol distribution
protocol = df.groupby("Protocol").agg(
    Packets=("Length", "size"),
    Bytes=("Length", "sum"),
    MeanLength=("Length", "mean")
).reset_index()

protocol["PacketShare_pct"] = (
    protocol["Packets"] / N * 100
)

protocol["ByteShare_pct"] = (
    protocol["Bytes"] / B * 100
)

protocol["Rate_bps"] = (
    8 * protocol["Bytes"] / T
)

protocol = protocol.sort_values(
    "Packets", ascending=False
)

print("\n=== PROTOCOL DISTRIBUTION ===")
print(protocol.to_string(index=False))

protocol.to_csv(
    TABLES / "protocol_statistics.csv",
    index=False
)

# 6. Directional traffic matrix
flows = df.groupby(
    ["Source", "Destination", "Protocol"]
).agg(
    Packets=("Length", "size"),
    Bytes=("Length", "sum"),
    MeanLength=("Length", "mean")
).reset_index()

flows["Rate_bps"] = 8 * flows["Bytes"] / T
flows["PacketRate_pps"] = flows["Packets"] / T

flows = flows.sort_values(
    "Bytes", ascending=False
)

flows.to_csv(
    TABLES / "traffic_matrix.csv",
    index=False
)

print("\n=== TOP 15 TRAFFIC FLOWS ===")
print(flows.head(15).to_string(index=False))

# 7. Time-dependent traffic model
WINDOW = 60

df["Window"] = np.floor(
    (df["Time"] - t_first) / WINDOW
).astype(int)

timeseries = df.groupby("Window").agg(
    Packets=("Length", "size"),
    Bytes=("Length", "sum")
)

last_window = int(np.floor(T / WINDOW))

timeseries = timeseries.reindex(
    range(last_window + 1),
    fill_value=0
).reset_index()

timeseries["Time_s"] = (
    timeseries["Window"] * WINDOW
)

timeseries["Duration_s"] = np.minimum(
    WINDOW,
    T - timeseries["Time_s"]
)

timeseries = timeseries[
    timeseries["Duration_s"] > 0
].copy()

timeseries["Time_h"] = (
    timeseries["Time_s"] / 3600
)

timeseries["Rate_bps"] = (
    8 * timeseries["Bytes"]
    / timeseries["Duration_s"]
)

timeseries["PacketRate_pps"] = (
    timeseries["Packets"]
    / timeseries["Duration_s"]
)

timeseries["MeanLength_bytes"] = (
    timeseries["Bytes"]
    / timeseries["Packets"].replace(0, np.nan)
)

timeseries.to_csv(
    PROCESSED / "packet_timeseries.csv",
    index=False
)

# 8. Save mathematical parameters
summary = pd.DataFrame([{
    "Packets": N,
    "Bytes": B,
    "Duration_s": T,
    "MeanRate_bps": R,
    "PacketRate_pps": packet_rate,
    "MeanLength_bytes": mean_length,
    "MeanIAT_ms": mean_iat * 1000,
    "StdIAT_ms": std_iat * 1000,
    "P95IAT_ms": p95_iat * 1000
}])

summary.to_csv(
    TABLES / "packet_math_summary.csv",
    index=False
)

# 9. Traffic rate graph
plt.figure(figsize=(12, 5))
plt.plot(
    timeseries["Time_h"],
    timeseries["Rate_bps"] / 1000
)
plt.xlabel("Capture elapsed time (hours)")
plt.ylabel("Traffic rate (kbps)")
plt.title("Physical Network Traffic Rate")
plt.grid(alpha=0.3)
plt.tight_layout()
plt.savefig(
    FIGURES / "packet_traffic_rate.png",
    dpi=200
)
plt.close()

# 10. Packet arrival rate graph
plt.figure(figsize=(12, 5))
plt.plot(
    timeseries["Time_h"],
    timeseries["PacketRate_pps"]
)
plt.xlabel("Capture elapsed time (hours)")
plt.ylabel("Packets per second")
plt.title("Physical Network Packet Arrival Rate")
plt.grid(alpha=0.3)
plt.tight_layout()
plt.savefig(
    FIGURES / "packet_arrival_rate.png",
    dpi=200
)
plt.close()

# 11. Protocol distribution graph
top = protocol.head(10)

plt.figure(figsize=(10, 5))
plt.bar(
    top["Protocol"],
    top["PacketShare_pct"]
)
plt.xlabel("Protocol")
plt.ylabel("Share of all packets (%)")
plt.title("Top 10 Protocols by Packet Count")
plt.xticks(rotation=45)
plt.tight_layout()
plt.savefig(
    FIGURES / "protocol_distribution.png",
    dpi=200
)
plt.close()

# 12. Packet length distribution
plt.figure(figsize=(10, 5))
plt.hist(df["Length"], bins=60)
plt.xlabel("Packet length (bytes)")
plt.ylabel("Frequency")
plt.title("Packet Length Distribution")
plt.tight_layout()
plt.savefig(
    FIGURES / "packet_length_distribution.png",
    dpi=200
)
plt.close()

print("\nPACKET MATHEMATICAL ANALYSIS COMPLETED")
