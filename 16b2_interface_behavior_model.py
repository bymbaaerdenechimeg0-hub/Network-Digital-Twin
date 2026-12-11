
from pathlib import Path
from datetime import datetime
import hashlib
import json
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

BASE = Path(__file__).resolve().parents[1]

RUN_ID = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

REPORT = (
    BASE / "results"
    / "interface_behavior_model"
    / RUN_ID
)

TOPOLOGY = BASE / "model/topology.json"
BEHAVIOR = BASE / "model/behavioral_model.json"
SNMP = BASE / "data/processed/zabbix_traffic_summary.csv"
CONFIG = BASE / "model/configuration_model.json"

SOURCES = [TOPOLOGY, BEHAVIOR, SNMP, CONFIG]


def sha256(path):
    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def load_json(path):
    return json.loads(
        path.read_text(encoding="utf-8")
    )


print("=" * 65)
print("16b.2 - INTERFACE BEHAVIOR MODEL")
print("=" * 65)

for path in SOURCES:
    if not path.is_file():
        raise FileNotFoundError(path)

before = {
    str(path): sha256(path)
    for path in SOURCES
}

topology = load_json(TOPOLOGY)
behavior = load_json(BEHAVIOR)
config = load_json(CONFIG)

snmp = pd.read_csv(SNMP)

assert len(topology["nodes"]) == 7
assert len(topology["edges"]) == 6
assert len(snmp) == 10

assert not snmp.duplicated(
    ["node_id", "interface", "direction"]
).any()

assert set(snmp["direction"]) == {"IN", "OUT"}

nodes = {
    node["id"]: node
    for node in topology["nodes"]
}

edges = {
    edge["link_id"]: edge
    for edge in topology["edges"]
}

INTERFACE_MAP = {
    "Gi0/0": {
        "zone": "Outside",
        "link_id": "e2",
        "related_links": ["e2"],
        "related_node": "R",
        "vlan": None,
    },
    "Gi0/1": {
        "zone": "Trunk",
        "link_id": "e3",
        "related_links": ["e3"],
        "related_node": "SW",
        "vlan": None,
    },
    "Gi0/1.10": {
        "zone": "HR",
        "link_id": "e3",
        "related_links": ["e3", "e4"],
        "related_node": "HR",
        "vlan": 10,
    },
    "Gi0/1.20": {
        "zone": "FINANCE",
        "link_id": "e3",
        "related_links": ["e3", "e5"],
        "related_node": "FIN",
        "vlan": 20,
    },
    "Gi0/2": {
        "zone": "DMZ",
        "link_id": "e6",
        "related_links": ["e6"],
        "related_node": "DMZ",
        "vlan": None,
    },
}

CAPACITY_MODEL = {
    "e2": {
        "capacity_bps": 5000000,
        "source": "user_defined_requirement",
        "verified_on_device": False,
        "scope": "ISP_Router_to_Firewall",
    }
}

fw_interfaces = {
    item["interface"]: item
    for item in nodes["FW"]["interfaces"]
}

records = []

for row in snmp.itertuples(index=False):

    assert row.node_id == "FW"

    interface = row.interface
    mapping = INTERFACE_MAP[interface]

    assert interface in fw_interfaces
    assert mapping["zone"] == row.zone

    for link_id in mapping["related_links"]:
        assert link_id in edges

    minimum = float(row.min_bps)
    average = float(row.avg_bps)
    maximum = float(row.max_bps)

    assert 0 <= minimum <= average <= maximum

    capacity_info = CAPACITY_MODEL.get(
        mapping["link_id"]
    )

    capacity = (
        capacity_info["capacity_bps"]
        if capacity_info else None
    )

    record = {
        "node_id": row.node_id,
        "interface": interface,
        "zone": row.zone,
        "direction": row.direction,
        "direction_reference": "Firewall",
        "link_id": mapping["link_id"],
        "related_links": mapping["related_links"],
        "related_node": mapping["related_node"],
        "vlan": mapping["vlan"],
        "ip_address": (
            fw_interfaces[interface]["ip_address"]
        ),
        "min_bps": minimum,
        "avg_bps": average,
        "max_bps": maximum,
        "avg_kbps": average / 1000,
        "max_kbps": maximum / 1000,
        "peak_to_mean": (
            maximum / average
            if average > 0 else None
        ),
        "traffic_range_bps": maximum - minimum,
        "capacity_bps": capacity,
        "capacity_verified": False,
        "avg_utilization_percent": (
            average / capacity * 100
            if capacity else None
        ),
        "peak_utilization_percent": (
            maximum / capacity * 100
            if capacity else None
        ),
        "peak_exceeds_target_capacity": (
            maximum > capacity
            if capacity else None
        ),
        "data_source": "physical_snmp_summary",
        "time_series_available": False,
        "model_type": "statistical_interface_model",
    }

    records.append(record)

df = pd.DataFrame(records)

print("\n=== STRUCTURAL MAPPING ===")

print(
    df[
        [
            "interface",
            "zone",
            "direction",
            "link_id",
            "related_node",
        ]
    ].to_string(index=False)
)

print("\n=== BEHAVIORAL PARAMETERS ===")

print(
    df[
        [
            "zone",
            "direction",
            "avg_kbps",
            "max_kbps",
            "peak_to_mean",
        ]
    ].round(3).to_string(index=False)
)

print("\n=== 5 MBPS CAPACITY MODEL ===")

outside = df[df["zone"] == "Outside"]

print(
    outside[
        [
            "zone",
            "direction",
            "capacity_bps",
            "avg_utilization_percent",
            "peak_utilization_percent",
            "peak_exceeds_target_capacity",
        ]
    ].to_string(index=False)
)

model = {
    "model_name": "SME Interface Behavioral Model",
    "version": "1.0",
    "run_id": RUN_ID,
    "mode": "offline_statistical_model",
    "total_nodes": len(nodes),
    "total_links": len(edges),
    "interface_directions": len(records),
    "capacity_model": CAPACITY_MODEL,
    "interfaces": records,
    "client_behavior": behavior["client_behavior"],
    "traffic_schedule": behavior["traffic_schedule"],
    "packet_behavior": behavior["packet_behavior"],
    "measurement_quality": behavior["measurement_quality"],
    "configuration_model_type": config["model_type"],
    "physical_configuration_verified": (
        config["physical_configuration_verified"]
    ),
    "limitations": [
        "Original SNMP time series unavailable",
        "Interface statistics are aggregate measurements",
        "Packet statistics are not interface specific",
        "5 Mbps capacity is a requirement, not verified",
        "Trunk and VLAN traffic must not be double counted",
        "No synthetic traffic generated",
    ],
    "source_hashes": before,
    "traffic_generated": False,
    "device_commands_executed": False,
    "configuration_modified": False,
}

REPORT.mkdir(parents=True, exist_ok=False)

df.to_csv(
    REPORT / "interface_behavior_model.csv",
    index=False
)

(REPORT / "interface_behavior_model.json").write_text(
    json.dumps(
        model,
        indent=4,
        ensure_ascii=False,
        allow_nan=False
    ),
    encoding="utf-8"
)

labels = df["zone"] + " " + df["direction"]

x = list(range(len(df)))

fig, ax = plt.subplots(figsize=(13, 6))

ax.bar(
    [i - 0.2 for i in x],
    df["avg_kbps"],
    width=0.4,
    label="Observed average"
)

ax.bar(
    [i + 0.2 for i in x],
    df["max_kbps"],
    width=0.4,
    label="Observed maximum"
)

ax.set_xticks(x)
ax.set_xticklabels(
    labels,
    rotation=35,
    ha="right"
)

ax.set_ylabel("Traffic (Kbps)")
ax.set_title("Physical Interface Behavioral Parameters")
ax.grid(axis="y", alpha=0.25)
ax.legend()

fig.tight_layout()

fig.savefig(
    REPORT / "interface_behavior_profile.png",
    dpi=200
)

plt.close(fig)

after = {
    str(path): sha256(path)
    for path in SOURCES
}

preserved = before == after

assert preserved

print("\n" + "=" * 65)
print("INTERFACE BEHAVIOR MODEL COMPLETED")
print("=" * 65)

print("Structural nodes:", len(nodes))
print("Structural links:", len(edges))
print("Modeled interface directions:", len(records))
print("Capacity requirement: 5000000 bps")
print("Capacity verified on device: NO")
print("SNMP time series available: NO")
print("Source files preserved:", preserved)
print("Traffic generated: NO")
print("Device commands executed: NO")
print("Configuration modified: NO")
print("Report directory:", REPORT)
print("=" * 65)
