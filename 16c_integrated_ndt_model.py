from pathlib import Path
from datetime import datetime
import hashlib
import json
import csv
import math

BASE = Path(__file__).resolve().parents[1]

RUN_ID = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

REPORT = (
    BASE / "results"
    / "integrated_ndt_model"
    / RUN_ID
)

print("=" * 65)
print("16c.2 - INTEGRATED NETWORK DIGITAL TWIN")
print("=" * 65)


def sha256(path):
    h = hashlib.sha256()

    with path.open("rb") as file:
        for block in iter(
            lambda: file.read(1048576), b""
        ):
            h.update(block)

    return h.hexdigest()


def read_json(path):
    return json.loads(
        path.read_text(encoding="utf-8")
    )


# Exact source versions verified in 16c.1

SOURCES = {
    "structural":
        "model/topology.json",

    "configuration":
        "model/configuration_model.json",

    "behavioral_baseline":
        "model/behavioral_model.json",

    "calibration":
        "results/snmp_session_calibration/"
        "20261201_042534_739855/"
        "calibration_summary.json",

    "integrated_behavior":
        "results/integrated_behavioral_model/"
        "20261201_042756_012303/"
        "integrated_behavioral_model.json",

    "traffic_matrix":
        "results/traffic_matrix/"
        "20261201_042934_544292/"
        "traffic_matrix_summary.json",

    "interface":
        "results/interface_behavior_model/"
        "20261201_054633_880249/"
        "interface_behavior_model.json",

    "temporal":
        "results/temporal_behavior_model/"
        "20261201_054853_093799/"
        "temporal_behavior_model.json",

    "packet":
        "results/packet_behavior_model/"
        "20261201_060352_113505/"
        "packet_behavior_model.json",
}

paths = {
    key: BASE / value
    for key, value in SOURCES.items()
}

models = {}
source_hashes = {}

print("\n=== SOURCE MODELS ===")

for key, path in paths.items():

    if not path.is_file():
        raise FileNotFoundError(path)

    models[key] = read_json(path)

    source_hashes[str(
        path.relative_to(BASE)
    )] = sha256(path)

    print(key, "| LOADED")


topology = models["structural"]
configuration = models["configuration"]
baseline = models["behavioral_baseline"]
calibration = models["calibration"]
behavior = models["integrated_behavior"]
matrix = models["traffic_matrix"]
interface = models["interface"]
temporal = models["temporal"]
packet = models["packet"]

checks = []


def check(name, condition):
    status = "PASS" if condition else "FAIL"

    checks.append({
        "check": name,
        "status": status
    })

    print(name, "|", status)


# Structural model validation

print("\n=== STRUCTURAL CONSISTENCY ===")

nodes = {
    node["id"]: node
    for node in topology["nodes"]
}

links = {
    edge["link_id"]: edge
    for edge in topology["edges"]
}

check(
    "structural_node_count",
    len(nodes) == 7
)

check(
    "structural_link_count",
    len(links) == 6
)

check(
    "unique_node_ids",
    len(nodes) == len(topology["nodes"])
)

check(
    "unique_link_ids",
    len(links) == len(topology["edges"])
)

check(
    "valid_link_endpoints",
    all(
        edge["source"] in nodes
        and edge["target"] in nodes
        for edge in topology["edges"]
    )
)

check(
    "configuration_node_mapping",
    set(configuration["devices"]) == set(nodes)
)

check(
    "configuration_link_count",
    len(configuration["links"]) == len(links)
)

check(
    "configuration_model_validation",
    configuration["validation_status"] == "PASS"
)


# Interface model validation

print("\n=== INTERFACE CONSISTENCY ===")

check(
    "interface_node_count",
    interface["total_nodes"] == len(nodes)
)

check(
    "interface_link_count",
    interface["total_links"] == len(links)
)

check(
    "interface_direction_consistency",
    interface["interface_directions"]
    == behavior["interface_directions"]
    == matrix["interface_directions"]
    == len(baseline["interface_behavior"])
    == len(interface["interfaces"])
    == 10
)

check(
    "traffic_matrix_direction_conservation",
    matrix["mapped_interface_directions"]
    + matrix["unmodeled_interface_directions"]
    == matrix["interface_directions"]
)


# Session and temporal model validation

print("\n=== SESSION CONSISTENCY ===")

check(
    "session_count_consistency",
    calibration["valid_sessions"]
    == behavior["replay_events"]
    == matrix["physical_sessions"]
    == temporal["total_sessions"]
    == 2073
)

check(
    "observation_window_consistency",
    calibration["observation_seconds"]
    == behavior["observation_seconds"]
    == matrix["observation_seconds"]
    == temporal["observation_seconds"]
    == 94500
)

check(
    "original_time_scale",
    behavior["time_scale"] == 1.0
)

check(
    "client_count",
    len(behavior["clients"])
    == len(temporal["client_statistics"])
    == 2
)

check(
    "profile_change_count",
    len(temporal["observed_profile_changes"])
    == 12
)

check(
    "temporal_resolution",
    set(temporal["time_resolution_seconds"])
    == {1, 60, 300}
)

check(
    "temporal_rate_consistency",
    0 <= temporal["total_mean_target_bps"]
    <= temporal["total_peak_target_bps"]
)


# Empirical packet model validation

print("\n=== PACKET CONSISTENCY ===")

check(
    "packet_record_count",
    packet["raw_records"]
    == packet["valid_packets"]
    == 1048575
)

check(
    "packet_byte_count",
    packet["total_bytes"] == 161891504
)

check(
    "packet_mean_rate",
    math.isclose(
        packet["mean_rate_bps"],
        packet["total_bytes"] * 8
        / packet["capture_duration_s"],
        rel_tol=1e-8
    )
)

check(
    "packet_model_checks",
    packet["checks_passed"]
    == packet["checks_total"]
    == 13
)

check(
    "packet_model_status",
    packet["status"] == "PASS"
)

check(
    "empirical_distribution_preserved",
    packet["assumed_parametric_distribution"]
    is None
)


# Capacity requirement
# Not a verified device configuration

print("\n=== CAPACITY REQUIREMENT ===")

capacity_bps = 5000000

capacity_requirement = {
    "link_id": "e2",
    "node_id": "R",
    "device": "ISP_Router",
    "interface": "Ethernet0/0",
    "peer_node": "FW",
    "peer_interface": "GigabitEthernet0/0",
    "capacity_bps": capacity_bps,
    "capacity_mbps": 5,
    "source": "user_defined_requirement",
    "configuration_applied": False,
    "device_capacity_verified": False,
    "direction_policy": "not_yet_verified"
}

check(
    "capacity_link_mapping",
    "e2" in links
    and links["e2"]["source"] == "R"
    and links["e2"]["target"] == "FW"
    and links["e2"]["source_port"] == "e0/0"
)

print("Link: e2")
print("Device: ISP_Router")
print("Interface: Ethernet0/0")
print("Target capacity: 5000000 bps")
print("Device capacity verified: NO")


# Register model data artifacts

print("\n=== MODEL DATA ARTIFACTS ===")

artifacts = []

artifact_dirs = {
    paths[key].parent
    for key in [
        "calibration",
        "integrated_behavior",
        "traffic_matrix",
        "interface",
        "temporal",
        "packet"
    ]
}

for folder in sorted(artifact_dirs):

    for path in sorted(folder.glob("*.csv")):

        relative = str(path.relative_to(BASE))
        digest = sha256(path)

        source_hashes[relative] = digest

        artifacts.append({
            "path": relative,
            "sha256": digest,
            "size_bytes": path.stat().st_size
        })

        print(relative)


required_artifacts = {
    "integrated_replay_events.csv",
    "interface_behavior_model.csv",
    "temporal_profile_1s.csv",
    "temporal_profile_60s.csv",
    "temporal_profile_300s.csv",
    "observed_flow_model.csv",
    "protocol_behavior_model.csv",
    "packet_length_model.csv",
    "packet_iat_quantile_model.csv"
}

available_artifacts = {
    Path(item["path"]).name
    for item in artifacts
}

check(
    "required_model_artifacts",
    required_artifacts.issubset(
        available_artifacts
    )
)

missing = (
    required_artifacts - available_artifacts
)

if missing:
    print("Missing artifacts:", sorted(missing))


# Measurement scope and limitations

measurement_scopes = {
    "snmp_zabbix": {
        "role": "primary_interface_reference",
        "interface_directions": 10,
        "observation_seconds": 94500,
        "window_assumed_from_graph": True,
        "raw_time_series_available": False
    },

    "iperf3": {
        "role": "observed_session_behavior",
        "sessions": 2073,
        "attempt_records": 9592,
        "observation_seconds": 94500,
        "known_flows": 2
    },

    "wireshark": {
        "role": "empirical_packet_behavior",
        "packets": packet["valid_packets"],
        "bytes": packet["total_bytes"],
        "capture_duration_s":
            packet["capture_duration_s"],
        "protocol_count":
            packet["protocol_count"],
        "observed_flows":
            packet["observed_flows"],
        "capture_scope_verified":
            packet["capture_scope_verified"],
        "aligned_with_snmp":
            packet["aligned_with_snmp_observation"],
        "aligned_with_iperf":
            packet["aligned_with_iperf_observation"]
    }
}

limitations = {
    key: model.get("limitations", [])
    for key, model in models.items()
}

limitations["integration"] = [
    "SNMP and packet traffic rates are not additive.",
    "SNMP observation window was inferred from graphs.",
    "SNMP raw time series is unavailable.",
    "Wireshark capture scope is not verified.",
    "Wireshark and iPerf observation alignment "
    "is not verified.",
    "Six interface directions remain unmodeled "
    "in the session traffic matrix.",
    "Physical device configuration equivalence "
    "is not established.",
    "5 Mbps capacity is a requirement, "
    "not a verified device setting.",
    "Model consistency is not runtime fidelity.",
    "No new traffic is generated."
]


# Preserve source files

print("\n=== SOURCE INTEGRITY ===")

preserved = all(
    sha256(BASE / relative) == digest
    for relative, digest in source_hashes.items()
)

check(
    "source_files_preserved",
    preserved
)

passed = sum(
    item["status"] == "PASS"
    for item in checks
)

failed = len(checks) - passed

status = (
    "MODEL_INTEGRATED_PENDING_RUNTIME_VALIDATION"
    if failed == 0
    else "INTEGRATION_CHECK_FAILED"
)


# Integrated NDT model

ndt = {
    "model_name": "SME Network Digital Twin",
    "version": "2.0",
    "run_id": RUN_ID,
    "mode": "offline_data_driven_ndt",
    "status": status,

    "architecture": {
        "physical_data_layer": measurement_scopes,
        "digital_model_layer": [
            "structural",
            "configuration",
            "interface",
            "traffic_matrix",
            "temporal",
            "packet"
        ],
        "virtual_environment": "EVE-NG",
        "runtime_validation_completed": False,
        "continuous_synchronization_verified": False
    },

    "structural_model": topology,
    "configuration_model": configuration,
    "behavioral_baseline": baseline,
    "calibration_model": calibration,
    "integrated_behavioral_model": behavior,
    "interface_behavior_model": interface,
    "traffic_matrix_model": matrix,
    "temporal_behavior_model": temporal,
    "packet_behavior_model": packet,

    "capacity_requirement": capacity_requirement,

    "measurement_scopes": measurement_scopes,

    "integration_policy": {
        "snmp_primary_reference": True,
        "session_based_temporal_model": True,
        "empirical_packet_model": True,
        "sum_unaligned_traffic_rates": False,
        "invent_missing_traffic": False,
        "time_compression": False
    },

    "model_artifacts": artifacts,
    "source_models": SOURCES,
    "source_sha256": source_hashes,

    "validation": {
        "total_checks": len(checks),
        "passed": passed,
        "failed": failed,
        "checks": checks,
        "runtime_fidelity_verified": False
    },

    "limitations": limitations,

    "source_files_preserved": preserved,
    "traffic_generated": False,
    "device_commands_executed": False,
    "configuration_modified": False
}


summary = {
    "run_id": RUN_ID,
    "status": status,
    "nodes": len(nodes),
    "links": len(links),
    "interface_directions": 10,
    "physical_sessions": 2073,
    "known_session_flows": 2,
    "physical_packets": packet["valid_packets"],
    "protocol_count": packet["protocol_count"],
    "observed_packet_flows": packet["observed_flows"],
    "capacity_requirement_bps": capacity_bps,
    "capacity_verified": False,
    "source_models": len(models),
    "registered_artifacts": len(artifacts),
    "total_checks": len(checks),
    "passed": passed,
    "failed": failed,
    "source_files_preserved": preserved,
    "traffic_generated": False,
    "device_commands_executed": False,
    "configuration_modified": False,
    "runtime_validation_completed": False
}


REPORT.mkdir(
    parents=True,
    exist_ok=False
)

(REPORT / "integrated_ndt_model.json").write_text(
    json.dumps(ndt, indent=4, allow_nan=False),
    encoding="utf-8"
)

(REPORT / "integration_summary.json").write_text(
    json.dumps(summary, indent=4),
    encoding="utf-8"
)

with (
    REPORT / "integration_checks.csv"
).open("w", newline="", encoding="utf-8") as file:

    writer = csv.DictWriter(
        file,
        fieldnames=["check", "status"]
    )

    writer.writeheader()
    writer.writerows(checks)

with (
    REPORT / "model_artifact_manifest.csv"
).open("w", newline="", encoding="utf-8") as file:

    writer = csv.DictWriter(
        file,
        fieldnames=[
            "path",
            "sha256",
            "size_bytes"
        ]
    )

    writer.writeheader()
    writer.writerows(artifacts)


print("\n" + "=" * 65)
print("INTEGRATED NDT MODEL SUMMARY")
print("=" * 65)

print("Structural nodes:", len(nodes))
print("Structural links:", len(links))
print("Interface directions:", 10)
print("Physical sessions:", 2073)
print("Known session flows:", 2)
print("Physical packets:", packet["valid_packets"])
print("Protocols:", packet["protocol_count"])
print("Observed flows:", packet["observed_flows"])
print("Capacity requirement: 5 Mbps")
print("Source models:", len(models))
print("Registered artifacts:", len(artifacts))
print("Checks passed:", passed, "/", len(checks))
print("Checks failed:", failed)
print("Source files preserved:", preserved)
print("Traffic generated: NO")
print("Device commands executed: NO")
print("Configuration modified: NO")
print("Runtime validation completed: NO")
print("Final status:", status)
print("Report directory:", REPORT)
print("=" * 65)

if failed:
    raise SystemExit(1)
