
from pathlib import Path
from datetime import datetime
from getpass import getpass
from netmiko import ConnectHandler

import csv
import json
import re
import time
import os
import ipaddress

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt


BASE = Path(__file__).resolve().parents[1]

MODEL = BASE / "model"
TABLES = BASE / "results" / "tables"
FIGURES = BASE / "results" / "figures"
INVENTORY = BASE / "inventory"
VALIDATED = BASE / "configs" / "validated"

os.umask(0o077)

for directory in (TABLES, FIGURES, VALIDATED):
    directory.mkdir(parents=True, exist_ok=True)

ORDER = ("R", "SW", "FW")

HOSTNAMES = {
    "R": "ISP_Router",
    "SW": "SW",
    "FW": "FW"
}

CHECKS = []
OUTPUTS = {}

SHOW_COMMANDS = {
    "R": {
        "running": "show running-config",
        "interfaces": "show ip interface brief",
        "routes": "show ip route"
    },
    "SW": {
        "running": "show running-config",
        "interfaces": "show ip interface brief",
        "vlans": "show vlan brief",
        "trunk": "show interfaces trunk",
        "switchport":
            "show interfaces Ethernet0/1 switchport"
    },
    "FW": {
        "running": "show running-config",
        "interfaces": "show interface ip brief",
        "routes": "show route",
        "acl": "show access-list",
        "nat": "show nat"
    }
}

ERROR_PATTERN = re.compile(
    r"%\s*(invalid|incomplete|ambiguous|error)"
    r"|^\s*ERROR:"
    r"|authorization failed"
    r"|--More--",
    re.I | re.M
)


def now():
    return datetime.now().astimezone().isoformat()


def read_csv(path):

    with path.open(
        encoding="utf-8-sig"
    ) as f:

        return list(csv.DictReader(f))


def read_json(path):

    return json.loads(
        path.read_text(encoding="utf-8")
    )


def write_json(path, data):

    path.write_text(
        json.dumps(
            data,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )


def write_csv(path, rows):

    if not rows:
        return

    with path.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(rows[0].keys())
        )

        writer.writeheader()
        writer.writerows(rows)


def check(node, category, parameter,
          expected, actual, passed):

    status = "PASS" if passed else "FAIL"

    CHECKS.append({
        "node_id": node,
        "category": category,
        "parameter": parameter,
        "expected": str(expected),
        "actual": str(actual),
        "status": status,
        "timestamp": now()
    })

    print(
        f"{node:4} | "
        f"{category:14} | "
        f"{parameter:30} | {status}"
    )


def normalize_interface(name):

    name = name.strip().lower()

    name = re.sub(
        r"^(gigabitethernet|gi)",
        "gi",
        name
    )

    name = re.sub(
        r"^(ethernet|eth|et)",
        "e",
        name
    )

    return name


def config_blocks(text):

    blocks = {}
    current = None

    for raw in text.splitlines():

        line = raw.strip()

        if not line:
            continue

        if line == "!":
            current = None
            continue

        if not raw[0].isspace():

            current = None

            if line.startswith("interface "):

                interface = line.split()[1]

                current = normalize_interface(
                    interface
                )

                blocks[current] = []

        elif current is not None:

            blocks[current].append(line)

    return blocks


def collect_device(device, secret):

    node = device["node_id"]
    connection = None

    directory = VALIDATED / node
    directory.mkdir(parents=True, exist_ok=True)

    print("\n" + "=" * 65)
    print("COLLECTING LIVE STATE:", node)
    print("=" * 65)

    try:

        connection = ConnectHandler(
            device_type="cisco_ios_telnet",
            host=device["host"],
            port=int(device["port"]),
            username="",
            password="",
            secret=secret if node == "FW" else "",
            conn_timeout=15,
            auth_timeout=20,
            banner_timeout=30,
            fast_cli=False
        )

        if not connection.check_enable_mode():
            connection.enable()

        prompt = connection.find_prompt().strip()

        expected_prompt = HOSTNAMES[node] + "#"

        check(
            node,
            "identity",
            "hostname",
            expected_prompt,
            prompt,
            prompt == expected_prompt
        )

        if prompt != expected_prompt:
            raise RuntimeError(
                "Unexpected device identity"
            )

        if node == "FW":

            output = connection.send_command_timing(
                "terminal pager 0"
            )

            if ERROR_PATTERN.search(output):
                raise RuntimeError(
                    "Unable to disable pagination"
                )

        outputs = {}

        for key, command in SHOW_COMMANDS[node].items():

            output = connection.send_command(
                command,
                read_timeout=90
            )

            if ERROR_PATTERN.search(output):
                raise RuntimeError(
                    f"CLI error: {command}"
                )

            outputs[key] = output

            filename = (
                command.replace(" ", "_")
                .replace("/", "-")
                + ".txt"
            )

            (directory / filename).write_text(
                output + "\n",
                encoding="utf-8"
            )

        OUTPUTS[node] = outputs

        check(
            node,
            "collection",
            "live CLI state",
            "SUCCESS",
            "SUCCESS",
            True
        )

    except Exception as exc:

        check(
            node,
            "collection",
            "live CLI state",
            "SUCCESS",
            str(exc),
            False
        )

    finally:

        if connection is not None:

            try:
                connection.disconnect()
            except Exception:
                pass


def parse_interfaces(text):

    interfaces = {}

    pattern = re.compile(
        r"^(\S+)\s+(\S+)\s+YES\s+\S+\s+"
        r"(administratively down|up|down)"
        r"\s+(up|down)\s*$",
        re.I | re.M
    )

    for match in pattern.finditer(text):

        name, ip, status, protocol = match.groups()

        interfaces[
            normalize_interface(name)
        ] = {
            "ip": ip,
            "status": status.lower(),
            "protocol": protocol.lower()
        }

    return interfaces


def validate_ip_model():

    rows = read_csv(
        TABLES / "ip_address_model.csv"
    )

    for row in rows:

        node = row["node_id"]

        if node not in ("R", "FW"):
            continue

        if node not in OUTPUTS:
            continue

        interface = normalize_interface(
            row["interface"]
        )

        interfaces = parse_interfaces(
            OUTPUTS[node]["interfaces"]
        )

        actual = interfaces.get(interface, {})

        expected_ip = row["ip_address"]

        check(
            node,
            "IP address",
            interface,
            expected_ip,
            actual.get("ip", "MISSING"),
            actual.get("ip") == expected_ip
        )

        state = (
            actual.get("status", "missing")
            + "/"
            + actual.get("protocol", "missing")
        )

        check(
            node,
            "interface",
            interface,
            "up/up",
            state,
            state == "up/up"
        )

        blocks = config_blocks(
            OUTPUTS[node]["running"]
        )

        expected_config = (
            f"ip address {expected_ip} "
            f"{row['subnet_mask']}"
        )

        actual_block = blocks.get(interface, [])

        check(
            node,
            "subnet mask",
            interface,
            expected_config,
            "; ".join(
                line for line in actual_block
                if line.startswith("ip address ")
            ),
            expected_config in actual_block
        )

        if node == "FW" and row["vlan"]:

            expected_vlan = (
                "vlan " + row["vlan"]
            )

            check(
                node,
                "subinterface",
                interface,
                expected_vlan,
                "; ".join(
                    line for line in actual_block
                    if line.startswith("vlan ")
                ),
                expected_vlan in actual_block
            )


def validate_routes():

    rows = read_csv(
        TABLES / "routing_model.csv"
    )

    for row in rows:

        node = row["node_id"]

        if node not in OUTPUTS:
            continue

        network = ipaddress.ip_network(
            row["destination"]
        )

        hop = row["next_hop"]

        if node == "R":

            destination = str(network)

        else:

            destination = (
                str(network.network_address)
                + " "
                + str(network.netmask)
            )

        route_lines = [
            line.strip()
            for line in OUTPUTS[node]["routes"].splitlines()
            if re.match(r"^\s*S\*?\s+", line)
        ]

        pattern = re.compile(
            r"^S\*?\s+"
            + r"\s+".join(
                re.escape(part)
                for part in destination.split()
            )
            + r"\s+.*\bvia\s+"
            + re.escape(hop)
            + r"(?=[,\s]|$)"
        )

        matches = [
            line for line in route_lines
            if pattern.search(line)
        ]

        if node == "FW":

            matches = [
                line for line in matches
                if re.search(
                    r",\s*outside\s*$",
                    line
                )
            ]

        check(
            node,
            "routing",
            str(network),
            f"static via {hop}",
            "; ".join(matches) or "MISSING",
            bool(matches)
        )


def parse_vlan_set(value):

    result = set()

    for item in value.split(","):

        item = item.strip()

        if not item:
            continue

        if "-" in item:

            start, end = map(
                int, item.split("-", 1)
            )

            result.update(
                range(start, end + 1)
            )

        else:

            result.add(int(item))

    return result


def validate_switch():

    if "SW" not in OUTPUTS:
        return

    output = OUTPUTS["SW"]

    blocks = config_blocks(
        output["running"]
    )

    rows = read_csv(
        TABLES / "vlan_membership_matrix.csv"
    )

    vlan_rows = {}

    for line in output["vlans"].splitlines():

        match = re.match(
            r"^\s*(\d+)\s+(\S+)\s+active\b(.*)",
            line
        )

        if match:

            vlan, name, ports = match.groups()

            vlan_rows[int(vlan)] = {
                "name": name,
                "ports": {
                    normalize_interface(port)
                    for port in ports.split(",")
                    if port.strip()
                }
            }

    for vlan, name in ((10, "HR"), (20, "FINANCE")):

        actual = vlan_rows.get(vlan, {})

        check(
            "SW",
            "VLAN",
            f"VLAN {vlan}",
            f"{name}, active",
            actual.get("name", "MISSING"),
            actual.get("name") == name
        )

    for row in rows:

        interface = normalize_interface(
            row["interface"]
        )

        mode = row["mode"]

        expected_vlans = {
            int(key.split("_")[1])
            for key, value in row.items()
            if key.startswith("VLAN_")
            and value == "1"
        }

        block = blocks.get(interface, [])

        mode_command = (
            "switchport mode " + mode
        )

        check(
            "SW",
            "switchport",
            interface + " mode",
            mode_command,
            "; ".join(
                line for line in block
                if line.startswith("switchport mode ")
            ),
            mode_command in block
        )

        if mode == "access":

            actual_vlans = {
                vlan
                for vlan, data in vlan_rows.items()
                if interface in data["ports"]
            }

            check(
                "SW",
                "VLAN membership",
                interface,
                sorted(expected_vlans),
                sorted(actual_vlans),
                actual_vlans == expected_vlans
            )

        elif mode == "trunk":

            validate_trunk(
                interface,
                expected_vlans,
                output["trunk"]
            )


def validate_trunk(interface, expected_vlans, text):

    operational = False
    sections = {}
    section = None

    for line in text.splitlines():

        line = line.strip()

        if line.startswith("Port"):

            section = None

            if "Vlans allowed on trunk" in line:
                section = "allowed"

            elif "allowed and active" in line:
                section = "active"

            elif "forwarding state" in line:
                section = "forwarding"

            continue

        parts = line.split()

        if not parts:
            continue

        if normalize_interface(parts[0]) != interface:
            continue

        if len(parts) >= 5:

            operational = (
                parts[2].lower() == "802.1q"
                and parts[3].lower() == "trunking"
            )

        elif section and len(parts) == 2:

            try:

                sections[section] = parse_vlan_set(
                    parts[1]
                )

            except ValueError:
                sections[section] = set()

    check(
        "SW",
        "trunk",
        interface,
        "802.1q trunking",
        "802.1q trunking"
        if operational else "NOT VERIFIED",
        operational
    )

    for section in (
        "allowed",
        "active",
        "forwarding"
    ):

        actual = sections.get(section, set())

        check(
            "SW",
            "trunk VLAN",
            interface + " " + section,
            sorted(expected_vlans),
            sorted(actual),
            actual == expected_vlans
        )


def validate_firewall():

    if "FW" not in OUTPUTS:
        return

    blocks = config_blocks(
        OUTPUTS["FW"]["running"]
    )

    expected = {
        "gi0/0": ("outside", 0),
        "gi0/1.10": ("HR", 100),
        "gi0/1.20": ("FINANCE", 100),
        "gi0/2": ("DMZ", 50)
    }

    for interface, values in expected.items():

        nameif, level = values

        block = blocks.get(interface, [])

        for command in (
            f"nameif {nameif}",
            f"security-level {level}"
        ):

            check(
                "FW",
                "security zone",
                interface,
                command,
                command if command in block
                else "MISSING",
                command in block
            )

    interfaces = parse_interfaces(
        OUTPUTS["FW"]["interfaces"]
    )

    parent = interfaces.get("gi0/1", {})

    actual = (
        parent.get("status", "missing")
        + "/"
        + parent.get("protocol", "missing")
    )

    check(
        "FW",
        "interface",
        "trunk parent gi0/1",
        "up/up",
        actual,
        actual == "up/up"
    )


def generate_figure(summary):

    names = [
        HOSTNAMES[row["node_id"]]
        for row in summary
    ]

    passed = [
        row["passed"] for row in summary
    ]

    failed = [
        row["failed"] for row in summary
    ]

    fig, ax = plt.subplots(
        figsize=(9, 5)
    )

    ax.bar(
        names,
        passed,
        label="Passed"
    )

    ax.bar(
        names,
        failed,
        bottom=passed,
        label="Failed"
    )

    for index, row in enumerate(summary):

        ax.text(
            index,
            row["total"] + 0.3,
            f"{row['accuracy_percent']:.1f}%",
            ha="center"
        )

    ax.set_title(
        "Cisco Configuration Validation"
    )

    ax.set_ylabel("Number of checks")

    ax.set_ylim(
        0,
        max(
            row["total"] for row in summary
        ) * 1.2
    )

    ax.legend()
    ax.grid(axis="y", alpha=0.2)

    fig.tight_layout()

    fig.savefig(
        FIGURES / "configuration_validation.png",
        dpi=300
    )

    plt.close(fig)


def save_results(start):

    summary = []

    for node in ORDER:

        rows = [
            row for row in CHECKS
            if row["node_id"] == node
        ]

        total = len(rows)

        passed = sum(
            row["status"] == "PASS"
            for row in rows
        )

        summary.append({
            "node_id": node,
            "device": HOSTNAMES[node],
            "total": total,
            "passed": passed,
            "failed": total - passed,
            "accuracy_percent": round(
                passed / total * 100, 3
            ) if total else 0
        })

    total = len(CHECKS)

    passed = sum(
        row["status"] == "PASS"
        for row in CHECKS
    )

    failed = total - passed

    complete = (
        failed == 0
        and total > 0
        and set(OUTPUTS) == set(ORDER)
    )

    result = {
        "timestamp": now(),
        "scope": "Cisco configuration only",
        "total_checks": total,
        "passed": passed,
        "failed": failed,
        "accuracy_percent": round(
            passed / total * 100, 3
        ) if total else 0,
        "status": "PASS" if complete else "FAIL",
        "duration_s": round(
            time.perf_counter() - start, 3
        ),
        "startup_config_saved": False,
        "end_to_end_connectivity_verified": False,
        "linux_validation": "DEFERRED",
        "physical_acl_nat_equivalence": "UNVERIFIED",
        "devices": summary
    }

    write_csv(
        TABLES / "configuration_validation.csv",
        CHECKS
    )

    write_csv(
        TABLES / "configuration_validation_summary.csv",
        summary
    )

    write_json(
        MODEL / "configuration_validation.json",
        result
    )

    generate_figure(summary)

    print("\n" + "=" * 65)
    print("CONFIGURATION VALIDATION SUMMARY")
    print("=" * 65)

    for row in summary:

        print(
            f"{row['device']:12} | "
            f"{row['passed']}/{row['total']} | "
            f"{row['accuracy_percent']:.3f}%"
        )

    print("\nTotal checks:", total)
    print("Passed:", passed)
    print("Failed:", failed)

    print(
        "Configuration agreement:",
        result["accuracy_percent"],
        "%"
    )

    print("Status:", result["status"])
    print("Startup-config saved: NO")
    print("End-to-end connectivity: NOT TESTED")
    print("Linux validation: DEFERRED")
    print("ACL/NAT equivalence: UNVERIFIED")

    print("\nSaved:")

    print(
        TABLES / "configuration_validation.csv"
    )

    print(
        TABLES / "configuration_validation_summary.csv"
    )

    print(
        MODEL / "configuration_validation.json"
    )

    print(
        FIGURES / "configuration_validation.png"
    )

    if not complete:
        raise SystemExit(1)


def main():

    start = time.perf_counter()

    print("=" * 65)
    print("NDT CISCO CONFIGURATION VALIDATION")
    print("MODE: READ ONLY")
    print("=" * 65)

    state = read_json(
        MODEL / "configuration_deployment_state.json"
    )

    if state["status"] != "PENDING_VALIDATION":
        raise RuntimeError(
            "Deployment is not ready for validation"
        )

    if (
        state["accepted_commands"]
        != state["planned_commands"]
    ):
        raise RuntimeError(
            "Deployment command count mismatch"
        )

    devices = {
        row["node_id"]: row
        for row in read_csv(
            INVENTORY / "console_mapping.csv"
        )
    }

    secret = getpass("ASA enable password: ")

    for node in ORDER:

        collect_device(
            devices[node],
            secret
        )

    print("\n" + "=" * 65)
    print("MODEL VERSUS LIVE CONFIGURATION")
    print("=" * 65)

    validate_ip_model()
    validate_routes()
    validate_switch()
    validate_firewall()

    save_results(start)


if __name__ == "__main__":
    main()
