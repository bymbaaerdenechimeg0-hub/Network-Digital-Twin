
from pathlib import Path
from datetime import datetime
import ipaddress
import hashlib
import json
import csv

BASE = Path(__file__).resolve().parents[1]

MODEL = BASE / "model"
GENERATED = BASE / "configs" / "generated"
TABLES = BASE / "results" / "tables"

GENERATED.mkdir(parents=True, exist_ok=True)
TABLES.mkdir(parents=True, exist_ok=True)


def load_model():

    path = MODEL / "configuration_model.json"

    with path.open(encoding="utf-8") as f:
        model = json.load(f)

    if model["validation_status"] != "PASS":
        raise RuntimeError(
            "Configuration model validation failed"
        )

    return model


def generate_router(device):

    commands = [
        "hostname " + device["virtual_device"]
    ]

    for interface in device["interfaces"]:

        name = interface["interface"]
        method = interface["address_method"]

        if method == "dhcp":

            # WAN deployment deferred
            continue

        if method != "static":
            continue

        commands.extend([
            f"interface {name}",
            (
                f" ip address "
                f"{interface['ip_address']} "
                f"{interface['subnet_mask']}"
            ),
            " no shutdown",
            " exit"
        ])

    for route in device["routes"]:

        network = ipaddress.ip_network(
            route["destination"]
        )

        commands.append(
            f"ip route "
            f"{network.network_address} "
            f"{network.netmask} "
            f"{route['next_hop']}"
        )

    return commands


def generate_switch(device):

    commands = [
        "hostname " + device["virtual_device"]
    ]

    for vlan in device["vlans"]:

        commands.extend([
            f"vlan {vlan['vlan_id']}",
            f" name {vlan['name']}",
            " exit"
        ])

    for interface in device["interfaces"]:

        name = interface["interface"]
        mode = interface["mode"]

        commands.append(f"interface {name}")

        if mode == "trunk":

            allowed = ",".join(
                str(vlan)
                for vlan in interface["allowed_vlans"]
            )

            commands.extend([
                " switchport trunk encapsulation dot1q",
                " switchport mode trunk",
                f" switchport trunk allowed vlan {allowed}"
            ])

        elif mode == "access":

            commands.extend([
                " switchport mode access",
                (
                    f" switchport access vlan "
                    f"{interface['vlan']}"
                )
            ])

        commands.extend([
            " no shutdown",
            " exit"
        ])

    return commands


def generate_firewall(device):

    commands = [
        "hostname " + device["virtual_device"]
    ]

    for interface in device["interfaces"]:

        name = interface["interface"]
        mode = interface["mode"]

        commands.append(f"interface {name}")

        if mode == "trunk":

            commands.extend([
                " no shutdown",
                " exit"
            ])

            continue

        if mode == "subinterface":

            commands.append(
                f" vlan {interface['vlan']}"
            )

        if interface.get("nameif"):

            commands.append(
                f" nameif {interface['nameif']}"
            )

        if interface.get("security_level") is not None:

            commands.append(
                f" security-level "
                f"{interface['security_level']}"
            )

        if interface["address_method"] == "static":

            commands.append(
                f" ip address "
                f"{interface['ip_address']} "
                f"{interface['subnet_mask']}"
            )

        commands.extend([
            " no shutdown",
            " exit"
        ])

    for route in device["routes"]:

        network = ipaddress.ip_network(
            route["destination"]
        )

        commands.append(
            f"route {route['nameif']} "
            f"{network.network_address} "
            f"{network.netmask} "
            f"{route['next_hop']} 1"
        )

    # Physical ACL and NAT policies are unavailable.
    # Do not generate unverified security rules.

    return commands


def generate_linux(device):

    lines = [
        "auto lo",
        "iface lo inet loopback",
        ""
    ]

    for interface in device["interfaces"]:

        if interface["address_method"] != "static":
            continue

        name = interface["interface"]

        lines.extend([
            f"auto {name}",
            f"iface {name} inet static",
            (
                f"    address "
                f"{interface['ip_address']}"
                f"/{interface['prefix_length']}"
            )
        ])

        if device["default_gateway"]:

            lines.append(
                f"    gateway "
                f"{device['default_gateway']}"
            )

        lines.append("")

    return lines


def save_configuration(node_id, filename, commands):

    path = GENERATED / filename

    content = "\n".join(commands).rstrip() + "\n"

    path.write_text(
        content,
        encoding="utf-8"
    )

    digest = hashlib.sha256(
        content.encode("utf-8")
    ).hexdigest()

    return {
        "node_id": node_id,
        "file": str(path.relative_to(BASE)),
        "line_count": sum(
            bool(line.strip())
            for line in commands
        ),
        "sha256": digest,
        "status": "GENERATED"
    }


def main():

    print("=" * 65)
    print("NDT AUTOMATED CONFIGURATION GENERATOR")
    print("MODE: OFFLINE / GENERATION ONLY")
    print("=" * 65)

    model = load_model()
    devices = model["devices"]

    generators = {
        "R": generate_router,
        "SW": generate_switch,
        "FW": generate_firewall,
        "HR": generate_linux,
        "FIN": generate_linux,
        "DMZ": generate_linux
    }

    results = []

    deployment_plan = {
        "generated_at": (
            datetime.now().astimezone().isoformat()
        ),
        "source_model": (
            "model/configuration_model.json"
        ),
        "deployment_approved": False,
        "deployment_performed": False,
        "devices": []
    }

    for node_id, generator in generators.items():

        device = devices[node_id]
        commands = generator(device)

        is_linux = node_id in (
            "HR", "FIN", "DMZ"
        )

        filename = (
            f"{node_id}.interfaces"
            if is_linux
            else f"{node_id}.cfg"
        )

        result = save_configuration(
            node_id,
            filename,
            commands
        )

        result["device"] = device["virtual_device"]
        result["platform"] = device["platform"]

        result["deployment_status"] = (
            "DEFERRED_LINUX"
            if is_linux
            else "PENDING_REVIEW"
        )

        results.append(result)

        deployment_plan["devices"].append({
            **result,
            "commands": commands,
            "approved": False
        })

        print(
            f"{device['virtual_device']:12} | "
            f"{filename:18} | "
            f"{result['line_count']:3} lines | "
            f"GENERATED"
        )

    report = TABLES / "configuration_generation.csv"

    with report.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(results[0].keys())
        )

        writer.writeheader()
        writer.writerows(results)

    plan_path = MODEL / "configuration_deployment_plan.json"

    plan_path.write_text(
        json.dumps(
            deployment_plan,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    print("\n" + "=" * 65)
    print("CONFIGURATION GENERATION SUMMARY")
    print("=" * 65)

    print("Configurable devices:", len(generators))
    print("Generated files:", len(results))

    print(
        "Total non-empty configuration lines:",
        sum(row["line_count"] for row in results)
    )

    print("Cisco configurations: 3")
    print("Linux configurations: 3")
    print("ACL/NAT generation: DEFERRED")
    print("WAN DHCP deployment: DEFERRED")
    print("Linux deployment: DEFERRED")
    print("Deployment approval: REQUIRED")

    print("\nSaved:", report)
    print("Saved:", plan_path)

    print("\nNo device configuration changes performed.")


if __name__ == "__main__":
    main()
