
from pathlib import Path
from datetime import datetime
from collections import defaultdict
import csv
import json
import ipaddress

BASE = Path(__file__).resolve().parents[1]

INVENTORY = BASE / "inventory"
MODEL = BASE / "model"
TABLES = BASE / "results" / "tables"

MODEL.mkdir(parents=True, exist_ok=True)
TABLES.mkdir(parents=True, exist_ok=True)


def read_csv(filename):

    with (INVENTORY / filename).open(
        encoding="utf-8-sig"
    ) as f:

        return list(csv.DictReader(f))


def save_csv(filename, rows):

    if not rows:
        return

    path = TABLES / filename

    with path.open(
        "w", newline="", encoding="utf-8"
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(rows[0].keys())
        )

        writer.writeheader()
        writer.writerows(rows)

    print("Saved:", path)


def normalize_interface(node_id, interface):

    if node_id == "FW":
        if interface.startswith("Gi"):
            return interface.replace(
                "Gi", "GigabitEthernet", 1
            )

    if node_id in ("R", "SW"):
        if interface.startswith("e"):
            return interface.replace(
                "e", "Ethernet", 1
            )

    if node_id in ("HR", "FIN", "DMZ"):
        if interface == "e0":
            return "eth0"

    return interface


def main():

    print("=" * 65)
    print("NDT LOGICAL CONFIGURATION MODEL")
    print("MODE: OFFLINE MODEL GENERATION")
    print("=" * 65)

    nodes = read_csv("nodes.csv")
    interfaces = read_csv("interfaces.csv")
    links = read_csv("links.csv")
    mappings = read_csv("mapping.csv")

    mapping = {
        row["node_id"]: row
        for row in mappings
    }

    devices = {}
    networks = defaultdict(list)

    ip_rows = []
    vlan_rows = []
    route_rows = []
    gateway_rows = []
    checks = []

    def check(name, condition, details):

        checks.append({
            "check": name,
            "status": "PASS" if condition else "FAIL",
            "details": details
        })

    # 1. Device model

    for node in nodes:

        node_id = node["node_id"]

        devices[node_id] = {
            "node_id": node_id,
            "name": node["name"],
            "type": node["type"],
            "role": node["role"],
            "virtual_device": mapping[node_id]["virtual_device"],
            "platform": mapping[node_id]["platform"],
            "interfaces": [],
            "routes": [],
            "default_gateway": None
        }

    # 2. Interface and IP model

    for row in interfaces:

        node_id = row["node_id"]
        address = row["ip_address"].strip()
        vlan = row["vlan"].strip()

        item = {
            "inventory_interface": row["interface"],
            "interface": normalize_interface(
                node_id, row["interface"]
            ),
            "mode": row["mode"],
            "vlan": int(vlan) if vlan else None,
            "ip_address": None,
            "prefix_length": None,
            "subnet_mask": None,
            "network": None,
            "address_method": "none",
            "speed_mbps": (
                float(row["speed_mbps"])
                if row["speed_mbps"] else None
            ),
            "mtu": (
                int(row["mtu"])
                if row["mtu"] else None
            )
        }

        if address.upper() == "DHCP":

            item["address_method"] = "dhcp"
            item["deployment_enabled"] = False
            item["reason"] = (
                "NET is an isolated bridge; "
                "DHCP service is not verified"
            )

        elif address:

            ip = ipaddress.ip_interface(address)

            item.update({
                "ip_address": str(ip.ip),
                "prefix_length": ip.network.prefixlen,
                "subnet_mask": str(ip.network.netmask),
                "network": str(ip.network),
                "address_method": "static"
            })

            networks[str(ip.network)].append({
                "node_id": node_id,
                "interface": item["interface"],
                "ip_address": str(ip.ip)
            })

            ip_rows.append({
                "node_id": node_id,
                "interface": item["interface"],
                "ip_address": str(ip.ip),
                "prefix_length": ip.network.prefixlen,
                "subnet_mask": str(ip.network.netmask),
                "network": str(ip.network),
                "vlan": item["vlan"]
            })

        devices[node_id]["interfaces"].append(item)

    # 3. Topology validation

    interface_keys = {
        (row["node_id"], row["interface"])
        for row in interfaces
    }

    for link in links:

        source = (
            link["source"], link["source_port"]
        )

        target = (
            link["target"], link["target_port"]
        )

        check(
            "link_" + link["link_id"],
            source in interface_keys
            and target in interface_keys,
            f"{source} -> {target}"
        )

    # 4. IP uniqueness validation

    all_ips = [
        row["ip_address"]
        for row in ip_rows
    ]

    check(
        "unique_ip_addresses",
        len(all_ips) == len(set(all_ips)),
        f"{len(all_ips)} static IP addresses"
    )

    # 5. VLAN model

    vlan_ids = sorted({
        int(row["vlan"])
        for row in interfaces
        if row["vlan"].strip()
    })

    vlan_names = {
        10: "HR",
        20: "FINANCE"
    }

    devices["SW"]["vlans"] = [
        {
            "vlan_id": vlan,
            "name": vlan_names.get(
                vlan, f"VLAN_{vlan}"
            )
        }
        for vlan in vlan_ids
    ]

    for interface in devices["SW"]["interfaces"]:

        if interface["mode"] == "trunk":

            interface["allowed_vlans"] = vlan_ids

        elif interface["mode"] == "access":

            interface["allowed_vlans"] = [
                interface["vlan"]
            ]

        else:

            interface["allowed_vlans"] = []

        row = {
            "node_id": "SW",
            "interface": interface["interface"],
            "mode": interface["mode"]
        }

        for vlan in vlan_ids:

            row[f"VLAN_{vlan}"] = int(
                vlan in interface["allowed_vlans"]
            )

        vlan_rows.append(row)

    # 6. Endpoint gateway discovery

    fw_interfaces = devices["FW"]["interfaces"]

    for node_id in ("HR", "FIN", "DMZ"):

        endpoint = next(
            item
            for item in devices[node_id]["interfaces"]
            if item["address_method"] == "static"
        )

        candidates = [
            item for item in fw_interfaces
            if item["network"] == endpoint["network"]
        ]

        check(
            f"{node_id}_gateway",
            len(candidates) == 1,
            endpoint["network"]
        )

        if len(candidates) != 1:
            continue

        gateway = candidates[0]["ip_address"]

        devices[node_id]["default_gateway"] = gateway

        gateway_rows.append({
            "node_id": node_id,
            "interface": endpoint["interface"],
            "ip_address": endpoint["ip_address"],
            "network": endpoint["network"],
            "gateway": gateway
        })

    # 7. Firewall logical zones
    # Proposed laboratory parameters, not physical evidence

    zone_parameters = {
        "GigabitEthernet0/0": ("outside", 0),
        "GigabitEthernet0/1.10": ("HR", 100),
        "GigabitEthernet0/1.20": ("FINANCE", 100),
        "GigabitEthernet0/2": ("DMZ", 50)
    }

    for interface in fw_interfaces:

        name = interface["interface"]

        if name in zone_parameters:

            zone, level = zone_parameters[name]

            interface["nameif"] = zone
            interface["security_level"] = level
            interface["parameter_source"] = (
                "proposed_lab_policy"
            )

    # 8. Discover router-firewall transit network

    transit = []

    for r_if in devices["R"]["interfaces"]:

        for fw_if in fw_interfaces:

            if (
                r_if["network"]
                and r_if["network"] == fw_if["network"]
            ):

                transit.append((r_if, fw_if))

    check(
        "router_firewall_transit",
        len(transit) == 1,
        f"{len(transit)} shared networks"
    )

    # 9. Routing model

    if len(transit) == 1:

        r_if, fw_if = transit[0]

        fw_route = {
            "destination": "0.0.0.0/0",
            "next_hop": r_if["ip_address"],
            "out_interface": fw_if["interface"],
            "nameif": fw_if["nameif"],
            "type": "static",
            "source": "derived_topology"
        }

        devices["FW"]["routes"].append(fw_route)

        route_rows.append({
            "node_id": "FW",
            "destination": fw_route["destination"],
            "next_hop": fw_route["next_hop"],
            "out_interface": fw_route["out_interface"],
            "type": "static"
        })

        for interface in fw_interfaces:

            network = interface["network"]

            if not network:
                continue

            if network == fw_if["network"]:
                continue

            route = {
                "destination": network,
                "next_hop": fw_if["ip_address"],
                "out_interface": r_if["interface"],
                "type": "static",
                "source": "derived_topology"
            }

            devices["R"]["routes"].append(route)

            route_rows.append({
                "node_id": "R",
                "destination": network,
                "next_hop": route["next_hop"],
                "out_interface": route["out_interface"],
                "type": "static"
            })

    # 10. Unverified firewall policies

    devices["FW"]["firewall_policy"] = {
        "physical_policy_available": False,
        "acl": [],
        "nat": [],
        "policy_status": "UNVERIFIED",
        "deployment_enabled": False,
        "notes": (
            "Physical ACL and NAT configuration "
            "has not been collected. "
            "Do not generate unrestricted access rules."
        )
    }

    # 11. Linux interface mapping

    for node_id in ("HR", "FIN", "DMZ"):

        devices[node_id]["deployment"] = {
            "console_type": "vnc",
            "ssh_verified": False,
            "persistent_os_verified": False,
            "deployment_enabled": False
        }

    # 12. Network summary

    subnet_rows = []

    for network, members in sorted(networks.items()):

        subnet = ipaddress.ip_network(network)

        subnet_rows.append({
            "network": network,
            "network_address": str(
                subnet.network_address
            ),
            "broadcast_address": str(
                subnet.broadcast_address
            ),
            "subnet_mask": str(subnet.netmask),
            "prefix_length": subnet.prefixlen,
            "usable_hosts": max(
                subnet.num_addresses - 2, 0
            ),
            "configured_interfaces": len(members),
            "members": "; ".join(
                member["node_id"]
                + ":"
                + member["ip_address"]
                for member in members
            )
        })

    # 13. Final configuration model

    failed = sum(
        row["status"] == "FAIL"
        for row in checks
    )

    configuration = {
        "generated_at": (
            datetime.now().astimezone().isoformat()
        ),
        "model_type": "inventory_based_target",
        "physical_configuration_verified": False,
        "deployment_performed": False,
        "deployment_approved": False,
        "validation_status": (
            "PASS" if failed == 0 else "FAIL"
        ),
        "devices": devices,
        "networks": dict(networks),
        "links": links,
        "limitations": [
            "Physical ACL and NAT rules unavailable",
            "Security levels are proposed lab parameters",
            "External DHCP service is not verified",
            "Linux persistent installation not verified",
            "Link capacity, delay, MTU and queue "
            "parameters are not fully measured"
        ]
    }

    output = MODEL / "configuration_model.json"

    output.write_text(
        json.dumps(
            configuration,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    save_csv("ip_address_model.csv", ip_rows)
    save_csv("subnet_model.csv", subnet_rows)
    save_csv("vlan_membership_matrix.csv", vlan_rows)
    save_csv("routing_model.csv", route_rows)
    save_csv("gateway_model.csv", gateway_rows)
    save_csv("configuration_model_validation.csv", checks)

    print("\n" + "=" * 65)
    print("CONFIGURATION MODEL SUMMARY")
    print("=" * 65)

    print("Topology objects:", len(devices))
    print("Configurable devices:", len(devices) - 1)
    print("Inventory interfaces:", len(interfaces))
    print("Static IP addresses:", len(ip_rows))
    print("Subnets:", len(networks))
    print("VLANs:", len(vlan_ids))
    print("Static routes:", len(route_rows))
    print("Endpoint gateways:", len(gateway_rows))
    print("Physical links:", len(links))

    print("\nVALIDATION")

    for row in checks:

        print(
            f"{row['check']:30} | "
            f"{row['status']}"
        )

    print("\nTotal checks:", len(checks))
    print("Passed:", len(checks) - failed)
    print("Failed:", failed)

    print("\nSaved:", output)
    print("ACL/NAT policy: UNVERIFIED")
    print("WAN DHCP: DEFERRED")
    print("Linux deployment: DEFERRED")
    print("No device configuration changes performed.")

    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
