
from pathlib import Path
from urllib.parse import quote
from getpass import getpass
from datetime import datetime

import requests
import json
import csv
import sys

BASE = Path(__file__).resolve().parents[1]
MODEL = BASE / "model"
TABLES = BASE / "results" / "tables"
LOGS = BASE / "results" / "logs"

TABLES.mkdir(parents=True, exist_ok=True)
LOGS.mkdir(parents=True, exist_ok=True)

EVE_URL = "http://192.168.131.145"
LAB_PATH = "bsa digital twin.unl"

LAB_API = "/api/labs/" + quote(
    LAB_PATH, safe="/"
)

session = requests.Session()
events = []


def log(message):

    timestamp = datetime.now().isoformat(
        timespec="seconds"
    )

    events.append({
        "timestamp": timestamp,
        "message": message
    })

    print(message)


def api(method, path, payload=None):

    response = session.request(
        method,
        EVE_URL + path,
        json=payload,
        timeout=30
    )

    try:
        body = response.json()

    except ValueError:
        raise RuntimeError(
            f"Invalid API response: {response.text[:500]}"
        )

    if (
        not response.ok
        or body.get("status") != "success"
    ):
        raise RuntimeError(
            f"{method} {path}: {body}"
        )

    return body.get("data", body)


def get_nodes():

    return api(
        "GET",
        LAB_API + "/nodes"
    )


def get_networks():

    return api(
        "GET",
        LAB_API + "/networks"
    )


def get_interfaces(node_id):

    return api(
        "GET",
        LAB_API + f"/nodes/{node_id}/interfaces"
    )


def find_port(endpoint):

    node_id = endpoint["eve_id"]
    interface_name = endpoint["interface_name"]

    data = get_interfaces(node_id)

    ethernet = data["ethernet"]

    if isinstance(ethernet, list):
        items = enumerate(ethernet)
    else:
        items = ethernet.items()

    matches = [
        (str(port_id), port)
        for port_id, port in items
        if port["name"] == interface_name
    ]

    if len(matches) != 1:
        raise RuntimeError(
            f"Interface lookup failed: "
            f"{node_id}/{interface_name}"
        )

    port_id, port = matches[0]

    expected_id = str(endpoint["interface_id"])

    if port_id != expected_id:
        raise RuntimeError(
            f"Interface ID changed: "
            f"{interface_name}"
        )

    return port_id, int(
        port.get("network_id", 0)
    )


def check_stopped():

    nodes = get_nodes()

    for node in nodes.values():

        if int(node["status"]) != 0:
            raise RuntimeError(
                f"Node is running: {node['name']}"
            )

    return nodes


def find_network(name):

    matches = [
        (int(net_id), net)
        for net_id, net in get_networks().items()
        if net["name"] == name
    ]

    if len(matches) > 1:
        raise RuntimeError(
            f"Duplicate network name: {name}"
        )

    if not matches:
        return None

    network_id, network = matches[0]

    if network["type"] != "bridge":
        raise RuntimeError(
            f"Not a bridge: {name}"
        )

    return network_id


def create_network(name):

    network_id = find_network(name)

    if network_id is not None:
        log(
            f"Reusing network: {name} "
            f"ID={network_id}"
        )
        return network_id

    before = get_networks()

    payload = {
        "name": name,
        "type": "bridge",
        "count": 1,
        "left": 500,
        "top": 200,
        "icon": "01-Cloud-Default.svg",
        "visibility": 1
    }

    print("\nPOST PAYLOAD:")
    print(json.dumps(payload, indent=4))

    response = api(
        "POST",
        LAB_API + "/networks",
        payload
    )

    print("\nAPI RESPONSE:")
    print(json.dumps(response, indent=4))

    after = get_networks()

    print("\nNETWORKS AFTER:")
    print(json.dumps(after, indent=4))

    network_id = find_network(name)

    if network_id is None:

        added_ids = set(after) - set(before)

        print("New network IDs:", added_ids)

        raise RuntimeError(
            f"Network creation not verified: {name}"
        )

    log(
        f"Created network: {name} "
        f"ID={network_id}"
    )

    return network_id


def connect_endpoint(endpoint, network_id):

    if endpoint["object_type"] == "network":

        if int(endpoint["eve_id"]) != network_id:
            raise RuntimeError(
                "Existing network ID mismatch"
            )

        return

    node_id = endpoint["eve_id"]

    port_id, current_network = find_port(endpoint)

    name = (
        endpoint["eve_name"]
        + ":"
        + endpoint["interface_name"]
    )

    if current_network == network_id:

        log(f"  Already connected: {name}")
        return

    if current_network != 0:
        raise RuntimeError(
            f"Port occupied: {name} "
            f"network={current_network}"
        )

    api(
        "PUT",
        LAB_API + f"/nodes/{node_id}/interfaces",
        {
            port_id: str(network_id)
        }
    )

    _, actual_network = find_port(endpoint)

    if actual_network != network_id:
        raise RuntimeError(
            f"Connection verification failed: {name}"
        )

    log(
        f"  Connected: {name} "
        f"-> network {network_id}"
    )


def verify_members(network_id, expected):

    actual = set()

    for node_id in get_nodes():

        data = get_interfaces(node_id)
        ethernet = data["ethernet"]

        items = (
            enumerate(ethernet)
            if isinstance(ethernet, list)
            else ethernet.items()
        )

        for port_id, port in items:

            if int(port.get("network_id", 0)) == network_id:

                actual.add((
                    str(node_id),
                    str(port_id)
                ))

    if actual != expected:
        raise RuntimeError(
            f"Unexpected network members: "
            f"network={network_id}, "
            f"expected={expected}, actual={actual}"
        )


def main():

    print("=" * 65)
    print("NDT AUTOMATED LINK DEPLOYMENT")
    print("=" * 65)

    with (
        MODEL / "eve_link_plan.json"
    ).open(encoding="utf-8") as f:

        plan = json.load(f)

    if len(plan) != 6:
        raise RuntimeError(
            "Expected exactly six links"
        )

    username = input(
        "EVE-NG username [admin]: "
    ).strip() or "admin"

    password = getpass(
        "EVE-NG password: "
    )

    api(
        "POST",
        "/api/auth/login",
        {
            "username": username,
            "password": password,
            "html5": "-1"
        }
    )

    log("[1] Authentication SUCCESS")

    lab = api("GET", LAB_API)

    with (
        MODEL / "eve_lab.json"
    ).open(encoding="utf-8") as f:
        discovered_lab = json.load(f)

    if lab["id"] != discovered_lab["id"]:
        raise RuntimeError("Lab UUID mismatch")

    if int(lab.get("lock", 0)) != 0:
        raise RuntimeError("Laboratory is locked")

    nodes = check_stopped()

    log("[2] All nodes are stopped")

    # Read-only preflight validation

    for link in plan:

        planned_network = find_network(
            link["network_name"]
        )

        if (
            not link["create_network"]
            and planned_network is None
        ):
            raise RuntimeError(
                "Existing NET network is missing"
            )

        allowed_members = set()

        for side in ("source", "target"):

            endpoint = link[side]

            if endpoint["object_type"] == "network":

                if planned_network != int(endpoint["eve_id"]):
                    raise RuntimeError(
                        "NET ID mismatch"
                    )

                continue

            node_id = str(endpoint["eve_id"])

            if nodes[node_id]["name"] != endpoint["eve_name"]:
                raise RuntimeError(
                    "Node mapping changed"
                )

            port_id, current = find_port(endpoint)

            if current != 0 and current != planned_network:
                raise RuntimeError(
                    f"Port already occupied: "
                    f"{endpoint['eve_name']}"
                )

            if current != 0:
                allowed_members.add((node_id, port_id))

        if planned_network is not None:
            verify_members(
                planned_network,
                allowed_members
            )

        log(
            f"  {link['link_id']} preflight PASS"
        )

    log("[3] Preflight validation SUCCESS")

    print("\nTarget lab:", LAB_PATH)
    print("Expected links:", len(plan))
    print("This operation modifies the EVE-NG lab.")

    confirmation = input(
        "Type APPLY to create links: "
    )

    if confirmation != "APPLY":

        log("Cancelled. No changes performed.")
        return

    check_stopped()

    results = []

    # Deploy links

    log("\n[4] Deploying links")

    for link in plan:

        log(
            f"\n[{link['link_id']}] "
            f"{link['source']['eve_name']} "
            f"<--> {link['target']['eve_name']}"
        )

        if link["create_network"]:

            network_id = create_network(
                link["network_name"]
            )

        else:

            network_id = find_network(
                link["network_name"]
            )

            if network_id is None:
                raise RuntimeError(
                    "Existing NET is missing"
                )

        connect_endpoint(
            link["source"],
            network_id
        )

        connect_endpoint(
            link["target"],
            network_id
        )

        expected = {
            (
                str(link[side]["eve_id"]),
                str(link[side]["interface_id"])
            )
            for side in ("source", "target")
            if link[side]["object_type"] == "node"
        }

        verify_members(network_id, expected)

        results.append({
            "LinkID": link["link_id"],
            "Source": link["source"]["eve_name"],
            "SourceInterface":
                link["source"]["interface_name"],
            "Target": link["target"]["eve_name"],
            "TargetInterface":
                link["target"]["interface_name"],
            "NetworkName": link["network_name"],
            "NetworkID": network_id,
            "Status": "VERIFIED"
        })

        log(
            f"  {link['link_id']} VERIFIED"
        )

    # Export actual topology

    topology = api(
        "GET",
        LAB_API + "/topology"
    )

    with (
        MODEL / "eve_deployed_topology.json"
    ).open("w", encoding="utf-8") as f:

        json.dump(
            topology,
            f,
            indent=4,
            ensure_ascii=False
        )

    with (
        MODEL / "eve_deployed_networks.json"
    ).open("w", encoding="utf-8") as f:

        json.dump(
            get_networks(),
            f,
            indent=4
        )

    actual_interfaces = {
        node_id: get_interfaces(node_id)
        for node_id in get_nodes()
    }

    with (
        MODEL / "eve_deployed_interfaces.json"
    ).open("w", encoding="utf-8") as f:

        json.dump(
            actual_interfaces,
            f,
            indent=4
        )

    csv_path = (
        TABLES / "eve_link_deployment.csv"
    )

    with csv_path.open(
        "w",
        encoding="utf-8",
        newline=""
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(results[0].keys())
        )

        writer.writeheader()
        writer.writerows(results)

    verified = len(results)
    total = len(plan)

    print("\n" + "=" * 65)
    print("LINK DEPLOYMENT SUMMARY")
    print("=" * 65)

    log(f"Expected links: {total}")
    log(f"Verified links: {verified}")
    log(
        f"Link matching: "
        f"{100 * verified / total:.2f}%"
    )

    log("Result: SUCCESS")

    print("\nSaved:", csv_path)

    print("All nodes remain stopped.")
    print("=" * 65)


if __name__ == "__main__":

    try:
        main()

    except Exception as error:

        log(f"ERROR: {error}")

        print(
            "Deployment stopped. "
            "Partial changes may exist. "
            "Inspect the lab before retrying."
        )

        sys.exit(1)

    finally:

        with (
            LOGS / "eve_link_deployment_log.json"
        ).open("w", encoding="utf-8") as f:

            json.dump(events, f, indent=4)

        session.close()
