
from pathlib import Path
import csv
import json
import sys

BASE = Path(__file__).resolve().parents[1]

INVENTORY = BASE / "inventory"
MODEL = BASE / "model"
TABLES = BASE / "results" / "tables"

TABLES.mkdir(parents=True, exist_ok=True)


def read_csv(path):
    with path.open(encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def read_json(path):
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def main():

    print("=" * 65)
    print("NDT AUTOMATED TOPOLOGY BUILDER")
    print("MODE: DRY RUN")
    print("=" * 65)

    # 1. Load physical and virtual models

    links = read_csv(INVENTORY / "links.csv")
    mappings = read_csv(INVENTORY / "mapping.csv")

    nodes = read_json(MODEL / "eve_nodes.json")
    networks = read_json(MODEL / "eve_networks.json")
    interfaces = read_json(MODEL / "eve_interfaces.json")

    # 2. Check node status

    for node_id, node in nodes.items():

        if int(node["status"]) != 0:
            raise RuntimeError(
                f"Node must be stopped: {node['name']}"
            )

    print("\n[1] All virtual nodes are stopped")

    # 3. Physical-to-virtual mapping

    mapping = {}

    print("\n[2] Physical-to-virtual mapping")

    for row in mappings:

        model_id = row["node_id"]
        virtual_name = row["virtual_device"]

        object_type = (
            "network" if model_id == "NET" else "node"
        )

        objects = (
            networks if object_type == "network" else nodes
        )

        matches = [
            (str(obj_id), obj)
            for obj_id, obj in objects.items()
            if obj["name"] == virtual_name
        ]

        if len(matches) != 1:
            raise RuntimeError(
                f"Mapping failed: {model_id} -> {virtual_name}"
            )

        eve_id, obj = matches[0]

        mapping[model_id] = {
            "model_id": model_id,
            "eve_name": virtual_name,
            "eve_id": eve_id,
            "object_type": object_type
        }

        print(
            f"{model_id} -> {virtual_name} "
            f"| ID: {eve_id} | PASS"
        )

    # 4. Validate interfaces

    used_ports = set()

    def endpoint(model_id, port_name):

        obj = mapping[model_id]

        if obj["object_type"] == "network":

            network = networks[obj["eve_id"]]

            if network["type"] != "bridge":
                raise RuntimeError(
                    "NET must be an isolated bridge"
                )

            return {
                **obj,
                "interface_name": port_name,
                "interface_id": None,
                "network_id": int(obj["eve_id"])
            }

        ethernet = interfaces[obj["eve_id"]]["ethernet"]

        if isinstance(ethernet, list):
            items = enumerate(ethernet)

        elif isinstance(ethernet, dict):
            items = ethernet.items()

        else:
            raise RuntimeError(
                "Unknown interface format"
            )

        matches = [
            (str(port_id), port)
            for port_id, port in items
            if port["name"] == port_name
        ]

        if len(matches) != 1:
            raise RuntimeError(
                f"Interface not found: {model_id}/{port_name}"
            )

        port_id, port = matches[0]

        network_id = int(port.get("network_id", 0))

        if network_id != 0:
            raise RuntimeError(
                f"Port already connected: "
                f"{model_id}/{port_name}"
            )

        key = (obj["eve_id"], port_id)

        if key in used_ports:
            raise RuntimeError(
                f"Duplicate interface: {key}"
            )

        used_ports.add(key)

        return {
            **obj,
            "interface_name": port_name,
            "interface_id": port_id,
            "network_id": network_id
        }

    # 5. Generate topology link plan

    print("\n[3] Topology link planning")

    plan = []

    for link in links:

        source = endpoint(
            link["source"],
            link["source_port"]
        )

        target = endpoint(
            link["target"],
            link["target_port"]
        )

        existing_network = (
            source["object_type"] == "network"
            or target["object_type"] == "network"
        )

        network_name = (
            "NET"
            if existing_network
            else f"NDT_{link['link_id']}"
        )

        plan.append({
            "link_id": link["link_id"],
            "source": source,
            "target": target,
            "network_name": network_name,
            "create_network": not existing_network,
            "status": "READY"
        })

        print(
            f"[{link['link_id']}] "
            f"{source['eve_name']}:"
            f"{source['interface_name']} "
            f"<--> "
            f"{target['eve_name']}:"
            f"{target['interface_name']} "
            f"| READY"
        )

    # 6. Export JSON

    json_path = MODEL / "eve_link_plan.json"

    with json_path.open("w", encoding="utf-8") as f:
        json.dump(
            plan,
            f,
            indent=4,
            ensure_ascii=False
        )

    # 7. Export CSV

    csv_path = TABLES / "eve_link_plan.csv"

    with csv_path.open(
        "w",
        encoding="utf-8",
        newline=""
    ) as f:

        writer = csv.writer(f)

        writer.writerow([
            "LinkID",
            "Source",
            "SourceID",
            "SourceInterface",
            "SourceInterfaceID",
            "Target",
            "TargetID",
            "TargetInterface",
            "TargetInterfaceID",
            "NetworkName",
            "CreateNetwork",
            "Status"
        ])

        for row in plan:

            s = row["source"]
            t = row["target"]

            writer.writerow([
                row["link_id"],
                s["model_id"],
                s["eve_id"],
                s["interface_name"],
                s["interface_id"],
                t["model_id"],
                t["eve_id"],
                t["interface_name"],
                t["interface_id"],
                row["network_name"],
                row["create_network"],
                row["status"]
            ])

    # 8. Summary

    print("\n" + "=" * 65)
    print("TOPOLOGY PLAN SUMMARY")
    print("=" * 65)

    print("Expected objects:", len(mappings))
    print("Matched objects:", len(mapping))
    print("Expected links:", len(links))
    print("Validated links:", len(plan))

    print(
        "New bridge networks:",
        sum(row["create_network"] for row in plan)
    )

    print("Existing NET network: 1")
    print("Result: READY")

    print("\nSaved:", json_path)
    print("Saved:", csv_path)

    print("\nNo EVE-NG changes performed.")
    print("=" * 65)


if __name__ == "__main__":

    try:
        main()

    except Exception as error:
        print("ERROR:", error)
        sys.exit(1)
