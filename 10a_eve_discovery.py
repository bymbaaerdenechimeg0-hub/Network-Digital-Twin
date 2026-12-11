
from pathlib import Path
from urllib.parse import quote
from getpass import getpass

import csv
import json
import requests


BASE = Path(__file__).resolve().parents[1]

INVENTORY = BASE / "inventory"
MODEL = BASE / "model"
LOGS = BASE / "results" / "logs"

MODEL.mkdir(parents=True, exist_ok=True)
LOGS.mkdir(parents=True, exist_ok=True)

EVE_URL = "http://192.168.131.145"

session = requests.Session()
session.headers.update({
    "Content-Type": "application/json",
    "Accept": "application/json"
})


def api(method, endpoint, **kwargs):

    response = session.request(
        method,
        EVE_URL + endpoint,
        timeout=30,
        **kwargs
    )

    response.raise_for_status()

    result = response.json()

    if result.get("status") != "success":
        raise RuntimeError(result)

    return result.get("data")


def save_json(filename, data):

    path = MODEL / filename

    with path.open("w", encoding="utf-8") as f:
        json.dump(
            data,
            f,
            indent=4,
            ensure_ascii=False
        )

    print(f"Saved: {path}")


def main():

    print("=" * 65)
    print("EVE-NG NETWORK DIGITAL TWIN DISCOVERY")
    print("=" * 65)

    username = input("EVE-NG username: ").strip()
    password = getpass("EVE-NG password: ")

    lab_path = input("Lab path (.unl): ").strip()

    if not lab_path.startswith("/"):
        lab_path = "/" + lab_path

    lab_api = "/api/labs" + quote(
        lab_path,
        safe="/"
    )

    print("\n[1] Authentication")

    api(
        "POST",
        "/api/auth/login",
        json={
            "username": username,
            "password": password,
            "html5": "0"
        }
    )

    print("Authentication SUCCESS")

    try:

        print("\n[2] Laboratory information")

        lab = api("GET", lab_api)

        print(json.dumps(lab, indent=2))

        print("\n[3] Virtual nodes")

        nodes = api(
            "GET",
            lab_api + "/nodes"
        )

        if not isinstance(nodes, dict):
            raise RuntimeError(
                "Unexpected node response format"
            )

        for node_id, node in nodes.items():

            print(
                "ID:", node_id,
                "| Name:", node.get("name"),
                "| Template:", node.get("template"),
                "| Image:", node.get("image"),
                "| Status:", node.get("status")
            )

        print("\n[4] Virtual networks")

        networks = api(
            "GET",
            lab_api + "/networks"
        ) or {}

        for network_id, network in networks.items():

            print(
                "ID:", network_id,
                "| Name:", network.get("name"),
                "| Type:", network.get("type")
            )

        print("\n[5] Interface discovery")

        interfaces = {}

        for node_id, node in nodes.items():

            interface_data = api(
                "GET",
                lab_api
                + f"/nodes/{node_id}/interfaces"
            )

            interfaces[node_id] = interface_data

            print("\nNODE:", node.get("name"))

            print(
                json.dumps(
                    interface_data,
                    indent=2
                )
            )

        print("\n[6] Physical-to-virtual mapping")

        mapping_results = []

        with (
            INVENTORY / "mapping.csv"
        ).open(encoding="utf-8-sig") as f:

            mapping = list(csv.DictReader(f))

        for row in mapping:

            model_id = row["node_id"]
            expected_name = row["virtual_device"]

            objects = (
                networks
                if model_id == "NET"
                else nodes
            )

            matches = [
                (str(object_id), obj)
                for object_id, obj
                in objects.items()
                if obj.get("name") == expected_name
            ]

            if len(matches) == 1:

                object_id, obj = matches[0]

                status = "PASS"

                actual_name = obj.get("name")

            else:

                object_id = ""
                actual_name = ""

                status = (
                    "NOT_FOUND"
                    if not matches
                    else "DUPLICATE"
                )

            result = {
                "model_id": model_id,
                "expected_name": expected_name,
                "eve_id": object_id,
                "eve_name": actual_name,
                "object_type": (
                    "network"
                    if model_id == "NET"
                    else "node"
                ),
                "status": status
            }

            mapping_results.append(result)

            print(
                model_id,
                "->",
                expected_name,
                "| ID:", object_id,
                "|", status
            )

        print("\n[7] Export discovery data")

        save_json("eve_lab.json", lab)
        save_json("eve_nodes.json", nodes)
        save_json("eve_networks.json", networks)
        save_json("eve_interfaces.json", interfaces)

        mapping_path = (
            INVENTORY / "eve_node_mapping.csv"
        )

        with mapping_path.open(
            "w",
            newline="",
            encoding="utf-8"
        ) as f:

            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "model_id",
                    "expected_name",
                    "eve_id",
                    "eve_name",
                    "object_type",
                    "status"
                ]
            )

            writer.writeheader()
            writer.writerows(mapping_results)

        save_json(
            "eve_connection.json",
            {
                "eve_url": EVE_URL,
                "lab_path": lab_path
            }
        )

        passed = sum(
            row["status"] == "PASS"
            for row in mapping_results
        )

        print("\n" + "=" * 65)
        print("DISCOVERY SUMMARY")
        print("=" * 65)

        print("Virtual nodes:", len(nodes))
        print("Networks:", len(networks))
        print("Expected objects:", len(mapping))
        print("Matched objects:", passed)

        print(
            "Mapping result:",
            "PASS"
            if passed == len(mapping)
            else "CHECK REQUIRED"
        )

        print("No topology changes performed.")
        print("=" * 65)

    finally:

        try:
            api("GET", "/api/auth/logout")
        except Exception:
            pass

        session.close()


if __name__ == "__main__":

    try:
        main()

    except (
        requests.RequestException,
        RuntimeError,
        ValueError
    ) as error:

        raise SystemExit(f"ERROR: {error}")
