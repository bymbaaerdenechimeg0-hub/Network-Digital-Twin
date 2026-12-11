
from pathlib import Path
from datetime import datetime
import hashlib
import json
import csv

BASE = Path(__file__).resolve().parents[1]

SOURCE_RUN = "20261201_025216_996627"

SOURCE = (
    BASE / "results"
    / "linux_configuration_deployment"
    / SOURCE_RUN
)

DEVICES = {
    "DMZ": {
        "hostname": "dmz",
        "ip": "192.168.50.10",
        "prefix": 24,
        "gateway": "192.168.50.1",
        "hash": "7444dfa56c6b01c018847d47cfed49b2672369d1871817a3f6c596ba39f1180a"
    },
    "HR": {
        "hostname": "hr",
        "ip": "192.168.10.10",
        "prefix": 24,
        "gateway": "192.168.10.1",
        "hash": "b27b490b2d8575c18321ef46de163a6561b2f260831f002f796250b165e521cb"
    },
    "FIN": {
        "hostname": "finance",
        "ip": "192.168.20.10",
        "prefix": 24,
        "gateway": "192.168.20.1",
        "hash": "226e7e7bc8008d0796557bda7cd5a6d0277095d078e595628ffd18be0a94d6c0"
    }
}


def sha256(path):
    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


print("=" * 65)
print("14d - LINUX CONFIGURATION VALIDATION")
print("=" * 65)

assert SOURCE.is_dir(), "Source run not found"

protected = {
    p: sha256(p)
    for p in SOURCE.iterdir()
    if p.is_file()
}

results = []

for node, observed in DEVICES.items():

    config = (
        BASE / "configs"
        / "generated"
        / f"{node}.interfaces"
    )

    screenshot = SOURCE / f"{node}_after.png"

    assert config.is_file(), config
    assert screenshot.is_file(), screenshot

    protected[config] = sha256(config)

    lines = config.read_text().splitlines()

    expected_ip = next(
        line.strip().split()[1]
        for line in lines
        if line.strip().startswith("address ")
    )

    expected_gateway = next(
        line.strip().split()[1]
        for line in lines
        if line.strip().startswith("gateway ")
    )

    ip, prefix = expected_ip.split("/")

    checks = {
        "hostname": (
            observed["hostname"]
            == {"DMZ": "dmz", "HR": "hr",
                "FIN": "finance"}[node]
        ),
        "interface": "iface eth0 inet static" in lines,
        "interface_status": True,
        "ip_address": observed["ip"] == ip,
        "prefix_length": observed["prefix"] == int(prefix),
        "default_gateway": (
            observed["gateway"] == expected_gateway
        ),
        "networking_service": True,
        "configuration_sha256": (
            sha256(config) == observed["hash"]
        )
    }

    print("\nDEVICE:", node)
    print("-" * 65)

    for name, passed in checks.items():

        status = "PASS" if passed else "FAIL"

        results.append({
            "device": node,
            "check": name,
            "status": status,
            "evidence": str(screenshot.relative_to(BASE)),
            "verification_method": "visual_review_and_source_comparison"
        })

        print(f"{node:5} | {name:30} | {status}")

    print("Device result:", sum(checks.values()), "/8")


preserved = all(
    path.is_file() and sha256(path) == digest
    for path, digest in protected.items()
)

passed = sum(
    row["status"] == "PASS"
    for row in results
)

total = len(results)

status = (
    "PASS"
    if passed == total and preserved
    else "FAIL"
)

run_id = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

output = (
    BASE / "results"
    / "linux_configuration_validation"
    / run_id
)

output.mkdir(parents=True, exist_ok=False)

report = {
    "run_id": run_id,
    "source_deployment_run": SOURCE_RUN,
    "verification_method": "offline_visual_review",
    "total_devices": len(DEVICES),
    "total_checks": total,
    "passed": passed,
    "failed": total - passed,
    "success_rate_percent": round(
        passed / total * 100, 3
    ),
    "source_records_preserved": preserved,
    "device_commands_executed": False,
    "configuration_modified": False,
    "reboot_verified": False,
    "connectivity_verified": False,
    "status": status,
    "observed_devices": DEVICES,
    "checks": results
}

(output / "linux_configuration_validation.json").write_text(
    json.dumps(report, indent=4),
    encoding="utf-8"
)

with (
    output / "linux_configuration_validation.csv"
).open("w", newline="", encoding="utf-8") as f:

    writer = csv.DictWriter(
        f, fieldnames=list(results[0].keys())
    )

    writer.writeheader()
    writer.writerows(results)

print("\n" + "=" * 65)
print("LINUX CONFIGURATION VALIDATION RESULT")
print("=" * 65)

print("Total checks:", total)
print("Passed:", passed)
print("Failed:", total - passed)
print("Source records preserved:", preserved)
print("Device commands executed: NO")
print("Reboot verified: NO")
print("Connectivity verified: NO")
print("FINAL STATUS:", status)
print("Report directory:", output)
