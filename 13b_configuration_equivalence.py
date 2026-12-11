from pathlib import Path
from datetime import datetime
import importlib.util
import difflib
import hashlib
import json
import csv
import re
import matplotlib.pyplot as plt


BASE = Path(__file__).resolve().parents[1]

RUN_ID = "20261201_012118_395151"

ORDER = ("R", "SW", "FW")

NAMES = {
    "R": "ISP_Router",
    "SW": "SW",
    "FW": "FW"
}

PKI_IDS = {
    "R": "67108912",
    "SW": "67108896"
}

EXPECTED_ADDITIONS = {
    "R": 35,
    "SW": 35,
    "FW": 1
}

PREVIOUS = BASE / "configs" / "persisted"

CURRENT = (
    BASE / "configs" / "post_boot" / RUN_ID
)

SOURCE_REPORT = (
    BASE / "results" / "post_boot" / RUN_ID /
    "post_boot_validation.json"
)

OUTPUT = (
    BASE / "results" /
    "configuration_equivalence" /
    datetime.now().strftime("%Y%m%d_%H%M%S_%f")
)


def load_module(name, filename):

    spec = importlib.util.spec_from_file_location(
        name,
        BASE / "scripts" / filename
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


ios = load_module(
    "ios_persistence",
    "12b_configuration_persistence.py"
)

asa = load_module(
    "asa_persistence",
    "12b3_firewall_final_verification.py"
)


def sha256(text):

    return hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()


def file_hash(path):

    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def read_config(node, directory, filename):

    path = directory / node / filename

    normalize = (
        asa.normalize_asa_config
        if node == "FW"
        else ios.normalize_config
    )

    text = normalize(
        path.read_text(encoding="utf-8")
    )

    if not text.strip():
        raise RuntimeError(
            f"Empty configuration: {path}"
        )

    return text


def get_differences(old, new):

    before = old.splitlines()
    after = new.splitlines()

    matcher = difflib.SequenceMatcher(
        None,
        before,
        after,
        autojunk=False
    )

    added = []
    removed = []

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():

        if tag in ("delete", "replace"):
            removed.extend(before[i1:i2])

        if tag in ("insert", "replace"):
            added.extend(after[j1:j2])

    return added, removed


def verify_ios_additions(node, added, old, new):

    identifier = PKI_IDS[node]

    trustpoint = (
        f"TP-self-signed-{identifier}"
    )

    expected_prefix = [
        f"crypto pki trustpoint {trustpoint}",
        "enrollment selfsigned",
        f"subject-name cn=IOS-Self-Signed-Certificate-{identifier}",
        "revocation-check none",
        f"rsakeypair {trustpoint}",
        "hash sha512",
        f"crypto pki certificate chain {trustpoint}",
        "certificate self-signed 01"
    ]

    lines = [line.strip() for line in added]

    if len(lines) != EXPECTED_ADDITIONS[node]:
        return False

    if lines[:8] != expected_prefix:
        return False

    if lines[-1] != "quit":
        return False

    certificate_data = lines[8:-1]

    if not certificate_data:
        return False

    for line in certificate_data:

        if not re.fullmatch(
            r"[0-9A-Fa-f]+(?:\s+[0-9A-Fa-f]+)*",
            line
        ):
            return False

    if "ip http secure-server" not in old.splitlines():
        return False

    if "ip http secure-server" not in new.splitlines():
        return False

    return True


def verify_firewall_additions(added, old, new):

    lines = [line.strip() for line in added]

    if lines != [
        "no monitor-interface service-module"
    ]:
        return False

    if "no failover" not in old.splitlines():
        return False

    if "no failover" not in new.splitlines():
        return False

    return True


def remove_verified_additions(old, new):

    before = old.splitlines()
    after = new.splitlines()

    matcher = difflib.SequenceMatcher(
        None,
        before,
        after,
        autojunk=False
    )

    result = []

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():

        if tag == "equal":
            result.extend(after[j1:j2])

        elif tag == "insert":
            continue

        else:
            raise RuntimeError(
                "Deletion or replacement detected"
            )

    return "\n".join(result)


def validate_device(node):

    old_running = read_config(
        node,
        PREVIOUS,
        "show_running-config.txt"
    )

    old_startup = read_config(
        node,
        PREVIOUS,
        "show_startup-config.txt"
    )

    new_running = read_config(
        node,
        CURRENT,
        "show_running-config.txt"
    )

    new_startup = read_config(
        node,
        CURRENT,
        "show_startup-config.txt"
    )

    added, removed = get_differences(
        old_running,
        new_running
    )

    strict_match = (
        sha256(old_running) ==
        sha256(new_running)
    )

    startup_match = (
        sha256(old_startup) ==
        sha256(new_startup)
    )

    baseline_agreement = (
        sha256(old_running) ==
        sha256(old_startup)
    )

    no_removed_lines = len(removed) == 0

    if node == "FW":

        approved = verify_firewall_additions(
            added,
            old_running,
            new_running
        )

        classification = (
            "service_module_monitoring"
        )

    else:

        approved = verify_ios_additions(
            node,
            added,
            old_running,
            new_running
        )

        classification = (
            "self_signed_pki_certificate"
        )

    normalized_match = False
    normalized_startup_match = False
    normalized_hash = None

    if no_removed_lines and approved:

        normalized = remove_verified_additions(
            old_running,
            new_running
        )

        normalized_hash = sha256(normalized)

        normalized_match = (
            sha256(old_running) ==
            normalized_hash
        )

        normalized_startup_match = (
            normalized_hash ==
            sha256(new_startup)
        )

    checks = {
        "baseline_running_startup_agreement":
            baseline_agreement,

        "startup_preserved":
            startup_match,

        "no_removed_configuration_lines":
            no_removed_lines,

        "approved_additions_only":
            approved,

        "normalized_running_equivalence":
            normalized_match,

        "normalized_running_startup_agreement":
            normalized_startup_match
    }

    passed = sum(checks.values())

    result = {
        "node": node,
        "device": NAMES[node],
        "previous_lines":
            len(old_running.splitlines()),
        "current_lines":
            len(new_running.splitlines()),
        "added_lines": len(added),
        "removed_lines": len(removed),
        "classification": classification,
        "strict_hash_match": strict_match,
        "previous_sha256": sha256(old_running),
        "current_sha256": sha256(new_running),
        "normalized_sha256": normalized_hash,
        "checks": checks,
        "passed": passed,
        "total": len(checks),
        "status": (
            "PASS"
            if passed == len(checks)
            else "FAIL"
        )
    }

    print("\n" + "=" * 65)
    print("DEVICE:", NAMES[node])
    print("=" * 65)

    print("Previous lines:", result["previous_lines"])
    print("Current lines: ", result["current_lines"])
    print("Added lines:   ", len(added))
    print("Removed lines: ", len(removed))
    print("Classification:", classification)

    print(
        "Strict hash match:",
        "PASS" if strict_match else "FAIL"
    )

    for name, value in checks.items():

        status = "PASS" if value else "FAIL"

        print(f"[{status}] {name}")

    print(
        f"Device result: {passed}/{len(checks)}"
    )

    return result


def generate_figure(results):

    names = [r["device"] for r in results]

    passed = [r["passed"] for r in results]

    failed = [
        r["total"] - r["passed"]
        for r in results
    ]

    fig, ax = plt.subplots(figsize=(9, 5))

    ax.bar(
        names,
        passed,
        label="Passed",
        color="#2E8B57"
    )

    ax.bar(
        names,
        failed,
        bottom=passed,
        label="Failed",
        color="#C0392B"
    )

    for i, row in enumerate(results):

        ax.text(
            i,
            row["total"] + 0.15,
            f'{row["passed"]}/{row["total"]}',
            ha="center"
        )

    ax.set_ylim(0, 7)

    ax.set_ylabel("Number of checks")

    ax.set_title(
        "Post-boot Configuration Equivalence"
    )

    ax.legend()

    fig.tight_layout()

    fig.savefig(
        OUTPUT / "configuration_equivalence.png",
        dpi=300
    )

    plt.close(fig)


def main():

    print("=" * 65)
    print("13b - CONFIGURATION EQUIVALENCE")
    print("=" * 65)

    protected = [SOURCE_REPORT]

    for node in ORDER:

        for directory in (PREVIOUS, CURRENT):

            for filename in (
                "show_running-config.txt",
                "show_startup-config.txt"
            ):

                protected.append(
                    directory / node / filename
                )

    before = {
        str(path): file_hash(path)
        for path in protected
    }

    results = [
        validate_device(node)
        for node in ORDER
    ]

    after = {
        str(path): file_hash(path)
        for path in protected
    }

    preserved = before == after

    total = sum(r["total"] for r in results)
    passed = sum(r["passed"] for r in results)

    status = (
        "PASS"
        if passed == total and preserved
        else "FAIL"
    )

    report = {
        "source_run_id": RUN_ID,
        "source_report": str(SOURCE_REPORT),
        "scope": (
            "Configuration equivalence excluding "
            "explicitly classified post-boot additions"
        ),
        "total_checks": total,
        "passed": passed,
        "failed": total - passed,
        "original_records_preserved": preserved,
        "device_commands_executed": False,
        "end_to_end_validated": False,
        "status": status,
        "devices": results
    }

    OUTPUT.mkdir(
        parents=True,
        exist_ok=False
    )

    with (
        OUTPUT / "configuration_equivalence.json"
    ).open("w", encoding="utf-8") as f:

        json.dump(report, f, indent=2)

    with (
        OUTPUT / "configuration_equivalence.csv"
    ).open(
        "w",
        newline="",
        encoding="utf-8"
    ) as f:

        writer = csv.writer(f)

        writer.writerow([
            "device",
            "check",
            "status"
        ])

        for row in results:

            for name, value in row["checks"].items():

                writer.writerow([
                    row["device"],
                    name,
                    "PASS" if value else "FAIL"
                ])

    generate_figure(results)

    print("\n" + "=" * 65)
    print("CONFIGURATION EQUIVALENCE RESULT")
    print("=" * 65)

    print("Total checks:", total)
    print("Passed:", passed)
    print("Failed:", total - passed)
    print("Original records preserved:", preserved)
    print("Device commands executed: NO")
    print("FINAL STATUS:", status)
    print("Report directory:", OUTPUT)

    if status != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
