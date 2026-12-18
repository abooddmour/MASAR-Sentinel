# Copyright (c) 2026 Abdel Rahman Wasfi Aldmour (Abood Dmour). All rights reserved. See LICENSE.
"""Evidence vault: a manifest of SHA-256 digests guards every file the console shows.

Files are read with the same bounded checks (regular file, single link, size limit,
unchanged between stat and read) and are parsed only after their digest matches.
"""

import hashlib
import json
import os
import re
import stat
from datetime import datetime
from pathlib import Path

REPORT_FILE = "purple-report.json"
REPORT_VERSION = 2


def _unique_json_object(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return values


def read_vault_file(path, limit=10_000_000):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_size > limit:
        raise ValueError("Expected a single regular file within the vault size limit")
    with path.open("rb") as stream:
        if not os.path.samestat(metadata, os.fstat(stream.fileno())):
            raise ValueError("Vault file changed while opening")
        content = stream.read(limit + 1)
    if len(content) != metadata.st_size:
        raise ValueError("Vault file changed while reading")
    return content


def verified_artifact(directory, item):
    try:
        content = read_vault_file(Path(directory) / item["file"])
    except (OSError, ValueError):
        return None
    if hashlib.sha256(content).hexdigest() != item["sha256"]:
        return None
    return content


def manifest_entries(directory):
    raw = read_vault_file(Path(directory) / "manifest.json", 256_000)
    manifest = json.loads(raw, object_pairs_hook=_unique_json_object)
    if manifest.get("algorithm") != "SHA-256" or manifest.get("version") not in (1, 2):
        raise ValueError("Unsupported evidence manifest")
    entries = manifest["files"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= 99:
        raise ValueError("Invalid evidence inventory")
    identifiers, filenames = set(), {"manifest.json"}
    for item in entries:
        name, key = item["file"], item["id"]
        if (
            not isinstance(name, str) or not isinstance(key, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", name)
            or name.endswith(".")
            or re.fullmatch(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]", name.split(".")[0], re.I)
            or name.lower() in filenames
            or not re.fullmatch(r"EV-(?:0[1-9]|[1-9][0-9])", key)
            or key in identifiers
            or not re.fullmatch(r"[a-f0-9]{64}", str(item["sha256"]))
            or not isinstance(item["timestamp"], str)
        ):
            raise ValueError("Invalid or ambiguous evidence entry")
        if datetime.fromisoformat(item["timestamp"]).tzinfo is None:
            raise ValueError("Evidence timestamp needs a time zone")
        identifiers.add(key)
        filenames.add(name.lower())
    return entries, hashlib.sha256(raw).hexdigest()


def _require(mapping, kinds):
    if not isinstance(mapping, dict):
        raise ValueError("Expected an object")
    for key, kind in kinds.items():
        value = mapping[key]
        if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
            raise ValueError(f"Field {key!r} has the wrong type")


def _validate_report(report):
    """Check every field the console renders, so a sealed but malformed report is refused."""
    _require(report, {"version": int, "finished": str, "commit": str, "summary": dict, "ledgers": dict,
                      "scenarios": list, "defences": list})
    if report["version"] != REPORT_VERSION:
        raise ValueError("Unsupported report version")
    if not report["scenarios"] or not report["defences"] or not report["ledgers"]:
        raise ValueError("Report without results")
    _require(report["summary"], {key: int for key in ("total", "range_exploited", "hardened_blocked",
                                                      "hardened_detected", "defences_total", "defences_held")}
             | {"passed": bool})
    for row in report["scenarios"]:
        _require(row, {"code": str, "title": str, "verdict": str, "wstg": str, "cwe": str, "control": str,
                       "detected_rules": list, "range": dict, "hardened": dict})
        _require(row["range"], {"exploited": bool, "incidents": list})
        _require(row["hardened"], {"exploited": bool})
        for incident in row["range"]["incidents"]:
            _require(incident, {"rule": str})
    for row in report["defences"]:
        _require(row, {"code": str, "title": str, "verdict": str, "expected_rules": list})
    for ledger in report["ledgers"].values():
        _require(ledger, {"events": int, "intact": bool, "head_hash": str})


def load_evidence(directory):
    """Return the inventory with a per-file verdict and, when it verifies, the purple report."""
    directory = Path(directory)
    result = {"files": [], "report": None, "available": False, "seal": None}
    try:
        entries, seal = manifest_entries(directory)
        report_bytes = None
        for item in entries:
            content = verified_artifact(directory, item)
            result["files"].append(dict(item, valid=content is not None))
            if content is not None and item["file"] == REPORT_FILE:
                report_bytes = content
        result["seal"] = seal
        if report_bytes is not None and all(item["valid"] for item in result["files"]):
            # Only parse bytes that already passed the digest check.
            report = json.loads(report_bytes, object_pairs_hook=_unique_json_object)
            _validate_report(report)
            result["report"] = report
            result["available"] = True
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
        return {"files": result["files"] if result["seal"] else [], "report": None,
                "available": False, "seal": result["seal"]}
    return result
