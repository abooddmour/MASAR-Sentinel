# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Summarise a ZAP JSON report as a Markdown table, highest risk first.

    python tools/zap_summary.py zap/zap-report.json
"""

import json
import sys
from pathlib import Path

ORDER = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}


def main(path):
    report = json.loads(Path(path).read_text(encoding="utf-8"))
    alerts = [alert for site in report.get("site", []) for alert in site.get("alerts", [])]
    alerts.sort(key=lambda alert: (-int(alert.get("riskcode", 0)), alert.get("name", "")))
    counts = {name: sum(1 for alert in alerts if ORDER.get(str(alert.get("riskcode"))) == name) for name in ORDER.values()}
    print("## ZAP baseline: hardened edition\n")
    print(" | ".join(f"{name}: {count}" for name, count in counts.items()) + "\n")
    print("| Risk | Alert | Plugin | Instances |")
    print("|---|---|---|---|")
    for alert in alerts:
        print(f"| {ORDER.get(str(alert.get('riskcode')), '?')} | {alert.get('name')} | {alert.get('pluginid')} | "
              f"{len(alert.get('instances', []))} |")


if __name__ == "__main__":
    main(sys.argv[1])
