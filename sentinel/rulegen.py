# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Detection as code: the engine's rule catalogue rendered as Sigma, Wazuh and an ATT&CK Navigator layer.

The files under ``detections/`` are written by ``flask --app sentinel export-detections`` and a
test checks that they are byte-for-byte what this module produces, so the shipped content can
never drift from the rules that the console actually runs.
"""

import json
import uuid
from pathlib import Path

from .detection import RULES

AUTHOR = "Abdel Rahman Wasfi Fawwaz Aldhmour"
DATE = "2026-12-18"
REFERENCE = "https://github.com/abooddmour/MASAR-Sentinel/blob/main/docs/DETECTIONS.md"
NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/abooddmour/MASAR-Sentinel/detections")
GROUP_FIELD = {"actor": "user.id", "client": "source.ip"}
WAZUH_LEVEL = {"Low": 5, "Medium": 8, "High": 11, "Critical": 14}
WAZUH_BASE = 100700
WAZUH_EVENT_BASE = 100710
WAZUH_RULE_BASE = 100750


def slug(text):
    return text.lower().replace(" ", "-")


def correlated(rule):
    """Rules that count events over a window need a base rule plus a Sigma correlation."""
    return rule.kind == "distinct" or (rule.kind == "threshold" and rule.threshold > 1)


def rule_uuid(rule, part):
    return str(uuid.uuid5(NAMESPACE, f"{rule.id}/{part}"))


def events_in_order():
    seen = []
    for rule in RULES:
        for event in rule.events:
            if event not in seen:
                seen.append(event)
    return seen


def _detection_block(rule, name=None, title=None):
    lines = [f"title: {title}", f"id: {rule_uuid(rule, 'base' if name else 'rule')}"]
    if name:
        lines.append(f"name: {name}")
    lines += [
        "status: test",
        f"description: {rule.rationale}",
        "references:",
        f"    - {REFERENCE}",
        f"author: {AUTHOR}",
        f"date: {DATE}",
        "tags:",
        f"    - attack.{slug(rule.tactic)}",
        f"    - attack.{rule.technique.lower()}",
        "logsource:",
        "    product: masar_sentinel",
        "    service: audit",
        "    definition: ECS JSON lines from `flask --app sentinel export-audit --ecs`",
        "detection:",
        "    selection:",
        "        event.dataset: masar.audit",
    ]
    if len(rule.events) == 1:
        lines.append(f"        event.action: {rule.events[0]}")
    else:
        lines.append("        event.action:")
        lines += [f"            - {event}" for event in rule.events]
    lines += [
        "    condition: selection",
        "falsepositives:",
        "    - Authorised testing with the purple run or a scoped penetration test",
        f"level: {rule.severity.lower()}",
    ]
    return lines


def sigma(rule):
    """One Sigma document, or a base rule and a correlation rule for counted patterns."""
    if not correlated(rule):
        return "\n".join(_detection_block(rule, title=f"MASAR Sentinel {rule.id} - {rule.title}")) + "\n"
    name = f"masar_{rule.id.lower().replace('-', '_')}_base"
    lines = _detection_block(rule, name=name, title=f"MASAR Sentinel {rule.id} base event - {rule.events[0]}")
    lines += [
        "---",
        f"title: MASAR Sentinel {rule.id} - {rule.title}",
        f"id: {rule_uuid(rule, 'correlation')}",
        "status: test",
        f"description: {rule.rationale}",
        f"author: {AUTHOR}",
        f"date: {DATE}",
        "correlation:",
        f"    type: {'value_count' if rule.kind == 'distinct' else 'event_count'}",
        "    rules:",
        f"        - {name}",
        "    group-by:",
        f"        - {GROUP_FIELD[rule.group_by]}",
        f"    timespan: {rule.window // 60}m",
        "    condition:",
    ]
    if rule.kind == "distinct":
        lines.append(f"        field: masar.detail.{rule.distinct}")
    lines += [f"        gte: {rule.threshold}", f"level: {rule.severity.lower()}"]
    return "\n".join(lines) + "\n"


def wazuh():
    """Wazuh 4.x rules: one rule per ledger event, then one per detection."""
    event_ids = {event: WAZUH_EVENT_BASE + index for index, event in enumerate(events_in_order())}
    out = [
        "<!-- MASAR Sentinel detection rules for Wazuh 4.x. Ingest the ECS export (one JSON object per line)",
        "     with <localfile><log_format>json</log_format>. IDs 100700-100799 are reserved for this project. -->",
        '<group name="masar_sentinel,web,">',
        "",
        f'  <rule id="{WAZUH_BASE}" level="2">',
        "    <decoded_as>json</decoded_as>",
        '    <field name="event.dataset">^masar.audit$</field>',
        "    <description>MASAR Sentinel audit event</description>",
        "  </rule>",
        "",
    ]
    for event, rule_id in event_ids.items():
        out += [
            f'  <rule id="{rule_id}" level="3">',
            f"    <if_sid>{WAZUH_BASE}</if_sid>",
            f'    <field name="event.action">^{event.replace(".", chr(92) + ".")}$</field>',
            f"    <description>MASAR Sentinel: {event}</description>",
            "  </rule>",
            "",
        ]
    for index, rule in enumerate(RULES):
        sources = ",".join(str(event_ids[event]) for event in rule.events)
        level = WAZUH_LEVEL[rule.severity]
        if correlated(rule):
            out += [
                f'  <rule id="{WAZUH_RULE_BASE + index}" level="{level}" frequency="{rule.threshold}" '
                f'timeframe="{rule.window}">',
                f"    <if_matched_sid>{sources}</if_matched_sid>",
                f"    <same_field>{GROUP_FIELD[rule.group_by]}</same_field>",
            ]
            if rule.kind == "distinct":
                out.append(f"    <different_field>masar.detail.{rule.distinct}</different_field>")
            out.append(f"    <description>{rule.id} {rule.title}: {rule.threshold} or more within "
                       f"{rule.window // 60} minutes</description>")
        else:
            out += [f'  <rule id="{WAZUH_RULE_BASE + index}" level="{level}">', f"    <if_sid>{sources}</if_sid>",
                    f"    <description>{rule.id} {rule.title}</description>"]
        out += ["    <mitre>", f"      <id>{rule.technique}</id>", "    </mitre>",
                f"    <group>{rule.id.lower()},</group>", "  </rule>", ""]
    out.append("</group>")
    return "\n".join(out) + "\n"


def navigator_layer():
    """An ATT&CK Navigator layer: every technique the engine watches, scored by rule count."""
    techniques = {}
    for rule in RULES:
        key = (rule.technique, slug(rule.tactic))
        techniques.setdefault(key, []).append(rule)
    entries = []
    for (technique, tactic), rules in sorted(techniques.items()):
        entries.append({
            "techniqueID": technique,
            "tactic": tactic,
            "score": len(rules),
            "color": "",
            "comment": "; ".join(f"{rule.id} {rule.title} ({rule.severity})" for rule in rules),
            "enabled": True,
            "metadata": [{"name": rule.id, "value": rule.rationale} for rule in rules],
            "showSubtechniques": "." in technique,
        })
    layer = {
        "name": "MASAR Sentinel detection coverage",
        "versions": {"layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"{len(RULES)} detection rules from the MASAR Sentinel engine, mapped to MITRE ATT&CK. "
                       "Score is the number of rules that cover the technique.",
        "sorting": 3,
        "layout": {"layout": "side", "showName": True, "showID": True},
        "hideDisabled": False,
        "techniques": entries,
        "gradient": {"colors": ["#2c3835", "#d4a24c"], "minValue": 0,
                     "maxValue": max(len(rules) for rules in techniques.values())},
        "legendItems": [{"label": "Covered by a MASAR Sentinel rule", "color": "#d4a24c"}],
        "metadata": [{"name": "source", "value": REFERENCE}],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#1b2422",
        "selectTechniquesAcrossTactics": False,
        "selectSubtechniquesWithParent": False,
    }
    return json.dumps(layer, indent=2, ensure_ascii=False) + "\n"


def render():
    """Every generated file, as {relative path: text}."""
    files = {f"sigma/{rule.sigma}": sigma(rule) for rule in RULES}
    files["wazuh/masar_sentinel_rules.xml"] = wazuh()
    files["attack-navigator-layer.json"] = navigator_layer()
    return files


def write(directory):
    directory = Path(directory)
    for relative, text in render().items():
        path = directory / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return sorted(render())
