from dataclasses import dataclass


@dataclass
class Alert:
    alert_id: str
    timestamp: str
    agent_id: str
    agent_name: str
    rule_id: str
    rule_level: int
    rule_description: str
    rule_groups: list[str]
    mitre_ids: list[str]
    mitre_tactics: list[str]
    src_ip: str | None
    raw: dict  # original Wazuh hit, preserved for downstream agents


def normalize(hit: dict) -> Alert:
    source = hit.get("_source", hit)
    agent = source.get("agent", {})
    rule = source.get("rule", {})
    mitre = rule.get("mitre", {})
    data = source.get("data", {})

    return Alert(
        alert_id=hit.get("_id", ""),
        timestamp=source.get("timestamp", ""),
        agent_id=agent.get("id", ""),
        agent_name=agent.get("name", ""),
        rule_id=rule.get("id", ""),
        rule_level=int(rule.get("level", 0)),
        rule_description=rule.get("description", ""),
        rule_groups=rule.get("groups", []),
        mitre_ids=mitre.get("id", []),
        mitre_tactics=mitre.get("tactic", []),
        src_ip=data.get("srcip") or source.get("data", {}).get("win", {}).get("eventdata", {}).get("ipAddress"),
        raw=source,
    )
