from src.ir_triage.wazuh.schema import normalize


def test_normalize_basic():
    hit = {
        "_id": "abc123",
        "_source": {
            "timestamp": "2025-01-01T00:00:00Z",
            "agent": {"id": "001", "name": "win-victim"},
            "rule": {
                "id": "100001",
                "level": 10,
                "description": "Mimikatz detected",
                "groups": ["attack", "credential_access"],
                "mitre": {
                    "id": ["T1003"],
                    "tactic": ["Credential Access"],
                },
            },
            "data": {"srcip": "10.0.0.5"},
        },
    }
    alert = normalize(hit)

    assert alert.alert_id == "abc123"
    assert alert.agent_id == "001"
    assert alert.rule_level == 10
    assert alert.mitre_ids == ["T1003"]
    assert alert.src_ip == "10.0.0.5"


def test_normalize_missing_optional_fields():
    hit = {
        "_id": "xyz",
        "_source": {
            "timestamp": "2025-01-01T00:00:00Z",
            "agent": {"id": "002", "name": "linux-host"},
            "rule": {"id": "5500", "level": 7, "description": "Sudo usage", "groups": []},
        },
    }
    alert = normalize(hit)

    assert alert.mitre_ids == []
    assert alert.src_ip is None
