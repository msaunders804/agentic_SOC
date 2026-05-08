import asyncio
import os
from dotenv import load_dotenv
from src.ir_triage.wazuh.client import WazuhClient

load_dotenv()


async def main() -> None:
    client = WazuhClient(
        manager_host=os.environ["WAZUH_HOST"],
        manager_user=os.environ["WAZUH_USER"],
        manager_password=os.environ["WAZUH_PASSWORD"],
        indexer_host=os.environ["WAZUH_INDEXER_HOST"],
        indexer_user=os.environ["WAZUH_INDEXER_USER"],
        indexer_password=os.environ["WAZUH_INDEXER_PASSWORD"],
        rule_level_min=7,
    )

    await client.authenticate()
    print("Authenticated with Wazuh API")

    alerts = await client.get_alerts(limit=10)
    print(f"Fetched {len(alerts)} alerts (rule level >= 7)\n")

    for alert in alerts:
        print(f"[{alert.rule_level}] {alert.timestamp} | {alert.agent_name} | {alert.rule_description}")
        if alert.mitre_ids:
            print(f"    MITRE: {', '.join(alert.mitre_ids)} — {', '.join(alert.mitre_tactics)}")

    await client.close()


if __name__ == "__main__":
    asyncio.run(main())
