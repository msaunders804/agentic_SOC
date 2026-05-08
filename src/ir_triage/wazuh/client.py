import httpx
from .schema import Alert, normalize


class WazuhClient:
    """
    Two-endpoint client:
      - Manager API (port 55000) — authentication, agent/rule metadata
      - Indexer API (port 9200)  — alert queries (OpenSearch)
    """

    def __init__(
        self,
        manager_host: str,
        manager_user: str,
        manager_password: str,
        indexer_host: str,
        indexer_user: str,
        indexer_password: str,
        rule_level_min: int = 7,
    ):
        self.manager_host = manager_host.rstrip("/")
        self.indexer_host = indexer_host.rstrip("/")
        self.rule_level_min = rule_level_min
        self._manager_creds = (manager_user, manager_password)
        self._indexer_auth = httpx.BasicAuth(indexer_user, indexer_password)
        self._token: str | None = None
        self._http = httpx.AsyncClient(verify=False)

    async def authenticate(self) -> None:
        resp = await self._http.post(
            f"{self.manager_host}/security/user/authenticate",
            auth=self._manager_creds,
        )
        resp.raise_for_status()
        self._token = resp.json()["data"]["token"]

    def _manager_headers(self) -> dict:
        if not self._token:
            raise RuntimeError("Call authenticate() before making API requests")
        return {"Authorization": f"Bearer {self._token}"}

    async def _indexer_search(self, query: dict) -> list[dict]:
        resp = await self._http.post(
            f"{self.indexer_host}/wazuh-alerts-*/_search",
            auth=self._indexer_auth,
            json=query,
        )
        resp.raise_for_status()
        return resp.json().get("hits", {}).get("hits", [])

    async def get_alerts(self, limit: int = 100) -> list[Alert]:
        """Fetch recent alerts at or above rule_level_min, newest first."""
        query = {
            "size": limit,
            "sort": [{"timestamp": {"order": "desc"}}],
            "query": {
                "range": {"rule.level": {"gte": self.rule_level_min}}
            },
        }
        hits = await self._indexer_search(query)
        return [normalize(hit) for hit in hits]

    async def get_context_alerts(
        self,
        agent_id: str,
        timestamp: str,
        window_minutes: int = 15,
        cap: int = 50,
    ) -> list[Alert]:
        """Fetch alerts for agent_id within ±window_minutes of timestamp, capped by severity."""
        from datetime import datetime, timedelta

        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        start = (dt - timedelta(minutes=window_minutes)).isoformat()
        end = (dt + timedelta(minutes=window_minutes)).isoformat()

        query = {
            "size": cap,
            "sort": [{"rule.level": {"order": "desc"}}],
            "query": {
                "bool": {
                    "must": [
                        {"term": {"agent.id": agent_id}},
                        {"range": {"timestamp": {"gte": start, "lte": end}}},
                    ]
                }
            },
        }
        hits = await self._indexer_search(query)
        return [normalize(hit) for hit in hits]

    async def close(self) -> None:
        await self._http.aclose()
