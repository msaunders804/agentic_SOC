import httpx
from .schema import Alert, normalize


class WazuhClient:
    def __init__(self, host: str, user: str, password: str, rule_level_min: int = 7):
        self.host = host.rstrip("/")
        self.user = user
        self.password = password
        self.rule_level_min = rule_level_min
        self._token: str | None = None
        # verify=False because Wazuh OVA uses a self-signed cert
        self._http = httpx.AsyncClient(verify=False)

    async def authenticate(self) -> None:
        resp = await self._http.post(
            f"{self.host}/security/user/authenticate",
            auth=(self.user, self.password),
        )
        resp.raise_for_status()
        self._token = resp.json()["data"]["token"]

    def _auth_headers(self) -> dict:
        if not self._token:
            raise RuntimeError("Call authenticate() before making API requests")
        return {"Authorization": f"Bearer {self._token}"}

    async def get_alerts(self, limit: int = 100) -> list[Alert]:
        """Fetch recent alerts at or above rule_level_min, newest first."""
        params = {
            "limit": limit,
            "sort": "-timestamp",
            "q": f"rule.level>={self.rule_level_min}",
        }
        resp = await self._http.get(
            f"{self.host}/alerts",
            headers=self._auth_headers(),
            params=params,
        )
        if resp.status_code == 401:
            # Token expired — re-authenticate once and retry
            await self.authenticate()
            resp = await self._http.get(
                f"{self.host}/alerts",
                headers=self._auth_headers(),
                params=params,
            )
        resp.raise_for_status()

        hits = resp.json().get("data", {}).get("affected_items", [])
        return [normalize(hit) for hit in hits]

    async def get_context_alerts(
        self,
        agent_id: str,
        timestamp: str,
        window_minutes: int = 15,
        cap: int = 50,
    ) -> list[Alert]:
        """Fetch alerts for agent_id within ±window_minutes of timestamp, capped by severity."""
        from datetime import datetime, timezone, timedelta

        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        start = (dt - timedelta(minutes=window_minutes)).strftime("%Y-%m-%dT%H:%M:%S")
        end = (dt + timedelta(minutes=window_minutes)).strftime("%Y-%m-%dT%H:%M:%S")

        params = {
            "limit": cap,
            "sort": "-rule.level",
            "q": f"agent.id={agent_id};timestamp>{start};timestamp<{end}",
        }
        resp = await self._http.get(
            f"{self.host}/alerts",
            headers=self._auth_headers(),
            params=params,
        )
        resp.raise_for_status()

        hits = resp.json().get("data", {}).get("affected_items", [])
        return [normalize(hit) for hit in hits]

    async def close(self) -> None:
        await self._http.aclose()
