"""A small, typed client for a leaked-key response drill."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Mapping


BASE_URL = "https://api.infrai.cc/v1"


class InfraiError(RuntimeError):
    """An API envelope rejected the request."""

    def __init__(self, detail: Any, status: int) -> None:
        super().__init__(str(detail))
        self.detail = detail
        self.status = status


@dataclass(frozen=True)
class SuspectedCompromise:
    confirmed_leak: bool
    auto_rotate: bool


@dataclass(frozen=True)
class TemporaryKey:
    project_id: str
    name: str
    scopes: list[str]
    idempotency_key: str


@dataclass(frozen=True)
class Rotation:
    grace_hours: int
    idempotency_key: str


@dataclass(frozen=True)
class DrillResult:
    log_query: str
    log_data: Any
    rotated_key: Any


class InfraiClient:
    def __init__(
        self,
        key: str,
        opener: Callable[..., Any] | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.key = key
        self.opener = opener or urllib.request.urlopen
        self.sleep = sleep

    def _request(
        self,
        method: str,
        path: str,
        body: Mapping[str, Any] | None = None,
        query: Mapping[str, str] | None = None,
    ) -> Any:
        url = BASE_URL + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        payload = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Authorization": f"Bearer {self.key}", "Accept": "application/json"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=payload, headers=headers, method=method)
        for attempt in range(4):
            try:
                response = self.opener(request, timeout=20)
                status = getattr(response, "status", 200)
                envelope = json.loads(response.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                status = exc.code
                envelope = json.loads(exc.read().decode("utf-8"))
            except (urllib.error.URLError, TimeoutError) as exc:
                raise RuntimeError("transport request failed") from exc

            if not envelope.get("ok"):
                raise InfraiError(envelope.get("error"), status)
            if status == 429 and attempt < 3:
                retry_after = getattr(response, "headers", {}).get("Retry-After", "")
                delay = float(retry_after) if retry_after else 2**attempt
                self.sleep(delay)
                continue
            if status >= 500:
                raise RuntimeError(f"service response: {status}")
            return envelope.get("data")
        raise RuntimeError("request retry budget exhausted")

    def report_compromise(self, key_id: str) -> Any:
        payload = SuspectedCompromise(confirmed_leak=True, auto_rotate=False)
        return self._request(
            "POST",
            f"/account/keys/suspected_compromise/{key_id}",
            {"confirmed_leak": payload.confirmed_leak, "auto_rotate": payload.auto_rotate},
        )

    def create_temporary_key(self, request: TemporaryKey) -> Any:
        return self._request(
            "POST",
            "/account/keys/create",
            {"project_id": request.project_id, "name": request.name, "scopes": request.scopes, "idempotency_key": request.idempotency_key},
        )

    def rotate_temporary_key(self, key_id: str, request: Rotation) -> Any:
        return self._request(
            "POST",
            f"/account/keys/rotate/{key_id}",
            {"grace_hours": request.grace_hours, "idempotency_key": request.idempotency_key},
        )

    def search_logs(self, query: str) -> Any:
        return self._request("GET", "/logs/search", query={"q": query})


def run_drill(client: InfraiClient, compromised_key_id: str, project_id: str) -> DrillResult:
    """Return the blast-radius evidence after a safe temporary-key rotation."""
    client.report_compromise(compromised_key_id)
    temporary = client.create_temporary_key(
        TemporaryKey(project_id, "leaked-key-drill-temporary", ["logs.search"], "drill-create-001")
    )
    temporary_id = str(temporary["id"])
    rotated = client.rotate_temporary_key(temporary_id, Rotation(1, "drill-rotate-001"))
    log_query = f"key_id:{compromised_key_id}"
    logs = client.search_logs(log_query)
    return DrillResult(log_query=log_query, log_data=logs, rotated_key=rotated)


def main() -> None:
    key = os.environ["INFRAI_API_KEY"]
    key_id = os.environ["INFRAI_COMPROMISED_KEY_ID"]
    project_id = os.environ["INFRAI_PROJECT_ID"]
    result = run_drill(InfraiClient(key), key_id, project_id)
    print(json.dumps({"query": result.log_query, "logs": result.log_data, "rotation": result.rotated_key}, indent=2))


if __name__ == "__main__":
    main()
