import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from leaked_key_drill import InfraiClient, run_drill


class Response:
    status = 200
    headers = {}

    def __init__(self, data):
        self.data = data

    def read(self):
        return json.dumps({"ok": True, "data": self.data}).encode()


def test_drill_reports_before_rotating_a_temporary_key_and_searches_logs():
    calls = []

    def opener(request, timeout):
        calls.append((request.method, request.full_url, json.loads(request.data) if request.data else None))
        if request.full_url.endswith("/account/keys/create"):
            return Response({"id": "temporary-1", "key": "shown-once"})
        return Response({"accepted": True})

    result = run_drill(InfraiClient("from-env", opener=opener, sleep=lambda _: None), "compromised-7", "project-3")

    assert [call[0] for call in calls] == ["POST", "POST", "POST", "GET"]
    assert "/account/keys/suspected_compromise/compromised-7" in calls[0][1]
    assert calls[1][2]["name"] == "leaked-key-drill-temporary"
    assert "/account/keys/rotate/temporary-1" in calls[2][1]
    assert result.log_query == "key_id:compromised-7"
