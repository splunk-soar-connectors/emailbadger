# Copyright (c) 2026 EmailBadger, LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""``make request``: any route, with the asset's key, on the asset's server only."""

from __future__ import annotations

import json

import pytest
import requests

from .fakes import APP_ERROR, APP_SUCCESS, FakeHTTPResponse


GET = {"http_method": "GET", "endpoint": "/api/v1/verdicts"}


def _run(eb, **overrides):
    return eb.run("make_request", {**GET, **overrides})


class TestTheRequest:
    def test_a_get_carries_the_assets_key_and_returns_the_body(self, eb, http):
        calls = http((200, {"total": 3}))
        result = _run(eb)
        assert result.status is APP_SUCCESS
        assert result.message == "GET /api/v1/verdicts answered 200"
        assert result.data == [{"status_code": 200, "response_body": '{"total": 3}'}]
        assert calls[0]["url"] == "https://eb.example.test/api/v1/verdicts"
        assert calls[0]["headers"] == {
            "Authorization": f"Bearer {eb.config['api_key']}"
        }
        assert calls[0]["allow_redirects"] is False
        assert calls[0]["timeout"] == 30
        assert "json" not in calls[0]

    def test_everything_given_is_sent(self, eb, http):
        calls = http((201, {}))
        result = _run(
            eb,
            http_method="post",
            endpoint="api/v1/blocks",
            headers='{"Idempotency-Key": "k-1"}',
            query_parameters='{"dry_run": true, "n": 2, "none": null, "tag": ["a", "b"]}',
            body='{"value": "x"}',
            timeout=5.0,
        )
        assert result.status is APP_SUCCESS, result.message
        call = calls[0]
        assert call["method"] == "POST"
        assert call["url"] == "https://eb.example.test/api/v1/blocks"
        assert call["headers"]["Idempotency-Key"] == "k-1"
        assert call["json"] == {"value": "x"}
        assert call["timeout"] == 5
        sent = requests.Request("GET", "https://x.test/", params=call["params"])
        assert sent.prepare().url == "https://x.test/?dry_run=true&n=2&tag=a&tag=b"

    def test_a_query_string_is_accepted(self, eb, http):
        calls = http((200, {}))
        _run(eb, query_parameters="?a=1&a=2&b=")
        assert calls[0]["params"] == {"a": ["1", "2"], "b": [""]}

    def test_cleared_fields_mean_not_given(self, eb, http):
        calls = http((200, {}))
        result = _run(
            eb, headers="", query_parameters="", body="", timeout="", verify_ssl=""
        )
        assert result.status is APP_SUCCESS, result.message
        assert calls[0]["timeout"] == 30
        assert calls[0]["verify"] is True

    @pytest.mark.parametrize(
        ("asset", "param", "verified"),
        [(True, True, True), (True, False, False), (False, True, False)],
    )
    def test_verification_needs_both_settings(self, eb, http, asset, param, verified):
        eb.config["verify_server_cert"] = asset
        calls = http((200, {}))
        _run(eb, verify_ssl=param)
        assert calls[0]["verify"] is verified


class TestTheKeyStaysOnTheAssetsServer:
    @pytest.mark.parametrize(
        "endpoint",
        [
            "https://evil.test/x",
            "//evil.test/x",
            "/api/../../x",
            "/api/%2e%2e/x",
            "/api/%2E./x",
            "/api/%2e%2e%2fx",
            "/api\\..\\x",
            "/api/%5c..%5cx",
            "/api/x?target_tenant_id=2",
            "/api/x#y",
            "/api/x y",
            "/api/%0d%0aX",
            "  ",
        ],
    )
    def test_anything_but_a_path_is_refused_unsent(self, eb, http, endpoint):
        calls = http((200, {}))
        result = _run(eb, endpoint=endpoint)
        assert result.status is APP_ERROR
        assert "endpoint" in result.message
        assert calls == []

    @pytest.mark.parametrize("endpoint", ["@evil.test/x", ".evil.test/x", ":80/x"])
    def test_a_path_cannot_extend_the_host(self, eb, http, endpoint):
        calls = http((200, {}))
        _run(eb, endpoint=endpoint)
        sent = requests.Request("GET", calls[0]["url"]).prepare()
        assert sent.url.startswith("https://eb.example.test/")

    @pytest.mark.parametrize("name", ["Authorization", "authorization", "HOST"])
    def test_the_connections_headers_are_not_the_callers(self, eb, http, name):
        calls = http((200, {}))
        result = _run(eb, headers=json.dumps({name: "caller-value"}))
        assert result.status is APP_ERROR
        assert calls == []
        assert "caller-value" not in result.message + json.dumps(result.param)

    def test_a_redirect_is_reported_not_followed(self, eb, http):
        http((302, None))
        result = _run(eb)
        assert result.status is APP_ERROR
        assert "redirect" in result.message


class TestBadInputIsNamed:
    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("http_method", "TRACE"),
            ("headers", "{'a': 'b'}"),
            ("headers", '["a"]'),
            ("headers", '{"A b": "c"}'),
            ("headers", '{"A": {"b": 1}}'),
            ("headers", '{"A": "b\\r\\nX: y"}'),
            ("headers", '{"A": "\\u4e2d"}'),
            ("query_parameters", "[1]"),
            ("query_parameters", "nonsense"),
            ("query_parameters", '{"a": {"b": 1}}'),
            ("body", "{'a': 1}"),
            ("body", "3"),
            ("timeout", 0),
            ("timeout", -1),
            ("timeout", 2.5),
        ],
    )
    def test_it_fails_unsent_naming_the_field(self, eb, http, field, value):
        calls = http((200, {}))
        result = _run(eb, **{field: value})
        assert result.status is APP_ERROR
        assert field in result.message
        assert calls == []


class TestTheTenantAndTheReason:
    def test_the_assets_go_with_the_request(self, eb, http):
        eb.config["target_tenant_id"] = 7
        eb.config["platform_admin_reason"] = "Incident 4711"
        calls = http((200, {}))
        _run(eb)
        assert calls[0]["params"] == {"target_tenant_id": 7}
        assert calls[0]["headers"]["X-Platform-Admin-Reason"] == "Incident 4711"

    def test_the_requests_own_win(self, eb, http):
        eb.config["target_tenant_id"] = 7
        eb.config["platform_admin_reason"] = "Incident 4711"
        calls = http((200, {}))
        _run(
            eb,
            query_parameters="target_tenant_id=9",
            headers='{"x-platform-admin-reason": "Incident 9"}',
        )
        assert calls[0]["params"] == {"target_tenant_id": ["9"]}
        assert calls[0]["headers"]["x-platform-admin-reason"] == "Incident 9"
        assert "X-Platform-Admin-Reason" not in calls[0]["headers"]


class TestTheAnswer:
    def test_an_error_fails_and_keeps_the_body(self, eb, http):
        http((403, {"error": "forbidden", "detail": "no", "request_id": "r-1"}))
        result = _run(eb)
        assert result.status is APP_ERROR
        assert "r-1" in result.message
        assert result.data[0]["status_code"] == 403
        assert json.loads(result.data[0]["response_body"])["detail"] == "no"

    @pytest.mark.parametrize(
        ("status", "body"),
        [
            (404, {"detail": "Email not found"}),
            (409, {"error": "verdict_not_rendered", "detail": "no verdict"}),
            (410, {"error": "source_unavailable", "detail": "gone"}),
        ],
    )
    def test_a_refusal_names_no_email_id_the_request_never_had(
        self, eb, http, status, body
    ):
        http((status, body))
        result = _run(eb)
        assert result.status is APP_ERROR
        assert "None" not in result.message
        assert "email" in result.message.lower()

    def test_an_unreachable_server_fails(self, eb, http):
        http(requests.exceptions.ConnectionError("refused"))
        assert "Could not reach" in _run(eb).message

    def test_a_file_is_described_not_garbled(self, eb, http):
        http(
            FakeHTTPResponse(
                200, headers={"Content-Type": "application/zip"}, content=b"PK\xff"
            )
        )
        body = _run(eb).data[0]["response_body"]
        assert body == "(3 bytes of application/zip, not shown)"
