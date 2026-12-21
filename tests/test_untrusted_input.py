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
"""Values this app must refuse rather than adjust, and answers it must not take on trust."""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from src import api

from . import recorded as r
from .fakes import APP_ERROR, APP_SUCCESS, refused_by_validation


class TestConnectivity:
    @pytest.mark.parametrize("status", [400, 422])
    def test_only_the_no_file_rejection_passes(self, eb, responses, status):
        responses(status, {"message": "No file uploaded"})
        eb.run("test_connectivity", {})
        assert eb.results[-1].status is APP_SUCCESS

    @pytest.mark.parametrize(
        "status", [200, 202, 302, 401, 402, 403, 404, 405, 429, 500, 502, 503]
    )
    def test_any_other_status_fails(self, eb, responses, status):
        responses(status, {})
        eb.run("test_connectivity", {})
        assert eb.results[-1].status is APP_ERROR

    def test_a_busy_server_is_said_to_be_busy(self, eb, responses):
        responses(503, {"detail": "Analysis capacity reached"})
        eb.run("test_connectivity", {})
        assert "Retry shortly" in str(eb.results[-1].message)

    def test_a_page_size_the_poll_would_refuse_fails_here_too(self, eb, responses):
        eb.config["poll_page_size"] = 501
        responses(400, {})
        eb.run("test_connectivity", {})
        assert eb.results[-1].status is APP_ERROR


class TestTheBaseUrl:
    @pytest.mark.parametrize(
        "url",
        [
            "",
            "  ",
            "notaurl",
            "ftp://x.test",
            "https://",
            "https://:443",
            "https://x.test:99999",
            "https://x.test:abc",
            "https://user:hunter2@x.test",  # pragma: allowlist secret
            "https://x.test?a=b",
            "https://x.test/#a",
            "https://x .test",
            "https://x.test\\@evil.test",
            "https://x.test/a/../b",
        ],
    )
    def test_a_bad_one_is_refused_without_quoting_a_secret(self, eb, url):
        eb.config["base_url"] = url
        with pytest.raises(ValidationError) as caught:
            eb._build_asset()
        assert "base_url" in str(caught.value)
        assert "hunter2" not in str(caught.value)
        assert eb.config["api_key"] not in str(caught.value)

    @pytest.mark.parametrize(
        "url",
        [
            "https://x.test",
            "http://10.0.0.5:8080/",
            "https://[::1]:8443",
            " https://x.test/badger ",
        ],
    )
    def test_a_server_address_is_accepted(self, eb, url):
        eb.config["base_url"] = url
        assert eb._build_asset().base_url == url.strip()


class TestPageSize:
    @pytest.mark.parametrize("size", [0, -3, 0.5, 2.9, 501])
    def test_out_of_range_fails_the_poll_unsent(self, eb, http, size):
        eb.config["poll_page_size"] = size
        calls = http((200, {"events": [], "next_cursor": "c"}))
        eb.run("on_poll", {})
        assert eb.results[-1].status is APP_ERROR
        assert calls == []

    @pytest.mark.parametrize(("size", "sent"), [(1, 1), (500, 500), (None, 100)])
    def test_in_range_is_sent_as_given(self, eb, http, size, sent):
        eb.config["poll_page_size"] = size
        calls = http((200, {"events": [], "next_cursor": None}))
        eb.run("on_poll", {})
        assert sent in calls[0]["params"].values()


class TestAMalformedFeedPage:
    @pytest.mark.parametrize(
        "events",
        ["absent", None, {}, "text", ["text"], [None], [{"event_id": 1, "email": "x"}]],
    )
    def test_it_fails_and_the_cursor_stays(self, eb, http, events):
        eb.state = {"cursor": "kept"}
        before = eb.state
        page = {"next_cursor": "beyond"}
        if events != "absent":
            page["events"] = events
        http((200, page))
        eb.run("on_poll", {})
        assert eb.results[-1].status is APP_ERROR
        assert eb.containers == []
        assert eb.state == before

    def test_a_cursor_that_is_not_text_is_not_saved(self, eb, http):
        eb.state = {"cursor": "kept"}
        http((200, {"events": [], "next_cursor": {"a": 1}}))
        eb.run("on_poll", {})
        assert eb.results[-1].status is APP_ERROR
        assert eb.state == {"cursor": "kept"}


class TestDotSegmentsInATicket:
    @pytest.mark.parametrize(
        ("system", "ticket_id"),
        [
            ("jira", "a/../../jira/OTHER"),
            ("jira", ".."),
            ("jira", "."),
            ("jira", "a/./b"),
            ("..", "SEC-1"),
            (".", "SEC-1"),
        ],
    )
    def test_they_are_refused_unsent(self, eb, http, system, ticket_id):
        calls = http((200, r.TICKET_PATCHED))
        result = eb.run(
            "update_ticket",
            {
                "email_id": 1,
                "system": system,
                "ticket_id": ticket_id,
                "status": "open",
            },
        )
        assert result.status is APP_ERROR
        assert "path segment" in result.message
        assert calls == []

    @pytest.mark.parametrize("ticket_id", ["proj/12", "v1..2", "...", "a.b/c"])
    def test_other_dots_and_slashes_still_work(self, eb, http, ticket_id):
        calls = http((200, r.TICKET_PATCHED))
        eb.run(
            "update_ticket",
            {
                "email_id": 1,
                "system": "jira",
                "ticket_id": ticket_id,
                "status": "open",
            },
        )
        assert calls[0]["url"].endswith(f"/external-tickets/jira/{ticket_id}")


class TestTheArchivePassword:
    SECRET = "s3cret-pass"  # pragma: allowlist secret

    @pytest.mark.parametrize(
        ("status", "payload"),
        [
            (200, {"processed": 1, "duplicates": 0, "errors": 0}),
            (200, {"processed": 0, "duplicates": 0, "errors": 1}),
            (422, {"password_required": True}),
            (500, {}),
            (200, []),
        ],
    )
    def test_it_is_sent_but_in_no_result(self, eb, vault, responses, status, payload):
        sent = responses(status, payload)
        result = eb.run(
            "analyze_archive", {"vault_id": vault(), "password": self.SECRET}
        )
        assert self.SECRET in json.dumps(sent["data"])
        assert "vault_id" in result.param
        assert self.SECRET not in json.dumps(
            [result.param, result.data, result.summary, result.message]
        )

    def test_a_refused_parameter_does_not_quote_it(self, eb):
        result = eb.run(
            "analyze_archive", {"password": self.SECRET, "target_tenant_id": True}
        )
        assert result.status is APP_ERROR
        assert self.SECRET not in result.message


class TestNumbersAFloatCannotHold:
    @pytest.mark.parametrize(
        "raw",
        [
            9007199254740993,
            "9007199254740993",
            9.007199254740992e15,
            "5.0000000000000001",
            "1e400",
        ],
    )
    def test_they_are_refused_unsent(self, eb, http, raw):
        calls = http((200, r.TIMELINE))
        result = eb.run("get_timeline", {"email_id": raw})
        assert refused_by_validation(result, "email_id")
        assert calls == []

    def test_the_largest_exact_one_is_sent_exactly(self, eb, http):
        calls = http((200, r.TIMELINE))
        eb.run("get_timeline", {"email_id": "9007199254740991"})
        assert "/9007199254740991/" in calls[0]["url"]

    @pytest.mark.parametrize(
        ("raw", "number"),
        [
            ("12", 12),
            ("12.0", 12),
            (12.0, 12),
            ("5.0000000000000001", None),
            ("9007199254740993", None),
            ("1e999999999", None),
            ("nan", None),
            ("inf", None),
            (float("inf"), None),
            (0, None),
            (True, None),
            (None, None),
            ("x", None),
        ],
    )
    def test_whole_number(self, raw, number):
        assert api.whole_number(raw) == number


class TestUploadAnswersThatAreNotObjects:
    @pytest.mark.parametrize("payload", [[], "text", 3, None])
    @pytest.mark.parametrize("identifier", ["analyze_email", "analyze_archive"])
    def test_they_fail_in_words(self, eb, vault, responses, identifier, payload):
        responses(200, payload)
        result = eb.run(identifier, {"vault_id": vault()})
        assert result.status is APP_ERROR
        assert "Traceback" not in result.message

    def test_counts_that_are_not_numbers_fail_in_words(self, eb, vault, responses):
        responses(200, {"processed": "3", "duplicates": 0, "errors": 0})
        result = eb.run("analyze_archive", {"vault_id": vault()})
        assert result.status is APP_ERROR
        assert "counts" in result.message

    @pytest.mark.parametrize("details", ["text", {}, ["text"], [None]])
    def test_a_malformed_error_detail_still_fails_in_words(
        self, eb, vault, responses, details
    ):
        responses(
            200,
            {"processed": 0, "duplicates": 0, "errors": 1, "error_details": details},
        )
        result = eb.run("analyze_archive", {"vault_id": vault()})
        assert result.status is APP_ERROR
        assert "Traceback" not in result.message
