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
"""What ``make request`` may send: a path on the asset's own EmailBadger, and nothing else.

The action hands a playbook the asset's API key for any route, so the checks
here keep that key on the server the asset names. Every function raises
``ValueError`` with a message naming the parameter.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qsl, unquote

from .api import is_blank
from .consts import REASON_HEADER, TENANT_PARAM


METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")

#: The connection's own headers. The asset's key authenticates every call, and
#: the HTTP client works out the rest.
RESERVED_HEADERS = frozenset(
    {
        "authorization",
        "connection",
        "content-length",
        "cookie",
        "host",
        "proxy-authorization",
        "transfer-encoding",
    }
)


def method_of(raw: str) -> str:
    method = raw.strip().upper()
    if method not in METHODS:
        raise ValueError(f"http_method must be one of {', '.join(METHODS)}")
    return method


def path_of(raw: str) -> str:
    """The endpoint as a path to append to the asset's base URL.

    Dot segments are refused encoded or not, because the HTTP client resolves
    both, which would leave a base URL's own path prefix.
    """
    path = raw.strip()
    if not path:
        raise ValueError("endpoint is required, for example /api/v1/verdicts")
    if "://" in path or path.startswith("//"):
        raise ValueError(
            "endpoint must be a path on the asset's EmailBadger server, for example "
            "/api/v1/verdicts, not a full URL"
        )
    if "?" in path or "#" in path:
        raise ValueError(
            "endpoint must not contain a query string or a fragment; use query_parameters"
        )
    decoded = unquote(path)
    if "\\" in decoded or not decoded.isprintable() or any(c.isspace() for c in path):
        raise ValueError(
            "endpoint must not contain spaces, backslashes or control characters"
        )
    if any(part in (".", "..") for part in decoded.split("/")):
        raise ValueError("endpoint must not contain '.' or '..' path segments")
    return path if path.startswith("/") else f"/{path}"


def _json(raw: str, name: str) -> Any:
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"{name} is not valid JSON: {exc}") from None


def headers_of(raw: str | None) -> dict[str, str]:
    """The caller's extra headers. A value is never quoted back in an error."""
    if is_blank(raw):
        return {}
    given = _json(str(raw), "headers")
    if not isinstance(given, dict):
        raise ValueError("headers must be a JSON object")
    headers: dict[str, str] = {}
    for name, value in given.items():
        if not (name.isascii() and name.replace("-", "").replace("_", "").isalnum()):
            raise ValueError(f"headers: {name!r} is not a header name")
        if name.lower() in RESERVED_HEADERS:
            raise ValueError(
                f"headers must not set {name}: the connection and the asset's API key decide it"
            )
        if not isinstance(value, str | int | float) or isinstance(value, bool):
            raise ValueError(f"headers: the value of {name} must be text")
        text = str(value).strip()
        try:
            text.encode("latin-1")
        except UnicodeEncodeError:
            raise ValueError(
                f"headers: the value of {name} must be Latin-1 text"
            ) from None
        if not text.isprintable():
            raise ValueError(
                f"headers: the value of {name} must not contain control characters"
            )
        headers[name] = text
    return headers


def names_a_reason(headers: dict[str, str]) -> bool:
    return any(name.lower() == REASON_HEADER.lower() for name in headers)


def query_of(raw: str | None) -> dict[str, Any]:
    """The query, from a JSON object or a query string. A repeated key is a list."""
    if is_blank(raw):
        return {}
    text = str(raw).strip()
    query: dict[str, Any] = {}
    if not text.startswith(("{", "[")):
        try:
            pairs = parse_qsl(
                text.removeprefix("?"), keep_blank_values=True, strict_parsing=True
            )
        except ValueError:
            raise ValueError(
                "query_parameters must be a JSON object or a query string such as key=value&key2=value2"
            ) from None
        for key, value in pairs:
            query.setdefault(key, []).append(value)
        return query
    given = _json(text, "query_parameters")
    if not isinstance(given, dict):
        raise ValueError("query_parameters must be a JSON object or a query string")
    for key, value in given.items():
        values = value if isinstance(value, list) else [value]
        if any(isinstance(item, dict | list) for item in values):
            raise ValueError(
                f"query_parameters: the value of {key} must be text, a number, true, false or a list of them"
            )
        # A null is left out, as the HTTP client would. JSON's true is "true"
        # on the wire, where Python's own text for it is "True".
        query[key] = [
            str(item).lower() if isinstance(item, bool) else item
            for item in values
            if item is not None
        ]
    return query


def names_a_tenant(query: dict[str, Any]) -> bool:
    return TENANT_PARAM in query


def body_of(raw: str | None) -> Any:
    """The JSON body, or ``None`` when there is none to send."""
    if is_blank(raw):
        return None
    body = _json(str(raw), "body")
    if not isinstance(body, dict | list):
        raise ValueError("body must be a JSON object")
    return body


def text_of(resp: Any) -> str:
    """The response body as text; a file is described rather than garbled."""
    content = resp.content or b""
    kind = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    textual = (
        not kind
        or kind.startswith("text/")
        or kind.endswith(("json", "xml"))
        or kind == "application/x-ndjson"
    )
    if textual:
        return content.decode("utf-8", errors="replace")
    return f"({len(content)} bytes of {kind}, not shown)"
