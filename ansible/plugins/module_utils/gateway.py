# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The requests the mcp_servers module sends to a LiteLLM gateway, and nothing else.

Three reads with the master key (the MCP servers, the access groups, one key by its id), two
additions with it (a server, an access group) and one question with a key of its own (the tools of
one server). There is no request here that changes or deletes anything.

A ``GatewayError`` carries this file's own words only: the method, the path without its query, an
HTTP status or the kind of failure. Never an answer's body, a header or a key.
"""

from __future__ import annotations

import json
import urllib.error

from ansible.module_utils.urls import open_url

# An answer longer than this is cut: the lists of a gateway are far shorter.
LIMIT = 16 * 1024 * 1024
OK = 200
CREATED = 201
NOT_FOUND = 404
SERVERS = "/v1/mcp/server"
GROUPS = "/v1/access_group"
KEY = "/key/info"
TOOLS_LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}


class GatewayError(Exception):
    """The gateway did not answer as this collection can go on from."""


class Gateway:
    """One LiteLLM gateway's admin API, at ``api_url``, asked with ``master_key``."""

    def __init__(self, api_url, master_key, timeout=30, validate_certs=True):
        self.base = api_url.rstrip("/")
        self.master_key = master_key
        self.timeout = timeout
        self.validate_certs = validate_certs
        # Every request that was sent, as (method, path without its query): what a run did.
        self.sent = []

    def _ask(self, method, path, headers, body=None, query=""):
        """The status and the text of the gateway's answer, whatever the status."""
        data = None
        headers = dict(headers)
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        self.sent.append((method, path))
        try:
            # No redirect is followed and no proxy or netrc is used: the keys go to the address
            # that was given and nowhere else.
            answer = open_url(
                self.base + path + query,
                data=data,
                headers=headers,
                method=method,
                timeout=self.timeout,
                validate_certs=self.validate_certs,
                follow_redirects="none",
                use_proxy=False,
                use_netrc=False,
            )
            return answer.getcode(), answer.read(LIMIT).decode("utf-8", "replace")
        except urllib.error.HTTPError as error:
            try:
                text = error.read(LIMIT).decode("utf-8", "replace")
            except (OSError, ValueError, AttributeError):
                text = ""  # an answer without a body: its status is what is acted on
            return error.code, text
        except Exception as error:  # pylint: disable=broad-exception-caught
            # Whatever went wrong on the way (refused, timed out, TLS): its kind, never its text.
            kind = type(getattr(error, "reason", None) or error).__name__
            raise GatewayError(
                "%s %s: no answer from the gateway (%s)" % (method, path, kind)
            ) from None

    def _admin(self, method, path, body=None, query=""):
        return self._ask(
            method, path, {"Authorization": "Bearer %s" % self.master_key}, body, query
        )

    def _listed(self, path):
        status, text = self._admin("GET", path)
        if status != OK:
            raise GatewayError("GET %s: HTTP %s" % (path, status))
        try:
            return json.loads(text)
        except ValueError:
            raise GatewayError("GET %s: the answer is not JSON" % path) from None

    def servers(self):
        """The gateway's MCP servers, as it lists them."""
        return self._listed(SERVERS)

    def groups(self):
        """The gateway's access groups, as it lists them."""
        return self._listed(GROUPS)

    def key(self, token):
        """What the gateway has of the key with the id ``token``: whether it is there, the name it
        is known by, and its own list of access groups (None when the gateway does not show one)."""
        status, text = self._admin("GET", KEY, query="?key=%s" % token)
        if status == NOT_FOUND:
            return {"token": token, "found": False, "alias": None, "group_ids": None}
        if status != OK:
            raise GatewayError("GET %s: HTTP %s" % (KEY, status))
        try:
            info = json.loads(text).get("info")
        except (ValueError, AttributeError):
            info = None
        if not isinstance(info, dict):
            raise GatewayError("GET %s: the answer does not describe a key" % KEY)
        groups = info.get("access_group_ids")
        return {
            "token": token,
            "found": True,
            "alias": info.get("key_alias"),
            "group_ids": [str(each) for each in groups]
            if isinstance(groups, list)
            else None,
        }

    def _add(self, path, body):
        status = self._admin("POST", path, body)[0]
        if status not in (OK, CREATED):
            raise GatewayError("POST %s: HTTP %s" % (path, status))

    def add_server(self, server):
        """Add one MCP server. ``server`` is the request's body, its client's id and secret included."""
        self._add(SERVERS, server)

    def add_group(self, group):
        """Add one access group: the gateway also puts its id in the own list of each key it names."""
        self._add(GROUPS, group)

    def tools_list(self, server, key):
        """The gateway's answer to tools/list of ``server``, asked with ``key``: a reply with its
        ``status`` (None when there was no answer) and ``content``."""
        headers = {
            "x-litellm-api-key": "Bearer %s" % key,
            "Accept": "application/json, text/event-stream",
        }
        try:
            status, text = self._ask("POST", "/mcp/%s" % server, headers, TOOLS_LIST)
        except GatewayError:
            return {"status": None, "content": ""}
        return {"status": status, "content": text}
