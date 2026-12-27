# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The requests the mcp_servers module sends to a LiteLLM gateway, and nothing else.

Reads with the master key (the MCP servers, the access groups, one key by its id, every team and
every key with the permissions it has of its own, the toolsets), two additions with it (a server,
an access group) and one question with a key of its own (the tools of one server). There is no
request here that changes or deletes anything.

A ``GatewayError`` carries this file's own words only: the method, the path without its query, an
HTTP status or the kind of failure. Never an answer's body, a header or a key.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse

from ansible.module_utils.urls import open_url

# An answer longer than this is cut: the lists of a gateway are far shorter.
LIMIT = 16 * 1024 * 1024
OK = 200
CREATED = 201
NOT_FOUND = 404
REFUSED = range(400, 500)
SERVERS = "/v1/mcp/server"
GROUPS = "/v1/access_group"
KEY = "/key/info"
KEYS = "/key/list"
TEAMS = "/v2/team/list"
TEAM = "/team/info"
TOOLSETS = "/v1/mcp/toolset"
# The most records the gateway gives in one page of its keys or its teams.
PAGE = 100
# More pages than this is not a list this collection reads to its end: it stops and says so.
PAGES = 1000
TOOLS_LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}


class GatewayError(Exception):
    """The gateway did not answer as this collection can go on from.

    ``status`` is the HTTP status it answered with, or None when it did not answer or its answer
    could not be read.
    """

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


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

    def _listed(self, path, query=""):
        status, text = self._admin("GET", path, query=query)
        if status != OK:
            raise GatewayError("GET %s: HTTP %s" % (path, status), status)
        try:
            return json.loads(text)
        except ValueError:
            raise GatewayError("GET %s: the answer is not JSON" % path) from None

    def _every(self, path, query, field, counted, named):
        """Every record of a list the gateway gives in pages, or an error: never a part of it.

        ``query`` takes the page's number, ``field`` holds a page's records, ``counted`` the number
        of records there are in all and ``named`` what tells one record from another. A list that
        changes while it is read can come out short: that is an error too, and the run is run again.
        """
        rows, page = [], 1
        while True:
            answer = self._listed(path, query % page)
            listed = answer.get(field) if isinstance(answer, dict) else None
            total = answer.get(counted) if isinstance(answer, dict) else None
            pages = answer.get("total_pages") if isinstance(answer, dict) else None
            if (
                not isinstance(listed, list)
                or not all(isinstance(each, dict) for each in listed)
                or not isinstance(total, int)
                or not isinstance(pages, int)
            ):
                raise GatewayError(
                    "GET %s: the answer is not a page of records with the number of records and of"
                    " pages, so the list cannot be seen to be whole" % path
                )
            rows += listed
            if page >= pages:
                break
            page += 1
            if page > PAGES:
                raise GatewayError(
                    "GET %s: more than %d pages, and the list was not read to its end"
                    % (path, PAGES)
                )
        if len({str(row.get(named)) for row in rows if row.get(named)}) < total:
            raise GatewayError(
                "GET %s: the pages hold fewer records than the gateway counts, so the list is not"
                " whole" % path
            )
        return rows

    def servers(self):
        """The gateway's MCP servers, as it lists them."""
        return self._listed(SERVERS)

    def groups(self):
        """The gateway's access groups, as it lists them."""
        return self._listed(GROUPS)

    def keys(self):
        """Every key the gateway has, each as it lists it in full: its id (never its value), its
        name, its own list of access groups and the permissions it has of its own."""
        return self._every(
            KEYS,
            "?return_full_object=true&size=%d&page=%%d" % PAGE,
            "keys",
            "total_count",
            "token",
        )

    def teams(self):
        """Every team the gateway has, each with its own list of access groups and the permissions
        it has of its own. The list names those permissions without showing them, so each team that
        has some is asked for by itself."""
        teams = self._every(
            TEAMS, "?page_size=%d&page=%%d" % PAGE, "teams", "total", "team_id"
        )
        for team in teams:
            if team.get("object_permission_id") and not isinstance(
                team.get("object_permission"), dict
            ):
                answer = self._listed(
                    TEAM,
                    "?include_members=false&key_limit=1&team_id=%s"
                    % urllib.parse.quote(str(team.get("team_id")), safe=""),
                )
                info = answer.get("team_info") if isinstance(answer, dict) else None
                if isinstance(info, dict) and isinstance(
                    info.get("object_permission"), dict
                ):
                    team["object_permission"] = info["object_permission"]
        return teams

    def toolsets(self):
        """The gateway's toolsets, as it lists them: each with the servers its tools are of."""
        return self._listed(TOOLSETS)

    def key(self, token):
        """What the gateway has of the key with the id ``token``: whether it is there, the name it
        is known by, and its own list of access groups (None when the gateway does not show one)."""
        status, text = self._admin("GET", KEY, query="?key=%s" % token)
        if status == NOT_FOUND:
            return {"token": token, "found": False, "alias": None, "group_ids": None}
        if status != OK:
            raise GatewayError("GET %s: HTTP %s" % (KEY, status), status)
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
            raise GatewayError("POST %s: HTTP %s" % (path, status), status)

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


def refused(error):
    """Whether the gateway said no to a request outright (HTTP 4xx): it then did not do it. Any
    other failure of a request that writes leaves its outcome unknown."""
    return error.status in REFUSED
