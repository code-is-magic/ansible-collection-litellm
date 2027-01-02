# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The requests this collection's modules send to a LiteLLM gateway, and nothing else.

Reads with the master key (the MCP servers, the access groups, one key by its id, the lists of
organisations, of teams and of keys as the admin API serves them, each record with the permissions
it has of its own, the toolsets), two additions with it (a server, an access group) and one question
with a key of its own (the tools of one server). That is all ``mcp_servers`` sends: none of its
requests changes or deletes anything.

Four more are for the servers that act as a person (``mcp_oauth_seed``, ``mcp_oauth_readback``):

- ``mint_key`` adds a key (``POST /key/generate``, with the master key).
- ``delete_key`` DELETES keys (``POST /key/delete``, with the master key): the keys it is given by
  value or by name, and no other. It is the only request here that deletes.
- ``store_credential`` CHANGES what the gateway holds: it stores, or replaces, the upstream OAuth
  credential of one server for the user of the key it is asked with
  (``POST /v1/mcp/server/{id}/oauth-user-credential``).
- ``credential_route`` asks the same route with an empty body. A gateway that refuses the key
  answers 401 or 403; one that wrongly admits it finds no credential in the body and refuses it
  as invalid before it stores anything. So it writes nothing, whoever asks.

One more, ``tools_call``, calls a tool of one server with a key it is given (``mcp_calls``). What
that does is the tool's.

Three more are for the declared keys (``virtual_keys``), which also adds with ``mint_key`` and
removes with ``delete_key``:

- ``update_key`` CHANGES fields of one key (``POST /key/update``, with the master key).
- ``ask_model`` asks, with a key of its own, for a count of tokens for a model
  (``POST /utils/token_counter``). The gateway checks that the key may call the model as it does
  for a completion, then counts by itself: no model is called and nothing is billed.
- ``ask_admin`` asks, with a key of its own, for a list only an admin may read
  (``GET /budget/list``).

The gateway gives its keys and its teams in pages, by a place in the list and not from one picture
of it. ``_every`` stops on every sign that the list changed while it was read. One change it cannot
see: a record taken away and another added between two pages, so that the number stays what it was,
can move a record from a page not yet read to one already read. No reading by pages can rule that
out, and the role's README says so.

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
ORGANISATIONS = "/organization/list"
ORGANISATION = "/organization/info"
TOOLSETS = "/v1/mcp/toolset"
MINT = "/key/generate"
DELETE = "/key/delete"
UPDATE = "/key/update"
COUNT = "/utils/token_counter"
ADMIN_ONLY = "/budget/list"
CREDENTIAL = "/v1/mcp/server/%s/oauth-user-credential"
# The most records the gateway gives in one page of its keys or its teams.
PAGE = 100
# More pages than this is not a list this collection reads to its end: it stops and says so.
PAGES = 1000
# A request that names no revision counts as 2025-03-26, which a gateway with its own list of advertised
# revisions can refuse (-32022). This one is the newest that needs no handshake of its own.
MCP_PROTOCOL = "2025-11-25"
TOOLS_LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
# What reading an answer as JSON can raise: text that is no JSON, and JSON nested too deep to read.
# AttributeError is for an answer that is JSON and not the object it has to be.
UNREADABLE = (ValueError, RecursionError, AttributeError)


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
        if not self.master_key:
            raise GatewayError(
                "%s %s: not sent, no master key was given" % (method, path)
            )
        return self._ask(
            method, path, {"Authorization": "Bearer %s" % self.master_key}, body, query
        )

    def _listed(self, path, query=""):
        status, text = self._admin("GET", path, query=query)
        if status != OK:
            raise GatewayError("GET %s: HTTP %s" % (path, status), status)
        try:
            return json.loads(text)
        except UNREADABLE:
            raise GatewayError("GET %s: the answer is not JSON" % path) from None

    def _every(self, path, query, field, counted, named):
        """The records of a list the gateway gives in pages, as it served them page by page, or an
        error when a page is not what it has to be or the list is seen to have changed meanwhile.
        It is not a snapshot: the change that the top of this file describes is not seen, and a
        record can be missing then.

        ``query`` takes the page's number, ``field`` holds a page's records, ``counted`` the number
        of records there are in all and ``named`` what tells one record from another. What the
        first page says of the number of records and of pages is what every later page must say,
        every page but the last must be full, no record may come twice or without its id, and the
        pages must hold exactly as many records as were counted. Anything else means that the list
        changed while it was read, or is not what it says it is: an error, and the run is run again.
        """
        rows, seen, page, expected = [], set(), 1, None
        while True:
            answer = self._listed(path, query % page)
            listed = answer.get(field) if isinstance(answer, dict) else None
            total = answer.get(counted) if isinstance(answer, dict) else None
            pages = answer.get("total_pages") if isinstance(answer, dict) else None
            if (
                not isinstance(listed, list)
                or not all(isinstance(each, dict) for each in listed)
                or not _is_count(total)
                or not _is_count(pages)
                or pages != -(-total // PAGE)
            ):
                raise GatewayError(
                    "GET %s: the answer is not a page of records with the number of records and of"
                    " pages, so the list cannot be seen to be whole" % path
                )
            if expected is None:
                expected = (total, pages)
            if pages > PAGES:
                raise GatewayError(
                    "GET %s: more than %d pages, and the list was not read to its end"
                    % (path, PAGES)
                )
            ids = [row.get(named) for row in listed]
            if not all(isinstance(each, str) and each for each in ids):
                raise GatewayError(
                    "GET %s: a record without its id (%s), so the list cannot be seen to be whole"
                    % (path, named)
                )
            full = PAGE if page < expected[1] else expected[0] - PAGE * (page - 1)
            if (
                (total, pages) != expected
                or len(ids) != full
                or len(set(ids)) != len(ids)
                or seen & set(ids)
            ):
                raise GatewayError(
                    "GET %s: the list changed while it was read (the number of records or of pages"
                    " is not what the first page said, a page is not full, or a record came twice),"
                    " so it is not taken for whole" % path
                )
            seen |= set(ids)
            rows += listed
            if page >= expected[1]:
                break
            page += 1
        return rows

    def _with_permissions(self, rows, named, path, asked, inside):
        """``rows`` with, on each that names permissions of its own and does not show them, the
        permissions the gateway shows when the record is asked for by itself. ``named`` is the
        record's id, ``asked`` the query that takes it and ``inside`` where the answer holds the
        record. A record whose answer is not about it is left as it was: what goes by it then
        refuses, since the permissions are named and not shown."""
        for row in rows:
            its_id = row.get(named)
            if (
                not row.get("object_permission_id")
                or isinstance(row.get("object_permission"), dict)
                or not isinstance(its_id, str)
                or not its_id
            ):
                continue
            answer = self._listed(path, asked % urllib.parse.quote(its_id, safe=""))
            if inside and isinstance(answer, dict):
                answer = answer.get(inside)
            if (
                isinstance(answer, dict)
                and answer.get(named) == its_id
                and isinstance(answer.get("object_permission"), dict)
            ):
                row["object_permission"] = answer["object_permission"]
        return rows

    def servers(self):
        """The gateway's MCP servers, as it lists them."""
        return self._listed(SERVERS)

    def groups(self):
        """The gateway's access groups, as it lists them."""
        return self._listed(GROUPS)

    def keys(self):
        """The keys as the gateway's admin API serves them to the key it is asked with, page by
        page (see ``_every`` for what that cannot show), each as it lists it in full: its id (never
        its value), its name, its own list of access groups and the permissions it has of its own."""
        return self._every(
            KEYS,
            "?return_full_object=true&size=%d&page=%%d" % PAGE,
            "keys",
            "total_count",
            "token",
        )

    def teams(self):
        """The teams as the gateway's admin API serves them, page by page (see ``_every`` for what
        that cannot show), each with its own list of access groups and the permissions it has of
        its own. The list names those permissions without showing them, so each team that has some
        is asked for by itself, in a request of its own and so at a later moment than the list."""
        return self._with_permissions(
            self._every(
                TEAMS, "?page_size=%d&page=%%d" % PAGE, "teams", "total", "team_id"
            ),
            "team_id",
            TEAM,
            "?include_members=false&key_limit=1&team_id=%s",
            "team_info",
        )

    def organisations(self):
        """The organisations as the gateway's admin API serves them, each with the permissions it
        has of its own. The gateway gives the list in one answer and not in pages. It names those
        permissions without showing them, so each organisation that has some is asked for by
        itself, in a request of its own and so at a later moment than the list."""
        listed = self._listed(ORGANISATIONS)
        if not isinstance(listed, list) or not all(
            isinstance(each, dict) for each in listed
        ):
            raise GatewayError(
                "GET %s: the answer is not a list of records" % ORGANISATIONS
            )
        return self._with_permissions(
            listed, "organization_id", ORGANISATION, "?organization_id=%s", None
        )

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
        except UNREADABLE:
            info = None
        if not isinstance(info, dict):
            raise GatewayError("GET %s: the answer does not describe a key" % KEY)
        alias, groups = info.get("key_alias"), info.get("access_group_ids")
        if (alias is not None and not isinstance(alias, str)) or (
            groups is not None
            and not (
                isinstance(groups, list)
                and all(isinstance(each, str) for each in groups)
            )
        ):
            raise GatewayError(
                "GET %s: the key's name (key_alias) or its own list of access groups"
                " (access_group_ids) is not what it has to be" % KEY
            )
        return {"token": token, "found": True, "alias": alias, "group_ids": groups}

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
        return self._mcp(server, key, TOOLS_LIST)

    def tools_call(self, server, key, tool, arguments):
        """The gateway's answer to a call of ``tool`` of ``server``, asked with ``key``, in the same
        shape. Its ``content`` can be somebody's data: it is to be judged and never repeated."""
        body = dict(
            TOOLS_LIST,
            method="tools/call",
            params={"name": tool, "arguments": arguments},
        )
        return self._mcp(server, key, body)

    def _mcp(self, server, key, body):
        headers = {
            "x-litellm-api-key": "Bearer %s" % key,
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": MCP_PROTOCOL,
        }
        try:
            status, text = self._ask("POST", "/mcp/%s" % server, headers, body)
        except GatewayError:
            return {"status": None, "content": ""}
        return {"status": status, "content": text}

    def mint_key(self, body):
        """Add one key, as ``body`` describes it, and give its value back. A ``GatewayError`` with
        a 4xx status says the gateway refused and made none; any other leaves it unknown whether
        a key was made. The value is in no error."""
        status, text = self._admin("POST", MINT, body)
        if status != OK:
            raise GatewayError("POST %s: HTTP %s" % (MINT, status), status)
        try:
            value = json.loads(text).get("key")
        except UNREADABLE:
            value = None
        if not isinstance(value, str) or not value:
            raise GatewayError("POST %s: the answer does not hold a key" % MINT)
        return value

    def delete_key(self, value=None, alias=None):
        """Delete the key with ``value``, or the key called ``alias`` when its value is not known.
        The HTTP status of the answer: whether the key is gone is for the caller to prove."""
        body = {"keys": [value]} if value else {"key_aliases": [alias]}
        return self._admin("POST", DELETE, body)[0]

    def update_key(self, token, changes):
        """Change the fields ``changes`` names, and no other, of the key with the id ``token``."""
        self._add(UPDATE, dict(changes, key=token))

    def _asked_with(self, key, method, path, body=None):
        """The gateway's answer to ``key``: its ``status`` (None when there was none), the ``kind``
        of error it names (None when it names none) and what it ``said`` of it, in an ``error`` or as
        the bare ``detail`` some refusals are. What it said is to be judged and never repeated: it
        can hold what it was asked with."""
        try:
            status, text = self._ask(
                method, path, {"Authorization": "Bearer %s" % key}, body
            )
        except GatewayError:
            return {"status": None, "kind": None, "said": ""}
        try:
            answer = json.loads(text)
            if "detail" in answer:
                kind, said = None, str(answer["detail"])
            else:
                kind, said = answer["error"]["type"], str(answer["error"]["message"])
        except (*UNREADABLE, LookupError, TypeError):
            kind, said = None, ""
        return {"status": status, "kind": kind, "said": said}

    def ask_model(self, model, key):
        """The answer to ``key`` asking for ``model``: see the top of this file."""
        body = {"model": model, "messages": [{"role": "user", "content": "x"}]}
        return self._asked_with(key, "POST", COUNT, body)

    def ask_admin(self, key):
        """The answer to ``key`` asking for what only an admin may read."""
        return self._asked_with(key, "GET", ADMIN_ONLY)

    def _credential(self, server_id, key, body):
        return self._ask(
            "POST",
            CREDENTIAL % urllib.parse.quote(server_id, safe=""),
            {"Authorization": "Bearer %s" % key},
            body,
        )

    def store_credential(self, server_id, key, credential):
        """Store ``credential`` (a token and what refreshes it) as the upstream credential of the
        server ``server_id`` for the user that ``key`` is of. The gateway must say that it holds
        one: anything else is a ``GatewayError``, with a 4xx status when it refused outright."""
        path = CREDENTIAL % server_id
        status, text = self._credential(server_id, key, credential)
        if status not in (OK, CREATED):
            raise GatewayError("POST %s: HTTP %s" % (path, status), status)
        try:
            held = json.loads(text).get("has_credential")
        except UNREADABLE:
            held = None
        if held is not True:
            raise GatewayError(
                "POST %s: the answer does not say that a credential is held" % path
            )

    def credential_route(self, server_id, key):
        """The HTTP status the gateway answers ``key`` with on the credential route of the server
        ``server_id``, asked with an empty body, or None when it did not answer. Nothing is
        stored by it: see the top of this file."""
        try:
            return self._credential(server_id, key, {})[0]
        except GatewayError:
            return None


def _is_count(value):
    """Whether ``value`` is a number of records or of pages: a whole number, not below nothing."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def refused(error):
    """Whether the gateway said no to a request outright (HTTP 4xx): it then did not do it. Any
    other failure of a request that writes leaves its outcome unknown."""
    return error.status in REFUSED
