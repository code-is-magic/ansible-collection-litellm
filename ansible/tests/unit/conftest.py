# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for a LiteLLM gateway's admin API and its MCP endpoint, in a thread.

It keeps servers, access groups, keys, teams and organisations as LiteLLM v1.112.2 does where
this collection depends on it:

- A new access group's id is put in the own list of each key it names (a key that does not exist
  is skipped without a word).
- What a key reaches is read from the key's side: the access groups in the key's own list and in
  its team's, and the permissions the key and its team have of their own (``mcp_servers``, the
  keys of ``mcp_tool_permissions``, toolsets, and in a team's the value for every server). The
  list of keys an access group keeps is the record of a grant, not what is read.
- A key that names servers and whose team names servers gets what the two share; one of the two
  alone gives what it names. The access groups in the key's own list come on top of that.
- An organisation's servers go to each of its keys that reaches nothing by its own record, its
  team's or a group, and names no toolset. Any other key of the organisation keeps only what the
  organisation names too. An organisation that names no server changes nothing.
- A permission names a server by its id, its name or its alias, exactly and with regard to case.
  An entry that is the id of a server is that server and no other. One that names no server stays
  where it is and starts to work when a server of that name is added.
- A key that is regenerated keeps its record and gets a new id, and every access group that had
  the old id has the new one in its place. A key that is deleted is taken out of the access groups
  in its own list.
- Keys and teams are listed in pages of the size that is asked for, each with the number of
  records and of pages as they are at that moment: a list that changes between two pages is not
  made whole again. Organisations are listed in one answer. The lists of teams and of
  organisations name each one's permissions without showing them; ``/team/info`` and
  ``/organization/info`` show them.
- A permission record has every one of its fields, set or not.
- A key that may not have a server is told so with an MCP error in an HTTP 200, in the same words
  whether it is not granted the server or the server is not there.

- A server that acts as a person (OAuth authorization code) keeps a credential per user and
  server. ``POST /v1/mcp/server/{id}/oauth-user-credential`` stores one for the user of the key
  that asks, and takes no user: a key that does not exist is answered 401, one whose
  ``allowed_routes`` leave the route out or whose own permissions leave the server out 403, and
  one that is admitted with a body that holds no token 422, before anything is stored. A key
  without ``allowed_routes`` is admitted to every route. ``tools/list`` of such a server answers
  401 to a key that is granted it and whose user has no credential stored.
- ``/key/generate`` makes a key for a user, with a lifetime, ``allowed_routes`` and permissions of
  its own, and gives its value back once. ``/key/delete`` deletes keys by value or by name.
  A key whose value the caller gives is kept with it. A value that is there already is answered as
  made, and nothing is written. ``/key/update`` changes the fields it is sent.
- ``POST /utils/token_counter`` answers a key that may call the model, with no regard to whether the
  model is there, and refuses any other with 403 and ``key_model_access_denied``. A key without a
  list of models may call every one, and so may one with a ``config``. The models of its access
  groups and the model aliases of its team come on top of its list. ``GET /budget/list`` is for
  admins: a key gets 401. A route that a key's ``allowed_routes`` leave out is refused with 403 and
  a bare ``detail``. Both are in the words and the shape a real v1.112.2 gave. A blocked, expired or
  unknown key gets 401 everywhere.
- A server can be there "only in config": in the list under an id someone pinned, never added
  through the API (``State.configure``).

Where it is simpler than the real one: users, end users and agents are not kept at all (this
collection does not look at them, and says so in every report), and the settings by which the real
one narrows what a key gets from its team are not there.

It is also worse than the real one, on purpose: it quotes back the credential it was sent in every
error, and its list of servers gives the client's secret back. Nothing this collection reports may
hold either.

``ansible-test units`` puts the collection root on sys.path itself; plain ``pytest`` gets it from
here, so the same files run both ways.
"""

from __future__ import annotations

import copy
import datetime
import hashlib
import http.server
import json
import os
import re
import sys
import threading
import types
import urllib.parse

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
# tests/unit -> litellm -> richard_lynch -> ansible_collections -> the root that holds it
COLLECTIONS_ROOT = os.path.abspath(os.path.join(_HERE, "..", "..", "..", "..", ".."))
if COLLECTIONS_ROOT not in sys.path:
    sys.path.insert(0, COLLECTIONS_ROOT)

# The stand-in listens on loopback and must never be reached through a proxy.
_no_proxy = [each for each in os.environ.get("no_proxy", "").split(",") if each]
for _host in ("127.0.0.1", "localhost"):
    if _host not in _no_proxy:
        _no_proxy.append(_host)
os.environ["no_proxy"] = os.environ["NO_PROXY"] = ",".join(_no_proxy)

MASTER = "sk-made-up-master-key-000000000000"
# The value of the n-th key the stand-in mints, and the user the agent keys are of.
MINTED = "sk-made-up-minted-key-no-%04d-0000"
OWNER = "owner-of-the-agent-keys"
# JSON nested deeper than a reader goes: reading it raises RecursionError, not ValueError.
TOO_DEEP = '{"a":' * 100000 + "1" + "}" * 100000
CREDENTIAL_ROUTE = re.compile(r"/v1/mcp/server/([^/]+)/oauth-user-credential\Z")
# A server that acts as a person, as a gateway's config.yaml declares it under a pinned id.
PERSONAL = "example_mail"
PERSONAL_ID = "pinned-id-of-example_mail"
PERSONAL_TOOLS = ["search_threads", "get_thread"]
SECRET = "made-up-client-secret-0000000000000000"
KEYS = {
    "agent-one": "sk-made-up-key-of-agent-one-0000",
    "agent-two": "sk-made-up-key-of-agent-two-0000",
    "agent-three": "sk-made-up-key-of-agent-three-00",
}
TOKENS = {
    name: hashlib.sha256(value.encode()).hexdigest() for name, value in KEYS.items()
}
NAME = "example_tools"
GROUP = "mcp-example_tools"
# Every value that must never be seen in anything the collection says.
VALUES = (MASTER, SECRET, *KEYS.values(), *TOKENS.values())
DENIED = "The key is not allowed to access the requested MCP servers: %s"
# What the gateway had before this collection came: a server of someone else's, in a group that
# every key is in.
THEIRS = {
    "server_id": "id-of-other_tools",
    "server_name": "other_tools",
    "alias": "other_tools",
    "url": "https://other.example.com/mcp",
    "transport": "http",
    "auth_type": "none",
    "mcp_access_groups": [],
    "allow_all_keys": False,
}
# What a gateway shows of a server it was given a token address for, after it looked at what the
# server publishes and found an issuer there (``state.keeps = dict(DISCOVERED)``). It goes on using
# the token address it was given. Its list shows the issuer it found in the field that also holds an
# issuer someone set, and does not say which of the two it is.
DISCOVERED = {"issuer": "https://tools.example.com"}
# What the gateway gives back for every access group, whatever it was added with.
GROUP_SHAPE = {
    "description": None,
    "access_model_names": [],
    "access_mcp_server_ids": [],
    "mcp_tool_permissions": None,
    "access_agent_ids": [],
    "access_skill_names": [],
    "access_vector_store_ids": [],
    "assigned_team_ids": [],
    "assigned_key_ids": [],
}
ALL_SERVERS = "all-proxy-mcpservers"
# The most records the real one gives in a page of keys or of teams.
PAGE = 100
# What the gateway gives back for every permission record, whatever it was made with.
PERMISSION_SHAPE = {
    "mcp_servers": [],
    "mcp_access_groups": [],
    "mcp_tool_permissions": None,
    "mcp_toolsets": None,
    "vector_stores": [],
    "agents": [],
    "blocked_tools": [],
}
# What the list of keys shows of every key, whatever it was made with.
KEY_SHAPE = {
    "models": [],
    "max_budget": None,
    "budget_duration": None,
    "tpm_limit": None,
    "rpm_limit": None,
    "max_parallel_requests": None,
    "expires": None,
    "allowed_routes": [],
    "blocked": None,
    "user_id": None,
    "config": {},
}
# The groups of routes that hold the route a count of tokens is asked at.
MODEL_ROUTES = {"llm_api_routes", "openai_routes", "/utils/token_counter"}
EVERYONE = dict(
    GROUP_SHAPE,
    access_group_id="id-of-everyone",
    access_group_name="everyone",
    access_mcp_server_ids=["other_tools"],
    assigned_key_ids=sorted(TOKENS.values()),
)


def declared(**changed):
    """One declared server, as the module's ``servers`` takes it."""
    server = {
        "name": NAME,
        "url": "https://tools.example.com/mcp",
        "transport": "http",
        "description": "Example tools.",
        "access_group": None,
        "auth": {
            "client_id": "example-gateway",
            "client_secret_ref": "example_tools",
            "token_url": "https://tools.example.com/oauth/token",
            "scopes": [],
        },
        "static_headers": {},
        "allowed_tools": [],
        "keys": ["agent-one"],
        "control_keys": ["agent-two"],
    }
    server.update(changed)
    return server


class State:
    """What the stand-in has, what it was asked, and how it misbehaves."""

    def __init__(self):
        self.servers = [copy.deepcopy(THEIRS)]
        self.groups = [copy.deepcopy(EVERYONE)]
        self.keys = {
            token: {
                "key_alias": name,
                "team_id": None,
                "org_id": None,
                "access_group_ids": ["id-of-everyone"],
                "object_permission_id": None,
                "spend": 0.0,
            }
            for name, token in TOKENS.items()
        }
        self.teams = {}  # by team_id: team_alias, access_group_ids, object_permission
        self.organisations = {}  # by organization_id: organization_alias, object_permission
        self.toolsets = []  # toolset_id, toolset_name, tools: [{server_id, tool_name}]
        self.one_page = False  # every page asked for is answered with the first
        self.meanwhile = {}  # (path, page) -> what happens to this state before that page is given
        self.lists = None  # the ids of the only keys the list of keys holds: a lesser key's view
        self.says = {}  # path -> what is put over each paged answer of it, as a broken gateway would
        self.instead = {}  # path -> what a GET of it is answered with, whatever the gateway has
        self.hides = set()  # what an answer leaves out: "team permissions", "key permissions",
        # "key permission ids", "key groups in the list", "team groups", "totals",
        # "organisation permissions", "key names" (in the list of keys); and what an answer is
        # about another record:
        # "team info of another", "organisation info of another"
        self.redirects = {}  # (method, path) -> the address it sends the asker on to
        self.breaks = {}  # (method, path) -> after doing it: "an error", "no answer" or
        # "too deep" (HTTP 200 with JSON nested deeper than a reader goes), in order
        self.on_request = {}  # (method, path) -> called once when such a request has come, before
        # anything is done with it; if it gives "no answer", the connection is closed without one
        self.calls = []  # (method, path without its query), in order
        self.addresses = []  # each request's path as it came, query included
        self.headers = []  # each request's headers, names in lowercase
        self.credentials = {}  # what came with the last server that was added
        self.serves = (
            "the granted"  # the tools of a server to: the granted, anyone, nobody
        )
        self.denies = (
            "as MCP"  # how it says no to a key: as MCP, as HTTP, in other words
        )
        self.keeps = {}  # what it keeps of a new server otherwise than it was sent
        self.fails = {}  # (method, path) -> statuses to answer with, before doing anything
        self.one_sided = False  # a new group is not put in its keys' own lists
        self.shows_key_groups = (
            True  # whether a key's own list of groups is in /key/info
        )
        self.stored = {}  # (user, server id) -> the credential that user has for that server
        self.minted = []  # the value of every key that was minted, in order
        self.asked_to_mint = []  # the body of every request to mint a key
        self.asked_to_delete = []  # the body of every request to delete keys
        self.keeps_deleted_keys = False  # a delete is answered 200 and deletes nothing
        self.holds_nothing = False  # a store is answered 200 and says no credential is held
        self.leaks = {}  # server name -> tools it lists beside the ones it is allowed
        self.asked_to_update = []  # the body of every request to change a key
        self.keeps_of_key = {}  # what it keeps of a new or changed key otherwise than it was sent
        self.shows_of_key = {}  # what its list of keys shows of every key, whatever it has
        self.lets_call = set()  # models it lets every key call, whatever the key's list
        self.lets_admin = False  # whether a key may ask what only an admin may
        self.says_to_admin = None  # (status, answer) to a key that asks that, instead of its own

    def writes(self):
        """The calls that were neither a GET nor a tools/list of a server."""
        return [
            call
            for call in self.calls
            if call[0] != "GET" and not call[1].startswith("/mcp/")
        ]

    def register(self, server=None, tokens=None):
        """Put a server and its group there, as an apply of this collection leaves them."""
        server = server or declared()
        tokens = tokens or sorted(TOKENS[key] for key in server["keys"])
        group = server.get("access_group") or "mcp-%s" % server["name"]
        auth = server.get("auth")
        record = {
            "server_id": "id-of-%s" % server["name"],
            "server_name": server["name"],
            "alias": server["name"],
            "description": server.get("description") or "",
            "url": server["url"],
            "transport": server["transport"],
            "auth_type": "oauth2" if auth else "none",
            "static_headers": server.get("static_headers") or {},
            "allowed_tools": server.get("allowed_tools") or [],
            "mcp_access_groups": [],
            "allow_all_keys": False,
            "credentials": {"client_secret": SECRET},
        }
        if auth:
            record.update(oauth2_flow="client_credentials", token_url=auth["token_url"])
        self.servers.append(record)
        self.groups.append(
            dict(
                copy.deepcopy(GROUP_SHAPE),
                access_group_id="id-of-%s" % group,
                access_group_name=group,
                access_mcp_server_ids=[server["name"]],
                assigned_key_ids=tokens,
            )
        )
        for token in tokens:
            self.keys[token]["access_group_ids"].append("id-of-%s" % group)

    def permit(self, row, **permission):
        """Give the record of a key, a team or an organisation permissions of its own."""
        row["object_permission_id"] = "id-of-a-permission"
        row["object_permission"] = dict(
            copy.deepcopy(PERMISSION_SHAPE),
            object_permission_id="id-of-a-permission",
            **permission,
        )

    def organisation(self, name, **has):
        """Add an organisation, and give its record back."""
        row = dict(
            {
                "organization_id": "id-of-%s" % name,
                "organization_alias": name,
                "object_permission_id": None,
                "models": [],
                "members": [],
                "teams": [],
            },
            **has,
        )
        self.organisations[row["organization_id"]] = row
        return row

    def team(self, name, **has):
        """Add a team, and give its record back."""
        row = dict(
            {
                "team_id": "id-of-%s" % name,
                "team_alias": name,
                "organization_id": None,
                "access_group_ids": [],
                "object_permission_id": None,
                "blocked": False,
            },
            **has,
        )
        self.teams[row["team_id"]] = row
        return row

    def key(self, name, value, **has):
        """Add a key, and give its record back."""
        token = hashlib.sha256(value.encode()).hexdigest()
        self.keys[token] = dict(
            {
                "key_alias": name,
                "team_id": None,
                "org_id": None,
                "access_group_ids": [],
                "object_permission_id": None,
                "spend": 0.0,
            },
            **has,
        )
        return self.keys[token]

    def configure(self, name=PERSONAL, server_id=PERSONAL_ID, allowed_tools=None):
        """Put a server that acts as a person there as a gateway's config.yaml does: in the list
        under a pinned id, never added through the API. Its record is given back."""
        record = {
            "server_id": server_id,
            "server_name": name,
            "alias": name,
            "url": "https://%s.example.com/mcp" % name.replace("_", "-"),
            "transport": "http",
            "auth_type": "oauth2",
            "oauth2_flow": "authorization_code",
            "allowed_tools": list(
                PERSONAL_TOOLS if allowed_tools is None else allowed_tools
            ),
            "mcp_access_groups": [],
            "allow_all_keys": False,
            "credentials": {"client_secret": SECRET},
        }
        self.servers.append(record)
        return record

    def owned(self, name, user=OWNER, routes=("/mcp",), servers=()):
        """Make the key called ``name`` a key of ``user``, confined to ``routes`` (None: to
        nothing) and granted ``servers`` by their ids. Its record is given back."""
        row = self.keys[TOKENS[name]]
        row["user_id"] = user
        if routes is None:
            row.pop("allowed_routes", None)
        else:
            row["allowed_routes"] = list(routes)
        if servers:
            self.permit(row, mcp_servers=list(servers))
        return row

    def personal(self):
        """A gateway as the read-back wants it: one server that acts as a person, from config;
        agent-one and agent-two are the owner's, confined to the MCP endpoint, and only agent-one
        is granted the server; the owner has a credential stored. agent-three is left as it was,
        but confined too."""
        record = self.configure()
        self.owned("agent-one", servers=[PERSONAL_ID])
        self.owned("agent-two")
        self.owned("agent-three", user=None)
        self.stored[(OWNER, PERSONAL_ID)] = {"access_token": "made-up-stored-token"}
        return record

    def regenerate(self, old, new):
        """Give the key with the value ``old`` the value ``new``, as the gateway regenerates one:
        the record stays, its id is new, and each access group that had the old id has the new."""
        before = hashlib.sha256(old.encode()).hexdigest()
        after = hashlib.sha256(new.encode()).hexdigest()
        self.keys[after] = self.keys.pop(before)
        for group in self.groups:
            group["assigned_key_ids"] = [
                after if each == before else each for each in group["assigned_key_ids"]
            ]

    def delete(self, value):
        """Delete the key with ``value``, as the gateway does: out of the access groups in its
        own list too."""
        token = hashlib.sha256(value.encode()).hexdigest()
        gone = self.keys.pop(token)
        for group in self.groups:
            if group["access_group_id"] in gone["access_group_ids"]:
                group["assigned_key_ids"] = [
                    each for each in group["assigned_key_ids"] if each != token
                ]

    def _servers_of(self, entries):
        """The ids of the servers that a list of names and ids stands for. An entry that is the id
        of a server is that server alone; any other is every server it is the name or alias of."""
        ids = set()
        for entry in entries or []:
            found = [each for each in self.servers if each.get("server_id") == entry]
            found = found or [
                each
                for each in self.servers
                if entry in (each.get("server_name"), each.get("alias"))
            ]
            ids |= {each["server_id"] for each in found}
        return ids

    def _permitted(self, row):
        """The ids of the servers the own permissions of ``row`` name, and whether they name a
        toolset at all."""
        permission = row.get("object_permission") or {}
        ids = self._servers_of(permission.get("mcp_servers"))
        ids |= self._servers_of(list(permission.get("mcp_tool_permissions") or {}))
        named = permission.get("mcp_toolsets") or []
        for toolset in self.toolsets:
            if toolset["toolset_id"] in named:
                ids |= self._servers_of(tool["server_id"] for tool in toolset["tools"])
        return ids, bool(named)

    def _grouped(self, row):
        """The ids of the servers held by the access groups in the own list of ``row``."""
        mine, ids = set(row.get("access_group_ids") or []), set()
        for group in self.groups:
            if group["access_group_id"] in mine:
                ids |= self._servers_of(group["access_mcp_server_ids"])
        return ids

    def reaches(self, token, name):
        """Whether the key with the id ``token`` reaches the server called ``name``."""
        there = [
            each
            for each in self.servers
            if name in (each.get("server_name"), each.get("alias"))
        ]
        if not there:
            return False
        key = self.keys[token]
        team = self.teams.get(key.get("team_id")) or {}
        of_key, key_names_toolsets = self._permitted(key)
        of_team, team_names_toolsets = self._permitted(team)
        of_team |= self._grouped(team)
        if ALL_SERVERS in (
            (team.get("object_permission") or {}).get("mcp_servers") or []
        ):
            of_team |= {each["server_id"] for each in self.servers}
        by_groups = self._grouped(key)
        narrowed = (
            bool(of_key or of_team or by_groups)
            or key_names_toolsets
            or team_names_toolsets
        )
        if not of_team:
            allowed = of_key
        elif not of_key:
            allowed = of_team
        else:
            allowed = of_key & of_team
        allowed = allowed | by_groups
        organisation = self.organisations.get(
            key.get("org_id") or team.get("organization_id")
        )
        of_organisation = self._permitted(organisation or {})[0]
        if of_organisation:
            allowed = allowed & of_organisation if narrowed else of_organisation
        return there[0]["server_id"] in allowed or bool(there[0].get("allow_all_keys"))


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep test output clean
        pass

    @property
    def state(self) -> State:
        return self.server.state  # type: ignore[attr-defined]

    def say(self, status, answer, kind="application/json", location=None):
        body = (answer if isinstance(answer, str) else json.dumps(answer)).encode()
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_one(self):
        state = self.state
        path, _mark, query = self.path.partition("?")
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"null") if length else None
        state.calls.append((self.command, path))
        state.addresses.append(self.path)
        state.headers.append({name.lower(): value for name, value in self.headers.items()})
        happens = state.on_request.pop((self.command, path), None)
        if happens and happens() == "no answer":
            self.close_connection = True
            return None
        queued = state.fails.get((self.command, path))
        if queued:
            return self.say(queued.pop(0), {"error": "the stand-in was told to fail"})
        onward = state.redirects.get((self.command, path))
        if onward:
            return self.say(307, {"error": "it is over there"}, location=onward)
        broken = state.breaks.get((self.command, path))
        if broken:
            # Do it, and then fail to say so: the request is carried out and its asker is not told.
            how = broken.pop(0)
            self.said = lambda *args, **kwargs: None
            self.answer(state, path, query, body)
            del self.said
            if how == "an error":
                return self.say(500, {"error": "the stand-in failed after doing it"})
            if how == "too deep":
                return self.say(200, TOO_DEEP)
            self.close_connection = True
            return None
        return self.answer(state, path, query, body)

    def said(self, status, answer, kind="application/json", location=None):
        return self.say(status, answer, kind, location)

    def answer(self, state, path, query, body):
        if path.startswith("/mcp/"):
            return self.tools(path[len("/mcp/") :], body)
        bearer = self.headers.get("Authorization", "")
        if (self.command, path) == ("POST", "/utils/token_counter"):
            return self.count(bearer[len("Bearer ") :], body)
        if path == "/budget/list" and bearer != "Bearer %s" % MASTER:
            return self.budgets(bearer[len("Bearer ") :])
        route = CREDENTIAL_ROUTE.match(path)
        if route and self.command == "POST":
            return self.credential(route.group(1), bearer[len("Bearer ") :], body)
        if bearer != "Bearer %s" % MASTER:
            # Real servers do this: quote back what they were sent.
            return self.said(401, {"error": "not the master key: %s" % bearer})
        call = (self.command, path)
        asked = dict(urllib.parse.parse_qsl(query))
        if self.command == "GET" and path in state.instead:
            return self.said(200, state.instead[path])
        if call == ("GET", "/v1/mcp/server"):
            return self.said(200, state.servers)
        if call == ("GET", "/v1/access_group"):
            return self.said(200, [self.with_keys(group) for group in state.groups])
        if call == ("GET", "/key/info"):
            return self.key(query.partition("key=")[2])
        if call == ("GET", "/key/list"):
            return self.keys(asked)
        if call == ("GET", "/v2/team/list"):
            return self.teams(asked)
        if call == ("GET", "/team/info"):
            return self.team(asked)
        if call == ("GET", "/organization/list"):
            # The list names an organisation's permissions and does not show them.
            return self.said(
                200,
                [
                    dict(state.organisations[each], object_permission=None)
                    for each in sorted(state.organisations)
                ],
            )
        if call == ("GET", "/organization/info"):
            return self.organisation(asked)
        if call == ("GET", "/v1/mcp/toolset"):
            return self.said(200, state.toolsets)
        if call == ("POST", "/v1/mcp/server"):
            return self.add_server(body)
        if call == ("POST", "/v1/access_group"):
            return self.add_group(body)
        if call == ("POST", "/key/generate"):
            return self.mint(body)
        if call == ("POST", "/key/delete"):
            return self.delete_keys(body)
        if call == ("POST", "/key/update"):
            return self.update_key(body)
        return self.said(405, {"error": "the stand-in knows no such call"})

    def paged(self, rows, asked, size, field, counted):
        """One page of ``rows``, with the number of records and of pages, as the gateway pages:
        from where the page begins in the list as it is now."""
        state = self.state
        most = min(int(asked.get(size) or 10), PAGE)
        page = 1 if state.one_page else int(asked.get("page") or 1)
        answer = {
            field: rows[(page - 1) * most : page * most],
            counted: len(rows),
            "total_pages": -(-len(rows) // most),
        }
        if "totals" in state.hides:
            del answer[counted], answer["total_pages"]
        answer.update(state.says.get(self.path.partition("?")[0]) or {})
        return self.said(200, answer)

    def changed_meanwhile(self, asked):
        """Let happen what a test said happens before this page of this list is given."""
        path = self.path.partition("?")[0]
        happens = self.state.meanwhile.pop((path, int(asked.get("page") or 1)), None)
        if happens:
            happens(self.state)

    def organisation(self, asked):
        found = self.state.organisations.get(asked.get("organization_id"))
        if found is None:
            return self.said(404, {"detail": {"error": "Organization not found"}})
        info = dict(found)
        if "organisation permissions" in self.state.hides:
            info["object_permission"] = None
        if "organisation info of another" in self.state.hides:
            info["organization_id"] = "id-of-another"
        return self.said(200, info)

    def keys(self, asked):
        state = self.state
        self.changed_meanwhile(asked)
        rows = []
        for token in sorted(state.keys):
            if state.lists is not None and token not in state.lists:
                continue
            row = dict(copy.deepcopy(KEY_SHAPE), **state.keys[token])
            row.update(state.shows_of_key, token=token)
            if "key permissions" in state.hides:
                row.pop("object_permission", None)
            if "key permission ids" in state.hides:
                row.pop("object_permission", None)
                del row["object_permission_id"]
            if "key groups in the list" in state.hides:
                del row["access_group_ids"]
            if "key names" in state.hides:
                row["key_alias"] = None
            rows.append(row)
        if asked.get("return_full_object") != "true":
            rows = [row["token"] for row in rows]  # the real one's default: the ids alone
        return self.paged(rows, asked, "size", "keys", "total_count")

    def teams(self, asked):
        state = self.state
        self.changed_meanwhile(asked)
        rows = []
        for team_id in sorted(state.teams):
            # The list names a team's permissions and does not show them.
            row = dict(state.teams[team_id], object_permission=None)
            if "team groups" in state.hides:
                del row["access_group_ids"]
            rows.append(row)
        return self.paged(rows, asked, "page_size", "teams", "total")

    def team(self, asked):
        found = self.state.teams.get(asked.get("team_id"))
        if found is None:
            return self.said(404, {"detail": {"message": "Team not found"}})
        info = dict(found)
        if "team permissions" in self.state.hides:
            info["object_permission"] = None
        if "team info of another" in self.state.hides:
            info["team_id"] = "id-of-another"
        return self.said(
            200,
            {
                "team_id": found["team_id"],
                "team_info": info,
                "keys": [],
                "team_memberships": [],
            },
        )

    def with_keys(self, group):
        """A group as the gateway lists it: with the name of each of its keys."""
        keys = [
            {"id": token, "name": self.state.keys.get(token, {}).get("key_alias")}
            for token in group["assigned_key_ids"]
        ]
        return dict(group, assigned_keys=keys)

    def key(self, token):
        found = self.state.keys.get(token)
        if found is None:
            return self.said(
                404,
                {
                    "error": {
                        "message": "Key not found in database: %s" % token,
                        "code": "404",
                    }
                },
            )
        info = dict(found)
        if not self.state.shows_key_groups:
            del info["access_group_ids"]
        return self.said(200, {"key": token, "info": info})

    def add_server(self, body):
        state = self.state
        name = body["server_name"].casefold()
        taken = [
            each
            for each in state.servers
            if name
            in (
                str(each.get("server_name")).casefold(),
                str(each.get("alias")).casefold(),
            )
        ]
        state.credentials = body.get("credentials") or {}
        if taken:
            return self.said(
                400,
                {"detail": {"error": "An MCP server with that name already exists"}},
            )
        kept = dict({"server_id": "id-of-%s" % body["server_name"]}, **body)
        kept.update(state.keeps)
        state.servers.append(kept)
        return self.said(201, kept)

    def add_group(self, body):
        state = self.state
        if [
            each
            for each in state.groups
            if each["access_group_name"] == body["access_group_name"]
        ]:
            return self.said(409, {"detail": "Access group already exists"})
        group = dict(
            copy.deepcopy(GROUP_SHAPE),
            access_group_id="id-of-%s" % body["access_group_name"],
            **body,
        )
        state.groups.append(group)
        if not state.one_sided:
            for token in body.get("assigned_key_ids") or []:
                if (
                    token in state.keys
                ):  # a key that does not exist is skipped without a word
                    state.keys[token]["access_group_ids"].append(
                        group["access_group_id"]
                    )
        return self.said(201, self.with_keys(group))

    def admitted(self, key, path):
        """Whether ``key`` may ask ``path`` at all: a key without allowed_routes may ask any."""
        routes = key.get("allowed_routes")
        return not routes or any(path.startswith(route) for route in routes)

    def credential(self, server_id, value, body):
        """The credential route of one server, asked with the key ``value``."""
        state = self.state
        key = state.keys.get(hashlib.sha256(value.encode()).hexdigest())
        if key is None:
            return self.said(401, {"error": "no such key: %s" % value})
        if not self.admitted(key, self.path.partition("?")[0]):
            return self.said(403, {"error": "route not allowed for %s" % value})
        named = (key.get("object_permission") or {}).get("mcp_servers") or []
        there = [each for each in state.servers if each.get("server_id") == server_id]
        if not there:
            return self.said(404, {"error": "no such server, asked by %s" % value})
        if named and server_id not in state._servers_of(named):
            return self.said(403, {"error": "server not allowed for %s" % value})
        if not isinstance(body, dict) or not body.get("access_token"):
            # Admitted, and nothing to store: refused as invalid before anything is kept.
            return self.said(422, {"detail": "access_token: field required (%s)" % value})
        if not key.get("user_id"):
            return self.said(400, {"error": "the key %s is of no user" % value})
        if state.holds_nothing:
            return self.said(200, {"server_id": server_id, "has_credential": False})
        state.stored[(key["user_id"], server_id)] = body
        return self.said(
            200,
            {
                "server_id": server_id,
                "has_credential": True,
                "echo": "stored %s for %s" % (body.get("access_token"), value),
            },
        )

    def mint(self, body):
        state = self.state
        state.asked_to_mint.append(body)
        alias = body.get("key_alias")
        if [each for each in state.keys.values() if each["key_alias"] == alias]:
            return self.said(400, {"error": "a key of that name exists"})
        value = body.get("key") or MINTED % (len(state.minted) + 1)
        if hashlib.sha256(value.encode()).hexdigest() in state.keys:
            return self.said(200, {"key": value, "key_alias": alias})
        if "key" in state.keeps_of_key:
            value = state.keeps_of_key["key"]
        state.minted.append(value)
        row = state.key(
            alias,
            value,
            user_id=body.get("user_id"),
            allowed_routes=list(body.get("allowed_routes") or []),
            models=list(body.get("models") or []),
            duration=body.get("duration"),
            metadata=body.get("metadata") or {},
        )
        self.keep(row, body)
        if body.get("object_permission"):
            state.permit(row, **body["object_permission"])
        token = hashlib.sha256(value.encode()).hexdigest()
        return self.said(
            200, {"key": value, "token": token, "key_alias": alias, "key_name": value}
        )

    def keep(self, row, body):
        """Put the limits of ``body`` in the record of a key, an expiry as the moment it means."""
        row.update((name, body[name]) for name in KEY_SHAPE if name in body)
        if re.match(r"[0-9]+s\Z", body.get("duration") or ""):
            lifetime = datetime.timedelta(seconds=int(body["duration"][:-1]))
            until = datetime.datetime.now(datetime.timezone.utc) + lifetime
            row["expires"] = until.isoformat()
        kept = self.state.keeps_of_key
        row.update((name, kept[name]) for name in KEY_SHAPE if name in kept)

    def update_key(self, body):
        self.state.asked_to_update.append(body)
        row = self.state.keys.get(body["key"])
        if row is None:
            return self.said(404, {"error": "no such key: %s" % body["key"]})
        self.keep(row, body)
        return self.said(200, dict(row, key=body["key"]))

    def works(self, value):
        """The record of the key ``value``, or None when a gateway would not know it as valid."""
        row = self.state.keys.get(hashlib.sha256(value.encode()).hexdigest())
        if row is None or row.get("blocked"):
            return None
        until = row.get("expires")
        now = datetime.datetime.now(datetime.timezone.utc)
        if until and datetime.datetime.fromisoformat(until) <= now:
            return None
        return row

    def count(self, value, body):
        """A count of tokens for a model, asked with the key ``value``."""
        row, model = self.works(value), body["model"]
        if row is None:
            return self.said(401, {"error": {"type": "auth_error", "message": value}})
        routes = set(row.get("allowed_routes") or [])
        if routes and not routes & MODEL_ROUTES:
            return self.left_out(routes)
        models = row.get("models") or []
        team = self.state.teams.get(row["team_id"]) or {}
        more = self.state.lets_call | set(team.get("model_aliases") or {})
        for group in self.state.groups:
            if group["access_group_id"] in row["access_group_ids"]:
                more.update(group["access_model_names"])
        if (
            models
            and not row.get("config")
            and "all-proxy-models" not in models
            and model not in models
            and model not in more
        ):
            denied = {"type": "key_model_access_denied", "message": "not for %s" % value}
            return self.said(403, {"error": denied})
        return self.said(200, {"total_tokens": 1, "request_model": model})

    def budgets(self, value):
        """What only an admin may read, asked with the key ``value``."""
        row = self.works(value)
        if row is not None and self.state.lets_admin:
            return self.said(200, [])
        if self.state.says_to_admin:
            return self.said(*self.state.says_to_admin)
        if row is not None and row.get("allowed_routes"):
            return self.left_out(row["allowed_routes"])
        words = "Invalid API key provided."
        if row is not None:
            words = "Only proxy admin can be used to generate, delete, update info for %s" % value
        error = {"type": "auth_error", "message": "Authentication Error, %s" % words}
        return self.said(401, {"error": error})

    def left_out(self, routes):
        """The refusal of a route that a key's own list of routes leaves out."""
        words = (
            "Virtual key is not allowed to call this route. Only allowed to call routes: %s."
            % sorted(routes)
        )
        return self.said(403, {"detail": words})

    def delete_keys(self, body):
        state = self.state
        state.asked_to_delete.append(body)
        found = [
            token
            for token, row in state.keys.items()
            if token
            in [
                hashlib.sha256(each.encode()).hexdigest()
                for each in body.get("keys") or []
            ]
            or row["key_alias"] in (body.get("key_aliases") or [])
        ]
        if not found:
            return self.said(404, {"error": "no such key: %s" % json.dumps(body)})
        if not state.keeps_deleted_keys:
            for token in found:
                del state.keys[token]
        return self.said(200, {"deleted_keys": body.get("keys") or found})

    def tools(self, name, body):
        state = self.state
        value = self.headers.get("x-litellm-api-key", "")[len("Bearer ") :]
        token = hashlib.sha256(value.encode()).hexdigest()
        there = [each for each in state.servers if each.get("server_name") == name]
        if token not in state.keys:
            return self.say(401, {"error": "no such key: %s" % value})
        if not self.admitted(state.keys[token], self.path.partition("?")[0]):
            return self.say(403, {"error": "route not allowed for %s" % value})
        held = state.reaches(token, name)
        if state.serves == "broken":
            return self.say(502, "the stand-in's upstream is down", "text/plain")
        personal = there and there[0].get("oauth2_flow") == "authorization_code"
        if personal and held and state.serves == "the granted":
            # A server that acts as a person: the tools come from upstream with the credential of
            # the calling key's user, and without one the gateway has nothing to ask with.
            user = state.keys[token].get("user_id")
            if (user, there[0]["server_id"]) not in state.stored:
                return self.say(401, {"error": "no credential stored for %s" % value})
            listed = list(there[0].get("allowed_tools") or ["anything"])
            listed += state.leaks.get(name) or []
            tools = [{"name": "%s-%s" % (name, each)} for each in listed]
            return self.stream(
                {"jsonrpc": "2.0", "id": body["id"], "result": {"tools": tools}}
            )
        if there and state.serves != "nobody" and (held or state.serves == "anyone"):
            tools = [{"name": "%s-list_things" % name}, {"name": "%s-get_thing" % name}]
            return self.stream(
                {"jsonrpc": "2.0", "id": body["id"], "result": {"tools": tools}}
            )
        if state.denies == "as HTTP":
            return self.say(403, {"detail": {"error": DENIED % name}})
        text = (
            DENIED % name
            if state.denies == "as MCP"
            else "Something else went wrong for %s" % value
        )
        return self.stream(
            {
                "jsonrpc": "2.0",
                "id": body["id"],
                "error": {"code": -32600, "message": text},
            }
        )

    def stream(self, message):
        self.say(
            200,
            "event: message\r\ndata: %s\r\n\r\n" % json.dumps(message),
            "text/event-stream",
        )

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_one  # noqa: N815


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True


def _served():
    server = _Server(("127.0.0.1", 0), _Handler)
    server.state = State()  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.url = "http://127.0.0.1:%d" % server.server_address[1]  # type: ignore[attr-defined]
    return server


@pytest.fixture
def stand_in():
    """A gateway as someone else left it: one server of theirs, one group with every key."""
    server = _served()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def elsewhere():
    """A second address, where nothing this collection sends may ever arrive."""
    server = _served()
    yield server
    server.shutdown()
    server.server_close()


def others(state):
    """Every organisation, team and key of ``state``, as the module reads them from the gateway."""
    return {
        "organisations": [
            copy.deepcopy(state.organisations[each])
            for each in sorted(state.organisations)
        ],
        "teams": [copy.deepcopy(state.teams[each]) for each in sorted(state.teams)],
        "keys": [
            dict(copy.deepcopy(state.keys[token]), token=token)
            for token in sorted(state.keys)
        ],
        "toolsets": copy.deepcopy(state.toolsets),
    }


def params(url, servers=None, **changed):
    """The module's parameters for the stand-in at ``url``: one declared server unless told otherwise."""
    given = {
        "api_url": url,
        "master_key": MASTER,
        "servers": [declared()] if servers is None else servers,
        "keys": dict(KEYS),
        "client_secrets": {"example_tools": SECRET},
        "access_denied_texts": [
            "not allowed to access the requested MCP servers",
            "is not available to this key",
        ],
        "timeout": 10,
        "validate_certs": True,
    }
    given.update(changed)
    return given


@pytest.fixture
def kit():
    """The made-up names and values the stand-in knows, and what builds a declaration from them."""
    return types.SimpleNamespace(
        MASTER=MASTER,
        SECRET=SECRET,
        KEYS=KEYS,
        TOKENS=TOKENS,
        NAME=NAME,
        GROUP=GROUP,
        VALUES=VALUES,
        MINTED=MINTED,
        OWNER=OWNER,
        PERSONAL=PERSONAL,
        PERSONAL_ID=PERSONAL_ID,
        PERSONAL_TOOLS=PERSONAL_TOOLS,
        DENIED=DENIED,
        DISCOVERED=DISCOVERED,
        ALL_SERVERS=ALL_SERVERS,
        THEIRS=THEIRS,
        EVERYONE=EVERYONE,
        COLLECTIONS_ROOT=COLLECTIONS_ROOT,
        State=State,
        declared=declared,
        others=others,
        params=params,
    )
