# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for a LiteLLM gateway's admin API and its MCP endpoint, in a thread.

It keeps servers, access groups and keys as LiteLLM v1.112.2 does where this collection depends on
it: a new access group's id is put in the own list of each key it names (a key that does not exist
is skipped without a word), a key gets a server only through a group that both sides know, and a
key that may not have a server is told so with an MCP error in an HTTP 200.

It is also worse than the real one, on purpose: it quotes back the credential it was sent in every
error, and its list of servers gives the client's secret back. Nothing this collection reports may
hold either.

``ansible-test units`` puts the collection root on sys.path itself; plain ``pytest`` gets it from
here, so the same files run both ways.
"""

from __future__ import annotations

import copy
import hashlib
import http.server
import json
import os
import sys
import threading
import types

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
                "access_group_ids": ["id-of-everyone"],
                "spend": 0.0,
            }
            for name, token in TOKENS.items()
        }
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


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep test output clean
        pass

    @property
    def state(self) -> State:
        return self.server.state  # type: ignore[attr-defined]

    def say(self, status, answer, kind="application/json"):
        body = (answer if isinstance(answer, str) else json.dumps(answer)).encode()
        self.send_response(status)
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
        queued = state.fails.get((self.command, path))
        if queued:
            return self.say(queued.pop(0), {"error": "the stand-in was told to fail"})
        if path.startswith("/mcp/"):
            return self.tools(path[len("/mcp/") :], body)
        bearer = self.headers.get("Authorization", "")
        if bearer != "Bearer %s" % MASTER:
            # Real servers do this: quote back what they were sent.
            return self.say(401, {"error": "not the master key: %s" % bearer})
        call = (self.command, path)
        if call == ("GET", "/v1/mcp/server"):
            return self.say(200, state.servers)
        if call == ("GET", "/v1/access_group"):
            return self.say(200, [self.with_keys(group) for group in state.groups])
        if call == ("GET", "/key/info"):
            return self.key(query.partition("key=")[2])
        if call == ("POST", "/v1/mcp/server"):
            return self.add_server(body)
        if call == ("POST", "/v1/access_group"):
            return self.add_group(body)
        return self.say(405, {"error": "the stand-in knows no such call"})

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
            return self.say(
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
        return self.say(200, {"key": token, "info": info})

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
            return self.say(
                400,
                {"detail": {"error": "An MCP server with that name already exists"}},
            )
        kept = dict({"server_id": "id-of-%s" % body["server_name"]}, **body)
        kept.update(state.keeps)
        state.servers.append(kept)
        return self.say(201, kept)

    def add_group(self, body):
        state = self.state
        if [
            each
            for each in state.groups
            if each["access_group_name"] == body["access_group_name"]
        ]:
            return self.say(409, {"detail": "Access group already exists"})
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
        return self.say(201, self.with_keys(group))

    def tools(self, name, body):
        state = self.state
        value = self.headers.get("x-litellm-api-key", "")[len("Bearer ") :]
        token = hashlib.sha256(value.encode()).hexdigest()
        there = [each for each in state.servers if each.get("server_name") == name]
        # Both sides have to know: the group names the key, and the key's own list has the group.
        held = any(
            name in group["access_mcp_server_ids"]
            and token in group["assigned_key_ids"]
            and group["access_group_id"]
            in state.keys.get(token, {}).get("access_group_ids", [])
            for group in state.groups
        ) or any(each.get("allow_all_keys") for each in there)
        if token not in state.keys:
            return self.say(401, {"error": "no such key: %s" % value})
        if state.serves == "broken":
            return self.say(502, "the stand-in's upstream is down", "text/plain")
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


@pytest.fixture
def stand_in():
    """A gateway as someone else left it: one server of theirs, one group with every key."""
    server = _Server(("127.0.0.1", 0), _Handler)
    server.state = State()  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.url = "http://127.0.0.1:%d" % server.server_address[1]  # type: ignore[attr-defined]
    yield server
    server.shutdown()
    server.server_close()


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
        DENIED=DENIED,
        THEIRS=THEIRS,
        EVERYONE=EVERYONE,
        COLLECTIONS_ROOT=COLLECTIONS_ROOT,
        State=State,
        declared=declared,
        params=params,
    )
