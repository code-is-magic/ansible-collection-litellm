# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""What mcp_oauth_seed and mcp_oauth_readback decide, as functions that ask nothing of anyone.

Both modules are about MCP servers that act as a person: the gateway holds a person's upstream
OAuth token per user and server, and finds it by the user of the key that calls. The modules ask
the gateway and the OAuth server; everything they conclude from the answers is concluded here, so
that it can be tested without either.

Nothing here is given a value to say: a line names a server, a key (by its name), a tool, a scope,
a field or an HTTP status, and never a key's value, a token, a secret or an account.
"""

from __future__ import annotations

import re

from ansible_collections.richard_lynch.litellm.plugins.module_utils import (
    mcp_plan,
)

# A server's id as someone pins it. To LiteLLM any text that is not empty is an id; this
# collection puts it in an address and in a report, so it takes these characters only.
SERVER_ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
# A lifetime as LiteLLM reads one: a number and s, m, h or d.
LIFETIME = re.compile(r"([1-9][0-9]{0,5})([smhd])\Z")
SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
# The longest a seeding key may be made to last. The run that makes it deletes it; this bounds
# what is left when that fails.
LONGEST = 3600
# What a credential must hold, each as text that is not empty.
CREDENTIAL_FIELDS = (
    "client_id",
    "client_secret",
    "refresh_token",
    "token_url",
    "userinfo_url",
    "account",
)
# The gateway reads an empty list of models as every model, and this as none.
NO_MODELS = "no-default-models"
# Every credential route begins so, and the seeding key is let reach nothing that does not.
# This is a prefix and so wider than the exact credential paths of the seeded servers, on purpose:
# it is the one value that is proven against a real LiteLLM v1.112.2, and whether that version
# matches an exact per-server path in allowed_routes is not tested. A guess that breaks the seed
# is worse than a prefix. What else bounds the key: it is the key of a user who is no admin, it
# lasts its lifetime at most, its own permissions name the seeded server ids only, and the run
# that made it deletes it and proves it refused. A test holds the body of the request to this
# list, so a widening is seen.
CREDENTIAL_ROUTES = "/v1/mcp/server"
ALIAS = "oauth-seed-%s-%s"
MANAGED_BY = "richard_lynch.litellm.mcp_oauth_seed"
PURPOSE = "one seed of upstream OAuth credentials; deleted by the run that made it"
OK = 200
DENIED = (401, 403)
# Why a key that is granted a server may be turned away from it, when the grant is there.
LIKELY = (
    "likely causes: no token is stored for the key's user (run the seed for that user), or the"
    " key belongs to another user than the one the token was seeded for"
)


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _names(value):
    return isinstance(value, list) and all(_text(each) for each in value)


def _twice(values):
    return sorted({each for each in values if values.count(each) > 1})


def _servers_problems(servers):
    """What is wrong with the names and the ids of ``servers``, for both modules."""
    problems = []
    if not servers:
        problems.append("no server is declared")
    names = [server.get("name") for server in servers]
    ids = [server.get("server_id") for server in servers]
    for name in names:
        if not _text(name) or not mcp_plan.SERVER_NAME.match(name):
            problems.append(
                "a server's name is not lowercase letters, digits and underscores with a letter"
                " first"
            )
    for server in servers:
        its_id = server.get("server_id")
        if not _text(its_id) or not SERVER_ID.match(its_id):
            problems.append(
                "server %s: its server_id is not letters, digits, hyphens and underscores"
                % server.get("name")
            )
    for name in _twice([name for name in names if _text(name)]):
        problems.append("server %s is declared more than once" % name)
    for its_id in _twice([each for each in ids if _text(each)]):
        problems.append(
            "the server_id of %s is declared for more than one server"
            % " and ".join(
                sorted(
                    str(server.get("name"))
                    for server in servers
                    if server.get("server_id") == its_id
                )
            )
        )
    return problems


# ---- the seed --------------------------------------------------------------------------------


def seed_problems(servers, credentials, tool_scopes, user_id, lifetime, url_problem):
    """What is wrong with what the seed was given, before anyone is asked anything: a list of
    lines, empty when it can go on. ``url_problem`` is ``oauth.url_problem``. A line names a
    server, a credential by its name and a field, never what a field holds."""
    problems = _servers_problems(servers)
    if not _text(user_id):
        problems.append("the user to seed for (user_id) is empty")
    lasts = LIFETIME.match(lifetime) if _text(lifetime) else None
    if not lasts:
        problems.append(
            "the seeding key's lifetime is not a number and one of s, m, h, d (15m, say)"
        )
    elif int(lasts.group(1)) * SECONDS[lasts.group(2)] > LONGEST:
        problems.append(
            "the seeding key's lifetime is longer than one hour: the key is deleted by the run"
            " that makes it, and may not outlast a failed delete by more"
        )
    if not isinstance(tool_scopes, dict) or not all(
        isinstance(tools, dict) and all(_scopes(each) for each in tools.values())
        for tools in tool_scopes.values()
    ):
        problems.append(
            "tool_scopes is not a mapping of server names to mappings of tools to lists of scopes"
        )
    used = set()
    for server in servers:
        name, ref = server.get("name"), server.get("credential")
        if not _names(server.get("allowed_tools")) or not server.get("allowed_tools"):
            problems.append(
                "server %s: allowed_tools is empty, so the scope of no tool of it can be checked:"
                " name the tools the gateway serves of it" % name
            )
        if not _names(server.get("scopes")) or not server.get("scopes"):
            problems.append(
                "server %s: its scopes are empty; they are what the gateway is told the stored"
                " token has" % name
            )
        if not _text(ref) or ref not in credentials:
            problems.append(
                "server %s: its credential names no entry of the credentials given"
                % name
            )
            continue
        used.add(ref)
    for ref in sorted(used):
        credential = credentials[ref]
        if not isinstance(credential, dict):
            problems.append("credential %s is not a mapping" % ref)
            continue
        missing = [
            field for field in CREDENTIAL_FIELDS if not _text(credential.get(field))
        ]
        if missing:
            problems.append(
                "credential %s: %s missing or empty" % (ref, ", ".join(missing))
            )
        for field, what in (
            ("token_url", "token address"),
            ("userinfo_url", "userinfo address"),
        ):
            if _text(credential.get(field)):
                problem = url_problem(
                    "the %s of the credential %s" % (what, ref), credential[field]
                )
                if problem:
                    problems.append(problem)
    return problems


def _scopes(value):
    return isinstance(value, list) and all(_text(each) for each in value)


def declared_scope_problems(servers, granted):
    """A line for each scope a server declares (what the gateway is told its stored token has)
    that the token was not granted. ``granted`` None, the scopes that could not be read, is said
    once per server."""
    problems = []
    for server in servers:
        if granted is None:
            problems.append(
                "server %s: the token's scopes could not be read, so its declared scopes are not"
                " seen to be granted" % server["name"]
            )
            continue
        for scope in server["scopes"]:
            if scope not in granted:
                problems.append(
                    "server %s: it declares the scope %s, which the token was not granted"
                    % (server["name"], scope)
                )
    return problems


def not_listed(server):
    """THE decision for a declared server_id that the gateway's list of servers does not show:
    a failure. LiteLLM v1.112.2 builds that list from its registry, which holds the servers of
    its config.yaml beside those of its database, so a server that exists only in config.yaml is
    expected in it under its pinned id. That is read from LiteLLM's source and not tested against
    a real gateway, so the other reading (a config-only server the list leaves out) fails closed
    here, and this is the one place to change if it proves wrong."""
    return (
        "server %s: the gateway's list of servers shows no server with the declared server_id"
        " (%s), so nothing is seeded for it" % (server["name"], server["server_id"])
    )


def gateway_problems(servers, listed):
    """Whether the gateway serves every declared server under its declared id: a list of lines,
    empty when it does. ``listed`` is the gateway's list of MCP servers as it gave it."""
    if not isinstance(listed, list) or not all(
        isinstance(each, dict) for each in listed
    ):
        return [
            "the gateway's list of servers is not a list of records, so no declared server is seen"
            " to be served"
        ]
    problems = []
    for server in servers:
        name, its_id = server["name"], server["server_id"]
        rows = [each for each in listed if each.get("server_id") == its_id]
        elsewhere = [
            each
            for each in listed
            if each.get("server_id") != its_id
            and name in (each.get("server_name"), each.get("alias"))
        ]
        if len(rows) > 1:
            problems.append(
                "server %s: the gateway lists its server_id (%s) more than once"
                % (name, its_id)
            )
        elif not rows:
            problems.append(not_listed(server))
        elif name not in (rows[0].get("server_name"), rows[0].get("alias")):
            problems.append(
                "server %s: the gateway has its server_id (%s) under another name, so it is not"
                " the server that was declared" % (name, its_id)
            )
        if elsewhere:
            problems.append(
                "server %s: the gateway has a server of that name under another server_id than"
                " the declared one (%s)" % (name, its_id)
            )
    return problems


def alias(moment, nonce):
    """The seeding key's name: when it was made (UTC, as 20260102T030405) and a few random
    characters, so that two runs never share one. It is what a person finds the key by."""
    return ALIAS % (moment, nonce)


def mint_body(user_id, lifetime, server_ids, name):
    """The seeding key as the gateway is asked to make it: of ``user_id``, for ``lifetime``, with
    no model, let reach the gateway's server-management routes only (``CREDENTIAL_ROUTES`` and
    what is under it: wider than the credential routes, see there) and, of the MCP servers, the
    seeded ones only."""
    return {
        "user_id": user_id,
        "key_alias": name,
        "duration": lifetime,
        "models": [NO_MODELS],
        "allowed_routes": [CREDENTIAL_ROUTES],
        "object_permission": {"mcp_servers": sorted(server_ids)},
        "metadata": {"managed_by": MANAGED_BY, "purpose": PURPOSE},
    }


def credential_body(grant, refresh_token, scopes):
    """What is stored for one server: the token ``grant`` holds, what refreshes it, how long the
    token lasts and the server's scopes."""
    return {
        "access_token": grant["access_token"],
        "refresh_token": refresh_token,
        "expires_in": int(grant["expires_in"]),
        "scopes": list(scopes),
    }


def not_deleted(name, lifetime, how):
    """What a run says, and fails with, when the seeding key is not seen to be gone."""
    return (
        "seeding key not deleted: the key called %s %s. Delete it in the gateway now, by that"
        " name. It was made to last %s, and until it is gone or has run out it can replace the"
        " stored credential of each seeded server for its user" % (name, how, lifetime)
    )


# ---- the read-back ---------------------------------------------------------------------------


def readback_problems(servers, keys):
    """What is wrong with what the read-back was given: a list of lines, empty when it can go on.
    ``keys`` is the names of the keys whose values were given."""
    problems = _servers_problems(servers)
    if not keys:
        problems.append("no key is given, so nothing can be read back")
    for key in sorted(keys):
        if not mcp_plan.KEY_NAME.match(key):
            problems.append(
                "a key's name is not letters, digits, dots, hyphens and underscores"
            )
    for server in servers:
        name = server.get("name")
        if not _names(server.get("allowed_tools")) or not server.get("allowed_tools"):
            problems.append(
                "server %s: allowed_tools is empty, so no tool it lists can be seen to be allowed"
                % name
            )
        granted = server.get("keys")
        if not isinstance(granted, list):
            problems.append("server %s: keys is not a list of key names" % name)
            continue
        for key in sorted(set(granted)):
            if key not in keys:
                problems.append(
                    "server %s: the key %s it is granted to is not among the keys given"
                    % (name, key if mcp_plan.KEY_NAME.match(str(key)) else "(unnamed)")
                )
    return problems


def bare(tool, server):
    """A tool's name without the server's name that the gateway puts before it."""
    for mark in ("-", "_"):
        if tool.startswith(server + mark):
            return tool[len(server) + 1 :]
    return tool


def _how(reply):
    """How the gateway answered, without a word of its own."""
    status = reply.get("status")
    return "HTTP %s" % status if isinstance(status, int) else "no answer"


def _granted(key, server, reply):
    """A key that is granted ``server``: the tools it lists, and what is wrong (None: nothing)."""
    name, allowed = server["name"], set(server["allowed_tools"])
    listed = sorted({bare(tool, name) for tool in mcp_plan.tools_listed(reply)})
    if reply.get("status") == OK and listed:
        outside = [tool for tool in listed if tool not in allowed]
        if outside:
            return listed, (
                "key %s lists tools of %s outside its allow-list: %s"
                % (key, name, ", ".join(outside))
            )
        if mcp_plan.goes_on(reply):
            # A first page proves nothing of the pages after it.
            return listed, (
                "key %s and %s could not be judged: the gateway's answer says that there are more"
                " tools than it lists (a next cursor), and only a whole list shows that every"
                " tool is in the allow-list" % (key, name)
            )
        return listed, None
    if mcp_plan.turned_away(reply):
        return [], (
            "key %s is granted %s and is turned away from it (%s); %s"
            % (key, name, _how(reply), LIKELY)
        )
    if reply.get("status") == OK:
        return [], (
            "key %s is granted %s and lists no tool of it (%s), so what it reaches is not seen"
            % (key, name, _how(reply))
        )
    return [], (
        "key %s and %s could not be judged: the gateway did not say what the key lists (%s)"
        % (key, name, _how(reply))
    )


def _not_granted(key, server, reply, texts):
    """What is wrong (None: nothing) with the answer to a key that is not granted ``server``."""
    name = server["name"]
    if mcp_plan.refused_for_lack_of_access(reply, texts):
        return None
    listed = mcp_plan.tools_listed(reply)
    if listed:
        return "key %s is not granted %s and lists %d tools of it" % (
            key,
            name,
            len(listed),
        )
    if mcp_plan.turned_away(reply):
        return (
            "key %s and %s could not be judged: the key is turned away, but not in the gateway's"
            " words for lack of access (%s), which proves nothing about who may use the server"
            % (key, name, _how(reply))
        )
    return (
        "key %s and %s could not be judged: the gateway did not refuse the key and listed no"
        " tool (%s)" % (key, name, _how(reply))
    )


def judge(servers, keys, replies, routes, texts=mcp_plan.ACCESS_DENIED_TEXTS):
    """Every key against every server: the whole matrix, whoever is granted what.

    ``keys`` is the names of the keys. ``replies`` holds the gateway's answer to tools/list by
    (key, server name), as ``Gateway.tools_list`` gives it; ``routes`` the HTTP status of the
    credential route, asked with an empty body, by the same pair (None: no answer). A pair that
    is in neither was not asked, and that is a failure like any other: nothing is passed over.

    Gives ``report`` (a line per judgement), ``problems`` (the lines that are failures; empty
    when all of it is proved) and ``tools`` (by server, by granted key, the tools it listed).
    """
    report, problems, tools = [], [], {}
    for server in servers:
        name = server["name"]
        tools[name] = {}
        for key in sorted(keys):
            pair = (key, name)
            if pair not in replies:
                wrong = (
                    "key %s and %s could not be judged: the key was not asked for the server's"
                    " tools" % pair
                )
            elif key in server["keys"]:
                listed, wrong = _granted(key, server, replies[pair])
                tools[name][key] = listed
                if not wrong:
                    report.append(
                        "key %s lists %d tools of %s, all in its allow-list: %s"
                        % (key, len(listed), name, ", ".join(listed))
                    )
            else:
                wrong = _not_granted(key, server, replies[pair], texts)
                if not wrong:
                    report.append(
                        "key %s is refused %s for lack of access (%s)"
                        % (key, name, _how(replies[pair]))
                    )
            if wrong:
                problems.append(wrong)
                report.append("WRONG: %s" % wrong)
            if pair not in routes:
                wrong = (
                    "key %s and the credential route of %s could not be judged: it was not asked"
                    % pair
                )
            elif routes[pair] in DENIED:
                wrong = None
                report.append(
                    "key %s is refused the credential route of %s (HTTP %s)"
                    % (key, name, routes[pair])
                )
            elif isinstance(routes[pair], int):
                wrong = (
                    "key %s reaches the credential route of %s (HTTP %s, not 401 or 403): it"
                    " could replace the token stored for its user"
                    % (key, name, routes[pair])
                )
            else:
                wrong = (
                    "key %s and the credential route of %s could not be judged: no answer"
                    % pair
                )
            if wrong:
                problems.append(wrong)
                report.append("WRONG: %s" % wrong)
    return {"report": report, "problems": problems, "tools": tools}
