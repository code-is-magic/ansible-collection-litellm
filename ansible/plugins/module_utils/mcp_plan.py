# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""What the mcp_servers module decides, without a request of its own.

The module adds an MCP server and one access group that holds that server and the keys it is granted
to. It changes and removes nothing, so whatever the gateway has already must be exactly what the
module would have added, or it refuses. It also refuses when a team or another key would reach a
declared server by a way that is not the access group: by its own permissions, or by having the
group in its own list. Every line made here is built from names and statuses: the name of a server,
a group, a key, a team or a setting, an HTTP status, an MCP error code, a tool's name. A key that
has no name is called by the id the gateway lists it under, never by a value.
"""

from __future__ import annotations

import hashlib
import json
import re

# The settings of a server that are sent and that the gateway gives back. The client's id and
# secret are not among them (the gateway keeps those to itself), nor is the description.
COMPARED = (
    "alias",
    "url",
    "transport",
    "auth_type",
    "oauth2_flow",
    "token_url",
    "static_headers",
    "allowed_tools",
    "mcp_access_groups",
)
# The settings that decide where a server points and who may reach it. The gateway gives each of
# them back for every server; one it does not give back is a refusal, never "unchanged".
REQUIRED = ("url", "transport", "auth_type", "mcp_access_groups")
REQUIRED_WITH_AUTH = ("oauth2_flow", "token_url")
# Settings this collection never sets, each of which changes what a server runs, what is sent to it
# or who reaches it. A server that is there with one of them set is not the server that was declared.
NEVER_SET = (
    "command",
    "args",
    "env",
    "spec_path",
    "extra_headers",
    "oauth_passthrough",
    "delegate_auth_to_upstream",
    "is_byok",
    "token_exchange_endpoint",
    "teams",
)
# Settings this collection does not set either, but which a gateway may fill in by itself from what
# the server publishes about its own sign-in. They are said in the report and not compared.
FOUND_BY_THE_GATEWAY = ("authorization_url", "registration_url", "issuer")
# In a team's own permissions: every MCP server the gateway has.
ALL_SERVERS = "all-proxy-mcpservers"
# What no run looks at. It is said in every report, so that "nobody else reaches it" is never read
# into a report that could not have known.
NOT_LOOKED_AT = (
    "not looked at: the keys of an admin and the master key, which reach every server; whoever"
    " submitted a server that was there before this run, who reaches it too; what a user who signs in"
    " without a key of their own is permitted by their own record; anything that is granted after"
    " this look"
)
# What an access group must say of itself: the servers it holds, and the keys and teams it is given to.
GROUP_REQUIRED = ("access_mcp_server_ids", "assigned_key_ids", "assigned_team_ids")
# What else an access group can grant or be given to: a group this collection adds has none of it.
UNUSED = (
    "access_model_names",
    "access_agent_ids",
    "access_skill_names",
    "access_vector_store_ids",
    "assigned_team_ids",
    "mcp_tool_permissions",
)
SERVER_NAME = re.compile(r"[a-z][a-z0-9_]{0,62}\Z")
GROUP_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}\Z")
KEY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}\Z")
ADDRESS = re.compile(r"https?://[^\s/@]+(/\S*)?\Z")
# What LiteLLM v1.112.2 says to a key that asks for a server it is not granted: the second is its
# wording for a key that is bound to an agent.
ACCESS_DENIED_TEXTS = (
    "not allowed to access the requested MCP servers",
    "is not available to this key",
)
OK = 200
FORBIDDEN = 403
TURNED_AWAY = range(400, 500)
MESSAGE = re.compile(r"^(?:data: ?)?(\{.*\})\s*$", re.MULTILINE)
ONE_CHANGE = "nothing else on the key changes"


def key_id(value):
    """The gateway's id of a key: the SHA-256 of its value."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def group_name(server):
    """The access group of a declared server: the one it names, or ``mcp-<server>``."""
    return server.get("access_group") or "mcp-%s" % server["name"]


def declaration_problems(servers, keys, client_secrets):
    """Why what was declared cannot be registered: every reason, none of them a value.

    ``servers`` is the declared list, ``keys`` and ``client_secrets`` the names for which the caller
    gave a value (the values themselves are not looked at here but for a key's first letters).
    """
    problems = []
    if not servers:
        problems.append("no server is declared")
    names = [server["name"] for server in servers]
    groups = [group_name(server) for server in servers]
    for name in sorted(set(names)):
        if names.count(name) > 1:
            problems.append("the server %s is declared more than once" % name)
    for group in sorted(set(groups)):
        if groups.count(group) > 1:
            problems.append(
                "the access group %s is declared for more than one server" % group
            )
    for server in servers:
        name = server["name"]
        if not SERVER_NAME.match(name):
            problems.append(
                "the server name %r is not lowercase letters, digits and underscores, a letter first"
                % name
            )
        if not GROUP_NAME.match(group_name(server)):
            problems.append(
                "the access group of the server %s is not a plain name" % name
            )
        if not ADDRESS.match(server["url"]):
            problems.append(
                "the address of the server %s is not an http or https address without a login"
                % name
            )
        auth = server.get("auth")
        if auth:
            if not ADDRESS.match(auth["token_url"]):
                problems.append(
                    "the token address of the server %s is not an http or https address"
                    % name
                )
            if not auth["client_id"]:
                problems.append("the server %s has no client id" % name)
            if auth["client_secret_ref"] not in client_secrets:
                problems.append(
                    "the server %s takes its client secret from %r, and no client secret of that name was given"
                    % (name, auth["client_secret_ref"])
                )
        granted, control = list(server["keys"]), list(server["control_keys"])
        if not granted:
            problems.append("the server %s is granted to no key" % name)
        if not control:
            problems.append(
                "the server %s names no control key: a key that must be refused it, to prove the grant"
                % name
            )
        for key in sorted(set(granted) & set(control)):
            problems.append(
                "the key %s is both granted the server %s and its control" % (key, name)
            )
        for key in sorted(set(granted + control)):
            if (granted + control).count(key) > 1 and key not in set(granted) & set(
                control
            ):
                problems.append(
                    "the key %s is named twice for the server %s" % (key, name)
                )
            if not KEY_NAME.match(key):
                problems.append(
                    "a key named for the server %s does not have a plain name" % name
                )
            elif key not in keys:
                problems.append(
                    "the server %s names the key %s, and no key of that name was given"
                    % (name, key)
                )
    return problems


def wanted_server(server):
    """The server as an apply sends it, but for its client's id and secret."""
    auth = server.get("auth")
    wanted = {
        "server_name": server["name"],
        "alias": server["name"],
        "description": server.get("description") or "",
        "url": server["url"],
        "transport": server["transport"],
        "auth_type": "oauth2" if auth else "none",
        "static_headers": dict(server.get("static_headers") or {}),
        "allowed_tools": list(server.get("allowed_tools") or []),
        # The server's own settings give it to no key. What else gives it is looked at apart.
        "mcp_access_groups": [],
        "allow_all_keys": False,
    }
    if auth:
        wanted["oauth2_flow"] = "client_credentials"
        wanted["token_url"] = auth["token_url"]
    return wanted


def wanted_group(server, tokens):
    """The access group of the server's own: the server, by its name, and the keys it is granted to.

    ``tokens`` has the gateway's id of each key by the name the declaration gives it.
    """
    return {
        "access_group_name": group_name(server),
        "description": "MCP server %s and the keys it is granted to." % server["name"],
        "access_mcp_server_ids": [server["name"]],
        "assigned_key_ids": sorted(tokens[key] for key in server["keys"]),
    }


def _plain(value):
    """A setting as it is compared: nothing set is nothing in it, and a list has no order."""
    if (
        value is None
        or value == {}
        or value == []
        or value == ()
        or value == ""
        or value == "none"
    ):
        return None
    if isinstance(value, (list, tuple)):
        return sorted(str(each) for each in value)
    return value


def _fold(name):
    """A name or an id as it is compared: without regard to case.

    The gateway refuses a second server whose name differs from a first one by case alone, so to it
    the two are one name. Whether it also reads a group's list of servers that way is not something
    this collection relies on: a name that differs by case alone counts as the same name here, and
    the worst that follows is a refusal where the gateway would have told them apart.
    """
    return str(name).casefold()


def _held(group):
    """Every id and name by which ``group`` holds an MCP server, as ``_fold`` gives them."""
    listed = group.get("access_mcp_server_ids")
    held = {_fold(each) for each in (listed if isinstance(listed, list) else [])}
    for each in group.get("access_mcp_servers") or []:
        if isinstance(each, dict):
            held |= {_fold(each[key]) for key in ("id", "name") if each.get(key)}
    return held


def _refuse(refusals, reason):
    """Add a reason once, however many declared servers it is found for."""
    if reason not in refusals:
        refusals.append(reason)


def _records(answer, what, refusals):
    if isinstance(answer, list) and all(isinstance(each, dict) for each in answer):
        return answer
    refusals.append("the gateway's list of %s is not a list of records" % what)
    return []


def _same_name(left, right):
    """Whether two names are one to the gateway, which tells servers apart without regard to case."""
    return (
        isinstance(left, str) and isinstance(right, str) and _fold(left) == _fold(right)
    )


def _plan_keys(servers, keys, refusals):
    """A refusal for each named key that the gateway does not have under that name."""
    named = sorted(
        {key for server in servers for key in server["keys"] + server["control_keys"]}
    )
    for key in named:
        found = keys[key]
        if not found.get("found"):
            refusals.append(
                "the key %s does not exist: the gateway has no key with the value given for it"
                % key
            )
        elif found.get("alias") != key:
            refusals.append(
                "the value given for the key %s is of a key that the gateway does not know by that name"
                % key
            )


def _plan_server(server, live_servers, refusals, report):
    """Whether the server is to be added, and the ids and names by which the gateway knows it."""
    name = server["name"]
    wanted = wanted_server(server)
    carrying = [
        each
        for each in live_servers
        if any(
            _same_name(name, each.get(key))
            for key in ("server_name", "alias", "server_id")
        )
    ]
    known = {_fold(name)} | {
        _fold(each[key])
        for each in carrying
        for key in ("server_id", "server_name", "alias")
        if each.get(key)
    }
    if len(carrying) > 1:
        refusals.append(
            "%d servers carry the name %s: an access group that holds the name holds them all"
            % (len(carrying), name)
        )
        report.append("server %s: there more than once" % name)
        return False, False, known
    if not carrying:
        report.append("server %s: not there; an apply adds it" % name)
        return True, False, known
    live = carrying[0]
    differs = [
        key
        for key in COMPARED
        if key in live
        and _plain(live[key]) != _plain(wanted[key] if key in wanted else None)
    ]
    if live.get("server_name") != name:
        differs.insert(0, "server_name")
    if differs:
        refusals.append(
            "a server %s is there with other settings: %s" % (name, ", ".join(differs))
        )
    if "allow_all_keys" not in live:
        refusals.append(
            "the gateway does not say whether the server %s is given to every key (allow_all_keys)"
            % name
        )
    elif live["allow_all_keys"] is not False:
        refusals.append(
            "the server %s is given to every key: allow_all_keys is true for it" % name
        )
        differs.append("allow_all_keys")
    needed = REQUIRED + (REQUIRED_WITH_AUTH if server.get("auth") else ())
    unsaid = [key for key in needed if key not in live]
    if unsaid:
        refusals.append(
            "the gateway does not say what the server %s has for: %s; a setting that decides where the"
            " server points or who may reach it is not taken as unchanged"
            % (name, ", ".join(unsaid))
        )
    other = [
        key
        for key in NEVER_SET
        if _plain(live.get(key)) is not None and live.get(key) is not False
    ]
    if other:
        refusals.append(
            "the server %s is there with settings this collection never sets: %s"
            % (name, ", ".join(other))
        )
        differs += other
    silent = [key for key in COMPARED if key not in live and key not in unsaid]
    unseen = (
        "; not given back, so not compared: %s" % ", ".join(silent) if silent else ""
    )
    found = [key for key in FOUND_BY_THE_GATEWAY if _plain(live.get(key)) is not None]
    if found:
        unseen += "; set there and not compared: %s" % ", ".join(found)
    state = " as declared"
    if differs:
        state = ", not as declared"
    elif unsaid:
        state = ", not seen to be as declared"
    report.append("server %s: there%s%s" % (name, state, unseen))
    return False, not differs and not unsaid and "allow_all_keys" in live, known


def _plan_group(server, live_groups, known, tokens, keys, refusals, report):
    """Whether the access group is to be added; whether it is there as declared; its id, if there."""
    name, label = server["name"], group_name(server)
    wanted = wanted_group(server, tokens)
    granted = ", ".join(sorted(server["keys"]))
    ours = [each for each in live_groups if each.get("access_group_name") == label]
    for other in live_groups:
        if other.get("access_group_name") == label:
            continue
        theirs = (
            other.get("access_group_name")
            or other.get("access_group_id")
            or "without a name"
        )
        if not isinstance(other.get("access_mcp_server_ids"), list):
            _refuse(
                refusals,
                "the gateway does not say which MCP servers the access group %s holds"
                " (access_mcp_server_ids): it cannot be seen not to hold a declared server"
                % theirs,
            )
        if _held(other) & known:
            refusals.append(
                "the access group %s holds the server %s already: its keys would get it"
                % (theirs, name)
            )
    if not ours:
        report.append(
            "access group %s: not there; an apply adds it, with the server %s and the keys %s"
            % (label, name, granted)
        )
        for key in sorted(server["keys"]):
            report.append(
                "key %s: an apply adds the access group %s to this key's own list of groups; %s"
                % (key, label, ONE_CHANGE)
            )
        return True, False, None
    live = ours[0]
    its_id = live.get("access_group_id")
    unsaid = [key for key in GROUP_REQUIRED if not isinstance(live.get(key), list)]
    differs = [
        key
        for key in ("access_mcp_server_ids", "assigned_key_ids")
        if key not in unsaid and _plain(live[key]) != _plain(wanted[key])
    ]
    differs += [key for key in UNUSED if _plain(live.get(key)) is not None]
    if unsaid:
        refusals.append(
            "the gateway does not say what the access group %s has for: %s; what a group holds and whom"
            " it is given to is not taken as unchanged" % (label, ", ".join(unsaid))
        )
    if differs:
        refusals.append(
            "an access group %s is there with other contents: %s"
            % (label, ", ".join(differs))
        )
    if unsaid or differs:
        state = "not as declared" if differs else "not seen to be as declared"
        report.append("access group %s: there, %s" % (label, state))
        return False, False, its_id
    report.append(
        "access group %s: there as declared, with the server %s and the keys %s"
        % (label, name, granted)
    )
    whole = True
    for key in sorted(server["keys"]):
        listed = keys[key].get("group_ids")
        if not isinstance(listed, list):
            report.append(
                "key %s: the gateway does not show this key's own list of groups; not compared"
                % key
            )
        elif its_id in listed:
            report.append(
                "key %s: has the access group %s in its own list of groups"
                % (key, label)
            )
        else:
            whole = False
            refusals.append(
                "the access group %s names the key %s, but the key's own list of groups lacks it: the grant is"
                " one-sided, as after two writers changed the key's groups at once"
                % (label, key)
            )
    return False, whole, its_id


def names_toolsets(others):
    """Whether a team or a key in ``others`` names a toolset: only then are the toolsets listed."""
    return any(
        isinstance(row, dict)
        and isinstance(row.get("object_permission"), dict)
        and bool(row["object_permission"].get("mcp_toolsets"))
        for rows in (others.get("teams"), others.get("keys"))
        if isinstance(rows, list)
        for row in rows
    )


def _called(row, kind):
    """What a team or a key of someone else's is called: its name, or the id the gateway lists it under."""
    name, its_id = (
        (row.get("team_alias"), row.get("team_id"))
        if kind == "team"
        else (row.get("key_alias"), row.get("token"))
    )
    if name:
        return "the %s %s" % (kind, name)
    return "a %s without a name (id %s)" % (kind, its_id)


def _permission(row, who, refusals):
    """The permissions ``row`` has of its own, or a refusal when the gateway does not show them."""
    found = row.get("object_permission")
    if isinstance(found, dict):
        return found
    if "object_permission_id" not in row:
        _refuse(
            refusals,
            "the gateway does not say whether %s has permissions of its own (object_permission_id):"
            " it cannot be seen not to reach a declared server" % who,
        )
    elif row["object_permission_id"]:
        _refuse(
            refusals,
            "the gateway does not show the permissions %s has of its own: it cannot be seen not to"
            " reach a declared server" % who,
        )
    return {}


def _own_groups(row, who, refusals):
    """The access groups in the own list of ``row``, or a refusal when the gateway does not show it."""
    if "access_group_ids" not in row:
        _refuse(
            refusals,
            "the gateway does not show the own list of access groups of %s (access_group_ids): it"
            " cannot be seen not to reach a declared server" % who,
        )
        return []
    listed = row["access_group_ids"]
    return [str(each) for each in listed] if isinstance(listed, list) else []


def _reached_by(permission, known, toolsets):
    """The settings of ``permission`` by which a server that is known as ``known`` is reached."""
    by = []
    listed = permission.get("mcp_servers")
    if isinstance(listed, list) and {_fold(each) for each in listed} & known:
        by.append("mcp_servers")
    tools = permission.get("mcp_tool_permissions")
    if isinstance(tools, dict) and {_fold(each) for each in tools} & known:
        by.append("mcp_tool_permissions")
    named = permission.get("mcp_toolsets")
    for toolset in toolsets if isinstance(named, list) and named else []:
        if toolset.get("toolset_id") not in named:
            continue
        tools = toolset.get("tools")
        if not isinstance(tools, list):
            by.append("a toolset that does not say what it holds")
        elif {
            _fold(each.get("server_id")) for each in tools if isinstance(each, dict)
        } & known:
            by.append(
                "the toolset %s" % (toolset.get("toolset_name") or "without a name")
            )
    return by


def _everything(permission):
    """Whether ``permission`` holds the value that stands for every MCP server."""
    listed = permission.get("mcp_servers")
    return isinstance(listed, list) and _fold(ALL_SERVERS) in {
        _fold(each) for each in listed
    }


def _plan_others(declared, reach, others, tokens, refusals, report):
    """A refusal for each team, and each key the declaration does not grant a server, that would
    reach that server otherwise than as declared.

    ``reach`` has, by the name of each declared server, the ids and names it is known by and the id
    of its access group when the group is there. A leftover counts: a permission that names a
    server which is not there yet starts to work the moment a server of that name is added.
    """
    before = len(refusals)
    teams = _records(others.get("teams"), "teams", refusals)
    keys = _records(others.get("keys"), "keys", refusals)
    toolsets = others.get("toolsets")
    if names_toolsets(others):
        toolsets = _records(toolsets, "toolsets", refusals)
    for team in teams:
        who = _called(team, "team")
        permission = _permission(team, who, refusals)
        groups = _own_groups(team, who, refusals)
        if _everything(permission):
            _refuse(
                refusals,
                "%s is permitted every MCP server (%s in its own permissions): its keys and its"
                " people would get every declared server" % (who, ALL_SERVERS),
            )
        for server in declared:
            name = server["name"]
            known, group_id = reach[name]
            by = _reached_by(permission, known, toolsets or [])
            if by:
                refusals.append(
                    "%s is permitted the server %s by its own permissions (%s): its keys and its"
                    " people would get it" % (who, name, ", ".join(by))
                )
            if group_id is not None and str(group_id) in groups:
                refusals.append(
                    "%s has the access group %s in its own list of groups: its keys and its people"
                    " would get the server %s" % (who, group_name(server), name)
                )
    for key in keys:
        who = _called(key, "key")
        permission = _permission(key, who, refusals)
        groups = _own_groups(key, who, refusals)
        if _everything(permission):
            # LiteLLM v1.112.2 reads this value in a team's permissions only. In a key's it is
            # refused all the same: what it would do in another version is not guessed at.
            _refuse(
                refusals,
                "%s holds the value that stands for every MCP server (%s) in its own permissions:"
                " it is not taken to be without effect" % (who, ALL_SERVERS),
            )
        for server in declared:
            name = server["name"]
            known, group_id = reach[name]
            granted = key.get("token") in {tokens[each] for each in server["keys"]}
            by = _reached_by(permission, known, toolsets or [])
            if by and granted:
                report.append(
                    "%s is permitted the server %s by its own permissions too (%s), not only through"
                    " the access group: taking the group away does not take that away"
                    % (who, name, ", ".join(by))
                )
            elif by:
                refusals.append(
                    "%s is permitted the server %s by its own permissions (%s), and the declaration"
                    " does not grant it the server" % (who, name, ", ".join(by))
                )
            if group_id is not None and str(group_id) in groups and not granted:
                refusals.append(
                    "%s has the access group %s in its own list of groups, and the declaration does"
                    " not grant it the server %s: the key's own list is what the gateway reads"
                    % (who, group_name(server), name)
                )
    looked = "looked at: %d teams and %d keys" % (len(teams), len(keys))
    if len(refusals) == before:
        looked += "; none of them reaches a declared server but as declared"
    report.append(looked)


def plan(declared, live_servers, live_groups, keys, others):
    """What an apply would add, and every reason not to go on.

    ``declared`` is the list of servers, ``live_servers`` and ``live_groups`` the gateway's lists.
    ``keys`` has, for each key the declaration names, what the gateway said of the value given for
    it: ``token`` (its id), ``found``, ``alias`` and ``group_ids`` (its own list of groups, or None).
    ``others`` has the gateway's every team (``teams``) and every key (``keys``), each with the
    permissions it has of its own, and its ``toolsets`` when one of them names a toolset.
    One refusal anywhere means that nothing at all is added.
    """
    refusals, report, servers, reach = [], [], [], {}
    live_servers = _records(live_servers, "MCP servers", refusals)
    live_groups = _records(live_groups, "access groups", refusals)
    tokens = {name: found["token"] for name, found in keys.items()}
    _plan_keys(declared, keys, refusals)
    for server in declared:
        before = len(refusals)
        add_server, server_there, known = _plan_server(
            server, live_servers, refusals, report
        )
        add_group, group_there, group_id = _plan_group(
            server, live_groups, known, tokens, keys, refusals, report
        )
        reach[server["name"]] = (known, group_id)
        servers.append(
            {
                "name": server["name"],
                "group": group_name(server),
                "add_server": add_server,
                "add_group": add_group,
                # Whether one is there at all, as declared or not: what a second look goes by.
                "server_found": not add_server,
                "group_found": not add_group,
                "server_there": server_there,
                "registered": server_there and group_there and len(refusals) == before,
            }
        )
    _plan_others(declared, reach, others, tokens, refusals, report)
    if refusals:
        for each in servers:
            each.update(add_server=False, add_group=False, registered=False)
    return {
        "refusals": refusals,
        "report": report
        + [NOT_LOOKED_AT]
        + ["REFUSED: %s" % reason for reason in refusals],
        "servers": servers,
    }


LOOPBACK = re.compile(
    r"https?://(localhost|127(\.[0-9]{1,3}){3}|\[::1\])(:[0-9]+)?(/|\Z)", re.IGNORECASE
)


def cautions(api_url, validate_certs):
    """What a report says first when the keys went, or would go, somewhere they can be read."""
    lines = []
    address = api_url.lower()
    if address.startswith("http://") and not LOOPBACK.match(api_url):
        lines.append(
            "CAUTION: the gateway's address is http:// and not this host's own: the master key and"
            " every key that is asked with cross the network unencrypted"
        )
    if address.startswith("https://") and not validate_certs:
        lines.append(
            "CAUTION: the gateway's certificate is not checked (validate_certs is false): the master"
            " key and every key that is asked with go to whoever answers at that address"
        )
    return lines


def _messages(reply):
    """The JSON messages in an answer of the gateway's MCP endpoint: one as it is, or each on a
    ``data:`` line of an event stream."""
    found = []
    for text in MESSAGE.findall(str(reply.get("content") or "")):
        try:
            message = json.loads(text)
        except ValueError:
            continue
        if isinstance(message, dict):
            found.append(message)
    return found


def tools_listed(reply):
    """The names of the tools in the gateway's answer to tools/list."""
    names = []
    for message in _messages(reply):
        result = message.get("result")
        tools = result.get("tools") if isinstance(result, dict) else None
        if isinstance(tools, list):
            names += [
                str(tool["name"])
                for tool in tools
                if isinstance(tool, dict) and tool.get("name")
            ]
    return sorted(names)


def _errors(reply):
    return [
        message["error"]
        for message in _messages(reply)
        if isinstance(message.get("error"), dict)
    ]


def _said(reply):
    """How the gateway answered, without a word of its own: an error's text may name a key."""
    status = reply.get("status")
    said = "HTTP %s" % status if isinstance(status, int) else "no answer"
    return said + "".join(
        ", MCP error %s" % error.get("code")
        for error in _errors(reply)
        if "code" in error
    )


def turned_away(reply):
    """Whether the gateway said no to tools/list, for any reason. It says it with an HTTP status of
    its own, or as MCP does: an error for an answer. No tools is not a no: a server can have none.
    Nor is an answer nobody gave (5xx, none)."""
    status = reply.get("status")
    if tools_listed(reply) or not isinstance(status, int):
        return False
    return status in TURNED_AWAY or (status == OK and bool(_errors(reply)))


def refused_for_lack_of_access(reply, texts=ACCESS_DENIED_TEXTS):
    """Whether the gateway said no in the words it has for a key that is not granted the server.

    A key that does not exist and a request the gateway could not read are turned away too, and
    prove nothing about who may use the server. So the no has to come as the gateway says this one:
    HTTP 403 or an MCP error, in the words of ``texts``.

    The words alone do not tell a server the key may not have from a server that is not there:
    LiteLLM v1.112.2 says the same of both. The module asks only once its own look has found the
    server and its group there as declared, and that look is what rules the second reading out.
    """
    if not turned_away(reply) or reply.get("status") not in (OK, FORBIDDEN):
        return False
    content = str(reply.get("content") or "").casefold()
    return any(text.casefold() in content for text in texts if text)


def read_back(server, granted, control, texts=ACCESS_DENIED_TEXTS):
    """Whether each key that is granted ``server`` lists its tools, and each control key is refused
    it for lack of access. ``granted`` and ``control`` have the gateway's answer to tools/list by the
    name of the key that asked."""
    report, tools, proved = [], set(), bool(granted) and bool(control)
    for key in sorted(granted):
        listed = tools_listed(granted[key])
        if granted[key].get("status") == OK and listed:
            tools |= set(listed)
            report.append(
                "key %s lists %d tools of %s: %s"
                % (key, len(listed), server, ", ".join(listed))
            )
        else:
            proved = False
            report.append(
                "WRONG: key %s gets no tools of %s (%s)"
                % (key, server, _said(granted[key]))
            )
    for key in sorted(control):
        reply = control[key]
        if refused_for_lack_of_access(reply, texts):
            report.append(
                "control key %s is refused %s for lack of access (%s)"
                % (key, server, _said(reply))
            )
        elif turned_away(reply):
            proved = False
            report.append(
                "WRONG: control key %s is turned away from %s, but not for lack of access (%s)"
                % (key, server, _said(reply))
            )
        else:
            proved = False
            report.append(
                "WRONG: control key %s is not refused %s (%s, %d tools)"
                % (key, server, _said(reply), len(tools_listed(reply)))
            )
    return {"proved": proved, "tools": sorted(tools), "report": report}
