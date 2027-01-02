# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""What the mcp_servers module decides, without a request of its own.

The module adds an MCP server and one access group that holds that server and the keys it is granted
to. It changes and removes nothing, so whatever the gateway has already must be exactly what the
module would have added, or it refuses. It also refuses when an organisation, a team or another key
mentions a declared server otherwise than as declared: in its own permissions, or by having the
group in its own list. A mention is what a refusal establishes. Whether the gateway would let that
record reach the server by it is not worked out.

``LAYERS`` is the list of every way by which LiteLLM v1.112.2 lets a caller reach an MCP server.
Each is either read here, as the gateway's admin API serves it, before the first addition and again
after the last, with a refusal when it mentions a declared server for someone the declaration does
not name; or it is not looked at, and then it is named in ``NOT_LOOKED_AT``, which every report of
the module ends with. The lists of keys and of teams come page by page and are not a snapshot. What
a look missed because they changed while they were read is therefore itself in ``NOT_LOOKED_AT``.

What the gateway gives is read as what it must be. A field this file goes by that is missing, or
that is not of the kind it has to be, is a refusal that names the record and the field. It is never
taken for "no permission".

Every line made here is built from names and statuses: the name of a server, a group, a key, a team,
an organisation or a setting, an HTTP status, an MCP error code, a tool's name. A key that has no
name is called by its place among the keys without a name, never by its id or by a value.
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
# Where a server signs in a person. The gateway does not use either for a client's own credentials,
# which is all this collection sets. They are said in the report and not compared.
FOUND_BY_THE_GATEWAY = ("authorization_url", "registration_url")
# In a team's own permissions the first stands for every MCP server the gateway has. The second is
# defined beside it. Either is refused in the permissions of a key, a team or an organisation.
EVERY_SERVER = ("all-proxy-mcpservers", "all-team-mcpservers")
ALL_SERVERS = EVERY_SERVER[0]
READ, NOT_READ = "read", "not looked at"
# Every way by which LiteLLM v1.112.2 lets a caller reach an MCP server: what it is called here, how
# this collection treats it, and the words for it. A way that is read is read as the gateway's admin
# API serves it, before the first addition and after the last, and a record of it that mentions a
# declared server for anyone the declaration does not name is a refusal. That is a read of lists,
# not a snapshot: the way "changing lists" says what it can miss. A way that is not looked at is said
# in every report. There is no third kind.
LAYERS = (
    (
        "key permissions",
        READ,
        "a key's own permissions (mcp_servers, mcp_tool_permissions, mcp_toolsets)",
    ),
    ("key groups", READ, "the access groups in a key's own list (access_group_ids)"),
    (
        "team permissions",
        READ,
        "a team's own permissions, which its keys and its people get",
    ),
    ("team groups", READ, "the access groups in a team's own list"),
    (
        "organisation permissions",
        READ,
        "an organisation's own permissions, which the gateway gives to each of its keys that has"
        " none of its own",
    ),
    (
        "every server",
        READ,
        "the values that stand for every server (all-proxy-mcpservers, all-team-mcpservers), in"
        " the permissions of a key, a team or an organisation",
    ),
    (
        "toolsets",
        READ,
        "a toolset that a key, a team or an organisation names, when it holds a tool of the server",
    ),
    ("other groups", READ, "another access group that holds the server"),
    (
        "server tags",
        READ,
        "the server's own tags (mcp_access_groups), by which a permission can name it",
    ),
    (
        "every key",
        READ,
        "the server's own setting that gives it to every key (allow_all_keys)",
    ),
    (
        "server settings",
        READ,
        "the server's own settings that hand it to teams or let a caller through on a credential"
        " of the caller's own (teams, oauth_passthrough, delegate_auth_to_upstream, is_byok)",
    ),
    (
        "users",
        NOT_READ,
        "a user's own record, which gives servers to a user who comes without a key (to that"
        " user's keys it only narrows)",
    ),
    (
        "session keys",
        NOT_READ,
        "the session keys the gateway makes for a user who is signed in to its admin UI, which its"
        " list of keys leaves out",
    ),
    (
        "end users",
        NOT_READ,
        "the record of an end user a request names, which only narrows",
    ),
    (
        "agents",
        NOT_READ,
        "an agent's record and its access groups, which narrow what a key that is bound to the"
        " agent reaches, and an agent the gateway manages itself",
    ),
    (
        "admins",
        NOT_READ,
        "the master key and whoever has an admin role, whom the gateway lets reach every server"
        " unless their key is of a team or is narrowed by permissions of its own",
    ),
    (
        "submitters",
        NOT_READ,
        "a server that a user submitted for review, which that user may reach and the list of"
        " servers may not show (no server this collection adds has a submitter)",
    ),
    (
        "public page",
        NOT_READ,
        "whether a server is open to callers from outside the gateway's own network"
        " (available_on_public_internet) and whether it is shown on the gateway's public page,"
        " neither of which gives anyone a tool",
    ),
    (
        "changing lists",
        NOT_READ,
        "a grant that was there before the look and that the look missed because the gateway's"
        " lists changed while they were read (they are read as the gateway serves them, page by"
        " page, which is not a snapshot)",
    ),
    ("later", NOT_READ, "anything that is granted after the last look"),
)
# What no run looks at. Every report ends with it, so that "nobody else reaches it" is never read
# into a report that could not have known.
NOT_LOOKED_AT = "not looked at: " + "; ".join(
    words for _layer, how, words in LAYERS if how == NOT_READ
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
    """Every id and name by which ``group`` holds an MCP server, as ``_fold`` gives them. None
    when the group does not say it as it has to: a list of names and ids, and beside it, when the
    gateway gives one, a list of records with the id and the name of each server."""
    listed, shown = group.get("access_mcp_server_ids"), group.get("access_mcp_servers")
    if not _is_names(listed):
        return None
    held = {_fold(each) for each in listed}
    for each in shown or []:
        if not isinstance(each, dict) or not all(
            each.get(key) is None or isinstance(each[key], str) for key in ("id", "name")
        ):
            return None
        held |= {_fold(each[key]) for key in ("id", "name") if each.get(key)}
    if shown is not None and not isinstance(shown, list):
        return None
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


def _is_names(value):
    """Whether ``value`` is a list of names or ids, and nothing else."""
    return isinstance(value, list) and all(isinstance(each, str) for each in value)


def _identified(rows, what, must, may, refusals):
    """The ``rows`` that say who they are: each of ``must`` a name or an id, each of ``may`` one or
    nothing. A row that does not is a refusal that names the field, and is not gone by."""
    kept = []
    for row in rows:
        wrong = [
            key for key in must if not isinstance(row.get(key), str) or not row[key]
        ]
        wrong += [
            key
            for key in may
            if row.get(key) is not None and not isinstance(row[key], str)
        ]
        if wrong:
            _refuse(
                refusals,
                "a record in the gateway's list of %s has something other than a name or an id for:"
                " %s; it is not passed over" % (what, ", ".join(wrong)),
            )
        else:
            kept.append(row)
    return kept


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
    if _plain(live.get("issuer")) is not None:
        # With an issuer set for a server, the gateway takes the address it gets a token from out
        # of what that issuer publishes, and its list of servers goes on showing the address it was
        # given. The list shows an issuer the gateway found by itself in the same field, and that
        # one changes nothing. Which of the two it is, the list does not say.
        refusals.append(
            "the server %s is there with an issuer (issuer), and the gateway's list does not say"
            " whether it was set for the server or found by the gateway: one that was set displaces"
            " token_url, so the token address the gateway uses cannot be established here"
            % name
        )
        differs.append("issuer")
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
        held = _held(other)
        if held is None:
            _refuse(
                refusals,
                "the gateway does not say which MCP servers the access group %s holds"
                " (access_mcp_server_ids): it cannot be seen not to hold a declared server"
                % theirs,
            )
        elif held & known:
            refusals.append(
                "the access group %s names the server %s already, and it is not the group"
                " declared for that server" % (theirs, name)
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
    """Whether an organisation, a team or a key in ``others`` names a toolset: only then are the
    toolsets listed."""
    return any(
        isinstance(row, dict)
        and isinstance(row.get("object_permission"), dict)
        and bool(row["object_permission"].get("mcp_toolsets"))
        for rows in (
            others.get("organisations"),
            others.get("teams"),
            others.get("keys"),
        )
        if isinstance(rows, list)
        for row in rows
    )


# The name and the id of each kind of record that can be permitted a server.
KINDS = {
    "organisation": ("organization_alias", "organization_id"),
    "team": ("team_alias", "team_id"),
    "key": ("key_alias", "token"),
}
PERMISSION_LISTS = ("mcp_servers", "mcp_access_groups", "mcp_toolsets")
PERMISSION_FIELDS = PERMISSION_LISTS + ("mcp_tool_permissions",)
BLIND = "it cannot be seen not to reach a declared server"


def _called(rows, kind):
    """What each of ``rows`` is called, in their order: its name. Without one, an organisation or a
    team is called by its id. A key is not: its id is made from its value. It is called by its place
    among the keys without a name, as the gateway lists its keys."""
    name_of, id_of = KINDS[kind]
    nameless = sum(1 for row in rows if not row.get(name_of))
    called, place = [], 0
    for row in rows:
        if row.get(name_of):
            called.append("the %s %s" % (kind, row[name_of]))
        elif kind == "key":
            place += 1
            called.append(
                "a key without a name (no. %d of the %d keys without a name, in the order the"
                " gateway lists its keys)" % (place, nameless)
            )
        else:
            article = "an" if kind[0] in "aeiou" else "a"
            called.append(
                "%s %s without a name (id %s)" % (article, kind, row[id_of])
            )
    return called


def _permission(row, who, refusals):
    """The permissions ``row`` has of its own, read as what they must be. None, and a refusal, when
    the gateway does not show them or shows something that is not a permission record."""
    if "object_permission_id" not in row:
        _refuse(
            refusals,
            "the gateway does not say whether %s has permissions of its own (object_permission_id):"
            " %s" % (who, BLIND),
        )
        return None
    named, found = row["object_permission_id"], row.get("object_permission")
    if named is not None and not isinstance(named, str):
        _refuse(
            refusals,
            "the gateway names the permissions of %s with something other than an id"
            " (object_permission_id): %s" % (who, BLIND),
        )
        return None
    if found is None:
        if named:
            _refuse(
                refusals,
                "the gateway does not show the permissions %s has of its own: %s"
                % (who, BLIND),
            )
            return None
        return {}
    if not isinstance(found, dict):
        _refuse(
            refusals,
            "the gateway shows something other than a record for the permissions of %s"
            " (object_permission): %s" % (who, BLIND),
        )
        return None
    its_id = found.get("object_permission_id")
    if not isinstance(its_id, str) or not its_id or (named and its_id != named):
        _refuse(
            refusals,
            "what the gateway shows for the permissions of %s is not the record it names for it"
            " (object_permission_id): %s" % (who, BLIND),
        )
        return None
    unsaid = [field for field in PERMISSION_FIELDS if field not in found]
    wrong = [
        field
        for field in PERMISSION_LISTS
        if found.get(field) is not None and not _is_names(found[field])
    ]
    tools = found.get("mcp_tool_permissions")
    if tools is not None and not isinstance(tools, dict):
        wrong.append("mcp_tool_permissions")
    if unsaid:
        _refuse(
            refusals,
            "the gateway does not say what the permissions of %s have for: %s; what is not shown is"
            " not taken for nothing" % (who, ", ".join(unsaid)),
        )
    if wrong:
        _refuse(
            refusals,
            "the permissions of %s have something that cannot be read as names of servers for: %s;"
            " it is not taken for no permission" % (who, ", ".join(wrong)),
        )
    return None if unsaid or wrong else found


def _own_groups(row, who, refusals, must=True):
    """The access groups in the own list of ``row``. A refusal when the gateway shows something
    other than a list of ids, and, where a record of that kind ``must`` have the list, when it
    does not show one. Nothing in the list (null) is an empty list."""
    if "access_group_ids" not in row:
        if must:
            _refuse(
                refusals,
                "the gateway does not show the own list of access groups of %s (access_group_ids):"
                " %s" % (who, BLIND),
            )
        return []
    listed = row["access_group_ids"]
    if listed is None:
        return []
    if not _is_names(listed):
        _refuse(
            refusals,
            "%s has something other than a list of ids for its own list of access groups"
            " (access_group_ids): %s" % (who, BLIND),
        )
        return []
    return listed


def _toolsets(others, refusals):
    """The gateway's toolsets, when anyone names one: each with its id, or a refusal."""
    if not names_toolsets(others):
        return []
    return _identified(
        _records(others.get("toolsets"), "toolsets", refusals),
        "toolsets",
        ("toolset_id",),
        ("toolset_name",),
        refusals,
    )


def _reached_by(permission, known, toolsets, who, refusals):
    """The settings of ``permission`` by which a server that is known as ``known`` is reached.

    A toolset that ``permission`` names and the gateway's list does not have, or one that does not
    say which server each of its tools is of, is a refusal: neither is taken to hold nothing."""
    by = []
    if {_fold(each) for each in permission.get("mcp_servers") or []} & known:
        by.append("mcp_servers")
    if {_fold(each) for each in permission.get("mcp_tool_permissions") or {}} & known:
        by.append("mcp_tool_permissions")
    for named in permission.get("mcp_toolsets") or []:
        found = [
            each
            for each in toolsets
            if named in (each["toolset_id"], each.get("toolset_name"))
        ]
        if not found:
            _refuse(
                refusals,
                "%s names a toolset (mcp_toolsets) that the gateway's list of toolsets does not"
                " have: what it holds cannot be seen" % who,
            )
        for toolset in found:
            label = "the toolset %s" % (toolset.get("toolset_name") or "without a name")
            tools = toolset.get("tools")
            if not isinstance(tools, list) or not all(
                isinstance(each, dict) and isinstance(each.get("server_id"), str)
                for each in tools
            ):
                _refuse(
                    refusals,
                    "%s does not say which server each of its tools is of (tools, server_id): what"
                    " %s gets by it cannot be seen" % (label, who),
                )
            elif {_fold(each["server_id"]) for each in tools} & known:
                by.append(label)
    return by


def _everything(permission):
    """The value in ``permission`` that stands for every MCP server, or None."""
    held = {_fold(each) for each in permission.get("mcp_servers") or []}
    held |= {_fold(each) for each in permission.get("mcp_tool_permissions") or {}}
    for value in EVERY_SERVER:
        if _fold(value) in held:
            return value
    return None


def _read(others, kind, what, refusals):
    """The gateway's records of one ``kind``, each with what it is called and what it has of its
    own: its permissions and its own list of access groups. Also how many the gateway listed."""
    name_of, id_of = KINDS[kind]
    listed = _records(others.get(what), what, refusals)
    rows = _identified(listed, what, (id_of,), (name_of,), refusals)
    found = []
    for row, who in zip(rows, _called(rows, kind)):
        permission = _permission(row, who, refusals) or {}
        # LiteLLM v1.112.2 keeps no list of access groups on an organisation. One that shows a
        # list is read all the same.
        groups = _own_groups(row, who, refusals, must=kind != "organisation")
        found.append((row, who, permission, groups))
    return found, len(listed)


# Why a server that one of these mentions is refused, whoever is in it now. What is established is
# the mention: names are compared without regard to case, and what another record narrows away is
# not worked out.
GETS = {
    "organisation": "the gateway gives an organisation's servers to each of its keys that has none"
    " of its own, whether the declaration names the key or not",
    "team": "a team's servers go to its keys and its people, and a declaration names keys only",
}


# LiteLLM v1.112.2 reads the first value of EVERY_SERVER, and in a team's permissions only. Either
# value anywhere else is refused all the same: what it would do in another version is not guessed.
UNREAD_VALUE = (
    "%s holds a value that stands for every MCP server (%s) in its own permissions: it is not taken"
    " to be without effect"
)


def _plan_others(declared, reach, others, named, refusals, report):
    """A refusal for each organisation and team, and each key the declaration does not grant a
    server, that mentions that server otherwise than as declared.

    ``reach`` has, by the name of each declared server, the ids and names it is known by and the id
    of its access group when the group is there. ``named`` has what the gateway said of each key
    the declaration names: a key it has must be in its list of keys too, or the list is not whole.
    A leftover counts: a permission that names a
    server which is not there yet starts to work the moment a server of that name is added.

    The gateway narrows what one record permits by what another does: a key by its team, both by
    their organisation. That is not worked out here. A record that names a declared server is
    refused though another may narrow it away, so a refusal here can be one the gateway would not
    have needed.
    """
    before = len(refusals)
    toolsets = _toolsets(others, refusals)
    counted = []
    for kind, what in (("organisation", "organisations"), ("team", "teams")):
        found, listed = _read(others, kind, what, refusals)
        counted.append(listed)
        for _row, who, permission, groups in found:
            value = _everything(permission)
            if kind == "team" and value == ALL_SERVERS:
                _refuse(
                    refusals,
                    "%s mentions every MCP server (%s in its own permissions): in a team's list of"
                    " servers the gateway reads that value as every server it has"
                    % (who, value),
                )
            elif value:
                _refuse(refusals, UNREAD_VALUE % (who, value))
            for server in declared:
                name = server["name"]
                known, group_id = reach[name]
                by = _reached_by(permission, known, toolsets, who, refusals)
                if by:
                    refusals.append(
                        "%s mentions the server %s in its own permissions (%s): %s"
                        % (who, name, ", ".join(by), GETS[kind])
                    )
                if group_id is not None and group_id in groups:
                    refusals.append(
                        "%s has the access group %s in its own list of groups, which is the group"
                        " of the server %s: a declaration names keys only"
                        % (who, group_name(server), name)
                    )
    found, listed = _read(others, "key", "keys", refusals)
    counted.append(listed)
    in_the_list = {each[0]["token"] for each in found}
    for name in sorted(named):
        if named[name].get("found") and named[name]["token"] not in in_the_list:
            _refuse(
                refusals,
                "the gateway has the key %s, and its list of keys does not hold it: the list is not"
                " whole, as it is not when the key it is asked with is not an admin's"
                % name,
            )
    for key, who, permission, groups in found:
        value = _everything(permission)
        if value:
            _refuse(refusals, UNREAD_VALUE % (who, value))
        for server in declared:
            name = server["name"]
            known, group_id = reach[name]
            granted = key["token"] in {named[each]["token"] for each in server["keys"]}
            by = _reached_by(permission, known, toolsets, who, refusals)
            if by and granted:
                report.append(
                    "%s mentions the server %s in its own permissions too (%s), beside the access"
                    " group: taking the group away does not take that away"
                    % (who, name, ", ".join(by))
                )
            elif by:
                refusals.append(
                    "%s mentions the server %s in its own permissions (%s), and the declaration"
                    " does not grant it the server" % (who, name, ", ".join(by))
                )
            if group_id is not None and group_id in groups and not granted:
                refusals.append(
                    "%s has the access group %s in its own list of groups, and the declaration does"
                    " not grant it the server %s: the key's own list is what the gateway reads"
                    % (who, group_name(server), name)
                )
    looked = "looked at: %d organisations, %d teams and %d keys" % tuple(counted)
    if len(refusals) == before:
        looked += "; none of them mentions a declared server but as declared"
    report.append(looked)


def plan(declared, live_servers, live_groups, keys, others):
    """What an apply would add, and every reason not to go on.

    ``declared`` is the list of servers, ``live_servers`` and ``live_groups`` the gateway's lists.
    ``keys`` has, for each key the declaration names, what the gateway said of the value given for
    it: ``token`` (its id), ``found``, ``alias`` and ``group_ids`` (its own list of groups, or None).
    ``others`` has the organisations (``organisations``), the teams (``teams``) and the keys
    (``keys``) as the gateway's admin API served them, each with the permissions it has of its own,
    and its ``toolsets`` when one of them names a toolset. The keys and the teams were read page by
    page, the organisations in one answer, and the permissions of a team or an organisation each in
    a request of its own. That is not a snapshot, so a record can be missing from the paged lists.
    The module adds nothing when the plan of the look before the first addition holds a refusal;
    what it added before a later plan held one stays.

    The report made here does not hold ``NOT_LOOKED_AT``: the module ends every report with it,
    also the report of a run that never got as far as a plan.
    """
    refusals, report, servers, reach = [], [], [], {}
    live_servers = _identified(
        _records(live_servers, "MCP servers", refusals),
        "MCP servers",
        ("server_id",),
        ("server_name", "alias"),
        refusals,
    )
    live_groups = _identified(
        _records(live_groups, "access groups", refusals),
        "access groups",
        ("access_group_id", "access_group_name"),
        (),
        refusals,
    )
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
    _plan_others(declared, reach, others, keys, refusals, report)
    if refusals:
        for each in servers:
            each.update(add_server=False, add_group=False, registered=False)
    return {
        "refusals": refusals,
        "report": report + ["REFUSED: %s" % reason for reason in refusals],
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
        except (ValueError, RecursionError):
            # No JSON, or JSON nested too deep to read: no message, and so no verdict from it.
            continue
        if isinstance(message, dict):
            found.append(message)
    return found


def goes_on(reply):
    """Whether the gateway's answer to tools/list says that it is not the whole list: a result
    with a next cursor (``nextCursor``) that is not empty. The tools of such an answer are the
    first page only."""
    for message in _messages(reply):
        result = message.get("result")
        if isinstance(result, dict) and result.get("nextCursor") not in (None, ""):
            return True
    return False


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


def tool_called(reply, count=None):
    """What is wrong with the answer to tools/call, or None, and the number of entries of the list
    ``count`` in its structured answer, when one is named. Not a word of the answer is in it."""
    for message in _messages(reply):
        result = message.get("result")
        if not isinstance(result, dict):
            continue
        if result.get("isError"):
            return "answers with an error of its own", None
        if count is None:
            return None, None
        counted = result.get("structuredContent")
        counted = counted.get(count) if isinstance(counted, dict) else None
        if isinstance(counted, list):
            return None, len(counted)
        return "answers without the list %s" % count, None
    return "does not answer (%s)" % said(reply), None


def _errors(reply):
    return [
        message["error"]
        for message in _messages(reply)
        if isinstance(message.get("error"), dict)
    ]


def said(reply):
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
                % (key, server, said(granted[key]))
            )
    for key in sorted(control):
        reply = control[key]
        if refused_for_lack_of_access(reply, texts):
            report.append(
                "control key %s is refused %s for lack of access (%s)"
                % (key, server, said(reply))
            )
        elif turned_away(reply):
            proved = False
            report.append(
                "WRONG: control key %s is turned away from %s, but not for lack of access (%s)"
                % (key, server, said(reply))
            )
        else:
            proved = False
            report.append(
                "WRONG: control key %s is not refused %s (%s, %d tools)"
                % (key, server, said(reply), len(tools_listed(reply)))
            )
    return {"proved": proved, "tools": sorted(tools), "report": report}
