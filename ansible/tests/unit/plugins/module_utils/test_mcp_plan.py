# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""What the collection decides from a declaration and the gateway's lists, without a request.

Each test's name begins with the point it proves:

- ``declared_not_scripted``: the declaration alone decides what is sent.
- ``looks_before_it_changes``: what is missing is reported as what an apply adds.
- ``additive_only``: whatever is there and is not what would be added is a refusal, by name.
- ``says_the_one_change``: the key's own list of groups is the one thing named as changing.
- ``proves_the_grant``: how the gateway's answer to tools/list is judged.
- ``safe_to_run_again``: what is there as declared is left alone.
- ``keeps_values_out_of_sight``: no line holds what the gateway said, a key or the id of one.
- ``reached_only_as_declared``: every way to a server is read, or said not to be looked at; what
  is read is read as what it must be, and what gives a declared server to anyone else is refused.
"""

from __future__ import annotations

import hashlib
import json

import pytest
from ansible_collections.richard_lynch.litellm.plugins.module_utils import mcp_plan


def keys_of(state, kit, names=("agent-one", "agent-two")):
    """What the gateway says of each named key, as the module reads it."""
    found = {}
    for name in names:
        token = kit.TOKENS[name]
        record = state.keys.get(token)
        found[name] = {
            "token": token,
            "found": record is not None,
            "alias": record and record["key_alias"],
            "group_ids": record and list(record["access_group_ids"]),
        }
    return found


def planned(state, kit, declared=None):
    declared = [kit.declared()] if declared is None else declared
    names = sorted(
        {key for server in declared for key in server["keys"] + server["control_keys"]}
    )
    return mcp_plan.plan(
        declared,
        state.servers,
        state.groups,
        keys_of(state, kit, names),
        kit.others(state),
    )


def flags(plan, index=0):
    server = plan["servers"][index]
    return server["add_server"], server["add_group"], server["registered"]


def reply(status, message=None, stream=True, text=None):
    """An answer of the gateway's MCP endpoint to tools/list."""
    content = (
        json.dumps(dict({"jsonrpc": "2.0", "id": 1}, **message)) if message else ""
    )
    if stream and content:
        content = "event: message\r\ndata: %s\r\n\r\n" % content
    return {"status": status, "content": content if text is None else text}


TOOLS = {"result": {"tools": [{"name": "example_tools-get_thing"}]}}
NO_ACCESS = {
    "error": {
        "code": -32600,
        "message": "The key is not allowed to access the requested MCP servers: x",
    }
}


def test_declared_not_scripted_the_declaration_alone_decides_what_is_sent(kit):
    server = kit.declared()
    assert mcp_plan.wanted_server(server) == {
        "server_name": "example_tools",
        "alias": "example_tools",
        "description": "Example tools.",
        "url": "https://tools.example.com/mcp",
        "transport": "http",
        "auth_type": "oauth2",
        "oauth2_flow": "client_credentials",
        "token_url": "https://tools.example.com/oauth/token",
        "static_headers": {},
        "allowed_tools": [],
        "mcp_access_groups": [],
        "allow_all_keys": False,
    }
    assert mcp_plan.wanted_group(server, kit.TOKENS) == {
        "access_group_name": "mcp-example_tools",
        "description": "MCP server example_tools and the keys it is granted to.",
        "access_mcp_server_ids": ["example_tools"],
        "assigned_key_ids": [kit.TOKENS["agent-one"]],
    }
    # A server that needs no credential, in a group the caller names.
    plain = kit.declared(auth=None, access_group="tools-for-agents")
    sent = mcp_plan.wanted_server(plain)
    assert sent["auth_type"] == "none"
    assert "oauth2_flow" not in sent and "token_url" not in sent
    assert (
        mcp_plan.wanted_group(plain, kit.TOKENS)["access_group_name"]
        == "tools-for-agents"
    )


def test_declared_not_scripted_no_key_gets_a_server_but_through_its_group(kit):
    for server in (
        kit.declared(),
        kit.declared(auth=None, allowed_tools=["get_thing"]),
    ):
        sent = mcp_plan.wanted_server(server)
        assert sent["allow_all_keys"] is False
        assert sent["mcp_access_groups"] == []


@pytest.mark.parametrize(
    ("changed", "reason"),
    [
        ({"name": "Example-Tools"}, "is not lowercase letters, digits and underscores"),
        (
            {"url": "ftp://tools.example.com"},
            "the address of the server example_tools is not an http or https",
        ),
        (
            {"url": "https://user:pass@tools.example.com/mcp"},
            "the address of the server example_tools is not",
        ),
        ({"keys": []}, "the server example_tools is granted to no key"),
        ({"control_keys": []}, "the server example_tools names no control key"),
        (
            {"control_keys": ["agent-one"]},
            "the key agent-one is both granted the server example_tools and its",
        ),
        (
            {"keys": ["agent-nine"]},
            "names the key agent-nine, and no key of that name was given",
        ),
        (
            {"access_group": "a group"},
            "the access group of the server example_tools is not a plain name",
        ),
    ],
)
def test_declared_not_scripted_a_declaration_that_cannot_be_registered_is_refused_by_name(
    kit, changed, reason
):
    problems = mcp_plan.declaration_problems(
        [kit.declared(**changed)], kit.KEYS, {"example_tools": "x"}
    )
    assert reason in " | ".join(problems)


def test_declared_not_scripted_a_declaration_as_it_should_be_has_no_problem(kit):
    assert (
        mcp_plan.declaration_problems(
            [kit.declared()], kit.KEYS, {"example_tools": "x"}
        )
        == []
    )
    assert mcp_plan.declaration_problems([kit.declared(auth=None)], kit.KEYS, {}) == []


def test_declared_not_scripted_what_is_declared_twice_or_without_its_secret_is_refused(
    kit,
):
    twice = [kit.declared(), kit.declared()]
    problems = " | ".join(
        mcp_plan.declaration_problems(twice, kit.KEYS, {"example_tools": "x"})
    )
    assert "the server example_tools is declared more than once" in problems
    assert (
        "the access group mcp-example_tools is declared for more than one server"
        in problems
    )
    problems = mcp_plan.declaration_problems([kit.declared()], kit.KEYS, {})
    assert "no client secret of that name was given" in " | ".join(problems)
    assert mcp_plan.declaration_problems([], kit.KEYS, {}) == ["no server is declared"]


def test_looks_before_it_changes_what_is_missing_is_reported_as_what_an_apply_adds(kit):
    plan = planned(kit.State(), kit)
    assert plan["refusals"] == []
    assert flags(plan) == (True, True, False)
    assert plan["report"] == [
        "server example_tools: not there; an apply adds it",
        "access group mcp-example_tools: not there; an apply adds it, with the server example_tools"
        " and the keys agent-one",
        "key agent-one: an apply adds the access group mcp-example_tools to this key's own list of"
        " groups; nothing else on the key changes",
        "looked at: 0 organisations, 0 teams and 3 keys; none of them mentions a declared server"
        " but as declared",
    ]


def test_says_the_one_change_the_plan_names_each_key_that_gains_the_group(kit):
    server = kit.declared(keys=["agent-one", "agent-three"])
    plan = planned(kit.State(), kit, [server])
    named = [line for line in plan["report"] if line.startswith("key ")]
    assert named == [
        "key %s: an apply adds the access group mcp-example_tools to this key's own list of groups;"
        " nothing else on the key changes" % key
        for key in ("agent-one", "agent-three")
    ]
    # The control key gains nothing, and nothing is said of it.
    assert not [line for line in plan["report"] if "agent-two" in line]


@pytest.mark.parametrize(
    ("changed", "setting"),
    [
        ({"url": "https://elsewhere.example.com/mcp"}, "url"),
        ({"token_url": "https://elsewhere.example.com/oauth/token"}, "token_url"),
        ({"transport": "sse"}, "transport"),
        ({"auth_type": "api_key"}, "auth_type"),
        ({"oauth2_flow": "authorization_code"}, "oauth2_flow"),
        ({"mcp_access_groups": ["a-tag"]}, "mcp_access_groups"),
        ({"allowed_tools": ["get_thing"]}, "allowed_tools"),
        ({"static_headers": {"X-Read-Only": "true"}}, "static_headers"),
        ({"alias": "another"}, "alias"),
        ({"server_name": "Example_Tools"}, "server_name"),
    ],
)
def test_additive_only_a_server_of_that_name_with_other_settings_is_refused(
    kit, changed, setting
):
    state = kit.State()
    state.register()
    state.servers[1].update(changed)
    plan = planned(state, kit)
    assert (
        "a server example_tools is there with other settings: %s" % setting
        in plan["refusals"]
    )
    assert flags(plan) == (False, False, False)


def test_additive_only_a_server_that_every_key_gets_is_refused(kit):
    state = kit.State()
    state.register()
    state.servers[1]["allow_all_keys"] = True
    plan = planned(state, kit)
    assert (
        "the server example_tools is given to every key: allow_all_keys is true for it"
        in plan["refusals"]
    )
    assert flags(plan) == (False, False, False)
    # A gateway that does not say is not taken at its silence.
    del state.servers[1]["allow_all_keys"]
    plan = planned(state, kit)
    assert (
        "does not say whether the server example_tools is given to every key"
        in " | ".join(plan["refusals"])
    )
    assert flags(plan) == (False, False, False)


@pytest.mark.parametrize(
    ("changed", "contents"),
    [
        ({"assigned_key_ids": "both"}, "assigned_key_ids"),
        ({"assigned_key_ids": "another"}, "assigned_key_ids"),
        (
            {"access_mcp_server_ids": ["example_tools", "other_tools"]},
            "access_mcp_server_ids",
        ),
        ({"assigned_team_ids": ["a-team"]}, "assigned_team_ids"),
        ({"access_model_names": ["a-model"]}, "access_model_names"),
        (
            {"mcp_tool_permissions": {"example_tools": ["get_thing"]}},
            "mcp_tool_permissions",
        ),
    ],
)
def test_additive_only_a_group_of_that_name_with_other_members_is_refused(
    kit, changed, contents
):
    state = kit.State()
    state.register()
    members = {
        "both": [kit.TOKENS["agent-one"], kit.TOKENS["agent-three"]],
        # As after the key was replaced: the group still names the old one.
        "another": [kit.TOKENS["agent-three"]],
    }
    if "assigned_key_ids" in changed:
        changed = {"assigned_key_ids": members[changed["assigned_key_ids"]]}
    state.groups[1].update(changed)
    plan = planned(state, kit)
    assert (
        "an access group mcp-example_tools is there with other contents: %s" % contents
        in plan["refusals"]
    )
    assert flags(plan) == (False, False, False)


@pytest.mark.parametrize("missing", ["agent-one", "agent-two"])
def test_additive_only_a_named_key_that_does_not_exist_is_refused(kit, missing):
    state = kit.State()
    del state.keys[kit.TOKENS[missing]]
    plan = planned(state, kit)
    assert plan["refusals"] == [
        "the key %s does not exist: the gateway has no key with the value given for it"
        % missing
    ]
    assert flags(plan) == (False, False, False)


def test_additive_only_a_value_that_is_another_keys_is_refused(kit):
    state = kit.State()
    state.keys[kit.TOKENS["agent-one"]]["key_alias"] = "agent-nine"
    plan = planned(state, kit)
    assert plan["refusals"] == [
        "the value given for the key agent-one is of a key that the gateway does not know by that name"
    ]
    assert flags(plan) == (False, False, False)


@pytest.mark.parametrize("held", ["example_tools", "id-of-example_tools"])
def test_additive_only_another_group_that_holds_the_server_is_refused(kit, held):
    state = kit.State()
    state.register()
    state.groups[0]["access_mcp_server_ids"].append(held)
    plan = planned(state, kit)
    assert (
        "the access group everyone names the server example_tools already, and it is not the group"
        " declared for that server"
        in (plan["refusals"])
    )
    assert flags(plan) == (False, False, False)


@pytest.mark.parametrize(
    "held", ["EXAMPLE_TOOLS", "Example_Tools", "ID-OF-EXAMPLE_TOOLS", "by its record"]
)
def test_additive_only_another_group_that_holds_the_server_under_another_case_is_refused(
    kit, held
):
    # The gateway takes two server names that differ by case alone for one name, so a group that
    # holds the name in another case is not seen as holding some other server.
    state = kit.State()
    state.register()
    if held == "by its record":
        state.groups[0]["access_mcp_servers"] = [{"id": "x", "name": "Example_Tools"}]
    else:
        state.groups[0]["access_mcp_server_ids"].append(held)
    plan = planned(state, kit)
    assert (
        "the access group everyone names the server example_tools already, and it is not the group"
        " declared for that server"
        in plan["refusals"]
    )
    assert flags(plan) == (False, False, False)
    assert "REFUSED: " in plan["report"][-1]


def test_additive_only_another_group_that_holds_the_server_under_another_case_stops_a_first_apply(
    kit,
):
    # Before the server is there at all: the name is taken in a group already.
    state = kit.State()
    state.groups[0]["access_mcp_server_ids"].append("EXAMPLE_TOOLS")
    plan = planned(state, kit)
    assert (
        "the access group everyone names the server example_tools already, and it is not the group"
        " declared for that server"
        in plan["refusals"]
    )
    assert flags(plan) == (False, False, False)


@pytest.mark.parametrize(
    "change",
    [
        None,
        {"access_mcp_server_ids": "example_tools"},
        {"access_mcp_server_ids": [["example_tools"]]},
        {"access_mcp_server_ids": [{"id": "id-of-example_tools"}]},
        {"access_mcp_servers": "example_tools"},
        {"access_mcp_servers": ["example_tools"]},
        {"access_mcp_servers": [{"id": 5, "name": "example_tools"}]},
    ],
)
def test_additive_only_a_group_that_does_not_say_what_it_holds_is_refused(kit, change):
    # Not said at all, or said as something other than names: neither is "holds nothing".
    state = kit.State()
    state.register()
    if change is None:
        del state.groups[0]["access_mcp_server_ids"]
    else:
        state.groups[0].update(change)
    plan = planned(state, kit)
    assert plan["refusals"] == [
        "the gateway does not say which MCP servers the access group everyone holds"
        " (access_mcp_server_ids): it cannot be seen not to hold a declared server"
    ]
    assert flags(plan) == (False, False, False)
    # Beside the list, the gateway may give each server with its id and its name: that is read.
    state.groups[0].update(
        access_mcp_server_ids=["other_tools"],
        access_mcp_servers=[{"id": "id-of-other_tools", "name": "other_tools"}],
    )
    assert planned(state, kit)["refusals"] == []
    state.groups[0]["access_mcp_servers"] = [{"id": "ID-OF-EXAMPLE_TOOLS", "name": None}]
    assert planned(state, kit)["refusals"] == [
        "the access group everyone names the server example_tools already, and it is not the group"
        " declared for that server"
    ]


@pytest.mark.parametrize(
    "setting",
    ["url", "transport", "auth_type", "mcp_access_groups", "oauth2_flow", "token_url"],
)
def test_additive_only_a_setting_the_gateway_does_not_give_back_is_refused_by_name(
    kit, setting
):
    # Where the server points and who may reach it: silence is not "unchanged".
    state = kit.State()
    state.register()
    del state.servers[1][setting]
    plan = planned(state, kit)
    assert plan["refusals"] == [
        "the gateway does not say what the server example_tools has for: %s; a setting that decides"
        " where the server points or who may reach it is not taken as unchanged"
        % setting
    ]
    assert flags(plan) == (False, False, False)
    assert plan["servers"][0]["server_there"] is False
    assert (
        plan["report"][0] == "server example_tools: there, not seen to be as declared"
    )


def test_additive_only_a_server_without_a_credential_needs_no_token_address_given_back(
    kit,
):
    state = kit.State()
    declared = kit.declared(auth=None)
    state.register(declared)
    assert "token_url" not in state.servers[1]
    plan = planned(state, kit, [declared])
    assert plan["refusals"] == []
    assert flags(plan) == (False, False, True)
    # And one that the gateway says has a token address after all is not as declared.
    state.servers[1]["token_url"] = "https://elsewhere.example.com/oauth/token"
    plan = planned(state, kit, [declared])
    assert (
        "a server example_tools is there with other settings: token_url"
        in plan["refusals"]
    )


@pytest.mark.parametrize(
    "setting", ["access_mcp_server_ids", "assigned_key_ids", "assigned_team_ids"]
)
def test_additive_only_a_group_of_its_own_that_does_not_say_what_it_has_is_refused_by_name(
    kit, setting
):
    state = kit.State()
    state.register()
    del state.groups[1][setting]
    plan = planned(state, kit)
    assert plan["refusals"] == [
        "the gateway does not say what the access group mcp-example_tools has for: %s; what a group"
        " holds and whom it is given to is not taken as unchanged" % setting
    ]
    assert flags(plan) == (False, False, False)
    assert (
        "access group mcp-example_tools: there, not seen to be as declared"
        in plan["report"]
    )


def test_additive_only_two_servers_of_one_name_are_refused(kit):
    state = kit.State()
    state.register()
    state.servers.append(
        {
            "server_id": "id-of-a-twin",
            "server_name": "another",
            "alias": "EXAMPLE_TOOLS",
        }
    )
    plan = planned(state, kit)
    assert "2 servers carry the name example_tools" in " | ".join(plan["refusals"])
    assert flags(plan) == (False, False, False)


def test_additive_only_one_refusal_means_nothing_is_added_for_any_server(kit):
    state = kit.State()
    state.register()
    state.servers[1]["url"] = "https://elsewhere.example.com/mcp"
    second = kit.declared(name="more_tools", auth=None)
    plan = planned(state, kit, [kit.declared(), second])
    assert len(plan["refusals"]) == 1
    assert flags(plan, 0) == (False, False, False)
    assert flags(plan, 1) == (False, False, False)
    # The same second server alone would have been added.
    assert flags(planned(kit.State(), kit, [second])) == (True, True, False)


def test_additive_only_a_list_that_is_not_a_list_of_records_is_refused(kit):
    state = kit.State()
    keys = keys_of(state, kit)
    others = kit.others(state)
    plan = mcp_plan.plan([kit.declared()], {"error": "x"}, state.groups, keys, others)
    assert (
        "the gateway's list of MCP servers is not a list of records" in plan["refusals"]
    )
    plan = mcp_plan.plan([kit.declared()], state.servers, ["x"], keys, others)
    assert (
        "the gateway's list of access groups is not a list of records"
        in plan["refusals"]
    )
    assert flags(plan) == (False, False, False)


def test_safe_to_run_again_what_is_there_as_declared_is_left_alone(kit):
    state = kit.State()
    state.register()
    plan = planned(state, kit)
    assert plan["refusals"] == []
    assert flags(plan) == (False, False, True)
    assert plan["report"] == [
        "server example_tools: there as declared",
        "access group mcp-example_tools: there as declared, with the server example_tools and the keys agent-one",
        "key agent-one: has the access group mcp-example_tools in its own list of groups",
        "looked at: 0 organisations, 0 teams and 3 keys; none of them mentions a declared server"
        " but as declared",
    ]


def test_safe_to_run_again_the_same_settings_said_another_way_are_no_difference(kit):
    state = kit.State()
    state.register()
    state.servers[1].update(
        static_headers=None, allowed_tools=None, mcp_access_groups=None
    )
    del state.servers[1][
        "allowed_tools"
    ]  # a harmless setting the gateway does not give back
    state.groups[1].update(
        access_model_names=[], mcp_tool_permissions=None, assigned_team_ids=[]
    )
    plan = planned(state, kit)
    assert plan["refusals"] == []
    assert flags(plan) == (False, False, True)
    assert "not given back, so not compared: allowed_tools" in plan["report"][0]


def test_safe_to_run_again_a_server_without_its_group_gets_only_the_group(kit):
    state = kit.State()
    state.register()
    del state.groups[1]  # as after an apply that failed halfway
    state.keys[kit.TOKENS["agent-one"]]["access_group_ids"].remove(
        "id-of-mcp-example_tools"
    )
    plan = planned(state, kit)
    assert plan["refusals"] == []
    assert flags(plan) == (False, True, False)


def test_safe_to_run_again_a_grant_only_the_group_knows_of_is_refused(kit):
    state = kit.State()
    state.register()
    state.keys[kit.TOKENS["agent-one"]]["access_group_ids"].remove(
        "id-of-mcp-example_tools"
    )
    plan = planned(state, kit)
    assert len(plan["refusals"]) == 1
    assert (
        "names the key agent-one, but the key's own list of groups lacks it"
        in plan["refusals"][0]
    )
    assert flags(plan) == (False, False, False)
    # A gateway that does not show a key's own list is not held to it.
    keys = keys_of(state, kit)
    keys["agent-one"]["group_ids"] = None
    plan = mcp_plan.plan(
        [kit.declared()], state.servers, state.groups, keys, kit.others(state)
    )
    assert plan["refusals"] == []
    assert (
        "key agent-one: the gateway does not show this key's own list of groups; not compared"
        in plan["report"]
    )


@pytest.mark.parametrize(
    ("what", "answer", "refused"),
    [
        ("MCP's no, in the gateway's words", reply(200, NO_ACCESS), True),
        ("the same, not as a stream", reply(200, NO_ACCESS, stream=False), True),
        (
            "HTTP's no, in the gateway's words",
            reply(403, text=json.dumps({"detail": NO_ACCESS})),
            True,
        ),
        (
            "a key bound to an agent",
            reply(
                200,
                {
                    "error": {
                        "code": -32600,
                        "message": "MCP server 'x' is not available to this key: ...",
                    }
                },
            ),
            True,
        ),
        ("its tools", reply(200, TOOLS), False),
        ("its tools, not as a stream", reply(200, TOOLS, stream=False), False),
        ("tools with a no", reply(403, TOOLS), False),
        (
            "no tools, which a server can have",
            reply(200, {"result": {"tools": []}}),
            False,
        ),
        ("nothing", reply(200), False),
        ("a gateway that failed", reply(502), False),
        ("a gateway that failed in the gateway's words", reply(500, NO_ACCESS), False),
        ("no answer", reply(None), False),
    ],
)
def test_proves_the_grant_a_control_key_is_refused_only_by_an_answer_that_says_so(
    what, answer, refused
):
    read = mcp_plan.read_back(
        "example_tools", {"agent-one": reply(200, TOOLS)}, {"agent-two": answer}
    )
    assert read["proved"] is refused, what


@pytest.mark.parametrize(
    ("what", "answer"),
    [
        ("a key that does not exist", reply(401, text='{"error": "no such key"}')),
        ("a no without the gateway's words", reply(403)),
        ("a no in other words", reply(403, text='{"detail": "Invalid Origin header"}')),
        (
            "an MCP error about something else",
            reply(200, {"error": {"code": -32600, "message": "scope required"}}),
        ),
        ("a server that is not there", reply(404, text='{"detail": "Not Found"}')),
        ("too many requests", reply(429, text='{"error": "rate limited"}')),
    ],
)
def test_proves_the_grant_a_no_for_another_reason_than_lack_of_access_does_not_count(
    what, answer
):
    read = mcp_plan.read_back(
        "example_tools", {"agent-one": reply(200, TOOLS)}, {"agent-two": answer}
    )
    assert read["proved"] is False, what
    assert (
        "WRONG: control key agent-two is turned away from example_tools, but not for lack of access"
        in (read["report"][1])
    )


def test_proves_the_grant_every_granted_key_must_list_tools_and_every_control_be_refused(
    kit,
):
    listed, refused = reply(200, TOOLS), reply(200, NO_ACCESS)
    assert mcp_plan.read_back(
        "example_tools", {"a": listed, "b": listed}, {"c": refused, "d": refused}
    )["proved"]
    for mine in (reply(403), reply(200, NO_ACCESS), reply(200), reply(None)):
        read = mcp_plan.read_back(
            "example_tools", {"a": listed, "b": mine}, {"c": refused}
        )
        assert read["proved"] is False
        assert read["report"][1].startswith(
            "WRONG: key b gets no tools of example_tools"
        )
    read = mcp_plan.read_back(
        "example_tools", {"a": listed}, {"c": refused, "d": listed}
    )
    assert read["proved"] is False
    assert (
        read["report"][2]
        == "WRONG: control key d is not refused example_tools (HTTP 200, 1 tools)"
    )
    # Nobody was refused, or nobody was granted: nothing is proved.
    assert mcp_plan.read_back("example_tools", {"a": listed}, {})["proved"] is False
    assert mcp_plan.read_back("example_tools", {}, {"c": refused})["proved"] is False


def test_proves_the_grant_the_words_that_count_are_the_callers(kit):
    other = reply(200, {"error": {"code": -32600, "message": "Zugriff verweigert"}})
    granted = {"agent-one": reply(200, TOOLS)}
    assert (
        mcp_plan.read_back("example_tools", granted, {"agent-two": other})["proved"]
        is False
    )
    assert mcp_plan.read_back(
        "example_tools", granted, {"agent-two": other}, ["zugriff VERWEIGERT"]
    )["proved"]


def test_keeps_values_out_of_sight_what_the_gateway_said_is_not_repeated(kit):
    secret = kit.KEYS["agent-two"]
    quoting = reply(
        200, {"error": {"code": -32600, "message": "not allowed ... %s" % secret}}
    )
    failing = reply(401, text='{"error": "no such key: %s"}' % secret)
    for answer in (quoting, failing):
        read = mcp_plan.read_back(
            "example_tools", {"agent-one": reply(200, TOOLS)}, {"agent-two": answer}
        )
        assert secret not in " ".join(read["report"])
    read = mcp_plan.read_back(
        "example_tools",
        {"agent-one": reply(200, TOOLS)},
        {"agent-two": reply(200, NO_ACCESS)},
    )
    assert read["report"] == [
        "key agent-one lists 1 tools of example_tools: example_tools-get_thing",
        "control key agent-two is refused example_tools for lack of access (HTTP 200, MCP error -32600)",
    ]


def test_keeps_values_out_of_sight_a_plan_names_keys_and_never_their_ids(kit):
    state = kit.State()
    for change in (lambda: None, state.register):
        change()
        plan = planned(state, kit)
        said = " ".join(plan["report"] + plan["refusals"])
        for value in kit.VALUES:
            assert value not in said
    assert mcp_plan.key_id(kit.KEYS["agent-one"]) == kit.TOKENS["agent-one"]


def test_reached_only_as_declared_a_permission_left_over_from_an_earlier_server_of_the_name_is_refused(
    kit,
):
    # No server of the name is there: the entry names nothing yet, and would the moment one is added.
    state = kit.State()
    state.permit(state.keys[kit.TOKENS["agent-three"]], mcp_servers=["example_tools"])
    plan = planned(state, kit)
    assert plan["refusals"] == [
        "the key agent-three mentions the server example_tools in its own permissions"
        " (mcp_servers), and the declaration does not grant it the server"
    ]
    assert flags(plan) == (False, False, False)
    assert "looked at: 0 organisations, 0 teams and 3 keys" in plan["report"]


@pytest.mark.parametrize("entry", ["id-of-example_tools", "example_tools", "tools"])
def test_reached_only_as_declared_a_permission_names_a_server_by_its_id_its_name_or_its_alias(
    kit, entry
):
    state = kit.State()
    state.register()
    state.servers[1]["alias"] = "tools"
    state.permit(state.team("ops"), mcp_servers=[entry])
    refused = " | ".join(planned(state, kit)["refusals"])
    assert (
        "the team ops mentions the server example_tools in its own permissions (mcp_servers)"
        in refused
    )


def test_reached_only_as_declared_the_toolsets_are_asked_for_only_when_one_is_named(kit):
    state = kit.State()
    others = kit.others(state)
    assert mcp_plan.names_toolsets(others) is False
    state.permit(state.team("ops"), mcp_toolsets=["id-of-handy"])
    others = kit.others(state)
    assert mcp_plan.names_toolsets(others) is True
    # Named, and not listed: that is not taken as a toolset without the server.
    keys = keys_of(state, kit)
    unlisted = dict(others, toolsets=None)
    plan = mcp_plan.plan([kit.declared()], state.servers, state.groups, keys, unlisted)
    assert "the gateway's list of toolsets is not a list of records" in plan["refusals"]
    # A toolset of another server is no reason to refuse.
    state.toolsets.append(
        {
            "toolset_id": "id-of-handy",
            "toolset_name": "handy",
            "tools": [{"server_id": "id-of-other_tools", "tool_name": "x"}],
        }
    )
    assert planned(state, kit)["refusals"] == []
    state.toolsets[0]["tools"].append({"server_id": "Example_Tools", "tool_name": "y"})
    assert planned(state, kit)["refusals"] == [
        "the team ops mentions the server example_tools in its own permissions (the toolset"
        " handy): a team's servers go to its keys and its people, and a declaration names"
        " keys only"
    ]


def test_reached_only_as_declared_a_list_of_teams_or_keys_that_is_no_list_is_refused(kit):
    state = kit.State()
    keys = keys_of(state, kit)
    for what in ("organisations", "teams", "keys"):
        for broken in (None, "nothing", [["a list"]], {"detail": "an error"}):
            others = dict(kit.others(state), **{what: broken})
            plan = mcp_plan.plan(
                [kit.declared()], state.servers, state.groups, keys, others
            )
            assert plan["refusals"][0] == (
                "the gateway's list of %s is not a list of records" % what
            )
            # Without a list of keys, the keys the gateway has are not seen to be in it either.
            assert len(plan["refusals"]) == (3 if what == "keys" else 1)
            assert flags(plan) == (False, False, False)


def test_reached_only_as_declared_what_is_not_looked_at_is_not_left_to_a_plan_to_say(kit):
    # The module ends every report with it, also when there was no plan to make.
    state = kit.State()
    plan = planned(state, kit)
    assert mcp_plan.NOT_LOOKED_AT not in plan["report"]
    state.permit(state.team("ops"), mcp_servers=[kit.ALL_SERVERS])
    plan = planned(state, kit)
    assert plan["refusals"] and mcp_plan.NOT_LOOKED_AT not in plan["report"]
    # Refused once, however many servers are declared.
    two = [kit.declared(), kit.declared(name="more_tools")]
    assert (
        len(
            [
                each
                for each in planned(state, kit, two)["refusals"]
                if "every MCP server" in each
            ]
        )
        == 1
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("command", "run-something"),
        ("args", ["--flag"]),
        ("env", {"NAME": "value"}),
        ("spec_path", "/a/spec.json"),
        ("extra_headers", ["authorization"]),
        ("oauth_passthrough", True),
        ("delegate_auth_to_upstream", True),
        ("is_byok", True),
        ("token_exchange_endpoint", "https://elsewhere.example.com/token"),
        ("teams", [{"team_id": "id-of-ops", "team_alias": "ops"}]),
    ],
)
def test_additive_only_a_server_with_a_setting_this_collection_never_sets_is_refused(
    kit, field, value
):
    state = kit.State()
    state.register()
    state.servers[1][field] = value
    plan = planned(state, kit)
    assert plan["refusals"] == [
        "the server example_tools is there with settings this collection never sets: %s"
        % field
    ]
    assert "server example_tools: there, not as declared" in plan["report"]
    assert flags(plan) == (False, False, False)
    # The setting's name is said, and never what it is set to.
    if not isinstance(value, bool):
        assert json.dumps(value) not in json.dumps(plan)


def test_additive_only_the_settings_a_gateway_gives_back_unset_or_fills_in_itself_are_no_refusal(
    kit,
):
    state = kit.State()
    state.register()
    state.servers[1].update(
        command=None,
        args=[],
        env={},
        spec_path=None,
        extra_headers=[],
        oauth_passthrough=False,
        delegate_auth_to_upstream=False,
        is_byok=False,
        token_exchange_endpoint=None,
        teams=[],
        available_on_public_internet=True,
    )
    plan = planned(state, kit)
    assert plan["refusals"] == []
    assert plan["report"][0] == "server example_tools: there as declared"
    state.servers[1]["authorization_url"] = "https://tools.example.com/oauth/authorize"
    plan = planned(state, kit)
    assert plan["refusals"] == []
    assert plan["report"][0] == (
        "server example_tools: there as declared; set there and not compared: authorization_url"
    )


@pytest.mark.parametrize("issuer", ["https://issuer.example.com", "found"])
def test_additive_only_a_server_with_an_issuer_set_is_refused_and_the_report_says_why(
    kit, issuer
):
    # The gateway shows the token address it was given. With an issuer set for the server it does
    # not use it. An issuer the gateway found by itself is shown in the same field, and changes
    # nothing. The list does not say which it is, so either is refused, in words that say so.
    state = kit.State()
    state.register()
    state.servers[1].update(
        dict(kit.DISCOVERED) if issuer == "found" else {"issuer": issuer}
    )
    plan = planned(state, kit)
    assert plan["refusals"] == [
        "the server example_tools is there with an issuer (issuer), and the gateway's list does not"
        " say whether it was set for the server or found by the gateway: one that was set displaces"
        " token_url, so the token address the gateway uses cannot be established here"
    ]
    assert "server example_tools: there, not as declared" in plan["report"]
    assert flags(plan) == (False, False, False)
    assert "issuer.example.com" not in json.dumps(plan)
    assert kit.DISCOVERED["issuer"] not in json.dumps(plan)
    # Nothing set for it is no issuer.
    for unset in (None, ""):
        state.servers[1]["issuer"] = unset
        assert planned(state, kit)["refusals"] == []


# How each way to a server that is read is shown to be read: what makes it give the declared server
# to someone the declaration does not name, and what the refusal says.
def _key_permissions(state, kit):
    state.permit(state.keys[kit.TOKENS["agent-three"]], mcp_servers=[kit.NAME])
    return "the key agent-three mentions the server example_tools in its own permissions"


def _key_groups(state, kit):
    state.register()
    state.keys[kit.TOKENS["agent-three"]]["access_group_ids"].append(
        "id-of-%s" % kit.GROUP
    )
    return "the key agent-three has the access group mcp-example_tools in its own list"


def _team_permissions(state, kit):
    state.permit(state.team("ops"), mcp_tool_permissions={kit.NAME: ["get_thing"]})
    return "the team ops mentions the server example_tools in its own permissions"


def _team_groups(state, kit):
    state.register()
    state.team("ops", access_group_ids=["id-of-%s" % kit.GROUP])
    return "the team ops has the access group mcp-example_tools in its own list"


def _organisation_permissions(state, kit):
    state.permit(state.organisation("acme"), mcp_servers=[kit.NAME])
    return "the organisation acme mentions the server example_tools in its own permissions"


def _every_server(state, kit):
    state.permit(state.organisation("acme"), mcp_servers=["all-team-mcpservers"])
    return "the organisation acme holds a value that stands for every MCP server"


def _toolsets(state, kit):
    state.toolsets.append(
        {
            "toolset_id": "id-of-handy",
            "toolset_name": "handy",
            "tools": [{"server_id": kit.NAME, "tool_name": "get_thing"}],
        }
    )
    state.permit(state.organisation("acme"), mcp_toolsets=["id-of-handy"])
    return "in its own permissions (the toolset handy)"


def _other_groups(state, kit):
    state.groups[0]["access_mcp_server_ids"].append(kit.NAME)
    return "the access group everyone names the server example_tools already"


def _server_tags(state, kit):
    state.register()
    state.servers[1]["mcp_access_groups"] = ["a-tag"]
    return "a server example_tools is there with other settings: mcp_access_groups"


def _every_key(state, kit):
    state.register()
    state.servers[1]["allow_all_keys"] = True
    return "the server example_tools is given to every key: allow_all_keys is true"


def _server_settings(state, kit):
    state.register()
    state.servers[1]["teams"] = [{"team_id": "id-of-ops"}]
    return "the server example_tools is there with settings this collection never sets: teams"


READ_IS_SHOWN_BY = {
    "key permissions": _key_permissions,
    "key groups": _key_groups,
    "team permissions": _team_permissions,
    "team groups": _team_groups,
    "organisation permissions": _organisation_permissions,
    "every server": _every_server,
    "toolsets": _toolsets,
    "other groups": _other_groups,
    "server tags": _server_tags,
    "every key": _every_key,
    "server settings": _server_settings,
}
# Every way by which LiteLLM v1.112.2 lets a caller reach an MCP server. Taking one out of the
# collection's own list, or adding one here that the collection does not treat, fails below.
EVERY_WAY = set(READ_IS_SHOWN_BY) | {
    "users",
    "session keys",
    "end users",
    "agents",
    "admins",
    "submitters",
    "public page",
    "changing lists",
    "later",
}


def test_reached_only_as_declared_every_way_to_a_server_is_read_or_is_said_not_to_be_looked_at(
    kit,
):
    ways = [way for way, _how, _words in mcp_plan.LAYERS]
    assert len(ways) == len(set(ways)) and set(ways) == EVERY_WAY
    for way, how, words in mcp_plan.LAYERS:
        assert how in (mcp_plan.READ, mcp_plan.NOT_READ), way
        if how == mcp_plan.READ:
            # Read: what it gives to someone the declaration does not name is a refusal.
            state = kit.State()
            assert planned(state, kit)["refusals"] == []
            said = READ_IS_SHOWN_BY[way](state, kit)
            plan = planned(state, kit)
            assert said in " | ".join(plan["refusals"]), way
            assert flags(plan) == (False, False, False), way
            assert words not in mcp_plan.NOT_LOOKED_AT, way
        else:
            # Not looked at: said in the line that every report ends with.
            assert way not in READ_IS_SHOWN_BY
            assert words in mcp_plan.NOT_LOOKED_AT, way
    assert mcp_plan.NOT_LOOKED_AT.startswith("not looked at: ")
    assert mcp_plan.NOT_LOOKED_AT.count(";") + 1 == len(
        [way for way, how, _words in mcp_plan.LAYERS if how == mcp_plan.NOT_READ]
    )


def test_reached_only_as_declared_a_way_that_is_neither_read_nor_said_fails_the_test_above(
    kit, monkeypatch
):
    # The test above is what keeps the list whole: shown here by taking it apart three ways.
    check = test_reached_only_as_declared_every_way_to_a_server_is_read_or_is_said_not_to_be_looked_at
    layers = mcp_plan.LAYERS
    without_one = tuple(layer for layer in layers if layer[0] != "organisation permissions")
    one_more = layers + (("something new", mcp_plan.READ, "a way nobody shows to be read"),)
    unsaid = tuple(
        (way, "left out", words) if way == "agents" else (way, how, words)
        for way, how, words in layers
    )
    for broken in (without_one, one_more, unsaid):
        monkeypatch.setattr(mcp_plan, "LAYERS", broken)
        with pytest.raises((AssertionError, KeyError)):
            check(kit)
    # A way that is said to be read and is not: the organisations are no longer gone through.
    monkeypatch.setattr(mcp_plan, "LAYERS", layers)
    monkeypatch.setattr(
        mcp_plan, "_read", lambda others, kind, what, refusals: ([], 0)
    )
    with pytest.raises(AssertionError):
        check(kit)


ORGANISATION = (
    "the organisation acme mentions the server example_tools in its own permissions (%s): the"
    " gateway gives an organisation's servers to each of its keys that has none of its own, whether"
    " the declaration names the key or not"
)


@pytest.mark.parametrize(
    ("permission", "by"),
    [
        ({"mcp_servers": ["example_tools"]}, "mcp_servers"),
        ({"mcp_servers": ["Example_Tools"]}, "mcp_servers"),
        ({"mcp_servers": ["id-of-example_tools"]}, "mcp_servers"),
        ({"mcp_tool_permissions": {"example_tools": ["x"]}}, "mcp_tool_permissions"),
        ({"mcp_toolsets": ["id-of-handy"]}, "the toolset handy"),
        ({"mcp_toolsets": ["handy"]}, "the toolset handy"),
    ],
)
def test_reached_only_as_declared_an_organisation_that_is_permitted_the_server_is_refused(
    kit, permission, by
):
    state = kit.State()
    state.register()
    state.toolsets.append(
        {
            "toolset_id": "id-of-handy",
            "toolset_name": "handy",
            "tools": [{"server_id": "id-of-example_tools", "tool_name": "x"}],
        }
    )
    state.permit(state.organisation("acme"), **permission)
    plan = planned(state, kit)
    assert plan["refusals"] == [ORGANISATION % by]
    assert flags(plan) == (False, False, False)
    assert "looked at: 1 organisations, 0 teams and 3 keys" in plan["report"]


def test_reached_only_as_declared_an_organisation_is_refused_whoever_is_in_it(kit):
    # The stand-in gives what the gateway gives: an organisation's servers go to a key of it that
    # has nothing of its own, and not to one that has. The refusal does not wait for such a key.
    state = kit.State()
    state.register()
    organisation = state.organisation("acme")
    state.permit(organisation, mcp_servers=["example_tools"])
    assert planned(state, kit)["refusals"] == [ORGANISATION % "mcp_servers"]
    free = hashlib.sha256(b"sk-made-up-key-of-nobody-0000000").hexdigest()
    state.key("free", "sk-made-up-key-of-nobody-0000000", org_id="id-of-acme")
    assert state.reaches(free, "example_tools") is True
    held = state.key("held", "sk-made-up-key-of-somebody-00000", org_id="id-of-acme")
    held["access_group_ids"] = ["id-of-everyone"]
    token = hashlib.sha256(b"sk-made-up-key-of-somebody-00000").hexdigest()
    assert state.reaches(token, "example_tools") is False
    assert state.reaches(token, "other_tools") is False
    # A key that names the server while its team names another: the gateway gives what the two
    # share, which is nothing. It is refused here all the same, and the README says so.
    team = state.team("ops")
    state.permit(team, mcp_servers=["other_tools"])
    third = state.keys[kit.TOKENS["agent-three"]]
    third.update(team_id="id-of-ops", access_group_ids=[])
    state.permit(third, mcp_servers=["example_tools"])
    assert state.reaches(kit.TOKENS["agent-three"], "example_tools") is False
    assert (
        "the key agent-three mentions the server example_tools in its own permissions"
        " (mcp_servers), and the declaration does not grant it the server"
        in planned(state, kit)["refusals"]
    )


def test_reached_only_as_declared_an_organisation_is_read_like_a_team(kit):
    state = kit.State()
    state.register()
    # One that names another server, or has no permissions, is no reason to refuse.
    state.permit(state.organisation("acme"), mcp_servers=["other_tools"])
    state.organisation("empty")
    plan = planned(state, kit)
    assert plan["refusals"] == []
    assert (
        "looked at: 2 organisations, 0 teams and 3 keys; none of them mentions a declared server"
        " but as declared" in plan["report"]
    )
    # Without a name it is called by its id, which is not made from any value.
    state = kit.State()
    state.permit(
        state.organisation(None, organization_id="org-0001"), mcp_servers=["example_tools"]
    )
    assert planned(state, kit)["refusals"] == [
        (ORGANISATION % "mcp_servers").replace(
            "the organisation acme", "an organisation without a name (id org-0001)"
        )
    ]
    # Permissions it names and the gateway does not show are not taken for none.
    state = kit.State()
    state.organisation("acme", object_permission_id="id-of-a-permission")
    assert planned(state, kit)["refusals"] == [
        "the gateway does not show the permissions the organisation acme has of its own: it cannot"
        " be seen not to reach a declared server"
    ]
    # LiteLLM v1.112.2 keeps no list of access groups on an organisation: none is no refusal, and
    # one that is shown is read.
    state = kit.State()
    state.register()
    state.organisation("acme", access_group_ids=["id-of-mcp-example_tools"])
    assert planned(state, kit)["refusals"] == [
        "the organisation acme has the access group mcp-example_tools in its own list of groups,"
        " which is the group of the server example_tools: a declaration names keys only"
    ]
    # No list of organisations at all is a refusal.
    others = dict(kit.others(state))
    del others["organisations"]
    plan = mcp_plan.plan(
        [kit.declared()], state.servers, state.groups, keys_of(state, kit), others
    )
    assert "the gateway's list of organisations is not a list of records" in plan["refusals"]


@pytest.mark.parametrize("value", ["all-proxy-mcpservers", "all-team-mcpservers"])
@pytest.mark.parametrize("kind", ["organisation", "team", "key"])
def test_reached_only_as_declared_each_value_for_every_server_is_refused_wherever_it_is(
    kit, kind, value
):
    state = kit.State()
    row, who = someone(state, kit, kind)
    state.permit(row, mcp_servers=[value.upper()])
    plan = planned(state, kit)
    if (kind, value) == ("team", "all-proxy-mcpservers"):
        said = (
            "the team ops mentions every MCP server (all-proxy-mcpservers in its own"
            " permissions): in a team's list of servers the gateway reads that value as every"
            " server it has"
        )
    else:
        said = (
            "%s holds a value that stands for every MCP server (%s) in its own permissions: it is"
            " not taken to be without effect" % (who, value)
        )
    assert plan["refusals"] == [said]
    # As the name of a tool permission it is not taken to be without effect either.
    state.permit(row, mcp_tool_permissions={value: ["x"]})
    assert len(planned(state, kit)["refusals"]) == 1


def someone(state, kit, kind):
    """A record of ``kind`` that the declaration does not name, and what a refusal calls it."""
    if kind == "organisation":
        return state.organisation("acme"), "the organisation acme"
    if kind == "team":
        return state.team("ops"), "the team ops"
    return state.keys[kit.TOKENS["agent-three"]], "the key agent-three"


BLIND = "it cannot be seen not to reach a declared server"
NOT_NAMES = (
    "the permissions of %s have something that cannot be read as names of servers for: %s; it is"
    " not taken for no permission"
)
NOT_THE_RECORD = (
    "what the gateway shows for the permissions of %s is not the record it names for it"
    " (object_permission_id): " + BLIND
)


@pytest.mark.parametrize(
    ("change", "said"),
    [
        # Each of these would be "no permission" if it were passed over, and none of them is.
        ({"mcp_servers": "example_tools"}, NOT_NAMES % ("%s", "mcp_servers")),
        ({"mcp_servers": [["example_tools"]]}, NOT_NAMES % ("%s", "mcp_servers")),
        ({"mcp_servers": {"example_tools": True}}, NOT_NAMES % ("%s", "mcp_servers")),
        ({"mcp_access_groups": 3}, NOT_NAMES % ("%s", "mcp_access_groups")),
        ({"mcp_toolsets": "id-of-handy"}, NOT_NAMES % ("%s", "mcp_toolsets")),
        (
            {"mcp_tool_permissions": ["example_tools"]},
            NOT_NAMES % ("%s", "mcp_tool_permissions"),
        ),
        (
            {"mcp_tool_permissions": "example_tools"},
            NOT_NAMES % ("%s", "mcp_tool_permissions"),
        ),
        (
            {"mcp_servers": 1, "mcp_toolsets": 2},
            NOT_NAMES % ("%s", "mcp_servers, mcp_toolsets"),
        ),
        (
            "without mcp_toolsets",
            "the gateway does not say what the permissions of %s have for: mcp_toolsets; what is"
            " not shown is not taken for nothing",
        ),
        (
            "without mcp_servers",
            "the gateway does not say what the permissions of %s have for: mcp_servers; what is"
            " not shown is not taken for nothing",
        ),
        ("an error in its place", NOT_THE_RECORD),
        ("the record of another", NOT_THE_RECORD),
        (
            "a text in its place",
            "the gateway shows something other than a record for the permissions of %s"
            " (object_permission): " + BLIND,
        ),
        (
            "a list in its place",
            "the gateway shows something other than a record for the permissions of %s"
            " (object_permission): " + BLIND,
        ),
        (
            "an id that is no id",
            "the gateway names the permissions of %s with something other than an id"
            " (object_permission_id): " + BLIND,
        ),
        (
            "groups that are a text",
            "%s has something other than a list of ids for its own list of access groups"
            " (access_group_ids): " + BLIND,
        ),
        (
            "groups that are not ids",
            "%s has something other than a list of ids for its own list of access groups"
            " (access_group_ids): " + BLIND,
        ),
    ],
)
@pytest.mark.parametrize("kind", ["organisation", "team", "key"])
def test_reached_only_as_declared_a_field_of_the_wrong_kind_is_a_refusal_that_names_it(
    kit, kind, change, said
):
    state = kit.State()
    state.register()
    row, who = someone(state, kit, kind)
    state.permit(row)
    if isinstance(change, dict):
        row["object_permission"].update(change)
    elif change.startswith("without "):
        del row["object_permission"][change[len("without ") :]]
    elif change == "an error in its place":
        row["object_permission"] = {"error": "permission not found"}
    elif change == "the record of another":
        row["object_permission"]["object_permission_id"] = "id-of-another-permission"
    elif change == "a text in its place":
        row["object_permission"] = "example_tools"
    elif change == "a list in its place":
        row["object_permission"] = [{"mcp_servers": ["example_tools"]}]
    elif change == "an id that is no id":
        row["object_permission_id"] = 7
    elif change == "groups that are a text":
        row["access_group_ids"] = "id-of-mcp-example_tools"
    else:
        assert change == "groups that are not ids"
        row["access_group_ids"] = [{"id": "id-of-mcp-example_tools"}]
    plan = planned(state, kit)
    # It names the record and the field, and nothing is added.
    assert plan["refusals"] == [said % who]
    assert flags(plan) == (False, False, False)
    assert "none of them mentions" not in " ".join(plan["report"])


@pytest.mark.parametrize("kind", ["organisation", "team", "key"])
def test_reached_only_as_declared_what_the_gateway_leaves_unset_is_no_refusal(kit, kind):
    # Nothing set is what the gateway gives for a field that has nothing in it.
    state = kit.State()
    state.register()
    row, _who = someone(state, kit, kind)
    state.permit(
        row,
        mcp_servers=None,
        mcp_access_groups=None,
        mcp_tool_permissions=None,
        mcp_toolsets=None,
    )
    row["access_group_ids"] = None
    assert planned(state, kit)["refusals"] == []
    row["object_permission_id"], row["object_permission"] = None, None
    assert planned(state, kit)["refusals"] == []
    state.permit(row, mcp_servers=[], mcp_tool_permissions={}, mcp_toolsets=[])
    assert planned(state, kit)["refusals"] == []


@pytest.mark.parametrize(
    ("what", "field", "value", "said"),
    [
        ("keys", "token", None, "keys has something other than a name or an id for: token"),
        ("keys", "token", "", "keys has something other than a name or an id for: token"),
        ("keys", "key_alias", 7, "keys has something other than a name or an id for: key_alias"),
        ("teams", "team_id", 12, "teams has something other than a name or an id for: team_id"),
        (
            "teams",
            "team_alias",
            ["ops"],
            "teams has something other than a name or an id for: team_alias",
        ),
        (
            "organisations",
            "organization_id",
            None,
            "organisations has something other than a name or an id for: organization_id",
        ),
        (
            "organisations",
            "organization_alias",
            {"name": "acme"},
            "organisations has something other than a name or an id for: organization_alias",
        ),
    ],
)
def test_reached_only_as_declared_a_record_that_does_not_say_who_it_is_is_not_passed_over(
    kit, what, field, value, said
):
    state = kit.State()
    state.permit(state.team("ops"), mcp_servers=["example_tools"])
    state.permit(state.organisation("acme"), mcp_servers=["example_tools"])
    state.permit(state.key("other", "sk-made-up-key-of-another-00000"), mcp_servers=["example_tools"])
    others = kit.others(state)
    row = [
        each
        for each in others[what]
        if "agent" not in str(each.get("key_alias"))
    ][0]
    row[field] = value
    plan = mcp_plan.plan(
        [kit.declared()], state.servers, state.groups, keys_of(state, kit), others
    )
    assert "a record in the gateway's list of %s; it is not passed over" % said in (
        plan["refusals"]
    )
    assert flags(plan) == (False, False, False)


@pytest.mark.parametrize(
    ("list_", "field", "value", "said"),
    [
        ("servers", "server_id", None, "MCP servers has something other than a name or an id for: server_id"),
        ("servers", "alias", 3, "MCP servers has something other than a name or an id for: alias"),
        (
            "servers",
            "server_name",
            ["example_tools"],
            "MCP servers has something other than a name or an id for: server_name",
        ),
        (
            "groups",
            "access_group_id",
            None,
            "access groups has something other than a name or an id for: access_group_id",
        ),
        (
            "groups",
            "access_group_name",
            5,
            "access groups has something other than a name or an id for: access_group_name",
        ),
    ],
)
def test_additive_only_a_server_or_a_group_that_does_not_say_what_it_is_called_is_refused(
    kit, list_, field, value, said
):
    state = kit.State()
    state.register()
    getattr(state, list_)[1][field] = value
    plan = planned(state, kit)
    assert "a record in the gateway's list of %s; it is not passed over" % said in (
        plan["refusals"]
    )
    assert flags(plan) == (False, False, False)


@pytest.mark.parametrize(
    ("toolsets", "said"),
    [
        (
            [],
            "the team ops names a toolset (mcp_toolsets) that the gateway's list of toolsets does"
            " not have: what it holds cannot be seen",
        ),
        (
            [{"toolset_id": "id-of-another", "toolset_name": "another", "tools": []}],
            "the team ops names a toolset (mcp_toolsets) that the gateway's list of toolsets does"
            " not have: what it holds cannot be seen",
        ),
        (
            [{"toolset_id": "id-of-handy", "toolset_name": "handy", "tools": "example_tools"}],
            "the toolset handy does not say which server each of its tools is of (tools,"
            " server_id): what the team ops gets by it cannot be seen",
        ),
        (
            [{"toolset_id": "id-of-handy", "toolset_name": "handy"}],
            "the toolset handy does not say which server each of its tools is of (tools,"
            " server_id): what the team ops gets by it cannot be seen",
        ),
        (
            [
                {
                    "toolset_id": "id-of-handy",
                    "toolset_name": None,
                    "tools": [{"tool_name": "get_thing"}, "example_tools"],
                }
            ],
            "the toolset without a name does not say which server each of its tools is of (tools,"
            " server_id): what the team ops gets by it cannot be seen",
        ),
        (
            [{"toolset_name": "handy", "tools": []}],
            "a record in the gateway's list of toolsets has something other than a name or an id"
            " for: toolset_id; it is not passed over",
        ),
    ],
)
def test_reached_only_as_declared_a_toolset_that_cannot_be_read_is_not_taken_to_hold_nothing(
    kit, toolsets, said
):
    state = kit.State()
    state.toolsets = toolsets
    state.permit(state.team("ops"), mcp_toolsets=["id-of-handy"])
    plan = planned(state, kit)
    assert said in plan["refusals"]
    assert flags(plan) == (False, False, False)
    # Said once, however many servers are declared.
    two = [kit.declared(), kit.declared(name="more_tools")]
    assert planned(state, kit, two)["refusals"].count(said) == 1


def test_keeps_values_out_of_sight_a_key_without_a_name_is_called_by_its_place_never_its_id(kit):
    state = kit.State()
    values = ["sk-made-up-key-of-a-stranger-00%d" % number for number in range(3)]
    for value in values:
        state.key(None, value)
    ids = sorted(hashlib.sha256(value.encode()).hexdigest() for value in values)
    # The second and the third of them, as the gateway lists its keys, reach the server.
    state.permit(state.keys[ids[1]], mcp_servers=["example_tools"])
    state.keys[ids[2]]["key_alias"] = ""
    state.permit(state.keys[ids[2]], mcp_tool_permissions={"example_tools": ["x"]})
    plan = planned(state, kit)
    place = [
        index + 1
        for index, row in enumerate(
            row for row in kit.others(state)["keys"] if not row["key_alias"]
        )
        if row["token"] in ids[1:]
    ]
    assert plan["refusals"] == [
        "a key without a name (no. %d of the 3 keys without a name, in the order the gateway lists"
        " its keys) mentions the server example_tools in its own permissions (%s), and the"
        " declaration does not grant it the server" % (number, by)
        for number, by in zip(place, ("mcp_servers", "mcp_tool_permissions"))
    ]
    said = json.dumps(plan)
    for hidden in (*values, *ids, *kit.VALUES):
        assert hidden not in said


def test_reached_only_as_declared_a_list_of_keys_without_a_key_the_gateway_has_is_not_whole(
    kit,
):
    # What a gateway gives to a key that is not an admin's: a part of its keys, and no word of it.
    state = kit.State()
    others = kit.others(state)
    others["keys"] = [
        row for row in others["keys"] if row["key_alias"] == "agent-three"
    ]
    plan = mcp_plan.plan(
        [kit.declared()], state.servers, state.groups, keys_of(state, kit), others
    )
    assert plan["refusals"] == [
        "the gateway has the key %s, and its list of keys does not hold it: the list is not whole,"
        " as it is not when the key it is asked with is not an admin's" % name
        for name in ("agent-one", "agent-two")
    ]
    assert flags(plan) == (False, False, False)
