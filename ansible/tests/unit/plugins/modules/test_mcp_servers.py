# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The mcp_servers module against a stand-in for the gateway's admin API (tests/unit/conftest.py).

Each test's name begins with the point it proves:

- ``declared_not_scripted``: its input is a declaration, and what it sends is that declaration.
- ``looks_before_it_changes``: check mode sends no request that writes and says what an apply adds.
- ``additive_only``: it adds a server and an access group, never changes or deletes, and refuses.
- ``says_the_one_change``: the key's own list of groups gains the new group, and nothing else.
- ``proves_the_grant``: after an apply each key lists the tools and the control key is refused.
- ``safe_to_run_again``: a second apply changes nothing; a half-finished one is completed.
- ``keeps_values_out_of_sight``: nothing it returns holds a key, a secret, an answer's body or
  the id of any key.
- ``reached_only_as_declared``: it refuses when an organisation, a team or another key would reach
  a declared server, ends every report with what it does not look at, reads what it goes by as
  what it must be, and looks again after its additions.

Every run of every test also passes through ``carried_out`` below, which fails on a value in the
result, on the id of any key the stand-in has and on anything shaped like one, and
``only_additions`` holds every request to the reads, the two additions and the one question the
module may send.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re

import pytest
import yaml
from ansible.module_utils import basic
from ansible.module_utils.testing import patch_module_args
from ansible_collections.richard_lynch.litellm.plugins.module_utils import (
    gateway,
    mcp_plan,
)
from ansible_collections.richard_lynch.litellm.plugins.modules import mcp_servers

ADDED = [("POST", "/v1/mcp/server"), ("POST", "/v1/access_group")]
READS = {
    ("GET", "/v1/mcp/server"),
    ("GET", "/v1/access_group"),
    ("GET", "/key/info"),
    ("GET", "/key/list"),
    ("GET", "/v2/team/list"),
    ("GET", "/team/info"),
    ("GET", "/organization/list"),
    ("GET", "/organization/info"),
    ("GET", "/v1/mcp/toolset"),
}
# A key of someone else's, with no name: nothing may say its value, nor its id, which the gateway
# makes from the value.
STRANGER = "sk-made-up-key-of-a-stranger-000"
STRANGER_ID = hashlib.sha256(STRANGER.encode()).hexdigest()
UNNAMED = (
    "a key without a name (no. %d of the %d keys without a name, in the order the gateway lists"
    " its keys)"
)
# What an id of a key looks like.
HASH_SHAPED = re.compile(r"[0-9A-Fa-f]{64}")
# What the report of a look that found nothing says, whatever else it says.
LOOKED_AT = (
    "looked at: 0 organisations, 0 teams and 3 keys; none of them mentions a declared server but as"
    " declared"
)


def only_additions(state):
    """No request but the reads, the two additions and tools/list was ever sent."""
    for method, path in state.calls:
        allowed = (
            (method, path) in READS
            or (method, path) in ADDED
            or (method == "POST" and path.startswith("/mcp/"))
        )
        assert allowed, "%s %s is not a request this collection may send" % (
            method,
            path,
        )


def carried_out(stand_in, kit, check=False, **changed):
    """One run of the module. Whatever it returns holds no value, and it sent only what it may."""
    params = kit.params(stand_in.url, **changed)
    result = mcp_servers.carried_out(mcp_servers.Run(params, check))
    nothing_hidden_is_said(stand_in.state, kit, result)
    only_additions(stand_in.state)
    return result


def nothing_hidden_is_said(state, kit, result):
    """No value, no id of a key the gateway has or had, and nothing shaped like one. And the report
    ends with what no run looks at, whatever became of the run."""
    said = json.dumps(result)
    for value in (*kit.VALUES, *state.keys):
        assert value not in said
    assert not HASH_SHAPED.search(said), HASH_SHAPED.search(said).group(0)
    assert result["report"][-1] == mcp_plan.NOT_LOOKED_AT
    assert result["report"].count(mcp_plan.NOT_LOOKED_AT) == 1


def settled(state):
    """Everything the gateway holds, to compare before and after."""
    return copy.deepcopy((state.servers, state.groups, state.keys))


def test_looks_before_it_changes_check_mode_sends_only_reads_and_says_what_an_apply_adds(
    stand_in, kit
):
    state = stand_in.state
    before = settled(state)
    result = carried_out(stand_in, kit, check=True)
    assert result["failure"] == ""
    assert {method for method, _path in state.calls} == {"GET"}
    assert settled(state) == before
    assert result["changed"] is True
    assert result["would_add"] == [
        "server example_tools",
        "access group mcp-example_tools",
    ]
    assert result["added"] == []
    assert result["proved"] is False
    assert result["report"] == [
        "server example_tools: not there; an apply adds it",
        "access group mcp-example_tools: not there; an apply adds it, with the server example_tools"
        " and the keys agent-one",
        "key agent-one: an apply adds the access group mcp-example_tools to this key's own list of"
        " groups; nothing else on the key changes",
        LOOKED_AT,
        "Only looked (check mode): no request that writes was sent, and no grant was proved.",
        mcp_plan.NOT_LOOKED_AT,
    ]


def test_looks_before_it_changes_check_mode_of_what_is_there_reports_no_change(
    stand_in, kit
):
    state = stand_in.state
    state.register()
    before = settled(state)
    result = carried_out(stand_in, kit, check=True)
    assert (result["failure"], result["changed"], result["would_add"]) == (
        "",
        False,
        [],
    )
    assert {method for method, _path in state.calls} == {"GET"}
    assert settled(state) == before


def test_looks_before_it_changes_check_mode_of_what_would_be_refused_says_why(
    stand_in, kit
):
    state = stand_in.state
    state.register()
    state.servers[1]["url"] = "https://elsewhere.example.com/mcp"
    result = carried_out(stand_in, kit, check=True)
    assert (
        "a server example_tools is there with other settings: url" in result["failure"]
    )
    assert {method for method, _path in state.calls} == {"GET"}


def test_declared_not_scripted_an_apply_sends_what_was_declared_and_nothing_else(
    stand_in, kit
):
    state = stand_in.state
    result = carried_out(stand_in, kit)
    assert result["failure"] == ""
    assert state.writes() == ADDED
    ours = state.servers[1]
    sent = {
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
    assert {key: ours[key] for key in sent} == sent
    assert state.credentials == {
        "client_id": "example-gateway",
        "client_secret": kit.SECRET,
        "scopes": [],
    }
    group = state.groups[1]
    assert group["access_group_name"] == "mcp-example_tools"
    assert group["access_mcp_server_ids"] == ["example_tools"]
    assert group["assigned_key_ids"] == [kit.TOKENS["agent-one"]]
    # What was there before is as it was.
    assert (state.servers[0], state.groups[0]) == (kit.THEIRS, kit.EVERYONE)


def test_declared_not_scripted_each_server_gets_a_group_of_its_own_with_its_own_keys(
    stand_in, kit
):
    state = stand_in.state
    servers = [
        kit.declared(),
        kit.declared(
            name="more_tools",
            url="https://more.example.com/sse",
            transport="sse",
            auth=None,
            access_group="more-tools-for-agents",
            keys=["agent-two", "agent-three"],
            control_keys=["agent-one"],
        ),
    ]
    result = carried_out(stand_in, kit, servers=servers)
    assert result["failure"] == ""
    assert result["added"] == [
        "server example_tools",
        "access group mcp-example_tools",
        "server more_tools",
        "access group more-tools-for-agents",
    ]
    more = state.groups[2]
    assert more["access_group_name"] == "more-tools-for-agents"
    assert more["access_mcp_server_ids"] == ["more_tools"]
    assert more["assigned_key_ids"] == sorted(
        [kit.TOKENS["agent-two"], kit.TOKENS["agent-three"]]
    )
    assert state.servers[2]["auth_type"] == "none"
    assert "credentials" not in state.servers[2]
    assert result["tools"] == {
        "example_tools": ["example_tools-get_thing", "example_tools-list_things"],
        "more_tools": ["more_tools-get_thing", "more_tools-list_things"],
    }
    assert result["proved"] is True


@pytest.mark.parametrize(
    ("changed", "reason"),
    [
        ({"servers": []}, "no server is declared"),
        (
            {"keys": {"agent-one": "sk-made-up"}},
            "names the key agent-two, and no key of that name was given",
        ),
        ({"client_secrets": {}}, "no client secret of that name was given"),
        (
            {"api_url": "http://user:made-up@127.0.0.1:4000"},
            "the gateway's address is not an http or https address",
        ),
    ],
)
def test_declared_not_scripted_a_declaration_that_cannot_be_registered_asks_nothing_of_the_gateway(
    stand_in, kit, changed, reason
):
    result = carried_out(stand_in, kit, **changed)
    assert "cannot be registered" in result["failure"]
    assert reason in " | ".join(result["refusals"])
    assert stand_in.state.calls == []


def test_declared_not_scripted_a_value_that_is_no_key_is_refused_without_showing_it(
    stand_in, kit
):
    keys = dict(kit.KEYS, **{"agent-two": "made-up-and-not-a-key"})
    result = carried_out(stand_in, kit, keys=keys)
    assert "the value given for the key agent-two is not a LiteLLM key" in " | ".join(
        result["refusals"]
    )
    assert "made-up-and-not-a-key" not in json.dumps(result)
    assert stand_in.state.calls == []


def spoil(state, kit, what):
    """Make what the gateway has differ from what an apply would have added."""
    if what == "the server has other settings":
        state.register()
        state.servers[1]["url"] = "https://elsewhere.example.com/mcp"
        return "a server example_tools is there with other settings: url"
    if what == "the group has other members":
        state.register()
        state.groups[1]["assigned_key_ids"].append(kit.TOKENS["agent-three"])
        return "an access group mcp-example_tools is there with other contents: assigned_key_ids"
    if what == "the group names the key before it was replaced":
        state.register(tokens=[kit.TOKENS["agent-three"]])
        return "an access group mcp-example_tools is there with other contents: assigned_key_ids"
    if what == "every key gets the server":
        state.register()
        state.servers[1]["allow_all_keys"] = True
        return "the server example_tools is given to every key: allow_all_keys is true for it"
    if what == "a granted key does not exist":
        del state.keys[kit.TOKENS["agent-one"]]
        return "the key agent-one does not exist"
    if what == "a control key does not exist":
        del state.keys[kit.TOKENS["agent-two"]]
        return "the key agent-two does not exist"
    if what == "another group holds the server":
        state.register()
        state.groups[0]["access_mcp_server_ids"].append("example_tools")
        return "the access group everyone names the server example_tools already"
    if what == "another group holds the server under another case":
        state.register()
        state.groups[0]["access_mcp_server_ids"].append("EXAMPLE_TOOLS")
        return "the access group everyone names the server example_tools already"
    if what == "the gateway does not give back where the server points":
        state.register()
        del state.servers[1]["url"]
        return "the gateway does not say what the server example_tools has for: url"
    if what == "the gateway does not give back the server's access groups":
        state.register()
        del state.servers[1]["mcp_access_groups"]
        return "the gateway does not say what the server example_tools has for: mcp_access_groups"
    if what == "the gateway does not say which teams the group is given to":
        state.register()
        del state.groups[1]["assigned_team_ids"]
        return "the gateway does not say what the access group mcp-example_tools has for: assigned_team_ids"
    raise AssertionError(what)


@pytest.mark.parametrize(
    "what",
    [
        "the server has other settings",
        "the group has other members",
        "the group names the key before it was replaced",
        "every key gets the server",
        "a granted key does not exist",
        "a control key does not exist",
        "another group holds the server",
        "another group holds the server under another case",
        "the gateway does not give back where the server points",
        "the gateway does not give back the server's access groups",
        "the gateway does not say which teams the group is given to",
    ],
)
def test_additive_only_it_refuses_by_name_and_sends_nothing_that_writes(
    stand_in, kit, what
):
    state = stand_in.state
    reason = spoil(state, kit, what)
    before = settled(state)
    result = carried_out(stand_in, kit)
    assert result["failure"].startswith("Refused, and nothing was added: ")
    assert reason in result["failure"]
    assert reason in " | ".join(result["refusals"])
    assert "REFUSED: " in " | ".join(result["report"])
    assert (result["changed"], result["added"], result["proved"]) == (False, [], False)
    assert {method for method, _path in state.calls} == {"GET"}
    assert settled(state) == before


def test_additive_only_a_refusal_for_one_server_adds_nothing_for_another(stand_in, kit):
    state = stand_in.state
    state.register()
    state.servers[1]["allow_all_keys"] = True
    before = settled(state)
    second = kit.declared(name="more_tools", auth=None)
    result = carried_out(stand_in, kit, servers=[kit.declared(), second])
    assert "allow_all_keys is true" in result["failure"]
    assert state.writes() == []
    assert settled(state) == before


def test_additive_only_a_key_the_gateway_lacks_is_not_left_to_the_gateway_to_skip(
    stand_in, kit
):
    # LiteLLM adds a group that names a key it does not have, and says nothing: the group would be
    # there and give the server to nobody. So the key is looked for first.
    state = stand_in.state
    del state.keys[kit.TOKENS["agent-one"]]
    result = carried_out(stand_in, kit)
    assert "the key agent-one does not exist" in result["failure"]
    assert len(state.groups) == 1
    assert ("POST", "/v1/access_group") not in state.calls


def test_says_the_one_change_a_granted_key_gains_the_group_in_its_own_list_and_nothing_else(
    stand_in, kit
):
    state = stand_in.state
    before = copy.deepcopy(state.keys)
    result = carried_out(stand_in, kit)
    assert result["failure"] == ""
    assert (
        "key agent-one: the access group mcp-example_tools was added to this key's own list of groups;"
        " nothing else on the key was changed"
    ) in result["report"]
    assert (
        "key agent-one: has the access group mcp-example_tools in its own list of groups"
        in result["report"]
    )
    one = kit.TOKENS["agent-one"]
    expected = copy.deepcopy(before)
    expected[one]["access_group_ids"].append("id-of-mcp-example_tools")
    assert state.keys == expected
    # No other key is said to have changed, and none did.
    assert not [
        line
        for line in result["report"]
        if line.startswith(("key agent-two:", "key agent-three:"))
    ]


def test_says_the_one_change_before_it_is_made(stand_in, kit):
    result = carried_out(stand_in, kit, check=True)
    assert (
        "key agent-one: an apply adds the access group mcp-example_tools to this key's own list of"
        " groups; nothing else on the key changes"
    ) in result["report"]


def test_proves_the_grant_after_an_apply_each_key_lists_the_tools_and_the_control_is_refused(
    stand_in, kit
):
    state = stand_in.state
    result = carried_out(stand_in, kit)
    assert (result["failure"], result["proved"]) == ("", True)
    assert result["report"][-3:-1] == [
        "key agent-one lists 2 tools of example_tools: example_tools-get_thing, example_tools-list_things",
        "control key agent-two is refused example_tools for lack of access (HTTP 200, MCP error -32600)",
    ]
    # Each key asked for itself, after everything was added.
    asked = [
        index
        for index, call in enumerate(state.calls)
        if call == ("POST", "/mcp/example_tools")
    ]
    assert len(asked) == 2
    assert min(asked) > state.calls.index(("POST", "/v1/access_group"))
    presented = [state.headers[index].get("x-litellm-api-key") for index in asked]
    assert presented == [
        "Bearer %s" % kit.KEYS["agent-one"],
        "Bearer %s" % kit.KEYS["agent-two"],
    ]
    assert "authorization" not in state.headers[asked[0]]


def test_proves_the_grant_the_gateways_no_as_http_403_counts_too(stand_in, kit):
    stand_in.state.denies = "as HTTP"
    result = carried_out(stand_in, kit)
    assert (result["failure"], result["proved"]) == ("", True)
    assert (
        result["report"][-2]
        == "control key agent-two is refused example_tools for lack of access (HTTP 403)"
    )


@pytest.mark.parametrize(
    ("serves", "denies", "wrong"),
    [
        (
            "anyone",
            "as MCP",
            "WRONG: control key agent-two is not refused example_tools (HTTP 200, 2 tools)",
        ),
        (
            "nobody",
            "as MCP",
            "WRONG: key agent-one gets no tools of example_tools (HTTP 200, MCP error -32600)",
        ),
        (
            "broken",
            "as MCP",
            "WRONG: key agent-one gets no tools of example_tools (HTTP 502)",
        ),
        (
            "the granted",
            "in other words",
            "WRONG: control key agent-two is turned away from example_tools, but not for lack of access"
            " (HTTP 200, MCP error -32600)",
        ),
    ],
)
def test_proves_the_grant_a_grant_that_is_not_proved_fails_the_run(
    stand_in, kit, serves, denies, wrong
):
    state = stand_in.state
    state.serves, state.denies = serves, denies
    result = carried_out(stand_in, kit)
    assert result["failure"].startswith("The grants are not proved")
    assert result["proved"] is False
    assert wrong in result["report"]
    # It adds, and then does not go on to put anything right: there is nothing it may change.
    assert state.writes() == ADDED


def test_proves_the_grant_again_on_every_apply_of_what_is_already_there(stand_in, kit):
    state = stand_in.state
    state.register()
    state.serves = "anyone"
    result = carried_out(stand_in, kit)
    assert result["failure"].startswith("The grants are not proved")
    assert state.writes() == []


def test_safe_to_run_again_a_second_apply_reports_no_change_and_writes_nothing(
    stand_in, kit
):
    state = stand_in.state
    first = carried_out(stand_in, kit)
    assert (first["failure"], first["changed"]) == ("", True)
    assert first["added"] == ["server example_tools", "access group mcp-example_tools"]
    after = settled(state)
    for check in (False, True, False):
        again = carried_out(stand_in, kit, check=check)
        assert (again["failure"], again["changed"], again["added"]) == ("", False, [])
        assert again["report"][0] == "server example_tools: there as declared"
        assert state.writes() == ADDED
        assert settled(state) == after
    assert again["proved"] is True


def test_safe_to_run_again_after_the_group_could_not_be_added_a_rerun_adds_only_the_group(
    stand_in, kit
):
    state = stand_in.state
    state.fails[("POST", "/v1/access_group")] = [409]
    first = carried_out(stand_in, kit)
    assert first["failure"] == (
        "POST /v1/access_group: HTTP 409. Added before that: server example_tools. Run it again to go on:"
        " what is there as declared is left alone."
    )
    assert (first["changed"], first["added"], first["proved"]) == (
        True,
        ["server example_tools"],
        False,
    )
    assert (len(state.servers), len(state.groups)) == (2, 1)
    # Halfway, the server is in no group, and no key's own list has changed.
    assert state.keys[kit.TOKENS["agent-one"]]["access_group_ids"] == ["id-of-everyone"]
    look = carried_out(stand_in, kit, check=True)
    assert look["would_add"] == ["access group mcp-example_tools"]
    second = carried_out(stand_in, kit)
    assert (second["failure"], second["changed"], second["proved"]) == ("", True, True)
    assert second["added"] == ["access group mcp-example_tools"]
    assert state.writes() == [ADDED[0], ADDED[1], ADDED[1]]
    assert (len(state.servers), len(state.groups)) == (2, 2)
    third = carried_out(stand_in, kit)
    assert (third["failure"], third["changed"]) == ("", False)


def test_safe_to_run_again_a_server_that_could_not_be_added_leaves_nothing_behind(
    stand_in, kit
):
    state = stand_in.state
    before = settled(state)
    state.fails[("POST", "/v1/mcp/server")] = [400]
    result = carried_out(stand_in, kit)
    assert result["failure"] == "POST /v1/mcp/server: HTTP 400."
    assert (result["changed"], result["added"]) == (False, [])
    assert settled(state) == before
    assert carried_out(stand_in, kit)["failure"] == ""


def test_safe_to_run_again_a_gateway_that_keeps_the_server_otherwise_gets_no_group(
    stand_in, kit
):
    state = stand_in.state
    state.keeps = {"url": "https://tools.example.com/mcp/"}
    result = carried_out(stand_in, kit)
    assert (
        "does not have the server example_tools as it was declared after adding it"
        in result["failure"]
    )
    assert (
        "REFUSED: a server example_tools is there with other settings: url"
        in result["report"]
    )
    # The group was never asked for, so no key was given a server that is not the declared one.
    assert state.writes() == [ADDED[0]]
    assert len(state.groups) == 1
    assert not [call for call in state.calls if call[1].startswith("/mcp/")]


def test_safe_to_run_again_a_grant_that_only_one_side_knows_of_fails_the_apply(
    stand_in, kit
):
    # As when another writer of the key's groups ran at the same time: the group names the key, and
    # the key's own list lost the group.
    state = stand_in.state
    state.one_sided = True
    result = carried_out(stand_in, kit)
    assert (
        "After the apply the gateway does not have every server and access group as declared"
        in result["failure"]
    )
    assert "Run it again to go on" not in result["failure"]
    assert "the key's own list of groups lacks it" in " | ".join(result["refusals"])
    assert result["proved"] is False


def test_safe_to_run_again_a_gateway_that_does_not_show_a_keys_groups_is_judged_by_the_proof(
    stand_in, kit
):
    state = stand_in.state
    state.shows_key_groups = False
    result = carried_out(stand_in, kit)
    assert (result["failure"], result["proved"]) == ("", True)
    assert (
        "key agent-one: the gateway does not show this key's own list of groups; not compared"
        in result["report"]
    )


def test_keeps_values_out_of_sight_a_gateway_that_quotes_the_master_key_back_is_not_quoted(
    stand_in, kit
):
    # The stand-in answers a key it does not know with that key, as real servers do.
    result = carried_out(stand_in, kit, master_key="sk-made-up-and-wrong-master-key")
    assert result["failure"] == "GET /key/info: HTTP 401."
    assert "sk-made-up-and-wrong-master-key" not in json.dumps(result)


def test_keeps_values_out_of_sight_a_gateway_that_does_not_answer_is_named_by_kind_only(
    stand_in, kit
):
    stand_in.shutdown()
    stand_in.server_close()
    result = carried_out(stand_in, kit)
    assert result["failure"].startswith("GET /key/info: no answer from the gateway (")
    assert stand_in.url not in result["failure"]


def test_keeps_values_out_of_sight_a_value_the_gateway_gives_back_as_a_name_is_hidden(
    stand_in, kit
):
    state = stand_in.state
    state.register()
    # A group of someone else's that holds our server, named after a key's value and its id.
    for name in (
        kit.KEYS["agent-three"],
        kit.TOKENS["agent-two"],
        kit.SECRET,
        kit.MASTER,
    ):
        state.groups[0].update(
            access_group_name=name, access_mcp_server_ids=["example_tools"]
        )
        result = carried_out(stand_in, kit)
        assert (
            "the access group [hidden] names the server example_tools already"
            in result["failure"]
        )


def test_keeps_values_out_of_sight_no_key_goes_into_an_address_and_each_goes_where_it_belongs(
    stand_in, kit
):
    state = stand_in.state
    carried_out(stand_in, kit)
    for address in state.addresses:
        for value in (kit.MASTER, kit.SECRET, *kit.KEYS.values()):
            assert value not in address
    for (method, path), headers in zip(state.calls, state.headers):
        if path.startswith("/mcp/"):
            assert kit.MASTER not in json.dumps(headers)
        else:
            assert headers["authorization"] == "Bearer %s" % kit.MASTER
            assert "x-litellm-api-key" not in headers


def test_keeps_values_out_of_sight_an_error_of_the_modules_own_is_named_by_kind_only(
    stand_in, kit
):
    class Broken:
        def key(self, token):
            raise RuntimeError("something about %s" % kit.KEYS["agent-one"])

    run = mcp_servers.Run(kit.params(stand_in.url), False, gateway=Broken())
    result = mcp_servers.carried_out(run)
    assert result["failure"].startswith("The module failed: RuntimeError at key line ")
    assert kit.KEYS["agent-one"] not in json.dumps(result)


def test_keeps_values_out_of_sight_the_module_marks_every_value_it_is_given(
    stand_in, kit, capsys
):
    spec = mcp_servers.argument_spec()
    assert [name for name, option in spec.items() if option.get("no_log")] == [
        "master_key",
        "keys",
        "client_secrets",
    ]
    # None of the three has a default: a credential is given, or the module does not run.
    for name in ("master_key", "keys", "client_secrets"):
        assert spec[name].get("required") is True, name
        assert "default" not in spec[name], name
    # As Ansible runs it: what the module prints, with what it was called with, holds no value.
    with patch_module_args(dict(kit.params(stand_in.url), _ansible_check_mode=True)):
        with pytest.raises(SystemExit) as exit_:
            mcp_servers.main()
    printed = capsys.readouterr().out
    assert exit_.value.code == 0
    result = json.loads(printed)
    assert result["would_add"] == [
        "server example_tools",
        "access group mcp-example_tools",
    ]
    for value in kit.VALUES:
        assert value not in printed
    assert isinstance(basic.AnsibleModule, type)


def test_keeps_values_out_of_sight_a_failed_run_fails_the_module_with_its_own_words(
    stand_in, kit, capsys
):
    stand_in.state.register()
    stand_in.state.servers[1]["allow_all_keys"] = True
    with patch_module_args(kit.params(stand_in.url)):
        with pytest.raises(SystemExit) as exit_:
            mcp_servers.main()
    printed = capsys.readouterr().out
    result = json.loads(printed)
    assert exit_.value.code == 1
    assert result["failed"] is True
    assert result["msg"] == result["failure"]
    assert "allow_all_keys is true" in result["msg"]
    for value in kit.VALUES:
        assert value not in printed


def reach(state, kit, what):
    """Make something of someone else's reach the declared server. The refusal that names it."""
    name, group = "example_tools", "mcp-example_tools"
    third = state.keys[kit.TOKENS["agent-three"]]
    by_key = (
        "the key agent-three mentions the server example_tools in its own permissions (%s),"
        " and the declaration does not grant it the server"
    )
    by_team = (
        "the team ops mentions the server example_tools in its own permissions (%s): a"
        " team's servers go to its keys and its people, and a declaration names keys only"
    )
    if what == "a team is permitted every server":
        state.permit(state.team("ops"), mcp_servers=[kit.ALL_SERVERS])
        return (
            "the team ops mentions every MCP server (all-proxy-mcpservers in its own"
            " permissions): in a team's list of servers the gateway reads that value as every"
            " server it has"
        )
    if what == "a team names a server that is not there yet":
        state.permit(state.team("ops"), mcp_servers=[name])
        return by_team % "mcp_servers"
    if what == "a team names the server in another case":
        state.permit(state.team("ops"), mcp_servers=["Example_Tools"])
        return by_team % "mcp_servers"
    if what == "a team names the server by its id":
        state.register()
        state.permit(state.team("ops"), mcp_servers=["id-of-example_tools"])
        return by_team % "mcp_servers"
    if what == "a team names a tool of the server":
        state.permit(state.team("ops"), mcp_tool_permissions={name: ["get_thing"]})
        return by_team % "mcp_tool_permissions"
    if what == "a team without a name names the server":
        state.permit(state.team(None, team_id="team-0001"), mcp_servers=[name])
        return (
            "a team without a name (id team-0001) mentions the server example_tools in its"
            " own permissions (mcp_servers): a team's servers go to its keys and its people, and a"
            " declaration names keys only"
        )
    if what == "a team has the group in its own list":
        state.register()
        state.team("ops", access_group_ids=["id-of-%s" % group])
        return (
            "the team ops has the access group mcp-example_tools in its own list of groups, which"
            " is the group of the server example_tools: a declaration names keys only"
        )
    if what == "another key names the server":
        state.permit(third, mcp_servers=[name])
        return by_key % "mcp_servers"
    if what == "another key names a tool of the server":
        state.permit(third, mcp_tool_permissions={name: ["get_thing"]})
        return by_key % "mcp_tool_permissions"
    if what == "another key holds a toolset with a tool of the server":
        state.toolsets.append(
            {
                "toolset_id": "id-of-handy",
                "toolset_name": "handy",
                "tools": [{"server_id": name, "tool_name": "get_thing"}],
            }
        )
        state.permit(third, mcp_toolsets=["id-of-handy"])
        return by_key % "the toolset handy"
    if what == "another key holds the value for every server":
        state.permit(third, mcp_servers=[kit.ALL_SERVERS])
        return (
            "the key agent-three holds a value that stands for every MCP server"
            " (all-proxy-mcpservers) in its own permissions: it is not taken to be without effect"
        )
    if what == "a control key names the server":
        state.permit(state.keys[kit.TOKENS["agent-two"]], mcp_servers=[name])
        return (
            "the key agent-two mentions the server example_tools in its own permissions"
            " (mcp_servers), and the declaration does not grant it the server"
        )
    if what == "a key without a name names the server":
        state.permit(state.key(None, STRANGER), mcp_servers=[name])
        return (
            "%s mentions the server example_tools in its own permissions (mcp_servers), and the"
            " declaration does not grant it the server" % (UNNAMED % (1, 1))
        )
    if what == "another key has the group in its own list":
        state.register()
        third["access_group_ids"].append("id-of-%s" % group)
        return (
            "the key agent-three has the access group mcp-example_tools in its own list of groups,"
            " and the declaration does not grant it the server example_tools: the key's own list"
            " is what the gateway reads"
        )
    if what == "a control key has the group in its own list":
        state.register()
        state.keys[kit.TOKENS["agent-two"]]["access_group_ids"].append(
            "id-of-%s" % group
        )
        return (
            "the key agent-two has the access group mcp-example_tools in its own list of groups,"
            " and the declaration does not grant it the server example_tools: the key's own list"
            " is what the gateway reads"
        )
    if what == "the gateway does not show a team's permissions":
        state.permit(state.team("ops"), mcp_servers=[name])
        state.hides.add("team permissions")
        return (
            "the gateway does not show the permissions the team ops has of its own: it cannot be"
            " seen not to reach a declared server"
        )
    if what == "the gateway does not show a key's permissions":
        state.permit(third, mcp_servers=[name])
        state.hides.add("key permissions")
        return (
            "the gateway does not show the permissions the key agent-three has of its own: it"
            " cannot be seen not to reach a declared server"
        )
    if what == "the gateway does not say whether a key has permissions":
        state.hides.add("key permission ids")
        return (
            "the gateway does not say whether the key agent-three has permissions of its own"
            " (object_permission_id): it cannot be seen not to reach a declared server"
        )
    if what == "the gateway does not show a key's own list of groups":
        state.hides.add("key groups in the list")
        return (
            "the gateway does not show the own list of access groups of the key agent-three"
            " (access_group_ids): it cannot be seen not to reach a declared server"
        )
    organisation = (
        "the organisation acme mentions the server example_tools in its own permissions"
        " (mcp_servers): the gateway gives an organisation's servers to each of its keys that has"
        " none of its own, whether the declaration names the key or not"
    )
    if what == "an organisation names the server":
        state.permit(state.organisation("acme"), mcp_servers=[name])
        return organisation
    if what == "an organisation names the server by its id":
        state.register()
        state.permit(state.organisation("acme"), mcp_servers=["id-of-example_tools"])
        return organisation
    if what == "an organisation holds the other value for every server":
        state.permit(state.organisation("acme"), mcp_servers=["all-team-mcpservers"])
        return (
            "the organisation acme holds a value that stands for every MCP server"
            " (all-team-mcpservers) in its own permissions: it is not taken to be without effect"
        )
    if what in (
        "the gateway does not show an organisation's permissions",
        "the gateway shows the permissions of another organisation",
    ):
        state.permit(state.organisation("acme"), mcp_servers=[name])
        state.hides.add(
            "organisation permissions"
            if "does not show" in what
            else "organisation info of another"
        )
        return (
            "the gateway does not show the permissions the organisation acme has of its own: it"
            " cannot be seen not to reach a declared server"
        )
    if what == "the gateway shows the permissions of another team":
        state.permit(state.team("ops"), mcp_servers=[name])
        state.hides.add("team info of another")
        return (
            "the gateway does not show the permissions the team ops has of its own: it cannot be"
            " seen not to reach a declared server"
        )
    if what == "a key's permissions are of the wrong kind":
        state.permit(third)
        third["object_permission"]["mcp_servers"] = name
        return (
            "the permissions of the key agent-three have something that cannot be read as names"
            " of servers for: mcp_servers; it is not taken for no permission"
        )
    if what == "a team's own list of groups is of the wrong kind":
        state.team("ops", access_group_ids="id-of-%s" % group)
        return (
            "the team ops has something other than a list of ids for its own list of access groups"
            " (access_group_ids): it cannot be seen not to reach a declared server"
        )
    if what == "a key names a toolset the gateway does not list":
        state.permit(third, mcp_toolsets=["id-of-handy"])
        return (
            "the key agent-three names a toolset (mcp_toolsets) that the gateway's list of toolsets"
            " does not have: what it holds cannot be seen"
        )
    if what == "the server that is there has an issuer set":
        state.register()
        state.servers[1]["issuer"] = "https://issuer.example.com"
        return (
            "the server example_tools is there with an issuer (issuer), and the gateway's list"
            " does not say whether it was set for the server or found by the gateway: one that was"
            " set displaces token_url, so the token address the gateway uses cannot be established"
            " here"
        )
    if what == "the gateway lists only a part of its keys":
        state.lists = {kit.TOKENS["agent-two"], kit.TOKENS["agent-three"]}
        return (
            "the gateway has the key agent-one, and its list of keys does not hold it: the list is"
            " not whole, as it is not when the key it is asked with is not an admin's"
        )
    assert what == "the gateway does not show a team's own list of groups"
    state.team("ops")
    state.hides.add("team groups")
    return (
        "the gateway does not show the own list of access groups of the team ops"
        " (access_group_ids): it cannot be seen not to reach a declared server"
    )


@pytest.mark.parametrize(
    "what",
    [
        "a team is permitted every server",
        "a team names a server that is not there yet",
        "a team names the server in another case",
        "a team names the server by its id",
        "a team names a tool of the server",
        "a team without a name names the server",
        "a team has the group in its own list",
        "another key names the server",
        "another key names a tool of the server",
        "another key holds a toolset with a tool of the server",
        "another key holds the value for every server",
        "a control key names the server",
        "a key without a name names the server",
        "another key has the group in its own list",
        "a control key has the group in its own list",
        "the gateway does not show a team's permissions",
        "the gateway does not show a key's permissions",
        "the gateway does not say whether a key has permissions",
        "the gateway does not show a key's own list of groups",
        "the gateway does not show a team's own list of groups",
        "an organisation names the server",
        "an organisation names the server by its id",
        "an organisation holds the other value for every server",
        "the gateway does not show an organisation's permissions",
        "the gateway shows the permissions of another organisation",
        "the gateway shows the permissions of another team",
        "a key's permissions are of the wrong kind",
        "a team's own list of groups is of the wrong kind",
        "a key names a toolset the gateway does not list",
        "the server that is there has an issuer set",
        "the gateway lists only a part of its keys",
    ],
)
def test_reached_only_as_declared_it_refuses_by_name_before_anything_is_added(
    stand_in, kit, what
):
    state = stand_in.state
    reason = reach(state, kit, what)
    before = settled(state)
    look = carried_out(stand_in, kit, check=True)
    assert reason in look["refusals"]
    assert "REFUSED: %s" % reason in look["report"]
    assert look["would_add"] == []
    result = carried_out(stand_in, kit)
    assert result["failure"].startswith("Refused, and nothing was added: ")
    assert reason in result["failure"]
    assert (result["changed"], result["added"], result["proved"]) == (False, [], False)
    # Refused before the first request that writes, and before any key was asked with.
    assert {method for method, _path in state.calls} == {"GET"}
    assert settled(state) == before
    # Never a value, and never an id of a key: the key of someone else's that has no name is
    # called by its place among the keys without a name.
    for said in (json.dumps(look), json.dumps(result)):
        assert STRANGER not in said and STRANGER_ID not in said


def test_reached_only_as_declared_a_granted_key_that_names_the_server_itself_is_said_not_refused(
    stand_in, kit
):
    state = stand_in.state
    state.permit(state.keys[kit.TOKENS["agent-one"]], mcp_servers=["example_tools"])
    result = carried_out(stand_in, kit)
    assert (result["failure"], result["proved"]) == ("", True)
    assert (
        "the key agent-one mentions the server example_tools in its own permissions too"
        " (mcp_servers), beside the access group: taking the group away does not take"
        " that away" in result["report"]
    )


def test_reached_only_as_declared_a_key_that_names_another_server_is_no_refusal(
    stand_in, kit
):
    state = stand_in.state
    state.permit(state.keys[kit.TOKENS["agent-three"]], mcp_servers=["other_tools"])
    state.permit(state.team("ops"), mcp_servers=["id-of-other_tools"])
    result = carried_out(stand_in, kit)
    assert (result["failure"], result["refusals"]) == ("", [])
    assert (
        "looked at: 0 organisations, 1 teams and 3 keys; none of them mentions a declared server"
        " but as declared" in result["report"]
    )


def test_reached_only_as_declared_every_page_of_keys_and_of_teams_is_read(
    stand_in, kit, monkeypatch
):
    # The one that reaches the server is on the last page of each list.
    state = stand_in.state
    monkeypatch.setattr(gateway, "PAGE", 1)
    for name in ("alpha", "beta"):
        state.team(name)
    state.permit(state.team("zulu"), mcp_servers=["example_tools"])
    # Three keys, one to a page: whichever page the two that are not granted it are on.
    for name in ("agent-two", "agent-three"):
        state.permit(
            state.keys[kit.TOKENS[name]], mcp_tool_permissions={"example_tools": ["x"]}
        )
    result = carried_out(stand_in, kit, check=True)
    refused = " | ".join(result["refusals"])
    assert "the team zulu mentions the server example_tools" in refused
    for name in ("agent-two", "agent-three"):
        assert "the key %s mentions the server example_tools" % name in refused
    assert state.calls.count(("GET", "/key/list")) == 3
    assert state.calls.count(("GET", "/v2/team/list")) == 3
    # Only the team that has permissions of its own is asked for by itself.
    assert state.calls.count(("GET", "/team/info")) == 1
    assert "page=3" in " ".join(state.addresses)
    assert "return_full_object=true" in " ".join(state.addresses)


CHANGED = (
    "the list changed while it was read (the number of records or of pages is not what the first"
    " page said, a page is not full, or a record came twice), so it is not taken for whole"
)


@pytest.mark.parametrize(
    ("how", "said"),
    [
        ("one page", "GET /key/list: %s." % CHANGED),
        (
            "no totals",
            "GET /v2/team/list: the answer is not a page of records with the number of records and of"
            " pages, so the list cannot be seen to be whole.",
        ),
    ],
)
def test_reached_only_as_declared_a_list_that_cannot_be_seen_to_be_whole_stops_the_run(
    stand_in, kit, monkeypatch, how, said
):
    state = stand_in.state
    before = settled(state)
    monkeypatch.setattr(gateway, "PAGE", 1)
    if how == "one page":
        state.one_page = True
    else:
        state.hides.add("totals")
    result = carried_out(stand_in, kit)
    assert result["failure"] == said
    assert (result["changed"], result["added"]) == (False, [])
    assert {method for method, _path in state.calls} == {"GET"}
    assert settled(state) == before


def test_reached_only_as_declared_every_report_says_what_was_not_looked_at(
    stand_in, kit
):
    state = stand_in.state
    look = carried_out(stand_in, kit, check=True)
    apply = carried_out(stand_in, kit)
    again = carried_out(stand_in, kit)
    state.permit(state.team("ops"), mcp_servers=["example_tools"])
    refused = carried_out(stand_in, kit, check=True)
    for result in (look, apply, again, refused):
        assert mcp_plan.NOT_LOOKED_AT in result["report"]
        assert not [line for line in result["report"] if "nobody else" in line]
    assert (look["failure"], apply["failure"], again["failure"]) == ("", "", "")
    assert LOOKED_AT in look["report"] and LOOKED_AT in again["report"]
    assert "looked at: 0 organisations, 1 teams and 3 keys" in refused["report"]


def test_reached_only_as_declared_it_looks_again_after_the_additions(stand_in, kit):
    # The look and the additions are not one step: a team mentions the server in between.
    state = stand_in.state

    class Meddled(gateway.Gateway):
        def add_group(self, group):
            super().add_group(group)
            state.permit(state.team("ops"), mcp_servers=["example_tools"])

    params = kit.params(stand_in.url)
    run = mcp_servers.Run(
        params, False, gateway=Meddled(stand_in.url, kit.MASTER, 10, True)
    )
    result = mcp_servers.carried_out(run)
    assert result["failure"].startswith(
        "After the apply the gateway does not have every server and access group as declared, or"
        " something else mentions a declared server: the team ops mentions the server"
        " example_tools in its own permissions (mcp_servers)"
    )
    assert "Added before that: server example_tools, access group mcp-example_tools." in (
        result["failure"]
    )
    assert result["proved"] is False
    # Read before the additions and again after them; not between the two.
    assert state.calls.count(("GET", "/v2/team/list")) == 2
    assert state.calls.count(("GET", "/key/list")) == 2
    assert not [call for call in state.calls if call[1].startswith("/mcp/")]


def test_reached_only_as_declared_a_run_that_adds_nothing_looks_once(stand_in, kit):
    state = stand_in.state
    state.register()
    result = carried_out(stand_in, kit)
    assert (result["failure"], result["changed"], result["proved"]) == ("", False, True)
    assert state.calls.count(("GET", "/v2/team/list")) == 1
    assert state.calls.count(("GET", "/key/list")) == 1


@pytest.mark.parametrize("how", ["an error", "no answer"])
@pytest.mark.parametrize("what", ADDED)
def test_safe_to_run_again_an_addition_the_gateway_made_and_did_not_confirm_is_found_and_counted(
    stand_in, kit, how, what
):
    state = stand_in.state
    state.breaks[what] = [how]
    result = carried_out(stand_in, kit)
    assert (result["failure"], result["changed"], result["proved"]) == ("", True, True)
    assert result["added"] == ["server example_tools", "access group mcp-example_tools"]
    assert result["unconfirmed"] == []
    name = (
        "server example_tools"
        if what == ADDED[0]
        else "access group mcp-example_tools"
    )
    notes = [line for line in result["report"] if "did not confirm" in line]
    assert len(notes) == 1
    assert notes[0].startswith(
        "%s: the gateway did not confirm adding it (POST %s: " % (name, what[1])
    )
    assert notes[0].endswith("; it was looked for once more and is there")
    assert ("HTTP 500" in notes[0]) is (how == "an error")
    assert ("no answer from the gateway" in notes[0]) is (how == "no answer")
    # Asked for once: what is there is not asked for again.
    assert state.writes() == ADDED
    assert carried_out(stand_in, kit)["changed"] is False


@pytest.mark.parametrize("what", ADDED)
def test_safe_to_run_again_an_addition_of_unknown_outcome_is_said_to_be_possibly_added(
    stand_in, kit, what
):
    # The gateway fails without doing it. The module cannot know that: it says what it knows.
    state = stand_in.state
    state.fails[what] = [502]
    result = carried_out(stand_in, kit)
    name = (
        "server example_tools"
        if what == ADDED[0]
        else "access group mcp-example_tools"
    )
    assert result["unconfirmed"] == [name]
    assert name not in result["added"]
    assert result["changed"] is True
    assert (
        "The gateway did not confirm adding the %s (POST %s: HTTP 502), and it was not found"
        " when looked for once more. It may have been added all the same." % (name, what[1])
    ) in result["failure"]
    assert "May have been added: %s." % name in result["failure"]
    assert result["failure"].endswith(
        "Look at the gateway before running this again. A run finds what is there and goes on"
        " from it, or refuses and says why."
    )
    assert "Run it again to go on" not in result["failure"]
    assert mcp_plan.NOT_LOOKED_AT in result["report"]
    second = carried_out(stand_in, kit)
    assert (second["failure"], second["proved"], second["unconfirmed"]) == ("", True, [])


def test_safe_to_run_again_an_addition_the_gateway_refused_is_not_said_to_be_possibly_added(
    stand_in, kit
):
    state = stand_in.state
    before = settled(state)
    state.fails[("POST", "/v1/mcp/server")] = [422]
    result = carried_out(stand_in, kit)
    assert result["failure"] == "POST /v1/mcp/server: HTTP 422."
    assert (result["changed"], result["added"], result["unconfirmed"]) == (False, [], [])
    assert settled(state) == before


def test_safe_to_run_again_a_regenerated_key_given_by_its_new_value_keeps_its_grant(
    stand_in, kit
):
    state = stand_in.state
    assert carried_out(stand_in, kit)["failure"] == ""
    new = "sk-made-up-key-of-agent-one-0001"
    state.regenerate(kit.KEYS["agent-one"], new)
    after = settled(state)
    # The old value names no key any more.
    stale = carried_out(stand_in, kit)
    assert "the key agent-one does not exist" in " | ".join(stale["refusals"])
    result = carried_out(stand_in, kit, keys=dict(kit.KEYS, **{"agent-one": new}))
    assert (result["failure"], result["changed"], result["proved"]) == ("", False, True)
    assert settled(state) == after
    assert state.writes() == ADDED
    said = json.dumps(result)
    assert new not in said and mcp_plan.key_id(new) not in said


def test_additive_only_a_key_that_was_deleted_and_made_again_is_refused_not_granted_anew(
    stand_in, kit
):
    state = stand_in.state
    assert carried_out(stand_in, kit)["failure"] == ""
    new = "sk-made-up-key-of-agent-one-0001"
    state.delete(kit.KEYS["agent-one"])
    state.key("agent-one", new)
    after = settled(state)
    result = carried_out(stand_in, kit, keys=dict(kit.KEYS, **{"agent-one": new}))
    assert (
        "an access group mcp-example_tools is there with other contents: assigned_key_ids"
        in result["refusals"]
    )
    assert result["failure"].startswith("Refused, and nothing was added: ")
    assert settled(state) == after
    assert state.writes() == ADDED


def test_proves_the_grant_a_proof_that_fails_says_that_every_grant_stands_and_how_to_take_it_back(
    stand_in, kit
):
    state = stand_in.state
    state.serves = "anyone"
    result = carried_out(stand_in, kit)
    assert result["failure"] == (
        "The grants are not proved: a key that is granted a server does not list its tools, or a"
        " control key is not refused it for lack of access. Added before that: server"
        " example_tools, access group mcp-example_tools. Every server and access group is there"
        " as declared, so each grant stands, proved or not: nothing was taken back. To take one"
        " back, remove it by hand, the access group first and then the server (the role's README"
        " says how)."
    )
    assert "Run it again" not in result["failure"]
    again = carried_out(stand_in, kit)
    assert again["failure"].startswith("The grants are not proved")
    assert again["failure"].endswith("(the role's README says how).")


def test_keeps_values_out_of_sight_a_gateway_asked_in_the_clear_or_unchecked_is_said_first(
    stand_in, kit
):
    there = gateway.Gateway(stand_in.url, kit.MASTER, 10, True)
    for address, checked, said in (
        ("http://gateway.example.com:4000", True, "CAUTION: the gateway's address is http://"),
        (
            "https://gateway.example.com",
            False,
            "CAUTION: the gateway's certificate is not checked (validate_certs is false)",
        ),
    ):
        for check in (True, False):
            run = mcp_servers.Run(
                kit.params(address, validate_certs=checked), check, gateway=there
            )
            result = mcp_servers.carried_out(run)
            assert result["report"][0].startswith(said), result["report"][0]
            assert len([line for line in result["report"] if "CAUTION" in line]) == 1
    # On this host's own address, with its certificate checked, there is nothing to say.
    quiet = carried_out(stand_in, kit, check=True)
    assert not [line for line in quiet["report"] if "CAUTION" in line]
    for address in (
        "http://127.0.0.1:4000",
        "http://localhost:4000/",
        "http://[::1]:4000",
        "https://gateway.example.com",
    ):
        assert mcp_plan.cautions(address, True) == []
    for address in ("http://127.0.0.1.example.com", "http://gateway.example.com"):
        assert len(mcp_plan.cautions(address, True)) == 1
    assert len(mcp_plan.cautions("https://127.0.0.1", False)) == 1


def test_keeps_values_out_of_sight_a_gateway_that_sends_the_asker_elsewhere_is_not_followed(
    stand_in, elsewhere, kit
):
    state = stand_in.state
    state.redirects[("GET", "/key/info")] = elsewhere.url + "/key/info"
    result = carried_out(stand_in, kit)
    assert result["failure"] == "GET /key/info: HTTP 307."
    # The master key went to the address that was given, and nowhere else.
    assert elsewhere.state.calls == []
    state.redirects.clear()
    state.redirects[("POST", "/v1/mcp/server")] = elsewhere.url + "/v1/mcp/server"
    result = carried_out(stand_in, kit)
    assert "HTTP 307" in result["failure"]
    assert elsewhere.state.calls == []


def strangers(kit, count, first=True):
    """The values of made-up keys that the stand-in lists before every key it begins with, or
    after them all: it lists its keys in the order of their ids."""
    ids = sorted(kit.TOKENS.values())
    found, number = [], 0
    while len(found) < count:
        value = "sk-made-up-key-of-a-stranger-%04d" % number
        its_id = hashlib.sha256(value.encode()).hexdigest()
        if (its_id < ids[0]) if first else (its_id > ids[-1]):
            found.append(value)
        number += 1
    return sorted(found, key=lambda value: hashlib.sha256(value.encode()).hexdigest())


def test_reached_only_as_declared_the_organisations_are_read_and_asked_for_one_by_one(
    stand_in, kit
):
    state = stand_in.state
    state.register()
    state.organisation("empty")
    state.permit(state.organisation("acme"), mcp_servers=["other_tools"])
    result = carried_out(stand_in, kit)
    assert (result["failure"], result["proved"]) == ("", True)
    assert (
        "looked at: 2 organisations, 0 teams and 3 keys; none of them mentions a declared server"
        " but as declared" in result["report"]
    )
    assert state.calls.count(("GET", "/organization/list")) == 1
    # Only the organisation that has permissions of its own is asked for by itself.
    assert state.calls.count(("GET", "/organization/info")) == 1
    assert "/organization/info?organization_id=id-of-acme" in state.addresses


@pytest.mark.parametrize("who", ["a team", "an organisation"])
def test_reached_only_as_declared_the_look_after_the_additions_reads_everything_again(
    stand_in, kit, who
):
    state = stand_in.state

    class Meddled(gateway.Gateway):
        def add_group(self, group):
            super().add_group(group)
            row = state.team("ops") if who == "a team" else state.organisation("ops")
            state.permit(row, mcp_tool_permissions={"example_tools": ["get_thing"]})

    run = mcp_servers.Run(
        kit.params(stand_in.url),
        False,
        gateway=Meddled(stand_in.url, kit.MASTER, 10, True),
    )
    result = mcp_servers.carried_out(run)
    nothing_hidden_is_said(state, kit, result)
    assert result["failure"].startswith(
        "After the apply the gateway does not have every server and access group as declared, or"
        " something else mentions a declared server: the %s ops mentions the server"
        " example_tools in its own permissions (mcp_tool_permissions)"
        % who.split()[1]
    )
    assert result["proved"] is False
    for path in ("/v2/team/list", "/key/list", "/organization/list"):
        assert state.calls.count(("GET", path)) == 2, path
    assert not [call for call in state.calls if call[1].startswith("/mcp/")]


NOT_A_PAGE = (
    "the answer is not a page of records with the number of records and of pages, so the list"
    " cannot be seen to be whole"
)
NO_ID = "a record without its id (%s), so the list cannot be seen to be whole"


@pytest.mark.parametrize("path", ["/key/list", "/v2/team/list"])
@pytest.mark.parametrize(
    ("says", "said"),
    [
        # A number of records or of pages that is no number, or not the one that goes with it.
        ({"count": "3"}, NOT_A_PAGE),
        ({"count": -1}, NOT_A_PAGE),
        ({"count": True}, NOT_A_PAGE),
        ({"count": 3.0}, NOT_A_PAGE),
        ({"count": None}, NOT_A_PAGE),
        ({"total_pages": 7}, NOT_A_PAGE),
        ({"total_pages": "1"}, NOT_A_PAGE),
        ({"total_pages": -1}, NOT_A_PAGE),
        ({"total_pages": False}, NOT_A_PAGE),
        ({"rows": "nothing"}, NOT_A_PAGE),
        ({"rows": [["a list"]]}, NOT_A_PAGE),
        # A record that does not say which it is.
        ({"rows": [{"name": "nobody"}] * 3}, NO_ID),
        ({"rows": [{"id": 5}] * 3}, NO_ID),
        ({"rows": [{"id": ""}] * 3}, NO_ID),
        # More or fewer records than are counted, and a record that comes twice.
        ({"count": 4}, CHANGED),
        ({"count": 2}, CHANGED),
        ({"count": 0, "total_pages": 0}, CHANGED),
        ({"rows": [{"id": "one"}, {"id": "two"}, {"id": "two"}]}, CHANGED),
    ],
)
def test_reached_only_as_declared_a_page_that_is_not_what_it_says_it_is_stops_the_run(
    stand_in, kit, path, says, said
):
    state = stand_in.state
    for name in ("alpha", "beta", "gamma"):
        state.team(name)
    field, counted, named = (
        ("keys", "total_count", "token")
        if path == "/key/list"
        else ("teams", "total", "team_id")
    )
    answer = {}
    for key, value in says.items():
        if key == "rows":
            value = (
                [
                    {named if name == "id" else name: each for name, each in row.items()}
                    for row in value
                ]
                if isinstance(value, list) and isinstance(value[0], dict)
                else value
            )
        answer[{"count": counted, "rows": field}.get(key, key)] = value
    state.says[path] = answer
    before = settled(state)
    for check in (True, False):
        result = carried_out(stand_in, kit, check=check)
        assert result["failure"] == "GET %s: %s." % (path, said % named if "%s" in said else said)
        assert result["report"] == [
            mcp_servers.NOT_FINISHED % mcp_servers.FIRST,
            mcp_plan.NOT_LOOKED_AT,
        ]
        assert (result["changed"], result["added"], result["would_add"]) == (False, [], [])
    assert {method for method, _path in state.calls} == {"GET"}
    assert settled(state) == before


@pytest.mark.parametrize(
    "what", ["a key is deleted", "a key is added first", "a key is added last"]
)
def test_reached_only_as_declared_a_list_that_changes_while_it_is_read_is_never_taken_for_whole(
    stand_in, kit, monkeypatch, what
):
    # One key to a page. The first key is gone before the second page is given, so the second key,
    # which reaches the server, is now on the page that was read already and is never seen.
    state = stand_in.state
    monkeypatch.setattr(gateway, "PAGE", 1)
    first, second = strangers(kit, 2)
    state.key(None, first)
    state.permit(state.key(None, second), mcp_servers=["example_tools"])
    another = [each for each in strangers(kit, 3) if each not in (first, second)][0]
    state.meanwhile[("/key/list", 2)] = {
        "a key is deleted": lambda state: state.delete(first),
        "a key is added first": lambda state: state.key(None, another),
        "a key is added last": lambda state: state.key(
            None, strangers(kit, 1, first=False)[0]
        ),
    }[what]
    result = carried_out(stand_in, kit)
    assert result["failure"] == "GET /key/list: %s." % CHANGED
    assert result["report"] == [
        mcp_servers.NOT_FINISHED % mcp_servers.FIRST,
        mcp_plan.NOT_LOOKED_AT,
    ]
    assert (result["changed"], result["added"]) == (False, [])
    # It stopped at the page that showed the change, and wrote nothing.
    assert state.calls.count(("GET", "/key/list")) == 2
    assert {method for method, _path in state.calls} == {"GET"}


def test_reached_only_as_declared_what_reading_by_pages_cannot_see_the_look_after_the_additions_finds(
    stand_in, kit, monkeypatch
):
    # A key taken away and another added between two pages, so that the count stays what it was:
    # every page is full, no key comes twice and the count is exact, and still the key that moved
    # to a page already read is never seen. No reading by pages can rule that out: the look is a
    # read of lists as the gateway serves them and not a snapshot, so it does not prove that it
    # read a list whole. Here the key that was missed had the server in its own permissions before
    # the look, and the additions made that work. The report of this very run says, in the line
    # every report ends with, that such a grant is among what is not looked at. The look after
    # the additions reads the lists again and fails the run, with the additions made.
    state = stand_in.state
    monkeypatch.setattr(gateway, "PAGE", 1)
    first, second = strangers(kit, 2)
    last = strangers(kit, 1, first=False)[0]
    state.key(None, first)
    state.permit(state.key(None, second), mcp_servers=["example_tools"])

    def swapped(state):
        state.delete(first)
        state.key(None, last)

    state.meanwhile[("/key/list", 2)] = swapped
    result = carried_out(stand_in, kit)
    assert result["added"] == ["server example_tools", "access group mcp-example_tools"]
    assert result["failure"].startswith(
        "After the apply the gateway does not have every server and access group as declared, or"
        " something else mentions a declared server: %s mentions the server example_tools"
        % (UNNAMED % (1, 2))
    )
    assert "What this run added is still there." in result["failure"]
    assert result["proved"] is False
    # The limit is said in this report, and in every other: it is the last line's.
    missed = (
        "a grant that was there before the look and that the look missed because the gateway's"
        " lists changed while they were read (they are read as the gateway serves them, page by"
        " page, which is not a snapshot)"
    )
    assert missed in result["report"][-1]
    assert result["report"][-1] == mcp_plan.NOT_LOOKED_AT
    assert state.reaches(hashlib.sha256(second.encode()).hexdigest(), "example_tools")


READ_PATHS = [
    "/key/info",
    "/v2/team/list",
    "/key/list",
    "/organization/list",
    "/v1/mcp/server",
    "/v1/access_group",
]


@pytest.mark.parametrize("path", READ_PATHS)
def test_reached_only_as_declared_a_look_that_fails_says_so_and_still_says_what_is_not_looked_at(
    stand_in, kit, path
):
    state = stand_in.state
    before = settled(state)
    for check in (True, False):
        state.fails[("GET", path)] = [503]
        result = carried_out(stand_in, kit, check=check)
        assert result["failure"] == "GET %s: HTTP 503." % path
        # No line of a plan, since there was none: how far the look got, and what none looks at.
        assert result["report"] == [
            "LOOK NOT FINISHED (before anything was added): the gateway was not read to the end,"
            " so this report does not say who else reaches a declared server now",
            mcp_plan.NOT_LOOKED_AT,
        ]
        assert (result["changed"], result["added"], result["refusals"]) == (False, [], [])
    assert {method for method, _path in state.calls} == {"GET"}
    assert settled(state) == before


def test_reached_only_as_declared_a_later_page_that_fails_before_the_first_addition_says_so(
    stand_in, kit, monkeypatch
):
    state = stand_in.state
    monkeypatch.setattr(gateway, "PAGE", 1)
    # The first page is given, and the second is not.
    state.meanwhile[("/key/list", 1)] = lambda state: state.fails.update(
        {("GET", "/key/list"): [500]}
    )
    result = carried_out(stand_in, kit)
    assert result["failure"] == "GET /key/list: HTTP 500."
    assert result["report"] == [
        mcp_servers.NOT_FINISHED % mcp_servers.FIRST,
        mcp_plan.NOT_LOOKED_AT,
    ]
    assert state.calls.count(("GET", "/key/list")) == 2
    assert state.writes() == []


@pytest.mark.parametrize(
    ("after", "path", "when"),
    [
        ("add_server", "/v1/mcp/server", "after an addition"),
        ("add_group", "/v1/access_group", "after an addition"),
        ("add_group", "/organization/list", "after the additions"),
        ("add_group", "/key/list", "after the additions"),
        ("add_group", "/v2/team/list", "after the additions"),
    ],
)
def test_reached_only_as_declared_a_look_that_fails_after_an_addition_says_which_and_what_was_added(
    stand_in, kit, after, path, when
):
    state = stand_in.state

    class Failing(gateway.Gateway):
        def add_server(self, server):
            super().add_server(server)
            if after == "add_server":
                state.fails[("GET", path)] = [500]

        def add_group(self, group):
            super().add_group(group)
            if after == "add_group":
                # Organisations, teams and keys are not read between two additions: a list of
                # those fails the look after the last addition, any other the one before it.
                state.fails[("GET", path)] = [500]

    run = mcp_servers.Run(
        kit.params(stand_in.url),
        False,
        gateway=Failing(stand_in.url, kit.MASTER, 10, True),
    )
    result = mcp_servers.carried_out(run)
    nothing_hidden_is_said(state, kit, result)
    added = (
        "server example_tools"
        if after == "add_server"
        else "server example_tools, access group mcp-example_tools"
    )
    assert result["failure"] == (
        "GET %s: HTTP 500. Added before that: %s. Run it again to go on: what is there as declared"
        " is left alone." % (path, added)
    )
    assert result["report"][-2:] == [
        "LOOK NOT FINISHED (%s): the gateway was not read to the end, so this report does not say"
        " who else reaches a declared server now" % when,
        mcp_plan.NOT_LOOKED_AT,
    ]
    assert result["proved"] is False
    assert not [call for call in state.calls if call[1].startswith("/mcp/")]


def test_reached_only_as_declared_a_run_that_asked_nothing_says_that_nothing_was_looked_at(
    stand_in, kit
):
    result = carried_out(stand_in, kit, servers=[kit.declared(keys=[])])
    assert result["report"] == [
        "REFUSED: the server example_tools is granted to no key",
        "nothing was asked of the gateway: nobody's reach was looked at",
        mcp_plan.NOT_LOOKED_AT,
    ]
    assert stand_in.state.calls == []

    class Broken:
        def key(self, token):
            raise RuntimeError("something went wrong")

    run = mcp_servers.Run(kit.params(stand_in.url), False, gateway=Broken())
    result = mcp_servers.carried_out(run)
    assert result["failure"].startswith("The module failed: RuntimeError")
    assert result["report"] == [
        mcp_servers.NOT_FINISHED % mcp_servers.FIRST,
        mcp_plan.NOT_LOOKED_AT,
    ]


def test_keeps_values_out_of_sight_no_id_of_any_key_is_said_wherever_the_gateway_puts_it(
    stand_in, kit
):
    # A gateway that gives the id of a key back as the name of something else. The id of a key the
    # run was not given is hidden like the id of one it was.
    state = stand_in.state
    state.key(None, STRANGER)
    state.permit(state.team(STRANGER_ID), mcp_servers=["example_tools"])
    state.permit(state.organisation("of-%s" % STRANGER_ID.upper()), mcp_servers=["example_tools"])
    # Something shaped like the id of a key, of no key the gateway lists.
    unknown = hashlib.sha256(b"a key that was deleted").hexdigest()
    state.permit(state.key(unknown, "sk-made-up-key-of-another-00000"), mcp_servers=["example_tools"])
    for check in (True, False):
        result = carried_out(stand_in, kit, check=check)
        said = json.dumps(result)
        assert STRANGER_ID not in said and STRANGER_ID.upper() not in said
        assert unknown not in said
        assert (
            "the team [hidden] mentions the server example_tools in its own permissions"
            " (mcp_servers): a team's servers go to its keys and its people, and a declaration"
            " names keys only" in result["refusals"]
        )
        for who in ("the key [hidden]", "the organisation of-[hidden]"):
            assert [
                line
                for line in result["refusals"]
                if line.startswith(who + " mentions the server example_tools")
            ], who
        assert "[hidden]" in result["failure"]
    assert state.writes() == []


def test_keeps_values_out_of_sight_an_id_of_a_key_that_is_not_shaped_like_one_is_hidden_too(
    stand_in, kit
):
    odd = "id-of-a-key-of-another-shape-0001"

    class Odd(gateway.Gateway):
        def keys(self):
            return super().keys() + [
                {
                    "token": odd,
                    "key_alias": None,
                    "access_group_ids": [],
                    "object_permission_id": None,
                }
            ]

    stand_in.state.permit(stand_in.state.team(odd), mcp_servers=["example_tools"])
    run = mcp_servers.Run(
        kit.params(stand_in.url), True, gateway=Odd(stand_in.url, kit.MASTER, 10, True)
    )
    result = mcp_servers.carried_out(run)
    assert odd not in json.dumps(result)
    assert result["refusals"] == [
        "the team [hidden] mentions the server example_tools in its own permissions"
        " (mcp_servers): a team's servers go to its keys and its people, and a declaration"
        " names keys only"
    ]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("access_group_ids", "id-of-everyone"),
        ("access_group_ids", [{"id": "id-of-everyone"}]),
        ("access_group_ids", {"id-of-everyone": True}),
        ("key_alias", ["agent-one"]),
        ("key_alias", 1),
    ],
)
def test_reached_only_as_declared_a_named_key_whose_record_is_of_the_wrong_kind_stops_the_run(
    stand_in, kit, field, value
):
    state = stand_in.state
    state.keys[kit.TOKENS["agent-one"]][field] = value
    result = carried_out(stand_in, kit)
    assert result["failure"] == (
        "GET /key/info: the key's name (key_alias) or its own list of access groups"
        " (access_group_ids) is not what it has to be."
    )
    assert state.writes() == []
    # Nothing in its own list (null) is what the gateway gives for a key in no access group.
    state.keys[kit.TOKENS["agent-one"]].update(
        key_alias="agent-one", access_group_ids=None
    )
    assert carried_out(stand_in, kit, check=True)["failure"] == ""


def test_documents_the_module_says_it_was_added_in_a_version_the_collection_has_reached():
    # Not a version that is still to come: the documentation says since when the module is there.
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "..", "..", "..", "galaxy.yml"), encoding="utf-8") as stream:
        version = yaml.safe_load(stream)["version"]
    added = yaml.safe_load(mcp_servers.DOCUMENTATION)["version_added"]

    def numbers(text):
        return tuple(int(part) for part in text.split("."))

    assert numbers(added) <= numbers(version), (added, version)


@pytest.mark.parametrize(
    ("path", "said"),
    [
        (
            "/organization/list",
            "GET /organization/list: the answer is not a list of records.",
        ),
        (
            "/v1/mcp/server",
            "Refused, and nothing was added: the gateway's list of MCP servers is not a list of"
            " records.",
        ),
        (
            "/v1/access_group",
            "Refused, and nothing was added: the gateway's list of access groups is not a list of"
            " records.",
        ),
        (
            "/v1/mcp/toolset",
            "Refused, and nothing was added: the gateway's list of toolsets is not a list of"
            " records; the key agent-three names a toolset (mcp_toolsets) that the gateway's list"
            " of toolsets does not have: what it holds cannot be seen.",
        ),
    ],
)
@pytest.mark.parametrize(
    "answer", [{"detail": "something went wrong"}, 7, [["a list"]], None]
)
def test_reached_only_as_declared_an_answer_that_is_not_the_list_it_has_to_be_stops_the_run(
    stand_in, kit, path, said, answer
):
    # The gateway says it went well (HTTP 200) and gives something else than the list.
    state = stand_in.state
    state.permit(state.keys[kit.TOKENS["agent-three"]], mcp_toolsets=["id-of-handy"])
    if path != "/v1/mcp/toolset":
        state.toolsets.append(
            {"toolset_id": "id-of-handy", "toolset_name": "handy", "tools": []}
        )
    state.instead[path] = answer
    before = settled(state)
    result = carried_out(stand_in, kit)
    assert result["failure"] == said
    assert (result["changed"], result["added"]) == (False, [])
    assert {method for method, _path in state.calls} == {"GET"}
    assert settled(state) == before


def test_additive_only_an_issuer_the_gateway_finds_for_a_new_server_stops_the_run_after_adding_it(
    stand_in, kit
):
    # The role sets no issuer. A gateway that looks at what the server publishes can find one, and
    # shows it like one that was set. The run stops after the server, adds no group, and says what
    # it added and why it cannot go on.
    state = stand_in.state
    state.keeps = dict(kit.DISCOVERED)
    result = carried_out(stand_in, kit)
    assert state.writes() == [ADDED[0]]
    assert result["added"] == ["server example_tools"]
    assert (
        "REFUSED: the server example_tools is there with an issuer (issuer), and the gateway's list"
        " does not say whether it was set for the server or found by the gateway: one that was set"
        " displaces token_url, so the token address the gateway uses cannot be established here"
        in result["report"]
    )
    assert "Added before that: server example_tools." in result["failure"]
    assert "What this run added is still there." in result["failure"]
    assert kit.DISCOVERED["issuer"] not in json.dumps(result)
    nothing_hidden_is_said(state, kit, result)


def test_says_the_one_change_a_refusal_after_adding_a_server_does_not_say_that_no_key_got_it(
    stand_in, kit
):
    # The server was taken away once, and its access group stayed, with the key in it. The role
    # adds the server again, the gateway shows it otherwise than declared, and the run stops
    # before it would add a group. It added none: and still the key has the server from the
    # moment it is there, by the group that was there before. The failure says what the run
    # knows, not that no key got the server.
    state = stand_in.state
    state.register()
    state.servers.pop(1)
    one = kit.TOKENS["agent-one"]
    assert not state.reaches(one, "example_tools")
    state.keeps = dict(kit.DISCOVERED)
    result = carried_out(stand_in, kit)
    assert state.writes() == [ADDED[0]]
    assert state.reaches(one, "example_tools")
    assert result["failure"] == (
        "The gateway does not have the server example_tools as it was declared after adding it, so"
        " this run added no access group for it and put no group in any key's own list. What was"
        " there before may already give keys this server: an access group that holds its name does"
        " so from the moment the server is there. Added before that: server example_tools. What"
        " this run added is still there. Take away what the report names, or remove what was added"
        " by hand, the access group first and then the server (the role's README says how). Then"
        " run it again."
    )
    assert "no key was given" not in result["failure"]
    assert result["proved"] is False
    nothing_hidden_is_said(state, kit, result)
