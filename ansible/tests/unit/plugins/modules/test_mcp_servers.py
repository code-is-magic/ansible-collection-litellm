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
- ``keeps_values_out_of_sight``: nothing it returns holds a key, a secret or an answer's body.

Every run of every test also passes through ``carried_out`` below, which fails on a value in the
result, and ``only_additions`` holds every request to the three reads, two additions and one
question the module may send.
"""

from __future__ import annotations

import copy
import json

import pytest
from ansible.module_utils import basic
from ansible.module_utils.testing import patch_module_args
from ansible_collections.richard_lynch.litellm.plugins.modules import mcp_servers

ADDED = [("POST", "/v1/mcp/server"), ("POST", "/v1/access_group")]
READS = {("GET", "/v1/mcp/server"), ("GET", "/v1/access_group"), ("GET", "/key/info")}


def only_additions(state):
    """No request but the three reads, the two additions and tools/list was ever sent."""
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
    said = json.dumps(result)
    for value in kit.VALUES:
        assert value not in said
    only_additions(stand_in.state)
    return result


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
        "Only looked (check mode): no request that writes was sent, and no grant was proved.",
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
        return "the access group everyone holds the server example_tools already"
    if what == "another group holds the server under another case":
        state.register()
        state.groups[0]["access_mcp_server_ids"].append("EXAMPLE_TOOLS")
        return "the access group everyone holds the server example_tools already"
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
    assert result["report"][-2:] == [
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
        result["report"][-1]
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
    state.fails[("POST", "/v1/access_group")] = [500]
    first = carried_out(stand_in, kit)
    assert first["failure"] == (
        "POST /v1/access_group: HTTP 500. Added before that: server example_tools. Run it again to go on:"
        " what is there as declared is left alone."
    )
    assert (first["changed"], first["added"], first["proved"]) == (
        True,
        ["server example_tools"],
        False,
    )
    assert (len(state.servers), len(state.groups)) == (2, 1)
    # Halfway, the server is in no group: no key reaches it.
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
    state.fails[("POST", "/v1/mcp/server")] = [503]
    result = carried_out(stand_in, kit)
    assert result["failure"] == "POST /v1/mcp/server: HTTP 503."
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
        "does not have every server and access group as declared after the apply"
        in result["failure"]
    )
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
            "the access group [hidden] holds the server example_tools already"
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
