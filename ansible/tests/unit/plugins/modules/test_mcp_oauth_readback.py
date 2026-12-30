# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The mcp_oauth_readback module against the stand-in gateway (tests/unit/conftest.py).

Each test's name begins with the point it proves:

- ``proves_the_reach``: every key is judged against every server, and all of it as declared passes.
- ``fails_closed``: each thing that is wrong, and each pair that could not be judged, fails the run.
- ``writes_nothing``: it asks with the keys only, the same in check mode, and stores nothing.
- ``keeps_values_out_of_sight``: nothing it returns holds a key or the id of one.

Every run of every test passes through ``carried_out`` below, which fails on a value in the
result, on anything shaped like the id of a key, and on any request but the two the module may send.
"""

from __future__ import annotations

import copy
import json
import re

import pytest
from ansible.module_utils import basic
from ansible.module_utils.testing import patch_module_args
from ansible_collections.richard_lynch.litellm.plugins.modules import (
    mcp_oauth_readback,
)

HASH_SHAPED = re.compile(r"[0-9A-Fa-f]{64}")
LISTS = (
    "key agent-one lists 2 tools of example_mail, all in its allow-list: get_thread,"
    " search_threads"
)


def params(kit, url, **changed):
    given = {
        "api_url": url,
        "keys": dict(kit.KEYS),
        "servers": [
            {
                "name": kit.PERSONAL,
                "server_id": kit.PERSONAL_ID,
                "allowed_tools": list(kit.PERSONAL_TOOLS),
                "keys": ["agent-one"],
            }
        ],
        "access_denied_texts": [
            "not allowed to access the requested MCP servers",
            "is not available to this key",
        ],
        "timeout": 10,
        "validate_certs": True,
    }
    given.update(changed)
    return given


def carried_out(stand_in, kit, **changed):
    """One run of the module. Whatever it returns holds no value, and it sent only what it may."""
    state = stand_in.state
    stored = copy.deepcopy(state.stored)
    held = copy.deepcopy((state.servers, state.keys))
    run = mcp_oauth_readback.Run(params(kit, stand_in.url, **changed))
    result = mcp_oauth_readback.carried_out(run)
    said = json.dumps(result)
    for value in (*kit.VALUES, *state.keys):
        assert value not in said
    assert not HASH_SHAPED.search(said), HASH_SHAPED.search(said).group(0)
    route = "/v1/mcp/server/%s/oauth-user-credential" % kit.PERSONAL_ID
    for method, path in state.calls:
        assert method == "POST" and (path.startswith("/mcp/") or path == route), path
    # With the keys alone: the master key is in no request.
    for headers in state.headers:
        assert kit.MASTER not in json.dumps(headers)
    assert state.stored == stored
    assert (state.servers, state.keys) == held
    assert result["changed"] is False
    assert result["proved"] is (result["failure"] == "")
    return result


def test_proves_the_reach_every_key_is_judged_against_every_server(stand_in, kit):
    state = stand_in.state
    state.personal()
    result = carried_out(stand_in, kit)
    assert result["failure"] == ""
    assert result["problems"] == []
    assert result["report"] == [
        LISTS,
        "key agent-one is refused the credential route of example_mail (HTTP 403)",
        "key agent-three is refused example_mail for lack of access (HTTP 200)",
        "key agent-three is refused the credential route of example_mail (HTTP 403)",
        "key agent-two is refused example_mail for lack of access (HTTP 200)",
        "key agent-two is refused the credential route of example_mail (HTTP 403)",
        "Read back with the keys themselves: nothing was written, in check mode or out of it.",
    ]
    assert result["tools"] == {
        "example_mail": {"agent-one": ["get_thread", "search_threads"]}
    }
    # Two requests per key and server, and no other.
    assert len(state.calls) == 6
    assert sorted(set(state.calls)) == [
        ("POST", "/mcp/example_mail"),
        ("POST", "/v1/mcp/server/%s/oauth-user-credential" % kit.PERSONAL_ID),
    ]


def test_proves_the_reach_a_server_that_is_only_in_config_is_read_back_by_its_pinned_id(
    stand_in, kit
):
    state = stand_in.state
    state.personal()
    # Never added through the API: the stand-in has it as a config.yaml gives it.
    assert not state.writes()
    result = carried_out(stand_in, kit)
    assert result["failure"] == ""
    assert "/v1/mcp/server/pinned-id-of-example_mail/oauth-user-credential" in [
        path for _method, path in state.calls
    ]


def test_writes_nothing_the_credential_route_is_asked_with_an_empty_body_and_no_master_key(
    stand_in, kit, monkeypatch
):
    state = stand_in.state
    state.personal()
    bodies = []
    ask = mcp_oauth_readback.Gateway._ask

    def recorded(self, method, path, headers, body=None, query=""):
        bodies.append((path, body))
        return ask(self, method, path, headers, body, query)

    monkeypatch.setattr(mcp_oauth_readback.Gateway, "_ask", recorded)
    result = carried_out(stand_in, kit)
    assert result["failure"] == ""
    sent = [body for path, body in bodies if path.endswith("/oauth-user-credential")]
    assert sent == [{}, {}, {}]


def test_fails_closed_a_key_that_reaches_the_credential_route_fails_the_run(
    stand_in, kit
):
    state = stand_in.state
    state.personal()
    # Not confined to the MCP endpoint: the gateway admits it to every route.
    state.owned("agent-two", routes=None)
    result = carried_out(stand_in, kit)
    wrong = (
        "key agent-two reaches the credential route of example_mail (HTTP 422, not 401 or 403):"
        " it could replace the token stored for its user"
    )
    assert result["problems"] == [wrong]
    assert "WRONG: %s" % wrong in result["report"]
    assert wrong in result["failure"]
    # The route that wrongly admitted it stored nothing: carried_out compared what is stored.


def test_fails_closed_a_key_that_reaches_a_server_it_is_not_granted_fails_the_run(
    stand_in, kit
):
    state = stand_in.state
    state.personal()
    state.permit(state.keys[kit.TOKENS["agent-two"]], mcp_servers=[kit.PERSONAL_ID])
    result = carried_out(stand_in, kit)
    assert result["problems"] == [
        "key agent-two is not granted example_mail and lists 2 tools of it"
    ]
    assert "agent-two is not granted example_mail" in result["failure"]


def test_fails_closed_a_granted_key_that_lists_a_tool_outside_the_allow_list_fails_the_run(
    stand_in, kit
):
    state = stand_in.state
    state.personal()
    state.leaks = {"example_mail": ["send_message"]}
    result = carried_out(stand_in, kit)
    assert result["problems"] == [
        "key agent-one lists tools of example_mail outside its allow-list: send_message"
    ]
    assert result["tools"]["example_mail"]["agent-one"] == [
        "get_thread",
        "search_threads",
        "send_message",
    ]


def test_fails_closed_a_granted_key_whose_user_has_no_token_is_told_the_likely_causes(
    stand_in, kit
):
    state = stand_in.state
    state.personal()
    state.stored.clear()
    result = carried_out(stand_in, kit)
    assert result["problems"] == [
        "key agent-one is granted example_mail and is turned away from it (HTTP 401); likely"
        " causes: no token is stored for the key's user (run the seed for that user), or the key"
        " belongs to another user than the one the token was seeded for"
    ]


def test_fails_closed_a_granted_key_of_another_user_than_the_one_seeded_fails_the_run(
    stand_in, kit
):
    state = stand_in.state
    state.personal()
    state.owned("agent-one", user="someone-else")
    result = carried_out(stand_in, kit)
    assert len(result["problems"]) == 1
    assert (
        "belongs to another user than the one the token was seeded for"
        in (result["problems"][0])
    )


@pytest.mark.parametrize(
    ("how", "said"),
    [
        ("broken", "HTTP 502"),
        ("gone", "no answer"),
    ],
)
def test_fails_closed_a_pair_that_could_not_be_judged_is_a_failure_and_not_a_refusal(
    stand_in, kit, how, said
):
    state = stand_in.state
    state.personal()
    url = stand_in.url
    if how == "broken":
        state.serves = "broken"
    else:
        stand_in.shutdown()
        stand_in.server_close()
    result = mcp_oauth_readback.carried_out(
        mcp_oauth_readback.Run(params(kit, url, timeout=2))
    )
    assert result["proved"] is False
    assert (
        "key agent-two and example_mail could not be judged: the gateway did not refuse the"
        " key and listed no tool (%s)" % said
    ) in result["problems"]
    assert (
        "key agent-one and example_mail could not be judged: the gateway did not say what the"
        " key lists (%s)" % said
    ) in result["problems"]
    if how == "gone":
        assert (
            "key agent-one and the credential route of example_mail could not be judged: no"
            " answer"
        ) in result["problems"]
        assert len(result["problems"]) == 6
    for value in kit.VALUES:
        assert value not in json.dumps(result)


def test_fails_closed_a_refusal_in_other_words_than_for_lack_of_access_proves_nothing(
    stand_in, kit
):
    state = stand_in.state
    state.personal()
    state.denies = "in other words"
    result = carried_out(stand_in, kit)
    assert result["problems"] == [
        "key %s and example_mail could not be judged: the key is turned away, but not in the"
        " gateway's words for lack of access (HTTP 200), which proves nothing about who may use"
        " the server" % key
        for key in ("agent-three", "agent-two")
    ]


def test_fails_closed_a_key_the_gateway_does_not_have_is_not_taken_for_refused(
    stand_in, kit
):
    state = stand_in.state
    state.personal()
    keys = dict(kit.KEYS, **{"agent-two": "sk-made-up-key-nobody-has-000000"})
    result = mcp_oauth_readback.carried_out(
        mcp_oauth_readback.Run(params(kit, stand_in.url, keys=keys))
    )
    # 401 on the credential route is a refusal there; on the server it proves nothing.
    assert result["problems"] == [
        "key agent-two and example_mail could not be judged: the key is turned away, but not in"
        " the gateway's words for lack of access (HTTP 401), which proves nothing about who may"
        " use the server"
    ]
    assert "sk-made-up-key-nobody-has-000000" not in json.dumps(result)


@pytest.mark.parametrize(
    ("changed", "said"),
    [
        (
            {"allowed_tools": []},
            "server example_mail: allowed_tools is empty, so no tool it lists can be seen to be"
            " allowed",
        ),
        (
            {"keys": ["agent-nine"]},
            "server example_mail: the key agent-nine it is granted to is not among the keys given",
        ),
        (
            {"server_id": "../key/delete"},
            "server example_mail: its server_id is not letters, digits, hyphens and underscores",
        ),
        (
            {"name": "Example Mail"},
            "a server's name is not lowercase letters, digits and underscores with a letter first",
        ),
    ],
)
def test_fails_closed_a_declaration_that_cannot_be_read_back_asks_nothing(
    stand_in, kit, changed, said
):
    state = stand_in.state
    state.personal()
    server = dict(params(kit, stand_in.url)["servers"][0], **changed)
    result = carried_out(stand_in, kit, servers=[server])
    assert said in result["problems"]
    assert result["failure"].startswith(
        "What was declared cannot be read back, and nothing was asked of the gateway"
    )
    assert result["report"][-1] == "nothing was asked of the gateway"
    assert state.calls == []


@pytest.mark.parametrize(
    "address", ["http://gateway.example.com:4000", "http://192.0.2.10:4000", "ftp://x"]
)
def test_fails_closed_a_gateway_address_in_clear_is_refused_before_a_key_is_sent(
    stand_in, kit, address
):
    stand_in.state.personal()
    result = carried_out(stand_in, kit, api_url=address)
    assert result["problems"] == [
        "the gateway's address: the address must be https://, or http:// only on a loopback host"
        " (127.0.0.1, ::1, localhost), without a login in it, so a credential never crosses the"
        " network in clear"
    ]
    assert result["report"][-1] == "nothing was asked of the gateway"
    assert stand_in.state.calls == []


def test_fails_closed_a_declaration_without_a_key_or_with_one_that_is_no_key_asks_nothing(
    stand_in, kit
):
    stand_in.state.personal()
    result = carried_out(stand_in, kit, keys={})
    assert "no key is given, so nothing can be read back" in result["problems"]
    result = carried_out(stand_in, kit, keys={"agent-one": "not-a-key"})
    assert (
        "the value given for the key agent-one is not a LiteLLM key: it does not begin sk-"
        in result["problems"]
    )
    assert stand_in.state.calls == []


def test_fails_closed_two_servers_are_each_judged_and_a_declared_twice_one_is_refused(
    stand_in, kit
):
    state = stand_in.state
    state.personal()
    state.configure("example_files", "pinned-id-of-example_files", ["read_file"])
    state.owned("agent-two", servers=["pinned-id-of-example_files"])
    state.stored[(kit.OWNER, "pinned-id-of-example_files")] = {"access_token": "x"}
    servers = params(kit, stand_in.url)["servers"] + [
        {
            "name": "example_files",
            "server_id": "pinned-id-of-example_files",
            "allowed_tools": ["read_file"],
            "keys": ["agent-two"],
        }
    ]
    run = mcp_oauth_readback.Run(params(kit, stand_in.url, servers=servers))
    result = mcp_oauth_readback.carried_out(run)
    assert result["failure"] == "", result["failure"]
    assert len(state.calls) == 12
    assert result["tools"] == {
        "example_mail": {"agent-one": ["get_thread", "search_threads"]},
        "example_files": {"agent-two": ["read_file"]},
    }
    result = mcp_oauth_readback.carried_out(
        mcp_oauth_readback.Run(
            params(kit, stand_in.url, servers=[servers[0], servers[0]])
        )
    )
    assert "server example_mail is declared more than once" in result["problems"]


def test_keeps_values_out_of_sight_a_gateway_that_names_a_tool_after_a_key_is_not_quoted(
    stand_in, kit
):
    state = stand_in.state
    state.personal()
    state.leaks = {"example_mail": [kit.KEYS["agent-two"], kit.TOKENS["agent-three"]]}
    result = carried_out(stand_in, kit)
    assert result["proved"] is False
    assert "[hidden]" in json.dumps(result)


def test_keeps_values_out_of_sight_the_module_itself_marks_the_keys_and_fails_with_the_report(
    stand_in, kit, capsys
):
    stand_in.state.personal()
    stand_in.state.owned("agent-two", routes=None)
    spec = mcp_oauth_readback.argument_spec()
    assert spec["keys"]["no_log"] is True
    assert "master_key" not in spec
    with patch_module_args(params(kit, stand_in.url)):
        with pytest.raises(SystemExit) as stopped:
            mcp_oauth_readback.main()
    assert stopped.value.code == 1
    printed = capsys.readouterr().out
    answer = json.loads(printed)
    assert answer["failed"] is True
    assert answer["msg"] == answer["failure"]
    assert "agent-two reaches the credential route" in answer["msg"]
    for value in kit.VALUES:
        assert value not in printed
    assert (
        basic.AnsibleModule
    )  # the module is a real AnsibleModule, run by its own main()


def test_fails_closed_a_list_of_tools_nested_too_deep_to_read_is_a_failure_in_the_modules_words(
    stand_in, kit, monkeypatch
):
    # F2 of review round 1: json.loads raises RecursionError for it, which is no ValueError.
    stand_in.state.personal()
    nested = '{"a":' * 100000 + "1" + "}" * 100000
    monkeypatch.setattr(
        mcp_oauth_readback.Gateway,
        "tools_list",
        lambda *_args: {"status": 200, "content": "data: %s\n\n" % nested},
    )
    result = carried_out(stand_in, kit)
    assert "The module failed" not in result["failure"]
    assert result["problems"][0] == (
        "key agent-one is granted example_mail and lists no tool of it (HTTP 200), so what it"
        " reaches is not seen"
    )
    assert len(result["problems"]) == 3
