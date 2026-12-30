# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""What mcp_oauth decides, with no gateway and no OAuth server: made-up answers only.

- ``declaration``: what the seed and the read-back refuse before anyone is asked.
- ``served``: whether the gateway serves a declared server under its pinned id.
- ``seeding_key``: what the seeding key is let do, and what is said when it is not proved gone.
- ``matrix``: every key against every server, and each way a judgement fails.
"""

from __future__ import annotations

import json

import pytest
from ansible_collections.richard_lynch.litellm.plugins.module_utils import (
    mcp_oauth,
)

DENIED = "The key is not allowed to access the requested MCP servers: example_mail"


def no_url_problem(_name, _url):
    return None


def seeded(**changed):
    server = {
        "name": "example_mail",
        "server_id": "example-mail",
        "allowed_tools": ["search_threads"],
        "scopes": ["mail.readonly"],
        "credential": "mail",
    }
    server.update(changed)
    return server


def credential(**changed):
    held = {
        "client_id": "made-up-client",
        "client_secret": "made-up-client-secret-000000",
        "refresh_token": "made-up-refresh-token-000000",
        "token_url": "https://auth.example.com/token",
        "userinfo_url": "https://auth.example.com/userinfo",
        "account": "user@example.com",
    }
    held.update(changed)
    return held


def seed_problems(servers=None, credentials=None, **changed):
    given = {
        "tool_scopes": {"example_mail": {"search_threads": ["mail.readonly"]}},
        "user_id": "owner",
        "lifetime": "15m",
        "url_problem": no_url_problem,
    }
    given.update(changed)
    return mcp_oauth.seed_problems(
        [seeded()] if servers is None else servers,
        {"mail": credential()} if credentials is None else credentials,
        **given,
    )


def read(**changed):
    server = {
        "name": "example_mail",
        "server_id": "example-mail",
        "allowed_tools": ["search_threads", "get_thread"],
        "keys": ["agent-one"],
    }
    server.update(changed)
    return server


def lists(*tools):
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"tools": [{"name": tool} for tool in tools]},
    }
    return {"status": 200, "content": "data: %s\n\n" % json.dumps(message)}


def says(text, status=200):
    message = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32600, "message": text}}
    return {"status": status, "content": "data: %s\n\n" % json.dumps(message)}


def test_declaration_a_seed_that_is_whole_has_no_problem():
    assert seed_problems() == []
    for lifetime in ("30s", "60m", "1h", "3600s"):
        assert seed_problems(lifetime=lifetime) == []


@pytest.mark.parametrize(
    ("servers", "said"),
    [
        ([], "no server is declared"),
        (
            [seeded(server_id="has a space")],
            "server example_mail: its server_id is not letters, digits, hyphens and underscores",
        ),
        (
            [seeded(server_id="")],
            "server example_mail: its server_id is not letters, digits, hyphens and underscores",
        ),
        ([seeded(), seeded()], "server example_mail is declared more than once"),
        (
            [seeded(), seeded(name="example_files")],
            "the server_id of example_files and example_mail is declared for more than one server",
        ),
        (
            [seeded(credential="calendar")],
            "server example_mail: its credential names no entry of the credentials given",
        ),
        (
            [seeded(scopes=[])],
            "server example_mail: its scopes are empty; they are what the gateway is told the"
            " stored token has",
        ),
        (
            [seeded(name="Example-Mail")],
            "a server's name is not lowercase letters, digits and underscores with a letter first",
        ),
    ],
)
def test_declaration_a_seed_names_what_is_wrong_with_its_servers(servers, said):
    assert said in seed_problems(servers)


def test_declaration_a_seed_names_the_field_of_a_credential_and_never_what_it_holds():
    held = credential(refresh_token="", account="  ")
    problems = seed_problems(credentials={"mail": held})
    assert problems == ["credential mail: refresh_token, account missing or empty"]
    assert seed_problems(credentials={"mail": "made-up-refresh-token-000000"}) == [
        "credential mail is not a mapping"
    ]
    said = json.dumps(seed_problems(credentials={"mail": credential(client_id="")}))
    for value in credential().values():
        assert value not in said


def test_declaration_a_seed_asks_the_shared_check_about_each_address_of_a_used_credential():
    asked = []

    def url_problem(name, url):
        asked.append((name, url))
        return "%s is not https" % name if url.startswith("http://") else None

    problems = seed_problems(
        credentials={
            "mail": credential(token_url="http://auth.example.com/token"),
            "unused": credential(userinfo_url="http://auth.example.com/userinfo"),
        },
        url_problem=url_problem,
    )
    assert problems == ["the token address of the credential mail is not https"]
    assert [name for name, _url in asked] == [
        "the token address of the credential mail",
        "the userinfo address of the credential mail",
    ]


@pytest.mark.parametrize(
    ("changed", "said"),
    [
        ({"user_id": " "}, "the user to seed for (user_id) is empty"),
        (
            {"lifetime": "forever"},
            "the seeding key's lifetime is not a number and one of s, m, h, d (15m, say)",
        ),
        (
            {"lifetime": "61m"},
            "the seeding key's lifetime is longer than one hour: the key is deleted by the run"
            " that makes it, and may not outlast a failed delete by more",
        ),
        (
            {"lifetime": "1d"},
            "the seeding key's lifetime is longer than one hour: the key is deleted by the run"
            " that makes it, and may not outlast a failed delete by more",
        ),
        (
            {"lifetime": "0m"},
            "the seeding key's lifetime is not a number and one of s, m, h, d (15m, say)",
        ),
        (
            {"tool_scopes": {"example_mail": ["mail.readonly"]}},
            "tool_scopes is not a mapping of server names to mappings of tools to lists of scopes",
        ),
        (
            {"tool_scopes": {"example_mail": {"search_threads": "mail.readonly"}}},
            "tool_scopes is not a mapping of server names to mappings of tools to lists of scopes",
        ),
    ],
)
def test_declaration_a_seed_names_what_else_is_wrong(changed, said):
    assert said in seed_problems(**changed)


def test_declaration_a_scope_a_server_declares_must_be_granted():
    servers = [seeded(scopes=["mail.readonly", "mail.send"])]
    assert (
        mcp_oauth.declared_scope_problems(servers, ["mail.readonly", "mail.send"]) == []
    )
    assert mcp_oauth.declared_scope_problems(servers, ["mail.readonly"]) == [
        "server example_mail: it declares the scope mail.send, which the token was not granted"
    ]
    assert mcp_oauth.declared_scope_problems(servers, None) == [
        "server example_mail: the token's scopes could not be read, so its declared scopes are"
        " not seen to be granted"
    ]


def test_served_a_pinned_id_the_list_shows_under_the_declared_name_passes():
    listed = [
        {"server_id": "id-of-other_tools", "server_name": "other_tools"},
        {"server_id": "example-mail", "server_name": "example_mail", "alias": None},
    ]
    assert mcp_oauth.gateway_problems([seeded()], listed) == []
    by_alias = [
        {"server_id": "example-mail", "server_name": "x", "alias": "example_mail"}
    ]
    assert mcp_oauth.gateway_problems([seeded()], by_alias) == []


def test_served_a_pinned_id_under_another_name_fails():
    listed = [{"server_id": "example-mail", "server_name": "example_calendar"}]
    assert mcp_oauth.gateway_problems([seeded()], listed) == [
        "server example_mail: the gateway has its server_id (example-mail) under another name,"
        " so it is not the server that was declared"
    ]


def test_served_a_pinned_id_the_list_does_not_show_fails_and_that_is_decided_in_one_place():
    listed = [{"server_id": "id-of-other_tools", "server_name": "other_tools"}]
    assert mcp_oauth.gateway_problems([seeded()], listed) == [
        mcp_oauth.not_listed(seeded())
    ]
    assert mcp_oauth.not_listed(seeded()) == (
        "server example_mail: the gateway's list of servers shows no server with the declared"
        " server_id (example-mail), so nothing is seeded for it"
    )


def test_served_the_declared_name_under_another_id_fails_and_so_does_an_id_listed_twice():
    listed = [{"server_id": "another-id", "server_name": "example_mail"}]
    assert mcp_oauth.gateway_problems([seeded()], listed) == [
        mcp_oauth.not_listed(seeded()),
        "server example_mail: the gateway has a server of that name under another server_id than"
        " the declared one (example-mail)",
    ]
    twice = [{"server_id": "example-mail", "server_name": "example_mail"}] * 2
    assert mcp_oauth.gateway_problems([seeded()], twice) == [
        "server example_mail: the gateway lists its server_id (example-mail) more than once"
    ]


@pytest.mark.parametrize("listed", [None, {"servers": []}, ["example-mail"], "nothing"])
def test_served_a_list_that_is_not_a_list_of_records_fails_every_server(listed):
    assert mcp_oauth.gateway_problems([seeded()], listed) == [
        "the gateway's list of servers is not a list of records, so no declared server is seen to"
        " be served"
    ]


def test_seeding_key_is_of_the_user_short_lived_without_a_model_and_for_the_seeded_servers_only():
    name = mcp_oauth.alias("20260102T030405", "1a2b3c4d")
    assert name == "oauth-seed-20260102T030405-1a2b3c4d"
    body = mcp_oauth.mint_body("owner", "15m", ["b-id", "a-id"], name)
    assert body == {
        "user_id": "owner",
        "key_alias": name,
        "duration": "15m",
        # An empty list of models is every model to the gateway: this value is none.
        "models": ["no-default-models"],
        "allowed_routes": ["/v1/mcp/server"],
        "object_permission": {"mcp_servers": ["a-id", "b-id"]},
        "metadata": {
            "managed_by": "richard_lynch.litellm.mcp_oauth_seed",
            "purpose": "one seed of upstream OAuth credentials; deleted by the run that made it",
        },
    }
    for server_id in ("a-id", "b-id"):
        route = "/v1/mcp/server/%s/oauth-user-credential" % server_id
        assert route.startswith(body["allowed_routes"][0])


def test_seeding_key_what_is_stored_is_the_token_what_refreshes_it_and_the_servers_scopes():
    grant = {"access_token": "made-up-access", "expires_in": "3599", "scopes": ["a"]}
    assert mcp_oauth.credential_body(grant, "made-up-refresh", ["mail.readonly"]) == {
        "access_token": "made-up-access",
        "refresh_token": "made-up-refresh",
        "expires_in": 3599,
        "scopes": ["mail.readonly"],
    }


def test_seeding_key_not_deleted_names_the_key_and_its_lifetime():
    said = mcp_oauth.not_deleted("oauth-seed-x", "15m", "still answers")
    assert said.startswith(
        "seeding key not deleted: the key called oauth-seed-x still answers."
    )
    assert "It was made to last 15m" in said
    assert "Delete it in the gateway now, by that name" in said


def test_declaration_a_read_back_that_is_whole_has_no_problem():
    assert mcp_oauth.readback_problems([read()], ["agent-one", "agent-two"]) == []
    # A server nobody is granted is a declaration too: every key must then be refused it.
    assert mcp_oauth.readback_problems([read(keys=[])], ["agent-one"]) == []


@pytest.mark.parametrize(
    ("servers", "keys", "said"),
    [
        ([read()], [], "no key is given, so nothing can be read back"),
        (
            [read(allowed_tools=[])],
            ["agent-one"],
            "server example_mail: allowed_tools is empty, so no tool it lists can be seen to be"
            " allowed",
        ),
        (
            [read(keys=["agent-nine"])],
            ["agent-one"],
            "server example_mail: the key agent-nine it is granted to is not among the keys given",
        ),
        (
            [read(keys=["sk-not a name"])],
            ["agent-one"],
            "server example_mail: the key (unnamed) it is granted to is not among the keys given",
        ),
        (
            [read(keys="agent-one")],
            ["agent-one"],
            "server example_mail: keys is not a list of key names",
        ),
        (
            [read()],
            ["agent-one", "not a name"],
            "a key's name is not letters, digits, dots, hyphens and underscores",
        ),
        ([], ["agent-one"], "no server is declared"),
    ],
)
def test_declaration_a_read_back_names_what_is_wrong(servers, keys, said):
    assert said in mcp_oauth.readback_problems(servers, keys)


def test_matrix_a_tools_name_is_compared_without_the_servers_name_before_it():
    assert mcp_oauth.bare("example_mail-get_thread", "example_mail") == "get_thread"
    assert mcp_oauth.bare("example_mail_get_thread", "example_mail") == "get_thread"
    assert mcp_oauth.bare("get_thread", "example_mail") == "get_thread"
    assert mcp_oauth.bare("other-get_thread", "example_mail") == "other-get_thread"


def test_matrix_all_as_declared_is_proved_and_reported_pair_by_pair():
    replies = {
        ("agent-one", "example_mail"): lists(
            "example_mail-search_threads", "example_mail-get_thread"
        ),
        ("agent-two", "example_mail"): says(DENIED),
    }
    routes = {("agent-one", "example_mail"): 403, ("agent-two", "example_mail"): 401}
    judged = mcp_oauth.judge([read()], ["agent-two", "agent-one"], replies, routes)
    assert judged == {
        "problems": [],
        "report": [
            "key agent-one lists 2 tools of example_mail, all in its allow-list: get_thread,"
            " search_threads",
            "key agent-one is refused the credential route of example_mail (HTTP 403)",
            "key agent-two is refused example_mail for lack of access (HTTP 200)",
            "key agent-two is refused the credential route of example_mail (HTTP 401)",
        ],
        "tools": {"example_mail": {"agent-one": ["get_thread", "search_threads"]}},
    }


def judged_one(reply, route=403, granted=True, **changed):
    """One key against one server: the problems alone."""
    server = read(keys=["agent-one"] if granted else [], **changed)
    pair = ("agent-one", "example_mail")
    replies = {} if reply is None else {pair: reply}
    routes = {} if route == "not asked" else {pair: route}
    return mcp_oauth.judge([server], ["agent-one"], replies, routes)["problems"]


@pytest.mark.parametrize(
    ("reply", "said"),
    [
        (
            lists("example_mail-search_threads", "example_mail-send_message"),
            "key agent-one lists tools of example_mail outside its allow-list: send_message",
        ),
        (
            {"status": 401, "content": '{"error": "no credential"}'},
            "key agent-one is granted example_mail and is turned away from it (HTTP 401); "
            + mcp_oauth.LIKELY,
        ),
        (
            says(DENIED),
            "key agent-one is granted example_mail and is turned away from it (HTTP 200); "
            + mcp_oauth.LIKELY,
        ),
        (
            lists(),
            "key agent-one is granted example_mail and lists no tool of it (HTTP 200), so what it"
            " reaches is not seen",
        ),
        (
            {"status": 502, "content": "bad gateway"},
            "key agent-one and example_mail could not be judged: the gateway did not say what the"
            " key lists (HTTP 502)",
        ),
        (
            {"status": None, "content": ""},
            "key agent-one and example_mail could not be judged: the gateway did not say what the"
            " key lists (no answer)",
        ),
        (
            None,
            "key agent-one and example_mail could not be judged: the key was not asked for the"
            " server's tools",
        ),
    ],
)
def test_matrix_a_granted_key_fails_in_each_of_these_ways(reply, said):
    assert judged_one(reply) == [said]


@pytest.mark.parametrize(
    ("reply", "said"),
    [
        (
            lists("example_mail-search_threads"),
            "key agent-one is not granted example_mail and lists 1 tools of it",
        ),
        (
            says("Something else went wrong"),
            "key agent-one and example_mail could not be judged: the key is turned away, but not"
            " in the gateway's words for lack of access (HTTP 200), which proves nothing about who"
            " may use the server",
        ),
        (
            says(DENIED, 401),
            "key agent-one and example_mail could not be judged: the key is turned away, but not"
            " in the gateway's words for lack of access (HTTP 401), which proves nothing about who"
            " may use the server",
        ),
        (
            lists(),
            "key agent-one and example_mail could not be judged: the gateway did not refuse the"
            " key and listed no tool (HTTP 200)",
        ),
        (
            {"status": None, "content": ""},
            "key agent-one and example_mail could not be judged: the gateway did not refuse the"
            " key and listed no tool (no answer)",
        ),
        (
            None,
            "key agent-one and example_mail could not be judged: the key was not asked for the"
            " server's tools",
        ),
    ],
)
def test_matrix_a_key_that_is_not_granted_fails_in_each_of_these_ways(reply, said):
    assert judged_one(reply, granted=False) == [said]


def test_matrix_a_refusal_counts_in_the_callers_words_for_it_only():
    reply = says("this server is closed to you")
    assert judged_one(reply, granted=False) != []
    server, pair = read(keys=[]), ("agent-one", "example_mail")
    judged = mcp_oauth.judge(
        [server], ["agent-one"], {pair: reply}, {pair: 403}, ["closed to you"]
    )
    assert judged["problems"] == []


@pytest.mark.parametrize(
    ("route", "said"),
    [
        (
            422,
            "key agent-one reaches the credential route of example_mail (HTTP 422, not 401 or"
            " 403): it could replace the token stored for its user",
        ),
        (
            200,
            "key agent-one reaches the credential route of example_mail (HTTP 200, not 401 or"
            " 403): it could replace the token stored for its user",
        ),
        (
            404,
            "key agent-one reaches the credential route of example_mail (HTTP 404, not 401 or"
            " 403): it could replace the token stored for its user",
        ),
        (
            500,
            "key agent-one reaches the credential route of example_mail (HTTP 500, not 401 or"
            " 403): it could replace the token stored for its user",
        ),
        (
            None,
            "key agent-one and the credential route of example_mail could not be judged: no answer",
        ),
        (
            "not asked",
            "key agent-one and the credential route of example_mail could not be judged: it was"
            " not asked",
        ),
    ],
)
def test_matrix_only_a_401_or_a_403_proves_the_credential_route_closed(route, said):
    reply = lists("example_mail-search_threads")
    assert judged_one(reply, route=route) == [said]


def test_matrix_every_failure_is_in_the_report_as_wrong_and_nothing_is_passed_over():
    servers = [read(), read(name="example_files", server_id="example-files")]
    judged = mcp_oauth.judge(servers, ["agent-one", "agent-two"], {}, {})
    # Two judgements per key and server, and none of them made.
    assert len(judged["problems"]) == 8
    assert judged["report"] == ["WRONG: %s" % each for each in judged["problems"]]
    assert judged["tools"] == {"example_mail": {}, "example_files": {}}


# ---- review round 1 (https://github.com/code-is-magic/ansible-collection-litellm/issues/12) ----


@pytest.mark.parametrize("allowed", [[], None, [""], "all"])
def test_declaration_a_seed_needs_the_tools_of_every_server(allowed):
    # F4: a server without its tools had nothing checked and passed.
    assert seed_problems([seeded(allowed_tools=allowed)]) == [
        "server example_mail: allowed_tools is empty, so the scope of no tool of it can be"
        " checked: name the tools the gateway serves of it"
    ]


def more(reply, cursor="made-up-cursor"):
    """``reply``, a list of tools, as the first page of a longer list."""
    message = json.loads(reply["content"].partition("data: ")[2])
    message["result"]["nextCursor"] = cursor
    return {"status": 200, "content": "data: %s\n\n" % json.dumps(message)}


def judged(reply):
    return mcp_oauth.judge(
        [read()], ["agent-one"], {("agent-one", "example_mail"): reply}, {}
    )


def test_read_back_a_first_page_of_tools_is_not_the_whole_list_and_cannot_be_judged():
    # F5: a tool outside the allow-list on a later page was never seen, and the key passed.
    whole = judged(lists("example_mail-search_threads"))
    assert whole["problems"][:-1] == []
    first = judged(more(lists("example_mail-search_threads")))
    assert first["problems"][0] == (
        "key agent-one and example_mail could not be judged: the gateway's answer says that"
        " there are more tools than it lists (a next cursor), and only a whole list shows that"
        " every tool is in the allow-list"
    )
    assert not [line for line in first["report"] if "all in its allow-list" in line]


def test_read_back_a_tool_outside_the_allow_list_on_a_first_page_is_said_as_that():
    first = judged(more(lists("example_mail-search_threads", "example_mail-send")))
    assert first["problems"][0] == (
        "key agent-one lists tools of example_mail outside its allow-list: send"
    )


@pytest.mark.parametrize("cursor", [None, ""])
def test_read_back_an_empty_cursor_says_the_list_is_whole(cursor):
    whole = judged(more(lists("example_mail-search_threads"), cursor))
    assert [line for line in whole["report"] if "all in its allow-list" in line]


def test_read_back_an_answer_nested_too_deep_to_read_cannot_be_judged():
    # F2: json.loads raises RecursionError for it, which left the module as a traceback.
    nested = '{"a":' * 100000 + "1" + "}" * 100000
    deep = {"status": 200, "content": "data: %s\n\n" % nested}
    assert judged(deep)["problems"][0].startswith(
        "key agent-one is granted example_mail and lists no tool of it (HTTP 200)"
    )
