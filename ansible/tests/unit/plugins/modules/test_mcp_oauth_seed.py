# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The mcp_oauth_seed module against the stand-in gateway (tests/unit/conftest.py) and the stand-in
OAuth server (tests/unit/fake_oauth.py).

Each test's name begins with the point it proves:

- ``seeds``: the token is checked, stored for the user through a seeding key, and the key is gone.
- ``checks_before_it_seeds``: a wrong account, a refused token, a missing scope and a server the
  gateway does not serve each stop the run before anything that writes is sent to the gateway.
- ``looks_before_it_changes``: check mode sends the gateway nothing that writes.
- ``always_deletes_the_key``: whatever became of the seed, the key is deleted and proved refused,
  and a key that is not proved gone fails the run.
- ``keeps_values_out_of_sight``: nothing it returns holds a key, a token, a secret or an account.

Every run of every test passes through ``carried_out`` below, which fails on any such value in the
result and on anything shaped like the id of a key.
"""

from __future__ import annotations

import json
import re
import signal
import threading
import time

import pytest
from ansible.module_utils.testing import patch_module_args
from ansible_collections.richard_lynch.litellm.plugins.module_utils import (
    mcp_oauth,
)
from ansible_collections.richard_lynch.litellm.plugins.modules import mcp_oauth_seed
from ansible_collections.richard_lynch.litellm.tests.unit import fake_oauth

oauth_stand_in = fake_oauth.oauth_stand_in

HASH_SHAPED = re.compile(r"[0-9A-Fa-f]{64}")
READ = "https://scopes.example.com/things.read"
WRITE = "https://scopes.example.com/things.write"
SERVERS = ("GET", "/v1/mcp/server")
MINT = ("POST", "/key/generate")
DELETE = ("POST", "/key/delete")
KEYS = ("GET", "/key/list")
STORE = ("POST", "/v1/mcp/server/pinned-id-of-example_mail/oauth-user-credential")
ALIAS = re.compile(r"oauth-seed-[0-9]{8}T[0-9]{6}-[0-9a-f]{8}\Z")


def params(kit, url, oauth, **changed):
    given = {
        "api_url": url,
        "master_key": kit.MASTER,
        "user_id": kit.OWNER,
        "servers": [
            {
                "name": kit.PERSONAL,
                "server_id": kit.PERSONAL_ID,
                "allowed_tools": list(kit.PERSONAL_TOOLS),
                "scopes": [READ],
                "credential": "mail",
            }
        ],
        "credentials": {
            "mail": {
                "client_id": fake_oauth.CLIENT_ID,
                "client_secret": fake_oauth.CLIENT_SECRET,
                "refresh_token": fake_oauth.REFRESH,
                "token_url": oauth.token_url,
                "userinfo_url": oauth.userinfo_url,
                "account": "User@Example.com",
            }
        },
        "tool_scopes": {kit.PERSONAL: {"search_threads": [READ], "get_thread": [READ]}},
        "key_lifetime": "15m",
        "timeout": 10,
        "validate_certs": True,
    }
    given.update(changed)
    return given


def secret_values(stand_in, kit, oauth):
    return [
        *kit.VALUES,
        *stand_in.state.keys,
        *stand_in.state.minted,
        *oauth.state.secrets(),
        fake_oauth.ACCOUNT,
        fake_oauth.OTHER_ACCOUNT,
        "User@Example.com",
    ]


def carried_out(stand_in, kit, oauth, check=False, **changed):
    """One run of the module. Whatever it returns holds no value."""
    run = mcp_oauth_seed.Run(params(kit, stand_in.url, oauth, **changed), check)
    result = mcp_oauth_seed.carried_out(run)
    said = json.dumps(result)
    for value in secret_values(stand_in, kit, oauth):
        assert value not in said
    assert not HASH_SHAPED.search(said), HASH_SHAPED.search(said).group(0)
    assert (result["failure"] == "") is (result["problems"] == [])
    return result


def no_key_is_left(state):
    """No key the stand-in minted is still there."""
    return not [row for row in state.keys.values() if row.get("metadata")]


def test_seeds_a_server_that_is_only_in_config_for_the_user_through_a_key_that_is_then_gone(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert result["failure"] == "", result["failure"]
    assert (result["changed"], result["seeded"]) == (True, ["example_mail"])
    assert result["seeding_key_gone"] is True
    assert ALIAS.match(result["seeding_key"])
    # Checked first, then: read, mint, store, delete, and the deleted key presented once more.
    assert state.calls == [SERVERS, MINT, STORE, DELETE, STORE]
    stored = state.stored[(kit.OWNER, kit.PERSONAL_ID)]
    assert stored["refresh_token"] == fake_oauth.REFRESH
    assert stored["access_token"] in oauth_stand_in.state.access_tokens
    assert (stored["expires_in"], stored["scopes"]) == (fake_oauth.LASTS, [READ])
    assert state.asked_to_delete == [{"keys": [state.minted[0]]}]
    assert no_key_is_left(state)
    name = result["seeding_key"]
    assert result["report"] == [
        "credential mail: the refresh token was redeemed and is of the expected account",
        "scopes: every scope that an allowed tool needs, and every scope a server declares, was"
        " granted to its token",
        "seeding key %s: made for the user %s, to last 15m, let reach the gateway's"
        " server-management routes (/v1/mcp/server and under) and, of the servers, the declared"
        " ones only" % (name, kit.OWNER),
        "server example_mail (pinned-id-of-example_mail): seeded for the user %s, with the token"
        " of the credential mail" % kit.OWNER,
        "seeding key %s: deleted (the delete answered HTTP 200) and proved gone: it was admitted"
        " to the credential route before, and presented once more it is refused (HTTP 401)"
        % name,
        mcp_oauth_seed.EVERY_TIME,
    ]


def test_seeds_with_a_key_of_the_user_for_these_routes_these_servers_and_this_lifetime_only(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    state.configure("example_files", "pinned-id-of-example_files", ["read_file"])
    result = carried_out(stand_in, kit, oauth_stand_in, key_lifetime="5m")
    assert result["failure"] == "", result["failure"]
    # The body of the one request that makes the key, whole: a later widening is seen here.
    assert state.asked_to_mint == [
        {
            "user_id": kit.OWNER,
            "key_alias": result["seeding_key"],
            "duration": "5m",
            "models": ["no-default-models"],
            "allowed_routes": ["/v1/mcp/server"],
            # The seeded server alone: not the other one the gateway serves.
            "object_permission": {"mcp_servers": [kit.PERSONAL_ID]},
            "metadata": {
                "managed_by": "richard_lynch.litellm.mcp_oauth_seed",
                "purpose": mcp_oauth.PURPOSE,
            },
        }
    ]
    assert list(state.stored) == [(kit.OWNER, kit.PERSONAL_ID)]


def test_seeds_again_on_every_apply_and_reports_changed_every_time(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    first = carried_out(stand_in, kit, oauth_stand_in)
    token = state.stored[(kit.OWNER, kit.PERSONAL_ID)]["access_token"]
    second = carried_out(stand_in, kit, oauth_stand_in)
    assert (first["changed"], second["changed"]) == (True, True)
    assert second["failure"] == ""
    assert state.stored[(kit.OWNER, kit.PERSONAL_ID)]["access_token"] != token
    assert first["seeding_key"] != second["seeding_key"]
    assert mcp_oauth_seed.EVERY_TIME in second["report"]
    assert no_key_is_left(state)


def test_seeds_two_servers_of_two_credentials_each_with_its_own_token(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    state.configure("example_files", "pinned-id-of-example_files", ["read_file"])
    given = params(kit, stand_in.url, oauth_stand_in)
    given["servers"].append(
        {
            "name": "example_files",
            "server_id": "pinned-id-of-example_files",
            "allowed_tools": ["read_file"],
            "scopes": [WRITE],
            "credential": "files",
        }
    )
    given["credentials"]["files"] = dict(given["credentials"]["mail"])
    given["tool_scopes"]["example_files"] = {"read_file": [WRITE], "list_files": []}
    result = mcp_oauth_seed.carried_out(mcp_oauth_seed.Run(given, False))
    assert result["failure"] == "", result["failure"]
    assert result["seeded"] == ["example_mail", "example_files"]
    assert state.asked_to_mint[0]["object_permission"] == {
        "mcp_servers": sorted([kit.PERSONAL_ID, "pinned-id-of-example_files"])
    }
    # One redeem per credential, not per server.
    assert oauth_stand_in.state.calls.count(("POST", "/token")) == 2
    assert len(state.stored) == 2
    assert no_key_is_left(state)


def test_looks_before_it_changes_check_mode_sends_the_gateway_one_read_and_says_what_an_apply_seeds(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    result = carried_out(stand_in, kit, oauth_stand_in, check=True)
    assert result["failure"] == "", result["failure"]
    assert state.calls == [SERVERS]
    assert (state.stored, state.minted, state.asked_to_delete) == ({}, [], [])
    assert (result["changed"], result["would_seed"], result["seeded"]) == (
        True,
        ["example_mail"],
        [],
    )
    # No key was asked for, so none is named, and none was established gone.
    assert (result["seeding_key"], result["seeding_key_gone"]) == ("", False)
    # The token is redeemed and its account read in check mode too: neither is the gateway's.
    assert oauth_stand_in.state.calls == [("POST", "/token"), ("GET", "/userinfo")]
    assert result["report"][-3:] == [
        "server example_mail (pinned-id-of-example_mail): served by the gateway; an apply seeds"
        " it for the user %s, with the token of the credential mail" % kit.OWNER,
        mcp_oauth_seed.LOOKED,
        mcp_oauth_seed.EVERY_TIME,
    ]


def refused(stand_in, kit, oauth, said, asked_of_the_gateway=(), **changed):
    """A run, in check mode and out of it, that stops before anything that writes is sent."""
    for check in (True, False):
        del stand_in.state.calls[:]
        result = carried_out(stand_in, kit, oauth, check=check, **changed)
        assert said in result["problems"], result["problems"]
        assert said in result["failure"]
        assert "REFUSED: %s" % said in result["report"]
        assert stand_in.state.calls == list(asked_of_the_gateway)
        assert (stand_in.state.stored, stand_in.state.minted) == ({}, [])
        assert (result["changed"], result["seeded"]) == (False, [])
        assert (result["seeding_key"], result["seeding_key_gone"]) == ("", False)
    return result


def test_checks_before_it_seeds_a_missing_scope_names_the_tool_and_the_scope(
    stand_in, kit, oauth_stand_in
):
    stand_in.state.configure()
    tool_scopes = {kit.PERSONAL: {"search_threads": [READ], "get_thread": ["mail.all"]}}
    result = refused(
        stand_in,
        kit,
        oauth_stand_in,
        "server example_mail: the tool get_thread needs the scope mail.all, which the token was"
        " not granted",
        tool_scopes=tool_scopes,
    )
    assert result["failure"].startswith(
        "The scope check failed, and nothing was asked of the gateway"
    )
    assert result["report"][-1] == mcp_oauth_seed.NOTHING_ASKED


def test_checks_before_it_seeds_an_allowed_tool_without_an_entry_fails(
    stand_in, kit, oauth_stand_in
):
    stand_in.state.configure()
    refused(
        stand_in,
        kit,
        oauth_stand_in,
        "server example_mail: the tool get_thread has no entry in tool_scopes, so the scope it"
        " needs is not known (an entry of [] says that it needs none)",
        tool_scopes={kit.PERSONAL: {"search_threads": [READ]}},
    )


def test_checks_before_it_seeds_a_scope_the_server_declares_and_the_token_lacks_fails(
    stand_in, kit, oauth_stand_in
):
    stand_in.state.configure()
    server = dict(
        params(kit, stand_in.url, oauth_stand_in)["servers"][0], scopes=["mail.all"]
    )
    refused(
        stand_in,
        kit,
        oauth_stand_in,
        "server example_mail: it declares the scope mail.all, which the token was not granted",
        servers=[server],
    )


def test_checks_before_it_seeds_a_token_whose_scopes_cannot_be_read_fails(
    stand_in, kit, oauth_stand_in
):
    stand_in.state.configure()
    oauth_stand_in.state.says_scope = False
    refused(
        stand_in,
        kit,
        oauth_stand_in,
        "the token's scopes could not be read, so no tool's scope is seen to be granted",
    )


def test_checks_before_it_seeds_a_token_of_another_account_fails_and_neither_account_is_said(
    stand_in, kit, oauth_stand_in
):
    stand_in.state.configure()
    oauth_stand_in.state.account = fake_oauth.OTHER_ACCOUNT
    result = refused(
        stand_in,
        kit,
        oauth_stand_in,
        "credential mail: the refresh token is not a token of the expected account (neither"
        " account is said)",
    )
    assert "example.com" not in json.dumps(result)


def test_checks_before_it_seeds_a_refresh_token_the_oauth_server_refuses_fails(
    stand_in, kit, oauth_stand_in
):
    stand_in.state.configure()
    oauth_stand_in.state.refuses = "refresh"
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert len(result["problems"]) == 1
    assert result["problems"][0].startswith("credential mail: ")
    assert "invalid_grant" in result["problems"][0]
    assert result["failure"].startswith(
        "A token could not be checked, was replaced when it was redeemed or is not the expected"
        " account's, and nothing was asked"
        " of the gateway"
    )
    assert stand_in.state.calls == []
    assert result["changed"] is False


@pytest.mark.parametrize("userinfo", ["no email", "not JSON", "an error"])
def test_checks_before_it_seeds_an_account_that_cannot_be_read_fails(
    stand_in, kit, oauth_stand_in, userinfo
):
    stand_in.state.configure()
    oauth_stand_in.state.userinfo = userinfo
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert result["failure"] != ""
    assert result["problems"][0].startswith("credential mail: ")
    assert stand_in.state.calls == []


def test_checks_before_it_seeds_a_server_id_the_gateway_does_not_serve_fails(
    stand_in, kit, oauth_stand_in
):
    # Nothing configured: the gateway's list does not show the pinned id.
    result = refused(
        stand_in,
        kit,
        oauth_stand_in,
        "server example_mail: the gateway's list of servers shows no server with the declared"
        " server_id (pinned-id-of-example_mail), so nothing is seeded for it",
        asked_of_the_gateway=[SERVERS],
    )
    assert mcp_oauth_seed.NOTHING_WRITTEN in result["report"]


def test_checks_before_it_seeds_a_server_id_the_gateway_has_under_another_name_fails(
    stand_in, kit, oauth_stand_in
):
    stand_in.state.configure("example_calendar", kit.PERSONAL_ID)
    refused(
        stand_in,
        kit,
        oauth_stand_in,
        "server example_mail: the gateway has its server_id (pinned-id-of-example_mail) under"
        " another name, so it is not the server that was declared",
        asked_of_the_gateway=[SERVERS],
    )


def test_checks_before_it_seeds_a_list_of_servers_that_cannot_be_read_fails(
    stand_in, kit, oauth_stand_in
):
    stand_in.state.configure()
    result = carried_out(stand_in, kit, oauth_stand_in, master_key="sk-not-the-master")
    assert result["problems"] == [
        "the gateway's list of servers could not be read (GET /v1/mcp/server: HTTP 401), so no"
        " declared server is seen to be served"
    ]
    assert stand_in.state.calls == [SERVERS]


@pytest.mark.parametrize(
    ("changed", "said"),
    [
        (
            {"key_lifetime": "a while"},
            "the seeding key's lifetime is not a number and one of s, m, h, d (15m, say)",
        ),
        ({"user_id": ""}, "the user to seed for (user_id) is empty"),
        (
            {"key_lifetime": "2h"},
            "the seeding key's lifetime is longer than one hour: the key is deleted by the run"
            " that makes it, and may not outlast a failed delete by more",
        ),
        (
            {"api_url": "ftp://gateway.example.com"},
            "the gateway's address: the address must be https://, or http:// only on a loopback"
            " host (127.0.0.1, ::1, localhost), without a login in it, so a credential never"
            " crosses the network in clear",
        ),
        (
            # The master key and a person's refresh token would cross the network in clear.
            {"api_url": "http://gateway.example.com:4000"},
            "the gateway's address: the address must be https://, or http:// only on a loopback"
            " host (127.0.0.1, ::1, localhost), without a login in it, so a credential never"
            " crosses the network in clear",
        ),
    ],
)
def test_checks_before_it_seeds_a_declaration_that_cannot_be_seeded_asks_nobody(
    stand_in, kit, oauth_stand_in, changed, said
):
    stand_in.state.configure()
    result = carried_out(stand_in, kit, oauth_stand_in, **changed)
    assert said in result["problems"]
    assert result["failure"].startswith(
        "What was declared cannot be seeded, and nobody was asked anything"
    )
    assert (stand_in.state.calls, oauth_stand_in.state.calls) == ([], [])


def test_checks_before_it_seeds_a_token_address_that_is_not_https_asks_nobody(
    stand_in, kit, oauth_stand_in
):
    stand_in.state.configure()
    given = params(kit, stand_in.url, oauth_stand_in)
    given["credentials"]["mail"]["token_url"] = "http://auth.example.com/token"
    result = carried_out(
        stand_in, kit, oauth_stand_in, credentials=given["credentials"]
    )
    assert len(result["problems"]) == 1
    assert "the token address of the credential mail" in result["problems"][0]
    assert (stand_in.state.calls, oauth_stand_in.state.calls) == ([], [])


def not_deleted(result, state):
    """The run failed on a seeding key that is not proved gone, and said which."""
    name = result["seeding_key"]
    wrong = [each for each in result["problems"] if "seeding key not deleted" in each]
    assert len(wrong) == 1, result["problems"]
    assert wrong[0].startswith("seeding key not deleted: the key called %s " % name)
    assert "It was made to last 15m" in wrong[0]
    assert wrong[0] in result["failure"]
    assert "WRONG: %s" % wrong[0] in result["report"]
    assert result["seeding_key_gone"] is False
    assert DELETE in state.calls
    return wrong[0]


def test_always_deletes_the_key_a_delete_that_deletes_nothing_fails_a_seed_that_worked(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    state.keeps_deleted_keys = True
    result = carried_out(stand_in, kit, oauth_stand_in)
    wrong = not_deleted(result, state)
    assert (
        "the delete answered HTTP 200, and presented once more with an empty body it was"
        " answered HTTP 422, not 401 or 403"
    ) in wrong
    # The seed itself worked, and is said to have: the run fails all the same.
    assert result["seeded"] == ["example_mail"]
    assert (kit.OWNER, kit.PERSONAL_ID) in state.stored
    assert state.calls == [SERVERS, MINT, STORE, DELETE, STORE]


def test_always_deletes_the_key_a_delete_that_errors_and_leaves_the_key_fails_the_run(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    state.fails[DELETE] = [500]
    result = carried_out(stand_in, kit, oauth_stand_in)
    wrong = not_deleted(result, state)
    assert "the delete answered HTTP 500" in wrong
    assert result["seeded"] == ["example_mail"]


def test_always_deletes_the_key_a_delete_that_errors_after_deleting_passes_by_the_list_of_keys(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    # The gateway deletes the key and then fails to say so.
    state.breaks[DELETE] = ["an error"]
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert result["failure"] == "", result["failure"]
    assert result["seeding_key_gone"] is True
    # An unconfirmed delete is not taken for done because the key is refused: the list is read.
    assert state.calls == [SERVERS, MINT, STORE, DELETE, STORE, KEYS]
    assert (
        "seeding key %s: gone. The gateway did not confirm the delete (HTTP 500) (presented once"
        " more: HTTP 401), so the gateway's list of keys was read with the master key, and it"
        " shows no key of that name or with its id" % result["seeding_key"]
    ) in result["report"]
    assert no_key_is_left(state)


def test_always_deletes_the_key_a_proof_nobody_answers_is_made_up_for_by_the_list_of_keys(
    stand_in, kit, oauth_stand_in, monkeypatch
):
    state = stand_in.state
    state.configure()
    route = mcp_oauth_seed.Gateway.credential_route

    def unanswered(self, server_id, key):
        # The deleted key is presented, and the answer is lost on the way back.
        route(self, server_id, key)
        return None

    monkeypatch.setattr(mcp_oauth_seed.Gateway, "credential_route", unanswered)
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert result["failure"] == "", result["failure"]
    assert state.calls == [SERVERS, MINT, STORE, DELETE, STORE, KEYS]
    assert (
        "seeding key %s: gone. The key could not be presented once more (no answer) (presented"
        " once more: nothing), so the gateway's list of keys was read with the master key, and"
        " it shows no key of that name or with its id" % result["seeding_key"]
    ) in result["report"]
    # And when that list cannot be read either, nothing says the key is gone: the run fails.
    state.fails[KEYS] = [500]
    result = carried_out(stand_in, kit, oauth_stand_in)
    wrong = not_deleted(result, state)
    assert "the gateway's list of keys could not be read" in wrong


@pytest.mark.parametrize("status", [400, 403])
def test_always_deletes_the_key_a_store_the_gateway_refuses_still_deletes_the_key(
    stand_in, kit, oauth_stand_in, status
):
    state = stand_in.state
    state.configure()
    state.fails[STORE] = [status]
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert result["problems"] == [
        "server example_mail (pinned-id-of-example_mail): the gateway refused to store its"
        " credential (POST /v1/mcp/server/pinned-id-of-example_mail/oauth-user-credential: HTTP"
        " %d)" % status
    ]
    assert (result["seeded"], state.stored) == ([], {})
    # A 400 came from behind the route's door: the key was admitted, and its refusal afterwards
    # is the proof. A 403 may be the door itself, so the refusal afterwards proves nothing, and
    # the list of keys is read.
    asked = [SERVERS, MINT, STORE, DELETE, STORE]
    assert state.calls == asked + ([KEYS] if status == 403 else [])
    assert result["seeding_key_gone"] is True
    assert no_key_is_left(state)
    said = " ".join(result["report"])
    assert ("proved gone" in said) is (status == 400)
    assert ("never seen to be admitted to the credential route" in said) is (
        status == 403
    )
    # The key was made and deleted: the gateway was written to.
    assert result["changed"] is True


def test_always_deletes_the_key_a_key_the_route_never_admitted_is_not_gone_because_it_is_refused(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    # The store is refused at the door, the delete fails, and the key, which is still there, is
    # refused at the same door afterwards: a refusal that says nothing about the key.
    state.fails[STORE] = [403, 403]
    state.fails[DELETE] = [500]
    result = carried_out(stand_in, kit, oauth_stand_in)
    wrong = not_deleted(result, state)
    assert (
        "is not established gone: the gateway did not confirm the delete (HTTP 500) (presented"
        " once more: HTTP 403), and the gateway's list of keys still shows it"
    ) in wrong
    assert not no_key_is_left(state)
    assert state.calls == [SERVERS, MINT, STORE, DELETE, STORE, KEYS]
    assert len(result["problems"]) == 2


def test_always_deletes_the_key_a_confirmed_delete_of_a_key_the_route_never_admitted_is_checked_in_the_list(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    state.fails[STORE] = [403, 403]
    state.keeps_deleted_keys = True
    result = carried_out(stand_in, kit, oauth_stand_in)
    # The delete said OK and the key is refused: both true, and the key is still there.
    wrong = not_deleted(result, state)
    assert "the key was never seen to be admitted to the credential route" in wrong
    assert "the gateway's list of keys still shows it" in wrong


def test_always_deletes_the_key_a_store_that_holds_nothing_fails_and_still_deletes_the_key(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    state.holds_nothing = True
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert len(result["problems"]) == 1
    assert "the answer does not say that a credential is held" in result["problems"][0]
    assert "it may have been stored all the same" in result["problems"][0]
    assert result["seeded"] == []
    assert result["seeding_key_gone"] is True
    assert no_key_is_left(state)


def test_always_deletes_the_key_a_store_that_fails_leaves_the_next_server_alone_and_says_so(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    state.configure("example_files", "pinned-id-of-example_files", ["read_file"])
    given = params(kit, stand_in.url, oauth_stand_in)
    given["servers"].append(
        dict(
            given["servers"][0],
            name="example_files",
            server_id="pinned-id-of-example_files",
            allowed_tools=["read_file"],
        )
    )
    given["tool_scopes"]["example_files"] = {"read_file": [READ]}
    state.fails[STORE] = [403]
    result = mcp_oauth_seed.carried_out(mcp_oauth_seed.Run(given, False))
    assert result["seeded"] == []
    assert (
        "server example_files (pinned-id-of-example_files): not attempted"
        in result["report"]
    )
    assert state.stored == {}
    assert result["seeding_key_gone"] is True
    assert no_key_is_left(state)


def test_always_deletes_the_key_an_error_nobody_expected_while_storing_still_deletes_the_key(
    stand_in, kit, oauth_stand_in, monkeypatch
):
    state = stand_in.state
    state.configure()

    def broken(*_args):
        raise RuntimeError("made-up error that quotes %s" % state.minted[0])

    monkeypatch.setattr(mcp_oauth_seed.Gateway, "store_credential", broken)
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert result["failure"].startswith("The module failed: RuntimeError at broken")
    assert state.calls == [SERVERS, MINT, DELETE, STORE, KEYS]
    assert result["seeding_key_gone"] is True
    assert no_key_is_left(state)
    state.keeps_deleted_keys = True
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert result["failure"].startswith("The module failed: RuntimeError at broken")
    # What went wrong first does not hide the key that is left.
    assert "seeding key not deleted" in result["failure"]
    assert result["seeding_key_gone"] is False


def test_always_deletes_the_key_a_mint_the_gateway_refuses_made_no_key_and_seeds_nothing(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    state.fails[MINT] = [403]
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert result["problems"] == [
        "the gateway refused to make the seeding key (POST /key/generate: HTTP 403), so none was"
        " made; a delete by its name was sent all the same"
    ]
    # Not every 4xx is the gateway's own, so the delete by name is sent and the key looked for.
    assert state.calls == [SERVERS, MINT, DELETE, KEYS]
    assert state.asked_to_delete == [{"key_aliases": [result["seeding_key"]]}]
    assert (result["changed"], result["seeding_key_gone"]) == (False, True)
    assert state.stored == {}


@pytest.mark.parametrize("the_list", ["has a key without a name", "cannot be read"])
@pytest.mark.parametrize("status", [400, 403, 429])
def test_always_deletes_the_key_a_refused_mint_says_one_thing_whatever_the_list_of_keys_is_like(
    stand_in, kit, oauth_stand_in, the_list, status
):
    # F13 of review round 3: "none was made" came joined to "may exist ... Delete it".
    state = stand_in.state
    state.configure()
    state.fails[MINT] = [status]
    if the_list == "cannot be read":
        state.fails[KEYS] = [500]
    else:
        state.hides.add("key names")
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert result["failure"] == (
        "Nothing was seeded: the gateway refused to make the seeding key (POST /key/generate:"
        " HTTP %d), so none was made; a delete by its name was sent all the same." % status
    )
    said = json.dumps(result)
    for words in ("may exist", "exists", "Delete it", "not deleted"):
        assert words not in said
    # The list ruled nothing out, so nothing is said to be gone.
    assert result["seeding_key_gone"] is False
    assert state.calls == [SERVERS, MINT, DELETE, KEYS]
    assert state.asked_to_delete == [{"key_aliases": [result["seeding_key"]]}]
    assert (state.minted, state.stored) == ([], {})


def test_always_deletes_the_key_a_mint_answered_4xx_whose_key_is_listed_all_the_same_is_not_deleted(
    stand_in, kit, oauth_stand_in, monkeypatch
):
    # A 4xx that was not the gateway's own word (a 408 of something in front of it): the key was
    # made. The delete by name is sent, and a list that shows the name is "not deleted".
    state = stand_in.state
    state.configure()
    state.keeps_deleted_keys = True
    mint = mcp_oauth_seed.Gateway.mint_key

    def made_and_answered_408(self, body):
        mint(self, body)
        raise mcp_oauth_seed.GatewayError("POST /key/generate: HTTP 408", 408)

    monkeypatch.setattr(mcp_oauth_seed.Gateway, "mint_key", made_and_answered_408)
    result = carried_out(stand_in, kit, oauth_stand_in)
    wrong = not_deleted(result, state)
    assert "exists: the gateway refused to make it (POST /key/generate: HTTP 408)" in wrong
    assert "the gateway's list of keys still shows it" in wrong
    assert state.asked_to_delete == [{"key_aliases": [result["seeding_key"]]}]
    assert not no_key_is_left(state)
    # And when the delete by name works, the key the 408 hid is gone and said to be.
    state.keeps_deleted_keys = False
    for token in [each for each, row in state.keys.items() if row.get("metadata")]:
        del state.keys[token]
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert "not deleted" not in result["failure"]
    assert result["seeding_key_gone"] is True
    assert no_key_is_left(state)


def test_always_deletes_the_key_a_mint_nobody_confirmed_is_deleted_by_its_name_and_looked_for(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    # The gateway makes the key and then fails to say so: its value is never read.
    state.breaks[MINT] = ["an error"]
    result = carried_out(stand_in, kit, oauth_stand_in)
    name = result["seeding_key"]
    assert state.asked_to_delete == [{"key_aliases": [name]}]
    assert no_key_is_left(state)
    assert result["problems"] == [
        "the gateway did not confirm making the seeding key %s (POST /key/generate: HTTP 500);"
        " no key of that name is listed now" % name
    ]
    assert result["seeding_key_gone"] is True
    assert (result["seeded"], state.stored) == ([], {})
    assert result["changed"] is True
    assert STORE not in state.calls


def test_always_deletes_the_key_a_mint_nobody_confirmed_whose_key_stays_is_said_by_its_name(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    state.breaks[MINT] = ["no answer"]
    state.keeps_deleted_keys = True
    result = carried_out(stand_in, kit, oauth_stand_in)
    wrong = not_deleted(result, state)
    assert "may exist: the gateway did not confirm making it" in wrong
    assert "a delete by its name answered HTTP 200" in wrong
    assert "the gateway's list of keys still shows it" in wrong
    assert state.stored == {}


def test_always_deletes_the_key_a_mint_nobody_confirmed_and_a_list_nobody_can_read_fails_closed(
    stand_in, kit, oauth_stand_in
):
    state = stand_in.state
    state.configure()
    state.breaks[MINT] = ["an error"]
    state.fails[("GET", "/key/list")] = [500]
    result = carried_out(stand_in, kit, oauth_stand_in)
    wrong = not_deleted(result, state)
    assert "the gateway's list of keys could not be read" in wrong


def test_keeps_values_out_of_sight_an_oauth_server_that_quotes_what_it_was_sent_is_not_quoted(
    stand_in, kit, oauth_stand_in
):
    stand_in.state.configure()
    oauth_stand_in.state.refuses = "refresh"
    oauth_stand_in.state.error_code = fake_oauth.REFRESH
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert result["failure"] != ""
    oauth_stand_in.state.refuses = None
    oauth_stand_in.state.fails[("GET", "/userinfo")] = [500]
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert result["failure"] != ""


def test_keeps_values_out_of_sight_the_seeding_key_goes_to_the_gateway_and_nowhere_else(
    stand_in, kit, oauth_stand_in, elsewhere
):
    state = stand_in.state
    state.configure()
    state.redirects[STORE] = elsewhere.url + STORE[1]
    result = carried_out(stand_in, kit, oauth_stand_in)
    # The store was not followed elsewhere: it failed, and the key was deleted all the same.
    assert elsewhere.state.calls == []
    assert result["seeded"] == []
    assert DELETE in state.calls
    for headers in oauth_stand_in.state.headers:
        assert kit.MASTER not in json.dumps(headers)


def test_keeps_values_out_of_sight_the_module_marks_its_values_and_fails_with_its_own_words(
    stand_in, kit, oauth_stand_in, capsys, monkeypatch
):
    monkeypatch.setattr(mcp_oauth_seed.signal, "signal", lambda *args: None)
    stand_in.state.configure()
    spec = mcp_oauth_seed.argument_spec()
    for name in ("master_key", "credentials"):
        assert spec[name]["no_log"] is True, name
        assert spec[name]["required"] is True, name
        assert "default" not in spec[name], name
    stand_in.state.keeps_deleted_keys = True
    with patch_module_args(params(kit, stand_in.url, oauth_stand_in)):
        with pytest.raises(SystemExit) as stopped:
            mcp_oauth_seed.main()
    printed = capsys.readouterr().out
    answer = json.loads(printed)
    assert stopped.value.code == 1
    assert answer["failed"] is True
    assert answer["msg"] == answer["failure"]
    assert "seeding key not deleted" in answer["msg"]
    for value in secret_values(stand_in, kit, oauth_stand_in):
        assert value not in printed
    with patch_module_args(
        dict(params(kit, stand_in.url, oauth_stand_in), _ansible_check_mode=True)
    ):
        with pytest.raises(SystemExit) as stopped:
            mcp_oauth_seed.main()
    printed = capsys.readouterr().out
    assert stopped.value.code == 0
    assert json.loads(printed)["would_seed"] == ["example_mail"]
    for value in secret_values(stand_in, kit, oauth_stand_in):
        assert value not in printed


# ---- review round 1 (https://github.com/code-is-magic/ansible-collection-litellm/issues/12) ----


def nothing_reached_the_gateway(state):
    return state.calls == [] and state.stored == {} and state.minted == []


@pytest.mark.parametrize("check", [False, True])
def test_checks_before_it_seeds_a_refresh_token_the_oauth_server_replaces_stops_before_the_gateway(
    stand_in, kit, oauth_stand_in, check
):
    # F1: the seed stored the token that had just stopped working, and said it had worked.
    state = stand_in.state
    state.configure()
    oauth_stand_in.state.rotates = "new"
    result = carried_out(stand_in, kit, oauth_stand_in, check=check)
    (replacement,) = oauth_stand_in.state.refresh_tokens
    assert replacement not in json.dumps(result)
    assert result["problems"] == ["credential mail: %s" % mcp_oauth_seed.oauth.ROTATED]
    assert "Providers that rotate refresh tokens are not supported" in result["failure"]
    assert (
        "https://github.com/code-is-magic/ansible-collection-litellm/issues/13"
        in result["failure"]
    )
    assert "nothing was asked of the gateway" in result["failure"]
    assert nothing_reached_the_gateway(state)
    assert (result["changed"], result["seeded"], result["would_seed"]) == (False, [], [])
    # The account is not asked for either: one request, the redeem.
    assert oauth_stand_in.state.calls == [("POST", "/token")]


def test_seeds_with_a_refresh_token_the_oauth_server_carries_back_unchanged(
    stand_in, kit, oauth_stand_in
):
    # F1: the same token back is no rotation.
    state = stand_in.state
    state.configure()
    oauth_stand_in.state.rotates = "same"
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert result["failure"] == "", result["failure"]
    assert (
        state.stored[(kit.OWNER, kit.PERSONAL_ID)]["refresh_token"]
        == fake_oauth.REFRESH
    )


def test_always_deletes_the_key_a_mint_answer_too_deep_to_read_is_deleted_by_its_name(
    stand_in, kit, oauth_stand_in
):
    # F2: RecursionError left the run by the top, and the key the gateway had made stayed.
    state = stand_in.state
    state.configure()
    state.breaks[MINT] = ["too deep"]
    result = carried_out(stand_in, kit, oauth_stand_in)
    name = result["seeding_key"]
    assert state.asked_to_delete == [{"key_aliases": [name]}]
    assert no_key_is_left(state)
    assert result["problems"] == [
        "the gateway did not confirm making the seeding key %s (POST /key/generate: the answer"
        " does not hold a key); no key of that name is listed now" % name
    ]
    assert "The module failed" not in result["failure"]
    assert state.calls == [SERVERS, MINT, DELETE, KEYS]


def test_always_deletes_the_key_an_error_nobody_expected_while_minting_still_deletes_by_name(
    stand_in, kit, oauth_stand_in, monkeypatch
):
    # F2: after the mint request was sent, no exception of any kind leaves without the delete.
    state = stand_in.state
    state.configure()
    mint = mcp_oauth_seed.Gateway.mint_key

    def broken(self, body):
        mint(self, body)
        raise RuntimeError("made-up error that quotes %s" % state.minted[0])

    monkeypatch.setattr(mcp_oauth_seed.Gateway, "mint_key", broken)
    result = carried_out(stand_in, kit, oauth_stand_in)
    name = result["seeding_key"]
    assert state.asked_to_delete == [{"key_aliases": [name]}]
    assert no_key_is_left(state)
    assert result["problems"] == [
        "the gateway did not confirm making the seeding key %s (POST /key/generate:"
        " RuntimeError); no key of that name is listed now" % name
    ]
    assert (result["seeded"], state.stored) == ([], {})


def test_always_deletes_the_key_a_list_of_keys_too_deep_to_read_is_no_proof_of_anything(
    stand_in, kit, oauth_stand_in
):
    # F2: the same pattern where the list of keys is read.
    state = stand_in.state
    state.configure()
    state.breaks[MINT] = ["an error"]
    state.breaks[KEYS] = ["too deep"]
    result = carried_out(stand_in, kit, oauth_stand_in)
    wrong = not_deleted(result, state)
    assert "the gateway's list of keys could not be read" in wrong
    assert "The module failed" not in result["failure"]


def test_always_deletes_the_key_a_store_answer_too_deep_to_read_is_not_confirmed_and_the_key_goes(
    stand_in, kit, oauth_stand_in
):
    # F2: the same pattern where a store's answer is read.
    state = stand_in.state
    state.configure()
    state.breaks[STORE] = ["too deep"]
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert "did not confirm storing its credential" in result["failure"]
    assert "The module failed" not in result["failure"]
    assert result["seeding_key_gone"] is True
    assert no_key_is_left(state)


def unanswered_proof(monkeypatch):
    """The deleted key is presented, and the answer is lost: the list of keys has to say."""
    route = mcp_oauth_seed.Gateway.credential_route

    def unanswered(self, server_id, key):
        route(self, server_id, key)

    monkeypatch.setattr(mcp_oauth_seed.Gateway, "credential_route", unanswered)


def test_always_deletes_the_key_a_key_that_is_left_and_listed_without_its_name_is_found_by_its_id(
    stand_in, kit, oauth_stand_in, monkeypatch
):
    # F3: "no row of this name" passed for gone, and the key was there under no name.
    state = stand_in.state
    state.configure()
    state.keeps_deleted_keys = True
    state.hides.add("key names")
    unanswered_proof(monkeypatch)
    result = carried_out(stand_in, kit, oauth_stand_in)
    wrong = not_deleted(result, state)
    assert (
        "the gateway's list of keys still shows it, by its id and without its name"
        in wrong
    )
    assert not no_key_is_left(state)


def test_always_deletes_the_key_other_keys_without_a_name_do_not_fail_a_key_ruled_out_by_its_id(
    stand_in, kit, oauth_stand_in, monkeypatch
):
    # F3: other keys have no name, and rightly. The id rules this one out.
    state = stand_in.state
    state.configure()
    state.hides.add("key names")
    unanswered_proof(monkeypatch)
    result = carried_out(stand_in, kit, oauth_stand_in)
    assert result["failure"] == "", result["failure"]
    assert result["seeding_key_gone"] is True
    assert state.calls[-1] == KEYS
    assert no_key_is_left(state)


def test_always_deletes_the_key_a_mint_nobody_confirmed_is_not_gone_by_a_list_with_nameless_keys(
    stand_in, kit, oauth_stand_in
):
    # F3: without the key's value there is its name alone, and a row without a name proves nothing.
    state = stand_in.state
    state.configure()
    state.breaks[MINT] = ["an error"]
    state.keeps_deleted_keys = True
    state.hides.add("key names")
    result = carried_out(stand_in, kit, oauth_stand_in)
    wrong = not_deleted(result, state)
    assert "the gateway's list of keys holds a key without a name" in wrong
    assert not no_key_is_left(state)


@pytest.mark.parametrize("tool_scopes", [{}, {"search_threads": [READ]}])
def test_checks_before_it_seeds_a_server_without_allowed_tools_is_refused_and_nobody_is_asked(
    stand_in, kit, oauth_stand_in, tool_scopes
):
    # F4: with no allowed tool and a mapping of {}, the scope check passed with nothing checked.
    state = stand_in.state
    state.configure()
    given = params(kit, stand_in.url, oauth_stand_in)
    given["servers"][0]["allowed_tools"] = []
    result = carried_out(
        stand_in,
        kit,
        oauth_stand_in,
        servers=given["servers"],
        tool_scopes={kit.PERSONAL: tool_scopes},
    )
    assert result["problems"] == [
        "server example_mail: allowed_tools is empty, so the scope of no tool of it can be"
        " checked: name the tools the gateway serves of it"
    ]
    assert nothing_reached_the_gateway(state)
    assert oauth_stand_in.state.calls == []
    spec = mcp_oauth_seed.argument_spec()["servers"]["options"]["allowed_tools"]
    assert spec["required"] is True and "default" not in spec


# ---- review round 2: a signal to end the run, delivered as the system delivers one ----

SIGNALS = [signal.SIGTERM, signal.SIGHUP]


@pytest.fixture
def signalled():
    """Leave SIGTERM and SIGHUP as they were found, whatever a test let a run take."""
    found = {each: signal.getsignal(each) for each in SIGNALS}
    yield
    for each, handler in found.items():
        signal.signal(each, handler)


def deliver(signum, run=None):
    """Send this process ``signum`` as the system does, to its main thread, where the module's
    handler runs. With ``run``, come back once the run has recorded it; without, once the main
    thread has had the time to take it."""
    signal.pthread_kill(threading.main_thread().ident, signum)
    if run is None:
        time.sleep(0.3)
    until = time.monotonic() + 10
    while run is not None and run.interrupted is None and time.monotonic() < until:
        time.sleep(0.01)


def taking_signals(stand_in, kit, oauth, **changed):
    """A run with the module's own handlers installed, as ``main`` installs them."""
    run = mcp_oauth_seed.Run(params(kit, stand_in.url, oauth, **changed), False)
    mcp_oauth_seed.take_signals(run)
    return run


def ended(run, stand_in, kit, oauth, signum):
    """Carry ``run`` out. It failed saying that it was ended from outside, said no value, and what
    it says of the seeding key is what the stand-in has."""
    state = stand_in.state
    result = mcp_oauth_seed.carried_out(run)
    said = json.dumps(result)
    for value in secret_values(stand_in, kit, oauth):
        assert value not in said
    assert not HASH_SHAPED.search(said)
    assert "The run was ended from outside (signal %d)" % signum in result["failure"]
    assert "The module failed" not in result["failure"]
    assert result["problems"] != []
    # The truth of the stand-in: gone is said exactly when no key of this run is left there.
    assert result["seeding_key_gone"] is no_key_is_left(state)
    if not no_key_is_left(state):
        assert "seeding key not deleted" in result["failure"]
    # Nothing was stored once the signal was recorded.
    assert (result["seeded"], state.stored) == ([], {})
    return result


@pytest.mark.parametrize("signum", SIGNALS)
@pytest.mark.parametrize("delete_works", [True, False])
def test_ended_from_outside_while_the_mint_is_under_way_and_then_answered_the_key_is_deleted(
    stand_in, kit, oauth_stand_in, signalled, signum, delete_works
):
    # F9 (a): the signal comes while the request that makes the key is in flight.
    state = stand_in.state
    state.configure()
    state.keeps_deleted_keys = not delete_works
    run = taking_signals(stand_in, kit, oauth_stand_in)
    state.on_request[MINT] = lambda: deliver(signum, run)
    result = ended(run, stand_in, kit, oauth_stand_in, signum)
    assert run.interrupted == signum
    assert len(state.minted) == 1
    assert state.asked_to_delete == [{"keys": [state.minted[0]]}]
    # No store with a credential: the one request to the credential route is the proof, empty.
    assert state.calls[:4] == [SERVERS, MINT, DELETE, STORE]
    assert no_key_is_left(state) is delete_works
    assert (
        "server example_mail (pinned-id-of-example_mail): not attempted, the run was ended from"
        " outside"
    ) in result["report"]


@pytest.mark.parametrize("signum", SIGNALS)
@pytest.mark.parametrize("answer", ["an error", "too deep", "no answer"])
@pytest.mark.parametrize("delete_works", [True, False])
def test_ended_from_outside_while_a_mint_nobody_confirms_is_under_way_the_key_is_deleted_by_name(
    stand_in, kit, oauth_stand_in, signalled, signum, answer, delete_works
):
    # F9 (b): the same, and the gateway makes the key and answers 500, or what cannot be read.
    state = stand_in.state
    state.configure()
    state.keeps_deleted_keys = not delete_works
    state.breaks[MINT] = [answer]
    run = taking_signals(stand_in, kit, oauth_stand_in)
    state.on_request[MINT] = lambda: deliver(signum, run)
    result = ended(run, stand_in, kit, oauth_stand_in, signum)
    assert len(state.minted) == 1
    assert state.asked_to_delete == [{"key_aliases": [result["seeding_key"]]}]
    assert state.calls == [SERVERS, MINT, DELETE, KEYS]
    assert no_key_is_left(state) is delete_works


@pytest.mark.parametrize("signum", SIGNALS)
@pytest.mark.parametrize("delete_works", [True, False])
def test_ended_from_outside_right_after_the_mint_returned_and_before_the_store_the_key_is_deleted(
    stand_in, kit, oauth_stand_in, signalled, signum, delete_works, monkeypatch
):
    # F9 (c): the transition between the mint and the store, which no guard covered.
    state = stand_in.state
    state.configure()
    state.keeps_deleted_keys = not delete_works
    run = taking_signals(stand_in, kit, oauth_stand_in)
    mint = mcp_oauth_seed.Gateway.mint_key

    def minted_and_then_signalled(self, body):
        value = mint(self, body)
        deliver(signum, run)  # the real signal, taken by the module's handler
        return value

    monkeypatch.setattr(mcp_oauth_seed.Gateway, "mint_key", minted_and_then_signalled)
    result = ended(run, stand_in, kit, oauth_stand_in, signum)
    assert run.interrupted == signum
    assert state.asked_to_delete == [{"keys": [state.minted[0]]}]
    assert state.calls[:4] == [SERVERS, MINT, DELETE, STORE]
    assert no_key_is_left(state) is delete_works
    assert result["seeding_key"] in result["failure"]


@pytest.mark.parametrize("signum", SIGNALS)
def test_ended_from_outside_while_a_credential_is_stored_the_next_is_not_started_and_the_key_goes(
    stand_in, kit, oauth_stand_in, signalled, signum
):
    # F9: a recorded signal is acted on at the next safe point, and the cleanup still runs.
    state = stand_in.state
    state.configure()
    state.configure("example_files", "pinned-id-of-example_files", ["read_file"])
    given = params(kit, stand_in.url, oauth_stand_in)
    given["servers"].append(
        dict(
            given["servers"][0],
            name="example_files",
            server_id="pinned-id-of-example_files",
            allowed_tools=["read_file"],
        )
    )
    given["tool_scopes"]["example_files"] = {"read_file": [READ]}
    run = taking_signals(
        stand_in,
        kit,
        oauth_stand_in,
        servers=given["servers"],
        tool_scopes=given["tool_scopes"],
    )
    state.on_request[STORE] = lambda: deliver(signum, run)
    result = mcp_oauth_seed.carried_out(run)
    assert "The run was ended from outside (signal %d)" % signum in result["failure"]
    # The store that was under way was let finish; the next one was never sent.
    assert result["seeded"] == ["example_mail"]
    assert list(state.stored) == [(kit.OWNER, kit.PERSONAL_ID)]
    assert (
        "server example_files (pinned-id-of-example_files): not attempted, the run was ended"
        " from outside"
    ) in result["report"]
    assert result["seeding_key_gone"] is True
    assert no_key_is_left(state)


@pytest.mark.parametrize("signum", SIGNALS)
def test_ended_from_outside_while_the_key_is_deleted_the_delete_and_the_look_go_on_to_their_end(
    stand_in, kit, oauth_stand_in, signalled, signum
):
    state = stand_in.state
    state.configure()
    run = taking_signals(stand_in, kit, oauth_stand_in)
    state.on_request[DELETE] = lambda: deliver(signum, run)
    result = mcp_oauth_seed.carried_out(run)
    assert result["seeding_key_gone"] is True
    assert no_key_is_left(state)
    assert result["seeded"] == ["example_mail"]
    assert (
        "The run was ended from outside (signal %d) before it was done; the seeding key %s was"
        " looked for and is gone" % (signum, result["seeding_key"])
    ) in result["failure"]


@pytest.mark.parametrize("signum", SIGNALS)
def test_ended_from_outside_before_the_mint_while_the_gateway_is_asked_no_further_request_is_sent(
    stand_in, kit, oauth_stand_in, signalled, signum
):
    # F10: the signal was taken for "no answer" by what catches every error of a request.
    state = stand_in.state
    state.configure()
    run = taking_signals(stand_in, kit, oauth_stand_in)
    state.on_request[SERVERS] = lambda: deliver(signum) or "no answer"
    result = mcp_oauth_seed.carried_out(run)
    assert result["failure"] == (
        "The run was ended from outside (signal %d) before it was done." % signum
    )
    assert result["problems"] == [result["failure"].rstrip(".")]
    assert state.calls == [SERVERS]
    assert (result["seeding_key"], result["seeding_key_gone"]) == ("", False)
    assert (result["changed"], state.minted, state.stored) == (False, [], {})


@pytest.mark.parametrize("signum", SIGNALS)
def test_ended_from_outside_while_a_token_is_redeemed_the_next_credential_is_not_redeemed(
    stand_in, kit, oauth_stand_in, signalled, signum
):
    # F10: the redeem loop said "no answer (Stop)" of this credential and went on to the next.
    state = stand_in.state
    state.configure()
    state.configure("example_files", "pinned-id-of-example_files", ["read_file"])
    given = params(kit, stand_in.url, oauth_stand_in)
    given["servers"].append(
        dict(
            given["servers"][0],
            name="example_files",
            server_id="pinned-id-of-example_files",
            allowed_tools=["read_file"],
            credential="files",
        )
    )
    given["credentials"]["files"] = dict(given["credentials"]["mail"])
    given["tool_scopes"]["example_files"] = {"read_file": [READ]}
    run = taking_signals(
        stand_in,
        kit,
        oauth_stand_in,
        servers=given["servers"],
        credentials=given["credentials"],
        tool_scopes=given["tool_scopes"],
    )
    token = ("POST", "/token")
    oauth_stand_in.state.on_request[token] = lambda: deliver(signum) or "no answer"
    result = mcp_oauth_seed.carried_out(run)
    assert result["failure"] == (
        "The run was ended from outside (signal %d) before it was done." % signum
    )
    assert oauth_stand_in.state.calls == [token]
    assert state.calls == []
    assert (result["seeding_key"], result["seeding_key_gone"]) == ("", False)


def test_always_deletes_the_key_the_module_takes_sigterm_and_sighup_for_the_length_of_the_run(
    stand_in, kit, oauth_stand_in, capsys, monkeypatch
):
    # F7: as the module is run, both signals end in Run.ended and not in the default action.
    stand_in.state.configure()
    taken = {}
    monkeypatch.setattr(
        mcp_oauth_seed.signal,
        "signal",
        lambda signum, handler: taken.update({signum: handler}),
    )
    with patch_module_args(
        dict(params(kit, stand_in.url, oauth_stand_in), _ansible_check_mode=True)
    ):
        with pytest.raises(SystemExit):
            mcp_oauth_seed.main()
    capsys.readouterr()
    assert sorted(taken) == sorted(SIGNALS)
    # That run asked for no key, so a signal ends it where it is.
    with pytest.raises(mcp_oauth_seed.Ended) as stopped:
        taken[signal.SIGTERM](signal.SIGTERM, None)
    assert "ended from outside" in str(stopped.value)
