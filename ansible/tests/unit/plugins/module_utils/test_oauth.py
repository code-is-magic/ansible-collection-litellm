# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""module_utils/oauth.py against a stand-in OAuth server (tests/unit/fake_oauth.py).

Each test's name begins with the point it proves:

- ``scope_problems``: every branch of its contract, one test each.
- ``url_problem`` and ``redirect_problem``: which addresses may be sent a credential.
- ``consent``: the PKCE pair and the address a person gives consent at.
- ``redeem``, ``exchange`` and ``account_of``: what they send, what they return, and that an
  error says the step and the kind of failure and never a value.

The stand-in quotes back everything it was sent in every error, so ``said`` below fails on any of
it in an error's text.
"""

from __future__ import annotations

import base64
import hashlib
import json
import urllib.parse

import pytest
from ansible_collections.richard_lynch.litellm.plugins.module_utils import oauth
from ansible_collections.richard_lynch.litellm.tests.unit import fake_oauth

# The stand-in as a fixture of this file: pytest finds it by this name.
oauth_stand_in = fake_oauth.oauth_stand_in

READ = "https://scopes.example.com/things.read"
WRITE = "https://scopes.example.com/things.write"
SERVERS = [{"name": "example_tools", "allowed_tools": ["list_things", "add_thing"]}]
TOOL_SCOPES = {
    "example_tools": {
        "list_things": [READ],
        "add_thing": [READ, WRITE],
        "delete_thing": ["https://scopes.example.com/things.delete"],
    }
}
VERIFIER = "made-up-verifier-000000000000000000000000000000"


def said(server, error, *more):
    """The text of ``error``, which holds nothing the stand-in has or was sent."""
    text = str(error)
    for value in (*server.state.secrets(), VERIFIER, *more):
        assert value not in text, text
    for account in (fake_oauth.ACCOUNT, fake_oauth.OTHER_ACCOUNT):
        assert account not in text.lower(), text
    return text


def redeemed(server, **changed):
    given = {
        "token_url": server.token_url,
        "client_id": fake_oauth.CLIENT_ID,
        "client_secret": fake_oauth.CLIENT_SECRET,
        "refresh_token": fake_oauth.REFRESH,
        "timeout": 10,
    }
    given.update(changed)
    return oauth.redeem(**given)


def a_code(server, scopes=None, redirect_uri="http://127.0.0.1:8765/callback"):
    """A code the stand-in gave for ``VERIFIER``, as after a consent."""
    digest = hashlib.sha256(VERIFIER.encode()).digest()
    code = server.state.make("code")
    server.state.codes[code] = {
        "challenge": base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
        "redirect_uri": redirect_uri,
        "scopes": list(fake_oauth.SCOPES if scopes is None else scopes),
    }
    return code


def exchanged(server, code, **changed):
    given = {
        "token_url": server.token_url,
        "client_id": fake_oauth.CLIENT_ID,
        "client_secret": fake_oauth.CLIENT_SECRET,
        "code": code,
        "verifier": VERIFIER,
        "redirect_uri": "http://127.0.0.1:8765/callback",
        "timeout": 10,
    }
    given.update(changed)
    return oauth.exchange(**given)


def test_scope_problems_none_when_every_allowed_tools_scope_is_granted():
    assert oauth.scope_problems(SERVERS, TOOL_SCOPES, [WRITE, READ, "openid"]) == []


def test_scope_problems_an_allowed_tool_whose_scope_is_not_granted_is_named_with_the_scope():
    assert oauth.scope_problems(SERVERS, TOOL_SCOPES, [READ]) == [
        "server example_tools: the tool add_thing needs the scope %s, which the token was not"
        " granted" % WRITE
    ]


def test_scope_problems_every_missing_scope_of_every_tool_gets_a_line():
    problems = oauth.scope_problems(SERVERS, TOOL_SCOPES, ["openid"])
    assert [line.partition(" needs the scope ")[0] for line in problems] == [
        "server example_tools: the tool list_things",
        "server example_tools: the tool add_thing",
        "server example_tools: the tool add_thing",
    ]
    assert [READ in line for line in problems] == [True, True, False]


def test_scope_problems_a_tool_that_is_not_allowed_is_not_asked_for():
    # delete_thing is mapped and its scope is not granted, but the server does not serve it.
    assert oauth.scope_problems(SERVERS, TOOL_SCOPES, [READ, WRITE]) == []


def test_scope_problems_an_allowed_tool_with_no_entry_fails_closed():
    servers = [{"name": "example_tools", "allowed_tools": ["list_things", "new_tool"]}]
    assert oauth.scope_problems(servers, TOOL_SCOPES, [READ, WRITE]) == [
        "server example_tools: the tool new_tool has no entry in tool_scopes, so the scope it"
        " needs is not known (an entry of [] says that it needs none)"
    ]


def test_scope_problems_an_entry_of_no_scopes_means_the_tool_needs_none():
    servers = [{"name": "example_tools", "allowed_tools": ["ping"]}]
    assert oauth.scope_problems(servers, {"example_tools": {"ping": []}}, []) == []


@pytest.mark.parametrize(
    "tool_scopes", [{}, {"other_tools": {}}, None, {"example_tools": []}]
)
def test_scope_problems_a_server_with_no_entry_fails_closed(tool_scopes):
    assert oauth.scope_problems(SERVERS, tool_scopes, [READ, WRITE]) == [
        "server example_tools: no entry in tool_scopes, so the scope of none of its tools is known"
    ]


def test_scope_problems_scopes_that_could_not_be_read_fail_closed():
    assert oauth.scope_problems(SERVERS, TOOL_SCOPES, None) == [
        "the token's scopes could not be read, so no tool's scope is seen to be granted"
    ]
    # Also when no server is asked about: a check that could not run is not a pass.
    assert len(oauth.scope_problems([], {}, None)) == 1


def test_scope_problems_scopes_that_could_not_be_read_still_name_what_is_not_mapped():
    servers = SERVERS + [{"name": "other_tools", "allowed_tools": ["a_tool"]}]
    problems = oauth.scope_problems(
        servers, {"example_tools": {"list_things": [READ]}}, None
    )
    assert len(problems) == 3
    assert "the tool add_thing has no entry" in problems[1]
    assert problems[2].startswith("server other_tools: no entry in tool_scopes")


@pytest.mark.parametrize("allowed", [[], None])
@pytest.mark.parametrize("mapped", [{}, {"list_things": []}, None])
def test_scope_problems_a_server_of_which_no_tool_was_checked_never_passes(
    allowed, mapped
):
    # F4 of review round 1: with no allowed tool and a mapping of {}, nothing was checked and
    # nothing was said. A server is never passed with nothing checked, whatever is mapped for it.
    servers = [{"name": "example_tools", "allowed_tools": allowed}]
    tool_scopes = TOOL_SCOPES if mapped is None else {"example_tools": mapped}
    assert oauth.scope_problems(servers, tool_scopes, [READ, WRITE, "all"]) == [
        "server example_tools: allowed_tools is empty, so the scope of no tool of it was checked:"
        " name the tools the gateway serves of it"
    ]
    assert oauth.scope_problems([{"name": "example_tools"}], TOOL_SCOPES, [READ]) != []


@pytest.mark.parametrize("entry", ["a scope", None, [READ, 7], [""], {"scope": READ}])
def test_scope_problems_an_entry_that_is_not_a_list_of_scopes_fails_closed(entry):
    servers = [{"name": "example_tools", "allowed_tools": ["list_things"]}]
    assert oauth.scope_problems(
        servers, {"example_tools": {"list_things": entry}}, [READ]
    ) == [
        "server example_tools: the entry of the tool list_things in tool_scopes is not a list of"
        " scopes"
    ]


def test_scope_problems_each_server_is_checked_against_its_own_entry():
    servers = [
        {"name": "example_tools", "allowed_tools": ["list_things"]},
        {"name": "other_tools", "allowed_tools": ["list_things"]},
    ]
    tool_scopes = {
        "example_tools": {"list_things": [READ]},
        "other_tools": {"list_things": [WRITE]},
    }
    assert oauth.scope_problems(servers, tool_scopes, [READ]) == [
        "server other_tools: the tool list_things needs the scope %s, which the token was not"
        " granted" % WRITE
    ]


@pytest.mark.parametrize(
    "url",
    [
        "https://auth.example.com/token",
        "https://auth.example.com:8443/token?tenant=one",
        "http://127.0.0.1:4000/token",
        "http://localhost/token",
        "http://[::1]:4000/token",
    ],
)
def test_url_problem_none_for_https_and_for_http_on_a_loopback_host(url):
    assert oauth.url_problem("token_url", url) is None


@pytest.mark.parametrize(
    "url",
    [
        "http://auth.example.com/token",
        "http://192.0.2.10/token",
        "http://127.0.0.1.example.com/token",
        "http://localhost.example.com/token",
        "https://user:word@auth.example.com/token",
        "https://user@auth.example.com/token",
        "http://user@127.0.0.1/token",
        "ftp://127.0.0.1/token",
        "//auth.example.com/token",
        "auth.example.com/token",
        "https:///token",
        "https://auth.example.com:port/token",
        "https://auth.example.com/token#part",
        "",
        None,
        7,
    ],
)
def test_url_problem_a_line_for_an_address_a_credential_would_cross_the_network_to_in_clear(
    url,
):
    problem = oauth.url_problem("token_url", url)
    assert problem.startswith(
        "token_url: the address must be https://, or http:// only on a"
    )
    # The address itself is not said: it can hold a login.
    assert "word" not in problem and "example.com" not in problem


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8765/callback",
        "http://localhost:8765/",
        "http://127.0.0.1:1/a/b",
    ],
)
def test_redirect_problem_none_for_http_on_this_machine_with_a_port_and_a_path(url):
    assert oauth.redirect_problem("redirect_uri", url) is None


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1:8765/callback",
        "http://127.0.0.1/callback",
        "http://127.0.0.1:8765",
        "http://[::1]:8765/callback",
        "http://192.0.2.10:8765/callback",
        "http://app.example.com:8765/callback",
        "http://user@127.0.0.1:8765/callback",
        "http://127.0.0.1:8765/callback?next=1",
        "http://127.0.0.1:8765/callback?",
        "http://127.0.0.1:8765/callback#part",
        "http://127.0.0.1:port/callback",
        "http://127.0.0.1:0/callback",
        "",
        None,
    ],
)
def test_redirect_problem_a_line_for_anything_the_one_listener_would_not_be_reached_by(
    url,
):
    problem = oauth.redirect_problem("redirect_uri", url)
    assert problem.startswith(
        "redirect_uri: the redirect URI must be http:// on 127.0.0.1 or"
    )


def test_consent_the_pkce_challenge_is_the_s256_of_the_verifier_and_each_pair_is_new():
    verifier, challenge = oauth.pkce_pair()
    assert 43 <= len(verifier) <= 128
    assert set(verifier) <= set(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    )
    digest = hashlib.sha256(verifier.encode()).digest()
    assert challenge == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    assert oauth.pkce_pair()[0] != verifier


def test_consent_the_address_asks_for_a_code_with_pkce_state_and_the_providers_own_parameters():
    url = oauth.consent_url(
        "https://auth.example.com/authorize",
        "a-client",
        "http://127.0.0.1:8765/callback",
        ["openid", READ],
        "a-state",
        "a-challenge",
        {"access_type": "offline", "prompt": "consent"},
    )
    address, _mark, query = url.partition("?")
    assert address == "https://auth.example.com/authorize"
    assert dict(urllib.parse.parse_qsl(query)) == {
        "client_id": "a-client",
        "redirect_uri": "http://127.0.0.1:8765/callback",
        "response_type": "code",
        "scope": "openid " + READ,
        "state": "a-state",
        "code_challenge": "a-challenge",
        "code_challenge_method": "S256",
        "access_type": "offline",
        "prompt": "consent",
    }


def test_consent_the_address_keeps_a_query_the_authorization_endpoint_has_already():
    url = oauth.consent_url(
        "https://auth.example.com/authorize?tenant=one",
        "c",
        "http://127.0.0.1:1/",
        ["s"],
        "t",
        "h",
    )
    assert url.startswith("https://auth.example.com/authorize?tenant=one&client_id=c&")


@pytest.mark.parametrize("name", oauth.RESERVED)
def test_consent_an_extra_parameter_may_not_set_what_the_request_sets_itself(name):
    with pytest.raises(oauth.OAuthError) as stopped:
        oauth.consent_url(
            "https://auth.example.com/authorize",
            "c",
            "http://127.0.0.1:1/",
            ["s"],
            "t",
            "h",
            {name: "made-up-value-of-someone-else"},
        )
    assert (
        str(stopped.value)
        == "authorization request: an extra parameter may not set %s" % name
    )


def test_redeem_returns_the_access_token_how_long_it_lasts_and_the_scopes_sorted(
    oauth_stand_in,
):
    state = oauth_stand_in.state
    state.refresh_tokens[fake_oauth.REFRESH]["scopes"] = [
        "openid",
        WRITE,
        "email",
        READ,
    ]
    answer = redeemed(oauth_stand_in)
    assert answer == {
        "access_token": state.issued[-1],
        "expires_in": fake_oauth.LASTS,
        "scopes": ["email", READ, WRITE, "openid"],
        "refresh_token_replaced": False,
    }
    assert answer["access_token"] in state.access_tokens
    assert state.calls == [("POST", "/token")]
    assert state.forms == [
        {
            "grant_type": "refresh_token",
            "refresh_token": fake_oauth.REFRESH,
            "client_id": fake_oauth.CLIENT_ID,
            "client_secret": fake_oauth.CLIENT_SECRET,
        }
    ]
    # The secret and the token are in the body and nowhere else of the request.
    assert "?" not in state.headers[0].get("referer", "")
    assert "authorization" not in state.headers[0]


def test_redeem_an_answer_without_a_scope_gives_no_scopes_and_not_an_empty_list(
    oauth_stand_in,
):
    oauth_stand_in.state.says_scope = False
    assert redeemed(oauth_stand_in)["scopes"] is None


def test_redeem_an_answer_with_an_empty_scope_gives_an_empty_list(oauth_stand_in):
    oauth_stand_in.state.grants = []
    assert redeemed(oauth_stand_in)["scopes"] == []


def test_redeem_a_refused_grant_says_the_step_the_status_and_the_error_code_only(
    oauth_stand_in,
):
    oauth_stand_in.state.refuses = "refresh"
    with pytest.raises(oauth.OAuthError) as stopped:
        redeemed(oauth_stand_in)
    assert (
        said(oauth_stand_in, stopped.value)
        == "refresh token grant: HTTP 400 (invalid_grant)"
    )
    assert (stopped.value.status, stopped.value.code) == (400, "invalid_grant")


def test_redeem_a_wrong_client_secret_is_not_quoted_back(oauth_stand_in):
    wrong = "made-up-wrong-client-secret-00000000"
    with pytest.raises(oauth.OAuthError) as stopped:
        redeemed(oauth_stand_in, client_secret=wrong)
    assert said(oauth_stand_in, stopped.value, wrong) == (
        "refresh token grant: HTTP 401 (invalid_client)"
    )


@pytest.mark.parametrize(
    "code",
    [
        fake_oauth.CLIENT_SECRET,
        fake_oauth.REFRESH,
        "Invalid_Grant",
        "invalid grant",
        "x" * 61,
        "",
    ],
)
def test_redeem_an_error_code_of_another_shape_is_not_said_at_all(oauth_stand_in, code):
    oauth_stand_in.state.refuses = "refresh"
    oauth_stand_in.state.error_code = code
    with pytest.raises(oauth.OAuthError) as stopped:
        redeemed(oauth_stand_in)
    assert said(oauth_stand_in, stopped.value) == "refresh token grant: HTTP 400"
    assert stopped.value.code == ""


def test_redeem_an_error_of_the_server_says_its_status(oauth_stand_in):
    oauth_stand_in.state.fails[("POST", "/token")] = [503]
    with pytest.raises(oauth.OAuthError) as stopped:
        redeemed(oauth_stand_in)
    assert (
        said(oauth_stand_in, stopped.value)
        == "refresh token grant: HTTP 503 (server_error)"
    )


def test_redeem_no_answer_says_the_kind_of_failure(oauth_stand_in):
    url = oauth_stand_in.token_url
    oauth_stand_in.shutdown()
    oauth_stand_in.server_close()
    with pytest.raises(oauth.OAuthError) as stopped:
        redeemed(oauth_stand_in, token_url=url, timeout=3)
    assert str(stopped.value).startswith("refresh token grant: no answer (")
    assert stopped.value.status is None
    assert fake_oauth.CLIENT_SECRET not in str(stopped.value)


def test_redeem_a_redirect_is_not_followed_so_the_secret_goes_nowhere_else(
    oauth_stand_in,
):
    with fake_oauth.served() as elsewhere:
        oauth_stand_in.state.redirects[("POST", "/token")] = elsewhere.token_url
        with pytest.raises(oauth.OAuthError) as stopped:
            redeemed(oauth_stand_in)
        assert said(oauth_stand_in, stopped.value) == "refresh token grant: HTTP 307"
        assert elsewhere.state.calls == []


@pytest.mark.parametrize(
    "url",
    [
        "http://auth.example.com/token",
        "http://192.0.2.10/token",
        "ftp://127.0.0.1/token",
    ],
)
def test_redeem_an_address_in_clear_is_refused_before_anything_is_sent(url):
    with pytest.raises(oauth.OAuthError) as stopped:
        oauth.redeem(
            url, fake_oauth.CLIENT_ID, fake_oauth.CLIENT_SECRET, fake_oauth.REFRESH, 1
        )
    assert str(stopped.value).startswith(
        "refresh token grant: the address must be https://"
    )


def test_exchange_returns_the_refresh_token_with_what_redeem_returns(oauth_stand_in):
    state = oauth_stand_in.state
    answer = exchanged(oauth_stand_in, a_code(oauth_stand_in, ["openid", READ]))
    assert sorted(answer) == ["access_token", "expires_in", "refresh_token", "scopes"]
    assert answer["scopes"] == [READ, "openid"]
    assert answer["refresh_token"] in state.refresh_tokens
    assert answer["access_token"] in state.access_tokens
    assert state.forms[0]["code_verifier"] == VERIFIER
    assert state.forms[0]["grant_type"] == "authorization_code"
    assert state.forms[0]["redirect_uri"] == "http://127.0.0.1:8765/callback"


def test_exchange_an_answer_without_a_refresh_token_says_so_with_none(oauth_stand_in):
    oauth_stand_in.state.gives_refresh = False
    assert exchanged(oauth_stand_in, a_code(oauth_stand_in))["refresh_token"] is None


def test_exchange_an_answer_without_a_scope_gives_no_scopes(oauth_stand_in):
    oauth_stand_in.state.says_scope = False
    assert exchanged(oauth_stand_in, a_code(oauth_stand_in))["scopes"] is None


def test_exchange_a_subset_of_the_scopes_is_what_is_returned(oauth_stand_in):
    oauth_stand_in.state.grants = ["openid", "email"]
    assert exchanged(oauth_stand_in, a_code(oauth_stand_in))["scopes"] == [
        "email",
        "openid",
    ]


@pytest.mark.parametrize(
    "changed",
    [
        {"verifier": "made-up-verifier-of-someone-else-0000000000000"},
        {"redirect_uri": "http://127.0.0.1:8766/callback"},
        {"code": "made-up-code-nobody-was-given"},
    ],
)
def test_exchange_a_refusal_says_the_step_and_the_error_code_and_quotes_nothing(
    oauth_stand_in, changed
):
    code = a_code(oauth_stand_in)
    with pytest.raises(oauth.OAuthError) as stopped:
        exchanged(oauth_stand_in, **dict({"code": code}, **changed))
    assert said(oauth_stand_in, stopped.value, *changed.values()) == (
        "authorization code grant: HTTP 400 (invalid_grant)"
    )


@pytest.mark.parametrize(
    ("answer", "problem"),
    [
        ("not JSON", "the answer is not a JSON object"),
        (["a", "list"], "the answer is not a JSON object"),
        ({"token_type": "Bearer"}, "the answer holds no access token"),
        ({"access_token": 7}, "the answer holds no access token"),
        (
            {"access_token": "made-up-token", "scope": ["a"]},
            "the answer's scope is not text",
        ),
        (
            {"access_token": "made-up-token", "refresh_token": 7},
            "the answer's refresh token is not text",
        ),
    ],
)
def test_exchange_an_answer_that_is_not_a_token_answer_is_an_error_without_its_text(
    monkeypatch, answer, problem
):
    text = answer if isinstance(answer, str) else json.dumps(answer)
    monkeypatch.setattr(oauth, "_ask", lambda *args, **kwargs: (200, text))
    with pytest.raises(oauth.OAuthError) as stopped:
        oauth.exchange(
            "https://auth.example.com/token", "c", "s", "code", "verifier", "r"
        )
    assert str(stopped.value) == "authorization code grant: %s" % problem
    assert "made-up-token" not in str(stopped.value)


@pytest.mark.parametrize(
    "lasts",
    [
        "null",
        '"soon"',
        "true",
        "-1",
        # F11 of review round 2: none of these is finite, and int() of one is an error.
        "1e999",
        "-1e999",
        "Infinity",
        "-Infinity",
        "NaN",
        # F12 of review round 3: a whole number beyond a float made math.isfinite raise.
        "1" + "0" * 400,
        "-1" + "0" * 400,
        "1000000001",
        "[3600]",
        '{"seconds": 3600}',
    ],
)
def test_redeem_a_time_that_is_not_one_is_nothing_known_and_not_an_error(
    monkeypatch, lasts
):
    text = '{"access_token": "made-up-token", "expires_in": %s}' % lasts
    monkeypatch.setattr(oauth, "_ask", lambda *args, **kwargs: (200, text))
    assert (
        oauth.redeem("https://auth.example.com/token", "c", "s", "r")["expires_in"] == 0
    )
    # The same answer to a code: one place reads both.
    exchanged = oauth.exchange(
        "https://auth.example.com/token", "c", "s", "code", "verifier", "r"
    )
    assert exchanged["expires_in"] == 0


@pytest.mark.parametrize(("lasts", "read"), [("3599", 3599), ("0", 0), ("59.9", 59)])
def test_redeem_a_time_that_is_one_is_kept_as_whole_seconds(monkeypatch, lasts, read):
    text = '{"access_token": "made-up-token", "expires_in": %s}' % lasts
    monkeypatch.setattr(oauth, "_ask", lambda *args, **kwargs: (200, text))
    assert (
        oauth.redeem("https://auth.example.com/token", "c", "s", "r")["expires_in"]
        == read
    )


def test_account_of_gives_the_email_claim_in_lowercase(oauth_stand_in):
    oauth_stand_in.state.account = " User@Example.COM "
    access = redeemed(oauth_stand_in)["access_token"]
    assert (
        oauth.account_of(oauth_stand_in.userinfo_url, access, 10) == "user@example.com"
    )
    assert oauth_stand_in.state.calls[-1] == ("GET", "/userinfo")
    assert oauth_stand_in.state.headers[-1]["authorization"] == "Bearer %s" % access


@pytest.mark.parametrize(
    ("how", "problem"),
    [
        ("no email", "userinfo: the answer names no account (no email claim)"),
        ("not JSON", "userinfo: the answer names no account (no email claim)"),
        ("an error", "userinfo: HTTP 500"),
    ],
)
def test_account_of_an_answer_that_names_no_account_is_an_error_without_its_text(
    oauth_stand_in, how, problem
):
    access = redeemed(oauth_stand_in)["access_token"]
    oauth_stand_in.state.userinfo = how
    with pytest.raises(oauth.OAuthError) as stopped:
        oauth.account_of(oauth_stand_in.userinfo_url, access, 10)
    assert said(oauth_stand_in, stopped.value, access) == problem


@pytest.mark.parametrize("verified", [True, "true"])
def test_account_of_an_address_the_answer_says_is_verified_counts(oauth_stand_in, verified):
    oauth_stand_in.state.verified = verified
    access = redeemed(oauth_stand_in)["access_token"]
    assert oauth.account_of(oauth_stand_in.userinfo_url, access, 10) == fake_oauth.ACCOUNT


@pytest.mark.parametrize("verified", [False, "false", "True", "yes", 1, 0, "", [True], {}])
def test_account_of_an_address_that_is_not_verified_is_refused_in_own_words(
    oauth_stand_in, verified
):
    oauth_stand_in.state.verified = verified
    access = redeemed(oauth_stand_in)["access_token"]
    with pytest.raises(oauth.OAuthError) as stopped:
        oauth.account_of(oauth_stand_in.userinfo_url, access, 10)
    assert said(oauth_stand_in, stopped.value, access) == (
        "userinfo: the account's address is not verified"
    )


def test_account_of_an_answer_that_does_not_say_whether_the_address_is_verified_fails_closed(
    oauth_stand_in,
):
    oauth_stand_in.state.verified = None
    access = redeemed(oauth_stand_in)["access_token"]
    with pytest.raises(oauth.OAuthError) as stopped:
        oauth.account_of(oauth_stand_in.userinfo_url, access, 10)
    assert said(oauth_stand_in, stopped.value, access) == (
        "userinfo: the answer does not say whether the account's address is verified (no"
        " email_verified claim), so it is not taken for the account's own"
    )


def test_account_of_a_token_the_server_does_not_know_is_not_quoted_back(oauth_stand_in):
    stranger = "made-up-access-token-of-a-stranger-000"
    with pytest.raises(oauth.OAuthError) as stopped:
        oauth.account_of(oauth_stand_in.userinfo_url, stranger, 10)
    assert said(oauth_stand_in, stopped.value, stranger) == "userinfo: HTTP 401"


@pytest.mark.parametrize("access", ["", None])
def test_account_of_without_an_access_token_asks_nothing(oauth_stand_in, access):
    with pytest.raises(oauth.OAuthError) as stopped:
        oauth.account_of(oauth_stand_in.userinfo_url, access, 10)
    assert str(stopped.value) == "userinfo: there is no access token to ask with"
    assert oauth_stand_in.state.calls == []


def test_account_of_an_address_in_clear_is_refused_before_the_token_is_sent():
    with pytest.raises(oauth.OAuthError) as stopped:
        oauth.account_of("http://auth.example.com/userinfo", "made-up-access-token", 1)
    assert str(stopped.value).startswith("userinfo: the address must be https://")


def test_the_stand_in_plays_a_consent_through_as_a_browser_would(oauth_stand_in):
    # What the consent module's tests rely on: asking for the consent address ends at the
    # redirect URI with a code and the state, and the code is good for the tokens once.
    with fake_oauth.served() as listener:
        redirect_uri = (
            listener.url + "/userinfo"
        )  # any address of it: only where it was asked
        digest = hashlib.sha256(VERIFIER.encode()).digest()
        url = oauth.consent_url(
            oauth_stand_in.authorization_url,
            fake_oauth.CLIENT_ID,
            redirect_uri,
            ["openid", READ],
            "made-up-state",
            base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
        )
        fake_oauth.browse(url)
        assert listener.state.calls == [("GET", "/userinfo")]
    code = list(oauth_stand_in.state.codes)[0]
    answer = exchanged(oauth_stand_in, code, redirect_uri=redirect_uri)
    assert answer["scopes"] == [READ, "openid"]
    with pytest.raises(oauth.OAuthError):
        exchanged(oauth_stand_in, code, redirect_uri=redirect_uri)


def test_redeem_a_refresh_token_the_server_replaces_is_flagged_and_the_replacement_dropped(
    oauth_stand_in,
):
    # F1 of review round 1: the replacement was dropped without a word, and the token that was
    # sent had stopped working.
    state = oauth_stand_in.state
    state.rotates = "new"
    answer = redeemed(oauth_stand_in)
    (replacement,) = state.refresh_tokens
    assert replacement != fake_oauth.REFRESH
    assert answer["refresh_token_replaced"] is True
    assert sorted(answer) == [
        "access_token",
        "expires_in",
        "refresh_token_replaced",
        "scopes",
    ]
    assert replacement not in json.dumps(answer)


def test_redeem_the_same_refresh_token_carried_back_is_not_a_replacement(
    oauth_stand_in,
):
    oauth_stand_in.state.rotates = "same"
    answer = redeemed(oauth_stand_in)
    assert answer["refresh_token_replaced"] is False
    assert "refresh_token" not in answer


def test_an_answer_nested_too_deep_to_read_is_an_error_of_its_own_words_and_no_traceback(
    oauth_stand_in,
):
    # F2 of review round 1: json.loads raises RecursionError for it, which is no ValueError.
    oauth_stand_in.state.userinfo = "too deep"
    token = redeemed(oauth_stand_in)["access_token"]
    with pytest.raises(oauth.OAuthError) as stopped:
        oauth.account_of(oauth_stand_in.userinfo_url, token, timeout=10)
    assert str(stopped.value) == "userinfo: the answer names no account (no email claim)"
