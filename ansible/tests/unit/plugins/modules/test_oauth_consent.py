# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The oauth_consent module against a stand-in OAuth server (tests/unit/fake_oauth.py).

The "browser" is the test's: ``fake_oauth.Person`` waits for the consent address in the file the
run writes it to and asks for it, and the stand-in sends it on to the run's own listener.

Each test's name begins with the point it proves:

- ``returns_the_token``: a consent that is all that was asked for gives the refresh token.
- ``refuses``: each reason for which no token is returned, by name.
- ``one_redirect``: only one GET with this run's state on the redirect path counts.
- ``url_file``: the consent address is in a file of this user's own and gone afterwards.
- ``looks_before_it_asks``: check mode listens on nothing, opens nothing and sends nothing.
- ``keeps_values_out_of_sight``: nothing it says holds a secret, a code, a token or an account.

Every run of every test passes through ``consented`` below, which fails on a value in what the
module says and on a consent address that is still in its file.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import threading
import time
import urllib.parse

import pytest
from ansible.module_utils.testing import patch_module_args
from ansible_collections.richard_lynch.litellm.plugins.module_utils import oauth
from ansible_collections.richard_lynch.litellm.plugins.modules import oauth_consent
from ansible_collections.richard_lynch.litellm.tests.unit import fake_oauth

# The stand-in as a fixture of this file: pytest finds it by this name.
oauth_stand_in = fake_oauth.oauth_stand_in

READ = "https://scopes.example.com/things.read"
WRITE = "https://scopes.example.com/things.write"
SERVERS = [{"name": "example_tools", "allowed_tools": ["list_things", "add_thing"]}]
TOOL_SCOPES = {"example_tools": {"list_things": [READ], "add_thing": [READ, WRITE]}}
ACCOUNTS = (fake_oauth.ACCOUNT, fake_oauth.OTHER_ACCOUNT)


def given(server, tmp_path, **changed):
    """The module's parameters for the stand-in, with a redirect URI on a port of the test's."""
    params = {
        "client_id": fake_oauth.CLIENT_ID,
        "client_secret": fake_oauth.CLIENT_SECRET,
        "authorization_url": server.authorization_url,
        "token_url": server.token_url,
        "userinfo_url": server.userinfo_url,
        "redirect_uri": "http://127.0.0.1:%d/callback" % fake_oauth.free_port(),
        "scopes": list(fake_oauth.SCOPES),
        "expected_account": fake_oauth.ACCOUNT,
        "url_file": str(tmp_path / "consent" / "url.txt"),
        "open_browser": False,
        "extra_authorization_params": {},
        "timeout": 20,
        "http_timeout": 10,
        "validate_certs": True,
        "servers": [],
        "tool_scopes": {},
    }
    params.update(changed)
    return params


def nothing_is_said(server, params, result):
    """No secret, code, verifier, state or token and neither account in what the module says: all
    of the result but the one field that is the refresh token."""
    said = json.dumps(
        {name: value for name, value in result.items() if name != "refresh_token"}
    )
    for value in (*server.state.secrets(), params["client_secret"]):
        assert not value or value not in said, said
    for asked in server.state.asked:
        assert asked.get("code_challenge", "no challenge") not in said
    for account in ACCOUNTS:
        assert account not in said.lower(), said
    assert not os.path.exists(params["url_file"])


def consented(server, tmp_path, person=True, check=False, opener=None, **changed):
    """One run of the module, with a person at the browser unless told otherwise. The result,
    and the person. ``person`` may be what is done with the consent address instead."""
    params = given(server, tmp_path, **changed)
    someone = None
    if person:
        someone = fake_oauth.Person(
            params["url_file"], None if person is True else person
        )
    result = oauth_consent.carried_out(oauth_consent.Run(params, check, opener))
    if someone:
        someone.join(15)
    nothing_is_said(server, params, result)
    return result, someone, params


def listening(port):
    """Whether something listens on 127.0.0.1 at ``port``."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(2)
        return probe.connect_ex(("127.0.0.1", port)) == 0


def port_of(params):
    return urllib.parse.urlsplit(params["redirect_uri"]).port


def test_returns_the_token_a_consent_as_asked_gives_the_refresh_token_and_the_scopes(
    oauth_stand_in, tmp_path
):
    state = oauth_stand_in.state
    result, person, params = consented(oauth_stand_in, tmp_path)
    assert result["failure"] == ""
    assert result["refresh_token"] in state.refresh_tokens
    assert result["refresh_token"] != fake_oauth.REFRESH
    assert result["granted_scopes"] == sorted(fake_oauth.SCOPES)
    assert (result["changed"], result["proved"], result["refusals"]) == (True, True, [])
    assert result["report"] == [
        "listen on 127.0.0.1 port %d for one redirect to /callback with this run's state, for at"
        " most 20 seconds" % port_of(params),
        "ask for 4 scopes: %s" % ", ".join(fake_oauth.SCOPES),
        "no browser was opened, as asked: the address was in url_file",
        "consent: a redirect with this run's state came, with a code",
        "token: a refresh token came back",
        "scopes: every one of the 4 asked for was granted",
        "account: the consent was given by the expected account",
        "the refresh token is returned to the caller and stored nowhere by this run; the access"
        " token was discarded",
    ]
    assert person.outcome[0] == 200
    assert "You can close this tab" in person.outcome[1]
    assert state.calls == [
        ("GET", "/authorize"),
        ("POST", "/token"),
        ("GET", "/userinfo"),
    ]
    assert not listening(port_of(params))


def test_returns_the_token_the_request_is_for_a_code_with_pkce_state_and_the_extra_parameters(
    oauth_stand_in, tmp_path
):
    extra = {"access_type": "offline", "prompt": "consent"}
    result, _person, params = consented(
        oauth_stand_in, tmp_path, extra_authorization_params=extra
    )
    assert result["failure"] == ""
    asked, form = oauth_stand_in.state.asked[0], oauth_stand_in.state.forms[0]
    assert asked["response_type"] == "code"
    assert asked["code_challenge_method"] == "S256"
    assert asked["redirect_uri"] == params["redirect_uri"]
    assert asked["scope"].split() == fake_oauth.SCOPES
    assert len(asked["state"]) >= 43
    assert (asked["access_type"], asked["prompt"]) == ("offline", "consent")
    # The secret goes to the token endpoint, in the body, and is not in the consent address.
    assert "client_secret" not in asked
    assert form["client_secret"] == fake_oauth.CLIENT_SECRET
    assert form["redirect_uri"] == params["redirect_uri"]
    assert len(form["code_verifier"]) >= 43


def test_returns_the_token_each_run_has_a_state_and_a_verifier_of_its_own(
    oauth_stand_in, tmp_path
):
    for _run in range(2):
        assert consented(oauth_stand_in, tmp_path)[0]["failure"] == ""
    asked, forms = oauth_stand_in.state.asked, oauth_stand_in.state.forms
    assert asked[0]["state"] != asked[1]["state"]
    assert asked[0]["code_challenge"] != asked[1]["code_challenge"]
    assert forms[0]["code_verifier"] != forms[1]["code_verifier"]


def test_returns_the_token_scopes_named_twice_are_asked_for_once(
    oauth_stand_in, tmp_path
):
    result, _person, _params = consented(
        oauth_stand_in, tmp_path, scopes=["openid", "email", "openid"]
    )
    assert result["failure"] == ""
    assert oauth_stand_in.state.asked[0]["scope"] == "openid email"
    assert result["granted_scopes"] == ["email", "openid"]


def test_returns_the_token_the_expected_account_counts_whatever_its_case(
    oauth_stand_in, tmp_path
):
    oauth_stand_in.state.account = "User@Example.com"
    result, _person, _params = consented(
        oauth_stand_in, tmp_path, expected_account=" USER@example.COM "
    )
    assert result["failure"] == ""


def test_returns_the_token_the_address_is_opened_in_a_browser_unless_told_not_to(
    oauth_stand_in, tmp_path
):
    opened = []

    def opener(url):
        opened.append(url)
        return True

    result, person, _params = consented(
        oauth_stand_in, tmp_path, opener=opener, open_browser=True
    )
    assert result["failure"] == ""
    assert opened == [person.address]
    assert "the address to give consent at was opened in a browser" in result["report"]
    result, _person, _params = consented(oauth_stand_in, tmp_path, opener=opener)
    assert result["failure"] == ""
    assert len(opened) == 1


def test_returns_the_token_a_machine_without_a_browser_leaves_the_address_in_the_file(
    oauth_stand_in, tmp_path
):
    result, _person, _params = consented(
        oauth_stand_in, tmp_path, opener=lambda url: False, open_browser=True
    )
    assert result["failure"] == ""
    assert (
        "no browser could be opened on this machine: the address was in url_file"
        in result["report"]
    )


class Opens:
    """A module whose run_command is the test's: what the opener was run with, and how it ends."""

    def __init__(self, ends):
        self.ends = ends
        self.ran = []

    def run_command(self, argv, **how):
        self.ran.append((argv, how))
        if isinstance(self.ends, Exception):
            raise self.ends
        if self.ends is None:
            time.sleep(30)  # an opener that stays for as long as the browser's window does
        return self.ends, "", ""


@pytest.mark.parametrize(
    ("ends", "opened"),
    [(0, True), (3, False), (FileNotFoundError("no opener"), False), (None, True)],
)
def test_returns_the_token_the_opener_is_run_through_the_module_and_not_waited_for_long(
    monkeypatch, ends, opened
):
    monkeypatch.setattr(oauth_consent, "OPENS", 0.2)
    module = Opens(ends)
    url = "https://auth.example.com/authorize?state=made-up"
    assert oauth_consent.open_in_browser(module, url) is opened
    argv, how = module.ran[0]
    assert argv[0] in ("open", "xdg-open")
    assert argv[1:] == [url]
    assert how == {"handle_exceptions": False}


def test_returns_the_token_a_run_that_is_given_no_opener_opens_nothing(oauth_stand_in, tmp_path):
    result, _person, _params = consented(oauth_stand_in, tmp_path, open_browser=True)
    assert result["failure"] == ""
    assert (
        "no browser could be opened on this machine: the address was in url_file"
        in result["report"]
    )


def test_refuses_a_scope_that_was_asked_for_and_not_granted_by_name(
    oauth_stand_in, tmp_path
):
    oauth_stand_in.state.grants = ["openid", "email", READ]
    result, _person, _params = consented(oauth_stand_in, tmp_path)
    assert result["refusals"] == ["the scope %s was asked for and not granted" % WRITE]
    assert result["failure"].startswith(
        "Refused, and no token is returned: the scope %s was asked for and not granted."
        % WRITE
    )
    assert "discarded here and not revoked at the provider" in result["failure"]
    assert (
        "REFUSED: the scope %s was asked for and not granted" % WRITE
        in result["report"]
    )
    assert (result["refresh_token"], result["granted_scopes"]) == ("", [])
    assert (result["changed"], result["proved"]) == (False, False)


def test_refuses_a_consent_that_another_account_gave_and_says_neither_address(
    oauth_stand_in, tmp_path
):
    oauth_stand_in.state.account = fake_oauth.OTHER_ACCOUNT
    result, _person, _params = consented(oauth_stand_in, tmp_path)
    assert result["refusals"] == [
        "the consent was given by another account than the expected one"
    ]
    assert result["refresh_token"] == ""
    assert "@" not in json.dumps(result)


@pytest.mark.parametrize(
    ("verified", "problem"),
    [
        (False, "userinfo: the account's address is not verified"),
        ("no", "userinfo: the account's address is not verified"),
        (
            None,
            "userinfo: the answer does not say whether the account's address is verified (no"
            " email_verified claim), so it is not taken for the account's own",
        ),
    ],
)
def test_refuses_an_account_whose_address_is_not_said_to_be_verified(
    oauth_stand_in, tmp_path, verified, problem
):
    oauth_stand_in.state.verified = verified
    result, _person, _params = consented(oauth_stand_in, tmp_path)
    assert result["refusals"] == [
        "the account of the token could not be established (%s)" % problem
    ]
    assert result["refresh_token"] == ""


def test_refuses_an_answer_without_a_refresh_token(oauth_stand_in, tmp_path):
    oauth_stand_in.state.gives_refresh = False
    result, _person, _params = consented(oauth_stand_in, tmp_path)
    assert len(result["refusals"]) == 1
    assert result["refusals"][0].startswith("no refresh token came back")
    assert result["refresh_token"] == ""


def test_refuses_an_answer_without_a_scope_since_the_grant_is_not_seen(
    oauth_stand_in, tmp_path
):
    oauth_stand_in.state.says_scope = False
    result, _person, _params = consented(
        oauth_stand_in, tmp_path, servers=SERVERS, tool_scopes=TOOL_SCOPES
    )
    assert result["refusals"] == [
        "the token answer names no scope, so it is not seen that every scope asked for was granted"
    ]
    assert result["refresh_token"] == ""


def test_refuses_with_every_reason_at_once(oauth_stand_in, tmp_path):
    state = oauth_stand_in.state
    state.grants, state.gives_refresh, state.account = (
        ["openid", "email"],
        False,
        "x@example.com",
    )
    result, _person, _params = consented(oauth_stand_in, tmp_path)
    assert len(result["refusals"]) == 4
    assert result["failure"].count("was asked for and not granted") == 2


def test_refuses_a_consent_that_the_person_did_not_give(oauth_stand_in, tmp_path):
    oauth_stand_in.state.refuses = "consent"
    result, person, _params = consented(oauth_stand_in, tmp_path)
    assert result["failure"] == (
        "Consent was not given: the provider's redirect carried the error access_denied."
    )
    assert person.outcome[0] == 200
    assert oauth_stand_in.state.calls == [("GET", "/authorize")]


def test_refuses_when_nobody_consents_before_the_timeout(oauth_stand_in, tmp_path):
    result, _person, params = consented(
        oauth_stand_in, tmp_path, person=False, timeout=1
    )
    assert result["failure"] == (
        "No redirect with this run's state came within 1 seconds, so no consent was given to this"
        " run."
    )
    assert oauth_stand_in.state.calls == []
    assert not listening(port_of(params))


@pytest.mark.parametrize(
    ("status", "said"),
    [(500, "HTTP 500 (server_error)"), (400, "HTTP 400 (server_error)")],
)
def test_refuses_when_the_token_endpoint_does_not_give_a_token(
    oauth_stand_in, tmp_path, status, said
):
    oauth_stand_in.state.fails[("POST", "/token")] = [status]
    result, _person, _params = consented(oauth_stand_in, tmp_path)
    assert result["failure"] == (
        "The code was not exchanged for a token (authorization code grant: %s)." % said
    )
    assert result["refresh_token"] == ""


def test_refuses_when_the_token_endpoint_refuses_the_code(oauth_stand_in, tmp_path):
    oauth_stand_in.state.refuses = "code"
    result, _person, _params = consented(oauth_stand_in, tmp_path)
    assert result["failure"] == (
        "The code was not exchanged for a token (authorization code grant: HTTP 400"
        " (invalid_grant))."
    )


@pytest.mark.parametrize(
    ("how", "problem"),
    [
        ("no email", "userinfo: the answer names no account (no email claim)"),
        ("not JSON", "userinfo: the answer names no account (no email claim)"),
        ("an error", "userinfo: HTTP 500"),
    ],
)
def test_refuses_when_userinfo_cannot_be_read(oauth_stand_in, tmp_path, how, problem):
    oauth_stand_in.state.userinfo = how
    result, _person, _params = consented(oauth_stand_in, tmp_path)
    assert result["refusals"] == [
        "the account of the token could not be established (%s)" % problem
    ]
    assert result["refresh_token"] == ""


@pytest.mark.parametrize(
    ("changed", "problem"),
    [
        (
            {"authorization_url": "http://auth.example.com/authorize"},
            "authorization_url: the addr",
        ),
        (
            {"token_url": "http://192.0.2.10/token"},
            "token_url: the address must be https://",
        ),
        (
            {"userinfo_url": "ftp://auth.example.com/userinfo"},
            "userinfo_url: the address must",
        ),
        (
            {"token_url": "https://user:word@auth.example.com/token"},
            "token_url: the address",
        ),
        (
            {"redirect_uri": "https://127.0.0.1:8765/callback"},
            "redirect_uri: the redirect URI",
        ),
        (
            {"redirect_uri": "http://app.example.com:8765/callback"},
            "redirect_uri: the redirect",
        ),
        (
            {"redirect_uri": "http://127.0.0.1/callback"},
            "redirect_uri: the redirect URI must be",
        ),
        (
            {"redirect_uri": "http://[::1]:8765/callback"},
            "redirect_uri: the redirect URI must be",
        ),
        ({"scopes": []}, "scopes: at least one scope"),
        ({"scopes": ["openid email"]}, "scopes: at least one scope"),
        ({"expected_account": "nobody"}, "expected_account: not an address"),
        ({"expected_account": ""}, "expected_account: not an address"),
        ({"client_secret": ""}, "the client's id and its secret must both be given"),
        ({"url_file": "consent/url.txt"}, "url_file: not an absolute path"),
        ({"timeout": 0}, "timeout and http_timeout: each must be above 0 seconds"),
        (
            {"extra_authorization_params": {"state": "made-up", "scope": "all"}},
            "extra_authorization_params: may not set scope, state, which the request sets itself",
        ),
        (
            {"extra_authorization_params": {"prompt": ["consent"]}},
            "extra_authorization_params: each must be a name with one value",
        ),
        ({"servers": [{"allowed_tools": []}]}, "servers: a server without a name"),
        (
            {"servers": [{"name": "example_tools", "allowed_tools": "all"}]},
            "servers: the allowed_tools of example_tools is not a list of names",
        ),
        (
            # F4 of review round 1: a server without its tools had nothing checked and passed.
            {"servers": [{"name": "example_tools", "allowed_tools": []}]},
            "servers: the allowed_tools of example_tools is empty, so the scope of no tool of it"
            " can be checked: name the tools the gateway serves of it",
        ),
        (
            {"servers": [{"name": "example_tools"}], "tool_scopes": {"example_tools": {}}},
            "servers: the allowed_tools of example_tools is empty, so the scope of no tool of it"
            " can be checked: name the tools the gateway serves of it",
        ),
    ],
)
@pytest.mark.parametrize("check", [False, True])
def test_refuses_what_cannot_be_asked_for_before_anything_is_listened_on_or_sent(
    oauth_stand_in, tmp_path, changed, problem, check
):
    result, _person, params = consented(
        oauth_stand_in, tmp_path, person=False, check=check, **changed
    )
    assert result["failure"] == (
        "What was given cannot be asked for, and nothing was listened on, opened or sent."
    )
    assert len(result["refusals"]) == 1
    assert result["refusals"][0].startswith(problem), result["refusals"]
    assert "word" not in json.dumps(result)
    assert oauth_stand_in.state.calls == []
    assert not os.path.exists(os.path.dirname(params["url_file"]))


@pytest.mark.parametrize("check", [False, True])
def test_refuses_scopes_that_would_not_cover_the_tools_before_a_person_is_asked(
    oauth_stand_in, tmp_path, check
):
    result, _person, _params = consented(
        oauth_stand_in,
        tmp_path,
        person=False,
        check=check,
        scopes=["openid", "email", READ],
        servers=SERVERS,
        tool_scopes=TOOL_SCOPES,
    )
    assert result["refusals"] == [
        "server example_tools: the tool add_thing needs the scope %s, which the token was not"
        " granted" % WRITE
    ]
    assert result["failure"].startswith(
        "The scopes that are asked for do not cover the tools"
    )
    assert oauth_stand_in.state.calls == []


def test_refuses_servers_given_without_their_tools_scopes(oauth_stand_in, tmp_path):
    result, _person, _params = consented(
        oauth_stand_in, tmp_path, person=False, servers=SERVERS
    )
    assert result["refusals"] == [
        "server example_tools: no entry in tool_scopes, so the scope of none of its tools is known"
    ]


def test_refuses_granted_scopes_that_do_not_cover_an_allowed_tool_by_tool_and_scope(
    oauth_stand_in, tmp_path
):
    # Asked for and not granted is one refusal; the tool that needs it is another.
    oauth_stand_in.state.grants = ["openid", "email", READ]
    result, _person, _params = consented(
        oauth_stand_in, tmp_path, servers=SERVERS, tool_scopes=TOOL_SCOPES
    )
    assert result["refusals"] == [
        "the scope %s was asked for and not granted" % WRITE,
        "server example_tools: the tool add_thing needs the scope %s, which the token was not"
        " granted" % WRITE,
    ]
    assert result["refresh_token"] == ""


def test_returns_the_token_when_the_granted_scopes_cover_the_tools_of_whole_declarations(
    oauth_stand_in, tmp_path
):
    # A server as it is declared for the gateway: only its name and its tools are read.
    servers = [dict(SERVERS[0], url="https://mcp.example.com/", keys=["agent-one"])]
    result, _person, _params = consented(
        oauth_stand_in, tmp_path, servers=servers, tool_scopes=TOOL_SCOPES
    )
    assert result["failure"] == ""
    assert (
        "the scopes that are asked for cover the tools of the 1 servers given"
        in result["report"]
    )
    assert (
        "tools: the granted scopes cover the tools of the 1 servers given"
        in result["report"]
    )


def knock(url, method="GET"):
    """One request of someone else's at the run's listener. Its status."""
    parts = urllib.parse.urlsplit(url)
    connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
    try:
        connection.request(
            method, parts.path + ("?" + parts.query if parts.query else "")
        )
        return connection.getresponse().status
    finally:
        connection.close()


def test_one_redirect_a_redirect_with_another_state_is_refused_and_waited_past(
    oauth_stand_in, tmp_path
):
    oauth_stand_in.state.returns_state = "made-up-state-of-someone-else"
    result, person, _params = consented(oauth_stand_in, tmp_path, timeout=2)
    assert person.outcome[0] == 400
    assert "ignored" in person.outcome[1]
    assert result["failure"] == (
        "No redirect with this run's state came within 2 seconds, so no consent was given to this"
        " run. 1 other requests were refused."
    )
    # The code that came with the wrong state was never sent anywhere.
    assert oauth_stand_in.state.calls == [("GET", "/authorize")]
    assert result["refresh_token"] == ""


def test_one_redirect_everything_else_is_refused_and_the_real_redirect_still_counts(
    oauth_stand_in, tmp_path
):
    statuses = []

    def does(address):
        redirect = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(address).query))
        back, state = redirect["redirect_uri"], redirect["state"]
        statuses.append(
            knock(back + "?code=made-up-code-of-someone-else&state=guessed")
        )
        statuses.append(knock(back + "?code=made-up-code-of-someone-else"))
        statuses.append(
            knock(back + "?code=made-up&state=%s&state=%s" % (state, state))
        )
        statuses.append(
            knock(back.replace("/callback", "/elsewhere") + "?state=" + state)
        )
        statuses.append(knock(back + "?code=made-up&state=" + state, "POST"))
        return fake_oauth.browse(address)

    result, person, _params = consented(oauth_stand_in, tmp_path, person=does)
    assert statuses == [400, 400, 400, 404, 501]
    assert person.outcome[0] == 200
    assert result["failure"] == ""
    assert result["refresh_token"] in oauth_stand_in.state.refresh_tokens
    assert (
        "consent: a redirect with this run's state came, with a code (4 other requests were"
        " refused)" in result["report"]
    )
    assert len(oauth_stand_in.state.forms) == 1


def test_one_redirect_with_this_runs_state_and_no_code_ends_the_wait_without_a_token(
    oauth_stand_in, tmp_path
):
    def does(address):
        redirect = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(address).query))
        return knock(redirect["redirect_uri"] + "?state=" + redirect["state"])

    result, _person, _params = consented(oauth_stand_in, tmp_path, person=does)
    assert result["failure"] == (
        "Consent was not given: the provider's redirect carried no code and no error that can be"
        " said."
    )
    assert oauth_stand_in.state.calls == []


def test_one_redirect_an_error_of_another_shape_is_not_repeated(
    oauth_stand_in, tmp_path
):
    def does(address):
        redirect = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(address).query))
        return knock(
            redirect["redirect_uri"]
            + "?error=%s&state=%s" % (fake_oauth.CLIENT_SECRET, redirect["state"])
        )

    result, _person, _params = consented(oauth_stand_in, tmp_path, person=does)
    assert result["failure"].startswith(
        "Consent was not given: the provider's redirect carried no"
    )


def stalls(address, drips=False):
    """A client of someone else's at the run's listener that never finishes its request: it
    connects and sends nothing, or a byte now and then. The open connection."""
    redirect = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(address).query))
    parts = urllib.parse.urlsplit(redirect["redirect_uri"])
    connection = socket.create_connection((parts.hostname, parts.port), timeout=10)
    if drips:

        def drip():
            try:
                for byte in b"GET /callback?state=" + b"x" * 400:
                    connection.sendall(bytes([byte]))
                    time.sleep(0.2)
            except OSError:
                return  # the listener cut the connection, or the test closed it: the drip ends

        threading.Thread(target=drip, daemon=True).start()
    return connection


@pytest.mark.parametrize("drips", [False, True])
def test_one_redirect_a_connection_that_stalls_does_not_keep_the_real_redirect_out(
    oauth_stand_in, tmp_path, drips
):
    held = []

    def does(address):
        held.extend(stalls(address, drips) for _each in range(3))
        time.sleep(0.5)
        return fake_oauth.browse(address)

    began = time.monotonic()
    result, person, _params = consented(oauth_stand_in, tmp_path, person=does)
    took = time.monotonic() - began
    for connection in held:
        connection.close()
    assert result["failure"] == ""
    assert person.outcome[0] == 200
    assert result["refresh_token"] in oauth_stand_in.state.refresh_tokens
    assert took < 8, took


@pytest.mark.parametrize("drips", [False, True])
def test_one_redirect_a_connection_that_stalls_does_not_keep_the_wait_past_its_timeout(
    oauth_stand_in, tmp_path, drips
):
    held = []

    def does(address):
        held.extend(stalls(address, drips) for _each in range(3))
        return None

    began = time.monotonic()
    result, _person, params = consented(oauth_stand_in, tmp_path, person=does, timeout=2)
    took = time.monotonic() - began
    for connection in held:
        connection.close()
    assert result["failure"].startswith("No redirect with this run's state came within 2 seconds")
    # The wait ended at its timeout, the file went with it and nothing listens any more.
    assert took < 6, took
    assert not os.path.exists(params["url_file"])
    assert not listening(port_of(params))


def test_one_redirect_a_connection_is_cut_after_a_while_however_slowly_its_bytes_come(monkeypatch):
    monkeypatch.setattr(oauth_consent, "WHOLE", 0.5)
    listener = oauth_consent.Listener(0, "/callback", "made-up-state")
    port = listener.server.server_address[1]
    address = "http://x/?" + urllib.parse.urlencode(
        {"redirect_uri": "http://127.0.0.1:%d/callback" % port}
    )
    try:
        waits = threading.Thread(target=listener.wait, args=(3,), daemon=True)
        waits.start()
        connection = stalls(address, drips=True)
        connection.settimeout(5)
        # The listener ends the connection: the client reads its end, not a timeout of its own.
        assert connection.recv(1) == b""
        connection.close()
        waits.join(10)
        assert listener.cuts == 1
    finally:
        listener.close()


def test_one_redirect_more_connections_than_are_handled_at_once_are_closed_unanswered(
    oauth_stand_in, tmp_path, monkeypatch
):
    monkeypatch.setattr(oauth_consent, "CONNECTIONS", 2)
    held = []

    def does(address):
        held.extend(stalls(address) for _each in range(2))
        time.sleep(0.3)
        extra = stalls(address)
        extra.settimeout(5)
        closed = extra.recv(1) == b""
        extra.close()
        # A place that is given back is there for the real redirect.
        held.pop().close()
        time.sleep(0.3)
        return closed, fake_oauth.browse(address)

    result, person, _params = consented(oauth_stand_in, tmp_path, person=does)
    for connection in held:
        connection.close()
    assert person.outcome[0] is True
    assert person.outcome[1][0] == 200
    assert result["failure"] == ""


def test_one_redirect_a_second_redirect_with_this_runs_state_is_refused(oauth_stand_in, tmp_path):
    again = []

    def does(address):
        redirect = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(address).query))
        outcome = fake_oauth.browse(address)
        try:
            again.append(
                knock(redirect["redirect_uri"] + "?code=made-up&state=" + redirect["state"])
            )
        except OSError:
            again.append("closed")  # the listener had stopped already: no second result either
        return outcome

    result, _person, _params = consented(oauth_stand_in, tmp_path, person=does)
    assert result["failure"] == ""
    assert again[0] in (400, "closed")
    assert len(oauth_stand_in.state.forms) == 1
    assert oauth_stand_in.state.forms[0]["code"] != "made-up"


def test_one_redirect_a_port_that_is_taken_stops_the_run_before_anything_is_written(
    oauth_stand_in, tmp_path
):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen(1)
        port = taken.getsockname()[1]
        result, _person, params = consented(
            oauth_stand_in,
            tmp_path,
            person=False,
            redirect_uri="http://127.0.0.1:%d/callback" % port,
        )
    assert result["failure"].startswith(
        "Cannot listen on 127.0.0.1 port %d (EADDRINUSE)" % port
    )
    assert not os.path.exists(os.path.dirname(params["url_file"]))
    assert oauth_stand_in.state.calls == []


def test_url_file_only_this_user_can_read_it_and_it_is_gone_afterwards(
    oauth_stand_in, tmp_path
):
    result, person, params = consented(oauth_stand_in, tmp_path)
    assert result["failure"] == ""
    assert (person.mode, person.parent_mode) == (0o600, 0o700)
    assert person.address.startswith(oauth_stand_in.authorization_url + "?")
    assert not os.path.exists(params["url_file"])
    # The address is in the file and nowhere in what the module returns.
    assert person.address not in json.dumps(result)
    assert "code_challenge" not in json.dumps(result)


@pytest.mark.parametrize(
    "how", ["refused", "token error", "wrong account", "timeout", "module error"]
)
def test_url_file_it_is_gone_after_a_run_that_failed_too(
    oauth_stand_in, tmp_path, monkeypatch, how
):
    state, person, changed = oauth_stand_in.state, True, {}
    if how == "refused":
        state.refuses = "consent"
    elif how == "token error":
        state.fails[("POST", "/token")] = [500]
    elif how == "wrong account":
        state.account = fake_oauth.OTHER_ACCOUNT
    elif how == "timeout":
        person, changed = False, {"timeout": 1}
    else:

        def broken(*args, **kwargs):
            raise RuntimeError(
                "made-up error that quotes %s" % fake_oauth.CLIENT_SECRET
            )

        monkeypatch.setattr(oauth, "exchange", broken)
    result, _person, params = consented(
        oauth_stand_in, tmp_path, person=person, **changed
    )
    assert result["failure"] != ""
    assert result["refresh_token"] == ""
    assert not os.path.exists(params["url_file"])
    if how == "module error":
        assert result["failure"].startswith(
            "The module failed: RuntimeError at broken line "
        )


def test_url_file_a_file_that_is_there_already_is_not_overwritten(
    oauth_stand_in, tmp_path
):
    theirs = tmp_path / "mine" / "notes.txt"
    theirs.parent.mkdir(mode=0o700)
    theirs.write_text("something of the user's own")
    params = given(oauth_stand_in, tmp_path, url_file=str(theirs))
    result = oauth_consent.carried_out(oauth_consent.Run(params, False))
    assert result["failure"].startswith(
        "Something is at the path of url_file already, and it is not overwritten."
    )
    assert theirs.read_text() == "something of the user's own"
    assert oauth_stand_in.state.calls == []
    assert not listening(port_of(params))


def test_url_file_a_directory_that_is_open_to_others_is_not_used_and_not_changed(
    oauth_stand_in, tmp_path
):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o755)
    result, _person, params = consented(
        oauth_stand_in, tmp_path, person=False, url_file=str(shared / "url.txt")
    )
    assert result["failure"].startswith(
        "The directory of url_file is there and is not this user's own, or is open to others."
    )
    assert shared.stat().st_mode & 0o777 == 0o755
    assert not os.path.exists(params["url_file"])


def test_url_file_a_file_that_cannot_be_removed_fails_the_run_and_returns_no_token(
    oauth_stand_in, tmp_path, monkeypatch
):
    def stuck(path):
        raise PermissionError(1, "made-up", path)

    params = given(oauth_stand_in, tmp_path)
    person = fake_oauth.Person(params["url_file"])
    monkeypatch.setattr(os, "unlink", stuck)
    result = oauth_consent.carried_out(oauth_consent.Run(params, False))
    person.join(15)
    monkeypatch.undo()
    assert result["failure"] == (
        "The file with the consent address could not be removed (EPERM): remove %s by hand."
        % params["url_file"]
    )
    assert (result["refresh_token"], result["proved"]) == ("", False)


def test_looks_before_it_asks_check_mode_listens_on_nothing_opens_nothing_and_sends_nothing(
    oauth_stand_in, tmp_path
):
    opened = []
    result, _person, params = consented(
        oauth_stand_in,
        tmp_path,
        person=False,
        check=True,
        opener=opened.append,
        open_browser=True,
        servers=SERVERS,
        tool_scopes=TOOL_SCOPES,
    )
    assert result["failure"] == ""
    assert (result["changed"], result["proved"], result["refresh_token"]) == (
        False,
        False,
        "",
    )
    assert result["report"] == [
        "would listen on 127.0.0.1 port %d for one redirect to /callback with this run's state,"
        " for at most 20 seconds" % port_of(params),
        "would ask for 4 scopes: %s" % ", ".join(fake_oauth.SCOPES),
        "would write the address to give consent at to %s (mode 0600), open it in a browser, and"
        " remove the file when the run ends" % params["url_file"],
        "would return a refresh token only if one comes back, every scope is granted and the"
        " account is the expected one with a verified address, and the granted scopes cover the"
        " tools of the 1 servers given",
        "the scopes that are asked for cover the tools of the 1 servers given",
        oauth_consent.LOOKED,
    ]
    assert "Nothing was proved" in oauth_consent.LOOKED
    assert opened == []
    assert oauth_stand_in.state.calls == []
    assert not os.path.exists(os.path.dirname(params["url_file"]))
    assert not listening(port_of(params))


def test_keeps_values_out_of_sight_the_arguments_mark_the_secret_and_the_account():
    spec = oauth_consent.argument_spec()
    hidden = sorted(name for name, option in spec.items() if option.get("no_log"))
    assert hidden == ["client_secret", "expected_account"]
    for name in (
        "client_id",
        "client_secret",
        "expected_account",
        "url_file",
        "redirect_uri",
    ):
        assert spec[name].get("required") is True, name
        assert "default" not in spec[name], name


def test_keeps_values_out_of_sight_as_ansible_runs_it_what_is_printed_holds_no_value(
    oauth_stand_in, tmp_path, capsys, monkeypatch
):
    monkeypatch.setattr(oauth_consent.signal, "signal", lambda *args: None)
    params = given(oauth_stand_in, tmp_path)
    with patch_module_args(dict(params, _ansible_check_mode=True)):
        with pytest.raises(SystemExit) as exit_:
            oauth_consent.main()
    printed = capsys.readouterr().out
    assert exit_.value.code == 0
    assert json.loads(printed)["report"][-1] == oauth_consent.LOOKED
    assert fake_oauth.CLIENT_SECRET not in printed
    assert fake_oauth.ACCOUNT not in printed


def test_keeps_values_out_of_sight_a_failed_run_fails_the_module_with_its_own_words(
    oauth_stand_in, tmp_path, capsys, monkeypatch
):
    monkeypatch.setattr(oauth_consent.signal, "signal", lambda *args: None)
    oauth_stand_in.state.account = fake_oauth.OTHER_ACCOUNT
    params = given(oauth_stand_in, tmp_path)
    person = fake_oauth.Person(params["url_file"])
    with patch_module_args(params):
        with pytest.raises(SystemExit) as exit_:
            oauth_consent.main()
    person.join(15)
    printed = capsys.readouterr().out
    result = json.loads(printed)
    assert exit_.value.code == 1
    assert result["failed"] is True
    assert result["msg"] == result["failure"]
    assert "another account than the expected one" in result["msg"]
    assert result["refresh_token"] == ""
    for value in (*oauth_stand_in.state.secrets(), *ACCOUNTS):
        assert value not in printed


def test_keeps_values_out_of_sight_a_run_that_is_ended_from_outside_stops_as_a_failure():
    with pytest.raises(oauth_consent.Stop) as stopped:
        oauth_consent._ended(15, None)  # pylint: disable=protected-access
    assert "ended from outside (signal 15)" in str(stopped.value)


def test_keeps_values_out_of_sight_a_value_the_provider_puts_in_a_name_is_taken_out(
    oauth_stand_in, tmp_path
):
    # A scope that is a value of the run's own: the last line of defence takes it out of the text.
    run = oauth_consent.Run(given(oauth_stand_in, tmp_path), False)
    run.known.append("made-up-value-0000")
    assert run.hide("the scope made-up-value-0000 of %s" % fake_oauth.ACCOUNT) == (
        "the scope [hidden] of [hidden]"
    )
