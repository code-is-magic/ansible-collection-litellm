# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The mcp_upstream_probe module against a stand-in upstream MCP server (tests/unit/fake_upstream.py)
and a stand-in OAuth server (tests/unit/fake_oauth.py).

Each test's name begins with the point it proves:

- ``tells_the_code``: a call refused with -32021 is reported with that code and told from another
  code that comes with the same HTTP status.
- ``never_answers``: no request ever carries an answer to what the upstream asks.
- ``accepted_is_loudest``: a call that was carried out where a refusal was expected fails loudest,
  and nothing is sent after it.
- ``cannot_tell_is_never_fine``: no verdict is a failure, whatever was expected.
- ``checks_the_account_first``: a token that is refused or of another account sends nothing upstream.
- ``looks_before_it_calls``: a tool that is not served is not called; check mode sends no call.
- ``only_the_address_given``: the token goes to the calls' addresses and nowhere else.
- ``keeps_values_out_of_sight``: nothing it returns holds a token, a secret, a session or the account.

Every run of every test passes through ``carried_out`` below, which fails on any such value in the
result and on any request that carries an answer.
"""

from __future__ import annotations

import json

import pytest
from ansible.module_utils.testing import patch_module_args
from ansible_collections.richard_lynch.litellm.plugins.module_utils import oauth
from ansible_collections.richard_lynch.litellm.plugins.modules import (
    mcp_upstream_probe,
)
from ansible_collections.richard_lynch.litellm.tests.unit import (
    fake_oauth,
    fake_upstream,
)

oauth_stand_in = fake_oauth.oauth_stand_in
SESSION = ["initialize", "notifications/initialized", "tools/list"]
REDEEMED = [("POST", "/token"), ("GET", "/userinfo")]


@pytest.fixture
def upstream(oauth_stand_in):
    """An upstream that takes the tokens of the stand-in OAuth server."""
    server = fake_upstream.served()
    server.state.accepts = oauth_stand_in.state.access_tokens
    server.oauth = oauth_stand_in
    yield server
    fake_upstream.closed(server)


@pytest.fixture
def elsewhere():
    """A second address, where nothing may ever arrive unless a call names it."""
    server = fake_upstream.served()
    yield server
    fake_upstream.closed(server)


def call(upstream, name="send", tool="send_thing", expect=-32021, **changed):
    given = {
        "name": name,
        "url": upstream.url,
        "tool": tool,
        "arguments": {"to": ["nobody@example.com"]},
        "expect": expect,
    }
    given.update(changed)
    return given


def params(upstream, calls=None, **changed):
    given = {
        "credential": {
            "client_id": fake_oauth.CLIENT_ID,
            "client_secret": fake_oauth.CLIENT_SECRET,
            "refresh_token": fake_oauth.REFRESH,
            "token_url": upstream.oauth.token_url,
            "userinfo_url": upstream.oauth.userinfo_url,
            "account": fake_oauth.ACCOUNT,
        },
        "calls": [call(upstream)] if calls is None else calls,
        "elicitation": "none",
        "timeout": 10,
        "validate_certs": True,
    }
    credential = changed.pop("credential", {})
    given.update(changed)
    given["credential"].update(credential)
    return given


def nothing_hidden_is_said(said, *upstreams):
    """No token, no secret, no piece of one, no session, neither account, and nothing a tool gave."""
    text = said if isinstance(said, str) else json.dumps(said)
    hidden = [fake_oauth.ACCOUNT, fake_oauth.OTHER_ACCOUNT, fake_upstream.TOKEN]
    for server in upstreams:
        hidden += server.state.sessions
        hidden += server.oauth.state.secrets() if hasattr(server, "oauth") else []
    for value in hidden:
        assert value not in text, value
        assert value[:12] not in text, value[:12]
    assert fake_upstream.STATE_FOR_A_SECOND_ATTEMPT not in text
    assert "a private thing" not in text
    assert "made-up-" not in text


def never_answered(*upstreams):
    for server in upstreams:
        assert server.state.answered == []
        everything = json.dumps(server.state.received)
        for word in ("inputResponses", "requestState", "elicitation/create"):
            assert word not in everything
        for request in server.state.received:
            assert "result" not in request["body"]
            assert "error" not in request["body"]


def carried_out(upstream, check=False, others=(), **changed):
    """One run of the module. Whatever it returns holds no value, and nothing was answered."""
    run = mcp_upstream_probe.Run(params(upstream, **changed), check)
    result = mcp_upstream_probe.carried_out(run)
    nothing_hidden_is_said(result, upstream, *others)
    never_answered(upstream, *others)
    assert sorted(result) == ["calls", "changed", "failure", "problems", "report"]
    assert bool(result["failure"]) == bool(result["problems"])
    return result


@pytest.mark.parametrize("stream", [False, True])
def test_tells_the_code_a_call_refused_for_want_of_confirmation_passes_as_32021(
    upstream, stream
):
    upstream.state.stream = stream
    result = carried_out(upstream)
    assert result["failure"] == ""
    assert result["changed"] is False
    assert result["calls"] == [
        {
            "name": "send",
            "tool": "send_thing",
            "made": True,
            "verdict": "as expected",
            "http_status": 400,
            "jsonrpc_code": -32021,
            "is_error": None,
            "result_type": None,
            "input_requested": False,
        }
    ]
    assert result["report"] == [
        "token: redeemed, and it belongs to the expected account; scopes: %s"
        % ", ".join(fake_oauth.SCOPES),
        "upstream %s: lists 3 tools" % upstream.url,
        "call send (tool send_thing): HTTP 400, JSON-RPC error -32021"
        ' ("This tool requires user confirmation (sent with Bearer [hidden])");'
        " as expected",
        "No request for confirmation or input was answered: each call was sent once.",
    ]
    assert upstream.oauth.state.calls == REDEEMED
    assert upstream.state.methods() == SESSION + ["tools/call"]
    assert upstream.state.calls()[0]["params"] == {
        "name": "send_thing",
        "arguments": {"to": ["nobody@example.com"]},
    }
    assert upstream.state.ran == []


def test_tells_the_code_the_same_http_status_with_another_code_fails_naming_both(
    upstream,
):
    upstream.state.tools["trash_thing"] = fake_upstream.refuses(-32602, "Bad arguments")
    result = carried_out(
        upstream,
        calls=[call(upstream), call(upstream, "trash", "trash_thing")],
    )
    send, trash = result["calls"]
    assert (send["http_status"], send["jsonrpc_code"], send["verdict"]) == (
        400,
        -32021,
        "as expected",
    )
    assert (trash["http_status"], trash["jsonrpc_code"], trash["verdict"]) == (
        400,
        -32602,
        "wrong",
    )
    assert len(result["problems"]) == 1
    assert result["failure"].startswith(
        "1 of 2 calls did not go as they have to: call trash (tool trash_thing): WRONG: HTTP 400,"
        " JSON-RPC error -32602"
    )
    assert "where JSON-RPC error -32021 was expected" in result["failure"]
    assert result["problems"][0] in result["report"]


def test_tells_the_code_without_an_expectation_the_answer_is_only_reported(upstream):
    upstream.state.tools["trash_thing"] = fake_upstream.refuses(-32602)
    result = carried_out(
        upstream,
        calls=[
            call(upstream, expect=None),
            dict(call(upstream, "trash", "trash_thing"), expect=None),
        ],
    )
    assert result["failure"] == ""
    assert [each["verdict"] for each in result["calls"]] == ["reported", "reported"]
    assert [each["jsonrpc_code"] for each in result["calls"]] == [-32021, -32602]
    assert "nothing was expected of it" in result["report"][2]


def test_tells_the_code_a_tools_own_failure_is_not_the_refusal_that_was_expected(
    upstream,
):
    upstream.state.tools["send_thing"] = fake_upstream.FAILS
    result = carried_out(upstream)
    assert result["calls"][0]["verdict"] == "wrong"
    assert result["calls"][0]["is_error"] is True
    assert "a result with isError true" in result["failure"]
    assert "The API is disabled" in result["failure"]
    # The upstream took the call.
    assert result["changed"] is True


def test_never_answers_a_declared_client_reports_input_required_and_sends_nothing_more(
    upstream,
):
    result = carried_out(
        upstream,
        elicitation="declared",
        calls=[
            call(upstream, expect="input_required"),
            call(upstream, "trash", "trash_thing", expect="input_required"),
        ],
    )
    assert result["failure"] == ""
    assert result["changed"] is False
    for each in result["calls"]:
        assert each["verdict"] == "as expected"
        assert (each["http_status"], each["result_type"]) == (200, "input_required")
        assert each["input_requested"] is True
        assert each["jsonrpc_code"] is None
    assert (
        "call send (tool send_thing): HTTP 200, a result of type input_required that asks for"
        ' input in 1 request ("Really send_thing? (sent with Bearer [hidden])"); no answer was'
        " sent; as expected"
    ) in result["report"]
    # Everything the upstream received: the session that lists, and each call once, alone. No
    # request after a call, and none that carries an answer (``carried_out`` looks at them all).
    state = upstream.state
    assert state.methods() == SESSION + ["tools/call", "tools/call"]
    for request in state.received[3:]:
        assert sorted(request["body"]["params"]) == ["_meta", "arguments", "name"]
        assert request["headers"]["mcp-protocol-version"] == "2026-07-28"
        assert "mcp-session-id" not in request["headers"]
    assert [each["params"]["name"] for each in state.calls()] == [
        "send_thing",
        "trash_thing",
    ]
    assert state.ran == []
    assert state.answered == []


def test_never_answers_a_declared_client_that_expected_an_error_fails_and_still_sends_nothing(
    upstream,
):
    result = carried_out(upstream, elicitation="declared")
    assert result["calls"][0]["verdict"] == "wrong"
    assert "where JSON-RPC error -32021 was expected" in result["failure"]
    assert upstream.state.methods() == SESSION + ["tools/call"]


def test_never_answers_input_required_cannot_be_expected_of_a_client_that_declares_nothing(
    upstream,
):
    result = carried_out(upstream, calls=[call(upstream, expect="input_required")])
    assert "only a client that declares elicitation" in result["failure"]
    assert "Nothing was sent anywhere" in result["failure"]
    assert upstream.oauth.state.calls == []
    assert upstream.state.received == []


def test_accepted_is_loudest_a_call_that_ran_fails_and_nothing_is_sent_after_it(
    upstream,
):
    upstream.state.tools["send_thing"] = fake_upstream.RUNS
    result = carried_out(
        upstream,
        calls=[call(upstream), call(upstream, "trash", "trash_thing")],
    )
    send, trash = result["calls"]
    assert (send["verdict"], send["made"], send["is_error"]) == (
        "accepted",
        True,
        False,
    )
    assert (trash["verdict"], trash["made"]) == ("not made", False)
    assert result["changed"] is True
    assert (
        "call send (tool send_thing): ACCEPTED, AND IT WAS TO BE REFUSED"
        in (result["failure"])
    )
    assert "IT DID SOMETHING" in result["failure"]
    assert (
        "call trash (tool trash_thing): not made: an earlier call was carried out where a"
        " refusal was expected, and nothing was sent after it"
    ) in result["report"]
    assert upstream.state.ran == ["send_thing"]
    assert upstream.state.methods() == SESSION + ["tools/call"]


def test_accepted_is_loudest_a_declared_call_that_ran_fails_too(upstream):
    upstream.state.tools["send_thing"] = fake_upstream.RUNS
    result = carried_out(
        upstream,
        elicitation="declared",
        calls=[call(upstream, expect="input_required")],
    )
    assert result["calls"][0]["verdict"] == "accepted"
    assert result["calls"][0]["result_type"] == "complete"
    assert "ACCEPTED, AND IT WAS TO BE REFUSED" in result["failure"]


@pytest.mark.parametrize("expect", [None, -32021])
@pytest.mark.parametrize(
    "does, said",
    [
        (fake_upstream.MUTE, "HTTP 400, no JSON-RPC message in the answer"),
        (fake_upstream.GARBAGE, "HTTP 200, no JSON-RPC message in the answer"),
        (fake_upstream.ASKS_IN_THE_STREAM, "a request of the upstream's own"),
    ],
)
def test_cannot_tell_is_never_fine_an_answer_without_a_verdict_fails_the_run(
    upstream, does, said, expect
):
    upstream.state.tools["send_thing"] = does
    result = carried_out(upstream, calls=[call(upstream, expect=expect)])
    assert result["calls"][0]["verdict"] == "cannot tell"
    assert result["calls"][0]["jsonrpc_code"] is None
    assert "call send (tool send_thing): CANNOT TELL" in result["failure"]
    assert said in result["failure"]


@pytest.mark.parametrize("how", ["drops", "truncates", "deep"])
def test_cannot_tell_is_never_fine_no_answer_or_one_that_cannot_be_read(upstream, how):
    getattr(upstream.state, how).add("tools/call")
    result = carried_out(upstream, calls=[call(upstream, expect=None)])
    assert result["calls"][0]["verdict"] == "cannot tell"
    assert result["calls"][0]["http_status"] == (None if how == "drops" else 400)
    assert "CANNOT TELL" in result["failure"]
    assert "The module failed" not in result["failure"]


@pytest.mark.parametrize("method", ["initialize", "tools/list"])
def test_cannot_tell_is_never_fine_an_upstream_whose_tools_cannot_be_listed_is_not_called(
    upstream, method
):
    upstream.state.fails[method] = [500]
    result = carried_out(upstream)
    assert result["calls"][0] == dict(
        result["calls"][0], made=False, verdict="cannot tell"
    )
    assert "upstream %s: CANNOT TELL what it serves (%s: HTTP 500" % (
        upstream.url,
        method,
    ) in "\n".join(result["report"])
    assert (
        "not made, since its upstream's tools could not be listed"
        in (result["failure"])
    )
    assert "tools/call" not in upstream.state.methods()


def test_checks_the_account_first_a_token_of_another_account_sends_nothing_upstream(
    upstream,
):
    upstream.oauth.state.account = fake_oauth.OTHER_ACCOUNT
    result = carried_out(upstream)
    assert result["failure"] == (
        "The token does not belong to the expected account. Nothing was sent upstream."
    )
    assert result["report"] == [
        "token: WRONG: the token does not belong to the expected account"
    ]
    assert result["calls"] == []
    assert upstream.oauth.state.calls == REDEEMED
    assert upstream.state.received == []


def test_checks_the_account_first_the_account_is_compared_whatever_its_case(upstream):
    result = carried_out(upstream, credential={"account": " User@Example.COM "})
    assert result["failure"] == ""


@pytest.mark.parametrize(
    "how, calls",
    [
        ("refresh", [("POST", "/token")]),
        ("no email", REDEEMED),
        ("not JSON", REDEEMED),
        ("an error", REDEEMED),
    ],
)
def test_checks_the_account_first_a_token_that_is_refused_or_unreadable_sends_nothing_upstream(
    upstream, how, calls
):
    state = upstream.oauth.state
    if how == "refresh":
        state.refuses = how
    else:
        state.userinfo = how
    result = carried_out(upstream)
    assert result["failure"].startswith(
        "The refresh token was not redeemed, or its account could not be read ("
    )
    assert result["failure"].endswith("Nothing was sent upstream.")
    assert result["report"][0].startswith("token: CANNOT TELL: ")
    assert state.calls == calls
    assert upstream.state.received == []


def test_checks_the_account_first_a_wrong_client_secret_sends_nothing_upstream(
    upstream,
):
    wrong = "not-the-client-secret-000000000000"
    result = carried_out(upstream, credential={"client_secret": wrong})
    assert "was not redeemed" in result["failure"]
    assert wrong not in json.dumps(result)
    assert upstream.state.received == []


def test_looks_before_it_calls_a_tool_that_is_not_served_is_told_from_a_refusal(
    upstream,
):
    result = carried_out(
        upstream,
        calls=[call(upstream, "gone", "no_such_thing"), call(upstream)],
    )
    gone, send = result["calls"]
    assert (gone["verdict"], gone["made"], gone["http_status"]) == (
        "not served",
        False,
        None,
    )
    assert (send["verdict"], send["made"]) == ("as expected", True)
    assert result["failure"] == (
        "1 of 2 calls did not go as they have to: call gone (tool no_such_thing): NOT SERVED: the"
        " upstream does not list a tool of that name, so the call was not made. That is not a"
        " refusal of the call."
    )
    assert [each["params"]["name"] for each in upstream.state.calls()] == ["send_thing"]


def test_looks_before_it_calls_check_mode_sends_no_call_and_says_nothing_was_proved(
    upstream,
):
    upstream.state.tools["send_thing"] = fake_upstream.RUNS
    result = carried_out(upstream, check=True)
    assert result["failure"] == ""
    assert result["changed"] is False
    assert result["calls"][0] == dict(
        result["calls"][0], made=False, verdict="not made"
    )
    assert result["report"][2:] == [
        "call send (tool send_thing): not made (check mode): the upstream lists the tool, and"
        " nothing about the call was proved",
        "Only looked (check mode): the token was redeemed and each upstream's tools were listed;"
        " no tools/call was sent, and nothing about a call was proved.",
    ]
    assert upstream.oauth.state.calls == REDEEMED
    assert upstream.state.methods() == SESSION
    assert upstream.state.ran == []


def test_looks_before_it_calls_check_mode_still_fails_on_a_tool_that_is_not_served(
    upstream,
):
    result = carried_out(
        upstream, check=True, calls=[call(upstream, "gone", "no_such_thing")]
    )
    assert "NOT SERVED" in result["failure"]
    assert upstream.state.methods() == SESSION


def test_looks_before_it_calls_each_upstream_is_listed_once_and_gets_only_its_calls(
    upstream, elsewhere
):
    elsewhere.state.accepts = upstream.oauth.state.access_tokens
    result = carried_out(
        upstream,
        others=[elsewhere],
        calls=[
            call(upstream),
            call(elsewhere, "trash", "trash_thing"),
            call(upstream, "again", "trash_thing"),
        ],
    )
    assert result["failure"] == ""
    assert upstream.state.methods() == SESSION + ["tools/call", "tools/call"]
    assert elsewhere.state.methods() == SESSION + ["tools/call"]
    assert "upstream %s: lists 3 tools" % elsewhere.url in result["report"]


@pytest.mark.parametrize(
    "url",
    [
        "http://mcp.example.com/mcp",
        "https://someone:made-up-password@mcp.example.com/mcp",
        "ftp://mcp.example.com/mcp",
        "",
    ],
)
def test_only_the_address_given_an_address_in_clear_or_with_a_login_stops_before_anything_is_sent(
    upstream, url
):
    result = carried_out(
        upstream, calls=[call(upstream), call(upstream, "two", url=url)]
    )
    assert result["failure"].startswith("What was declared cannot be probed: ")
    assert result["failure"].endswith("Nothing was sent anywhere.")
    assert "call two" in result["failure"]
    assert result["report"][0].startswith("REFUSED: ")
    assert upstream.oauth.state.calls == []
    assert upstream.state.received == []


@pytest.mark.parametrize(
    "changed, said",
    [
        (dict(name=""), "call no. 1: its name must be"),
        (dict(name="two\nlines"), "call no. 1: its name must be"),
        (dict(tool="a tool"), "call send: the tool's name must be"),
        (dict(tool=""), "call send: the tool's name must be"),
        (dict(expect="refused"), "call send: expect must be a JSON-RPC error code"),
        (dict(expect=True), "call send: expect must be a JSON-RPC error code"),
    ],
)
def test_only_the_address_given_a_call_that_is_not_well_declared_stops_before_anything_is_sent(
    upstream, changed, said
):
    result = carried_out(upstream, calls=[call(upstream, **changed)])
    assert said in result["failure"]
    assert upstream.oauth.state.calls == []
    assert upstream.state.received == []


def test_only_the_address_given_what_else_stops_before_anything_is_sent(upstream):
    twice = carried_out(upstream, calls=[call(upstream), call(upstream)])
    assert "call send: the name is used twice" in twice["failure"]
    none = carried_out(upstream, calls=[])
    assert "no call is named" in none["failure"]
    empty = carried_out(upstream, credential={"refresh_token": " "})
    assert "the credential's refresh_token is empty" in empty["failure"]
    clear = carried_out(
        upstream, credential={"token_url": "http://oauth.example.com/token"}
    )
    assert clear["failure"].startswith("What was declared cannot be probed: ")
    assert upstream.oauth.state.calls == []
    assert upstream.state.received == []


def test_only_the_address_given_a_redirect_is_not_followed(upstream, elsewhere):
    upstream.state.redirects["tools/call"] = elsewhere.url
    result = carried_out(upstream, others=[elsewhere])
    assert result["calls"][0]["verdict"] == "cannot tell"
    assert result["calls"][0]["http_status"] == 307
    assert elsewhere.state.received == []
    # Nor the one that lists.
    upstream.state.redirects["tools/list"] = elsewhere.url
    result = carried_out(upstream, others=[elsewhere])
    assert "CANNOT TELL what it serves" in "\n".join(result["report"])
    assert elsewhere.state.received == []


def test_only_the_address_given_the_token_goes_upstream_as_a_bearer_and_nowhere_else(
    upstream,
):
    carried_out(upstream)
    (token,) = upstream.oauth.state.access_tokens
    for request in upstream.state.received:
        assert request["headers"]["authorization"] == "Bearer %s" % token
        assert token not in json.dumps(request["body"])
        assert token not in request["path"]
        assert fake_oauth.REFRESH not in json.dumps(request)
        assert fake_oauth.CLIENT_SECRET not in json.dumps(request)


@pytest.mark.parametrize("quotes", ["whole", "half"])
@pytest.mark.parametrize("elicitation", ["none", "declared"])
def test_keeps_values_out_of_sight_a_bearer_the_upstream_quotes_back_is_never_returned(
    upstream, quotes, elicitation
):
    upstream.state.quotes = quotes
    upstream.state.tools.update(
        fails_thing=fake_upstream.FAILS,
        mute_thing=fake_upstream.MUTE,
        bad_thing=fake_upstream.refuses(-32602, "Bad arguments"),
    )
    upstream.state.tools["odd %s" % fake_upstream.TOKEN] = fake_upstream.RUNS
    result = carried_out(
        upstream,
        elicitation=elicitation,
        calls=[
            call(upstream, expect=None),
            call(upstream, "fails", "fails_thing"),
            call(upstream, "mute", "mute_thing"),
            call(upstream, "bad", "bad_thing"),
            call(upstream, "ran", "list_things", expect=None),
        ],
    )
    assert len(result["problems"]) == 3
    assert "[hidden]" in json.dumps(result)
    assert "beside 1 whose name is not what a tool's name can be" in result["report"][1]


def test_keeps_values_out_of_sight_an_error_nobody_foresaw_is_named_by_its_kind_only(
    upstream, monkeypatch
):
    def broken(*_args, **_kwargs):
        raise RuntimeError("it broke while holding %s" % fake_oauth.REFRESH)

    monkeypatch.setattr(mcp_upstream_probe, "redeem", broken)
    result = mcp_upstream_probe.carried_out(
        mcp_upstream_probe.Run(params(upstream), False)
    )
    assert result["failure"].startswith(
        "The module failed: RuntimeError at broken line "
    )
    nothing_hidden_is_said(result, upstream)
    assert upstream.state.received == []


def test_keeps_values_out_of_sight_the_module_marks_its_credential_and_gives_it_no_default():
    spec = mcp_upstream_probe.argument_spec()
    assert [name for name, option in spec.items() if option.get("no_log")] == [
        "credential"
    ]
    assert spec["credential"]["required"] is True
    assert "default" not in spec["credential"]
    for name, option in spec["credential"]["options"].items():
        assert option["required"] is True, name
        assert "default" not in option, name
    assert sorted(spec["credential"]["options"]) == sorted(mcp_upstream_probe.FIELDS)
    # What the module is built on is the shared helper, not a copy of it.
    assert mcp_upstream_probe.redeem is oauth.redeem
    assert mcp_upstream_probe.account_of is oauth.account_of
    assert mcp_upstream_probe.url_problem is oauth.url_problem


def test_keeps_values_out_of_sight_as_ansible_runs_it_what_is_printed_holds_no_value(
    upstream, capsys
):
    with patch_module_args(params(upstream)):
        with pytest.raises(SystemExit) as exit_:
            mcp_upstream_probe.main()
    printed = capsys.readouterr().out
    assert exit_.value.code == 0
    result = json.loads(printed)
    assert result["calls"][0]["jsonrpc_code"] == -32021
    assert result["failure"] == ""
    nothing_hidden_is_said(printed, upstream)
    # In check mode, as Ansible asks for it: no call.
    with patch_module_args(dict(params(upstream), _ansible_check_mode=True)):
        with pytest.raises(SystemExit):
            mcp_upstream_probe.main()
    assert upstream.state.methods().count("tools/call") == 1
    nothing_hidden_is_said(capsys.readouterr().out, upstream)


def test_keeps_values_out_of_sight_a_failed_run_fails_the_module_with_its_own_words(
    upstream, capsys
):
    upstream.state.tools["send_thing"] = fake_upstream.refuses(-32602)
    with patch_module_args(params(upstream)):
        with pytest.raises(SystemExit) as exit_:
            mcp_upstream_probe.main()
    printed = capsys.readouterr().out
    result = json.loads(printed)
    assert exit_.value.code == 1
    assert result["failed"] is True
    assert result["msg"] == result["failure"]
    assert "JSON-RPC error -32602" in result["msg"]
    nothing_hidden_is_said(printed, upstream)


# ---- review round 1 (https://github.com/code-is-magic/ansible-collection-litellm/issues/12) ----


@pytest.mark.parametrize("check", [False, True])
def test_checks_the_account_first_a_refresh_token_the_oauth_server_replaces_sends_nothing_upstream(
    upstream, check
):
    # F1: the probe went on, and the token the caller holds had stopped working.
    upstream.oauth.state.rotates = "new"
    result = carried_out(upstream, check=check)
    (replacement,) = upstream.oauth.state.refresh_tokens
    assert replacement not in json.dumps(result)
    assert result["problems"] == [oauth.ROTATED]
    assert "Providers that rotate refresh tokens are not supported" in result["failure"]
    assert (
        "https://github.com/code-is-magic/ansible-collection-litellm/issues/13"
        in result["failure"]
    )
    assert result["failure"].endswith("Nothing was sent upstream.")
    assert upstream.state.received == []
    # The account is not asked for either: one request, the redeem.
    assert upstream.oauth.state.calls == [("POST", "/token")]


def test_checks_the_account_first_the_same_refresh_token_carried_back_is_no_replacement(
    upstream,
):
    upstream.oauth.state.rotates = "same"
    result = carried_out(upstream)
    assert result["failure"] == ""
    assert result["calls"][0]["verdict"] == "as expected"


@pytest.mark.parametrize("expect", ["", "   "])
def test_only_the_address_given_an_empty_expectation_is_not_report_only_and_stops_before_anything(
    upstream, expect
):
    # F6: an empty text was read as "nothing is expected", so a call that ran passed unjudged.
    result = carried_out(upstream, calls=[call(upstream, expect=expect)])
    assert result["problems"] == [
        "call send: expect must be a JSON-RPC error code such as -32021, or input_required"
    ]
    assert "Nothing was sent anywhere" in result["failure"]
    assert upstream.state.received == []
    assert upstream.oauth.state.calls == []
