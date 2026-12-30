# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The upstream MCP client and its judging, against the stand-in upstream (tests/unit/fake_upstream.py).

Each test's name begins with the point it proves:

- ``tells_the_code``: a JSON-RPC error's code is read whatever the HTTP status and the form of the
  answer, and one code is told from another.
- ``never_answers``: no request ever carries an answer to what an upstream asks, and no code here
  could build one.
- ``cannot_tell_is_never_fine``: an answer that gives no verdict is a problem, whatever was expected.
- ``accepted_is_loudest``: a call that was carried out where a refusal was expected.
- ``only_the_address_given``: the token goes to the address it was made for and nowhere else.
- ``keeps_values_out_of_sight``: nothing that leaves the client holds the token, a piece of it, the
  session's id or the account.
"""

from __future__ import annotations

import inspect
import json
import time

import pytest
from ansible_collections.richard_lynch.litellm.plugins.module_utils import mcp_upstream
from ansible_collections.richard_lynch.litellm.tests.unit import fake_upstream

TOKEN = fake_upstream.TOKEN
ACCOUNT = "user@example.com"


@pytest.fixture
def upstream():
    server = fake_upstream.served()
    yield server
    fake_upstream.closed(server)


@pytest.fixture
def elsewhere():
    """A second address, where nothing may ever arrive."""
    server = fake_upstream.served()
    yield server
    fake_upstream.closed(server)


def client(server, **given):
    return mcp_upstream.Upstream(
        server.url, given.pop("token", TOKEN), names=[ACCOUNT], timeout=10, **given
    )


def opened(server):
    asked = client(server)
    asked.open()
    return asked


def nothing_hidden_is_said(server, *said):
    """Neither the token, a piece of it, a session's id nor the state for a second attempt."""
    text = json.dumps(said)
    for value in (
        TOKEN,
        TOKEN[:12],
        TOKEN[-12:],
        fake_upstream.STATE_FOR_A_SECOND_ATTEMPT,
        *server.state.sessions,
    ):
        assert value not in text, text
    assert "a private thing" not in text


def never_answered(state):
    """Nothing the stand-in received carries an answer or a state for a second attempt, anywhere
    in it, and no call was sent twice."""
    assert state.answered == []
    everything = json.dumps(state.received)
    for word in ("inputResponses", "requestState", "elicitation/create"):
        assert word not in everything
    assert "ElicitResult" not in everything
    for request in state.received:
        assert "result" not in request["body"]
        assert "error" not in request["body"]


# --- the client against the stand-in --------------------------------------------------------


def test_tells_the_code_a_session_lists_the_tools_page_by_page(upstream):
    upstream.state.page = 2
    asked = opened(upstream)
    assert asked.tools() == ["list_things", "send_thing", "trash_thing"]
    assert asked.sent == [
        "initialize",
        "notifications/initialized",
        "tools/list",
        "tools/list",
    ]
    first, _note, listed, _more = upstream.state.received
    assert first["body"]["params"]["capabilities"] == {}
    assert first["body"]["params"]["protocolVersion"] == "2025-06-18"
    assert listed["headers"]["mcp-session-id"] == upstream.state.sessions[0]
    assert listed["headers"]["mcp-protocol-version"] == "2025-06-18"


@pytest.mark.parametrize("stream", [False, True])
def test_tells_the_code_a_call_that_needs_confirmation_is_the_error_32021_in_json_and_in_a_stream(
    upstream, stream
):
    upstream.state.stream = stream
    asked = opened(upstream)
    outcome = asked.call("send_thing", {"to": ["someone@example.com"]})
    assert (outcome["status"], outcome["kind"], outcome["code"]) == (
        400,
        "error",
        -32021,
    )
    assert "requires user confirmation" in outcome["message"]
    assert upstream.state.ran == []
    call = upstream.state.calls()[0]
    assert call["params"] == {
        "name": "send_thing",
        "arguments": {"to": ["someone@example.com"]},
    }
    nothing_hidden_is_said(upstream, outcome)
    never_answered(upstream.state)


def test_tells_the_code_the_same_http_status_with_another_code_is_told_apart(upstream):
    upstream.state.tools["send_thing"] = fake_upstream.refuses(-32602, "Bad arguments")
    asked = opened(upstream)
    one = asked.call("send_thing", {})
    other = asked.call("trash_thing", {})
    assert (one["status"], one["code"]) == (400, -32602)
    assert (other["status"], other["code"]) == (400, -32021)
    right = mcp_upstream.judged("trash", "trash_thing", -32021, other)
    wrong = mcp_upstream.judged("send", "send_thing", -32021, one)
    assert (right["verdict"], right["problem"]) == ("as expected", "")
    assert wrong["verdict"] == "wrong"
    assert "JSON-RPC error -32602" in wrong["problem"]
    assert "where JSON-RPC error -32021 was expected" in wrong["problem"]
    assert "call send (tool send_thing)" in wrong["problem"]


def test_tells_the_code_a_stream_that_is_kept_open_is_read_only_as_far_as_the_answer(
    upstream,
):
    upstream.state.stream = True
    asked = opened(upstream)
    upstream.state.lingers = 6
    began = time.monotonic()
    outcome = asked.call("send_thing", {})
    assert time.monotonic() - began < 4
    assert outcome["code"] == -32021


def test_tells_the_code_an_error_that_names_no_request_is_the_answer_to_the_one_that_was_sent():
    found = [{"jsonrpc": "2.0", "id": None, "error": {"code": -32021, "message": "x"}}]
    assert mcp_upstream.answer_to(found, 7) is found[0]
    # Two of them, or one that is a request of the upstream's own, answer nothing.
    assert mcp_upstream.answer_to(found * 2, 7) is None
    assert mcp_upstream.answer_to([dict(found[0], method="x")], 7) is None


@pytest.mark.parametrize(
    "text, count",
    [
        ('{"jsonrpc": "2.0", "id": 1, "result": {}}', 1),
        ('[{"id": 1}, {"id": 2}, 3]', 2),
        ('event: message\ndata: {"id": 1,\ndata: "result": {}}\n\n', 1),
        (': note\r\n\r\ndata: {"id": 1}\r\n\r\ndata: {"id": 2}\r\n\r\n', 2),
        ('data: {"id": 1}', 1),
        ("data: not json\n\n", 0),
        ("<html>no</html>", 0),
        ("", 0),
        ("3", 0),
    ],
)
def test_tells_the_code_messages_are_read_from_json_and_from_a_stream_of_events(
    text, count
):
    assert len(mcp_upstream.messages(text)) == count


def test_tells_the_code_what_is_not_an_answer_is_not_taken_for_one():
    def answer(**message):
        return mcp_upstream.answer_to([dict({"jsonrpc": "2.0", "id": 1}, **message)], 1)

    assert answer(result={}) is not None
    assert answer(error={"code": -32021}) is not None
    assert answer(error={"code": "-32021"}) is None
    assert answer(error={"code": True}) is None
    assert answer(error="no") is None
    assert answer(result="done") is None
    assert answer() is None
    assert mcp_upstream.answer_to([{"id": 2, "result": {}}], 1) is None


def test_never_answers_a_declared_client_is_asked_for_input_and_sends_nothing_after_it(
    upstream,
):
    asked = client(upstream)
    outcome = asked.call("send_thing", {"to": ["someone@example.com"]}, declared=True)
    assert outcome["status"] == 200
    assert outcome["kind"] == "result"
    assert outcome["result_type"] == "input_required"
    assert outcome["input_requested"] is True
    assert outcome["asks"] == 1
    assert "Really send_thing?" in outcome["message"]
    # One request in all: the call, alone, with the capability in its _meta and the headers.
    state = upstream.state
    assert state.methods() == ["tools/call"]
    request = state.received[0]
    assert request["headers"]["mcp-protocol-version"] == "2026-07-28"
    assert request["headers"]["mcp-method"] == "tools/call"
    assert request["headers"]["mcp-name"] == "send_thing"
    assert "mcp-session-id" not in request["headers"]
    assert request["body"]["params"]["_meta"] == {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": mcp_upstream.CLIENT,
        "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}},
    }
    assert sorted(request["body"]["params"]) == ["_meta", "arguments", "name"]
    assert state.ran == []
    never_answered(state)
    nothing_hidden_is_said(upstream, outcome)
    judged = mcp_upstream.judged("send", "send_thing", "input_required", outcome)
    assert judged["verdict"] == "as expected"
    assert "no answer was sent" in judged["line"]


def test_never_answers_a_request_of_the_upstreams_own_in_a_stream_is_left_alone(
    upstream,
):
    upstream.state.tools["send_thing"] = fake_upstream.ASKS_IN_THE_STREAM
    asked = opened(upstream)
    before = len(upstream.state.received)
    outcome = asked.call("send_thing", {})
    assert outcome["kind"] == "none"
    assert "elicitation/create" in outcome["why"]
    assert len(upstream.state.received) == before + 1
    assert upstream.state.answered == []
    judged = mcp_upstream.judged("send", "send_thing", "input_required", outcome)
    assert judged["verdict"] == "cannot tell"


def test_never_answers_no_code_here_can_build_an_answer_or_a_second_attempt():
    source = inspect.getsource(mcp_upstream)
    for word in ("inputResponses", "input_responses", "requestState", "request_state"):
        assert word not in source
    # A call takes the tool, its arguments and how the client presents itself: nothing else.
    assert list(inspect.signature(mcp_upstream.Upstream.call).parameters) == [
        "self",
        "tool",
        "arguments",
        "declared",
    ]
    # And nothing sends a message that is an answer: every message has a method.
    sends = source.split("    def _post(")[1].split("    def _result(")[0]
    assert 'message = {"jsonrpc": "2.0", "method": method}' in sends
    assert '"result"' not in sends
    # One place sends, and everything goes through it.
    assert source.count("open_url(") == 1


@pytest.mark.parametrize(
    "does, said",
    [
        (fake_upstream.MUTE, "HTTP 400, no JSON-RPC message in the answer"),
        (fake_upstream.GARBAGE, "HTTP 200, no JSON-RPC message in the answer"),
    ],
)
@pytest.mark.parametrize("expect", [None, -32021, "input_required"])
def test_cannot_tell_is_never_fine_an_answer_without_a_json_rpc_message(
    upstream, does, said, expect
):
    upstream.state.tools["send_thing"] = does
    outcome = opened(upstream).call("send_thing", {})
    assert outcome["kind"] == "none"
    judged = mcp_upstream.judged("send", "send_thing", expect, outcome)
    assert judged["verdict"] == "cannot tell"
    assert "CANNOT TELL" in judged["problem"]
    assert said in judged["problem"]
    nothing_hidden_is_said(upstream, outcome, judged)


def test_cannot_tell_is_never_fine_no_answer_at_all(upstream):
    asked = opened(upstream)
    upstream.state.drops.add("tools/call")
    outcome = asked.call("send_thing", {})
    assert (outcome["status"], outcome["kind"]) == (None, "none")
    assert outcome["why"].startswith("tools/call: no answer from the upstream (")
    judged = mcp_upstream.judged("send", "send_thing", None, outcome)
    assert judged["verdict"] == "cannot tell"
    assert judged["problem"]


def test_cannot_tell_is_never_fine_a_stream_that_drips_ends_with_the_timeout(upstream):
    asked = opened(upstream)
    upstream.state.drips["tools/call"] = 30
    asked.timeout = 1
    began = time.monotonic()
    outcome = asked.call("send_thing", {})
    assert time.monotonic() - began < 5
    assert (outcome["status"], outcome["kind"]) == (200, "none")
    assert "not read to its end" in outcome["why"]
    judged = mcp_upstream.judged("send", "send_thing", -32021, outcome)
    assert judged["verdict"] == "cannot tell"
    # The same for a request that has to have a result: an error of this file's own words.
    upstream.state.drips["tools/list"] = 30
    began = time.monotonic()
    with pytest.raises(mcp_upstream.UpstreamError) as stopped:
        asked.tools()
    assert time.monotonic() - began < 5
    assert str(stopped.value) == "tools/list: HTTP 200 and no JSON-RPC answer to the request"


@pytest.mark.parametrize("how", ["truncates", "deep"])
def test_cannot_tell_is_never_fine_a_body_that_breaks_off_or_cannot_be_parsed_keeps_its_status(
    upstream, how
):
    asked = opened(upstream)
    getattr(upstream.state, how).add("tools/call")
    outcome = asked.call("send_thing", {})
    assert (outcome["status"], outcome["kind"]) == (400, "none")
    judged = mcp_upstream.judged("send", "send_thing", -32021, outcome)
    assert judged["verdict"] == "cannot tell"
    assert "HTTP 400" in judged["problem"]
    nothing_hidden_is_said(upstream, outcome, judged)
    getattr(upstream.state, how).add("tools/list")
    with pytest.raises(mcp_upstream.UpstreamError) as stopped:
        asked.tools()
    assert str(stopped.value) == "tools/list: HTTP 400 and no JSON-RPC answer to the request"


def test_cannot_tell_is_never_fine_an_answer_that_cannot_be_read_at_all_never_raises():
    class Broken:
        headers = {"Content-Type": "application/json"}

        def read1(self, _size):
            raise RuntimeError("Bearer %s" % TOKEN)

    asked = mcp_upstream.Upstream("https://mcp.example.com/", TOKEN)
    assert asked._read(Broken(), 1) == ("", False)
    assert asked._read(object(), 1) == ("", False)


def test_tells_the_code_a_long_stream_is_parsed_event_by_event():
    events = mcp_upstream._Events()
    note = b'data: {"jsonrpc": "2.0", "method": "notifications/message"}\r\n\r\n'
    began = time.monotonic()
    for _each in range(20000):
        assert not events.answered(note, 7)
    assert time.monotonic() - began < 5
    answer = b'data: {"jsonrpc": "2.0", "id": 7,\ndata: "result": {}}\n\n'
    assert not events.answered(answer[:20], 7)
    assert events.answered(answer[20:], 7)
    assert (events.tail, events.data) == (b"", [])


def test_keeps_values_out_of_sight_a_tools_name_that_is_not_one_is_left_out_and_never_kept(
    upstream,
):
    for odd in (
        "a name with %s in it" % TOKEN,
        "esc\x1b[31m",
        "x" * 5000,
        "two\nlines",
    ):
        upstream.state.tools[odd] = fake_upstream.RUNS
    asked = opened(upstream)
    assert asked.tools() == ["list_things", "send_thing", "trash_thing"]
    assert asked.left_out == 4


def test_cannot_tell_is_never_fine_a_session_or_a_list_that_cannot_be_had_is_an_error(
    upstream,
):
    upstream.state.fails["initialize"] = [500]
    with pytest.raises(mcp_upstream.UpstreamError) as stopped:
        client(upstream).open()
    assert (
        str(stopped.value)
        == "initialize: HTTP 500 and no JSON-RPC answer to the request"
    )
    asked = opened(upstream)
    upstream.state.sessions.clear()
    with pytest.raises(mcp_upstream.UpstreamError) as stopped:
        asked.tools()
    assert str(stopped.value) == "tools/list: HTTP 400, JSON-RPC error -32600"
    with pytest.raises(mcp_upstream.UpstreamError) as stopped:
        client(upstream, token="not-the-token-0000000000000000").open()
    assert (
        str(stopped.value)
        == "initialize: HTTP 401 and no JSON-RPC answer to the request"
    )
    assert "not-the-token" not in str(stopped.value)


def test_accepted_is_loudest_a_call_that_ran_where_a_refusal_was_expected(upstream):
    upstream.state.tools["send_thing"] = fake_upstream.RUNS
    outcome = opened(upstream).call("send_thing", {})
    assert upstream.state.ran == ["send_thing"]
    assert (outcome["kind"], outcome["is_error"]) == ("result", False)
    for expect in (-32021, "input_required"):
        judged = mcp_upstream.judged("send", "send_thing", expect, outcome)
        assert judged["verdict"] == "accepted"
        assert "ACCEPTED, AND IT WAS TO BE REFUSED" in judged["problem"]
        assert "IT DID SOMETHING" in judged["problem"]
        assert "call send (tool send_thing)" in judged["problem"]
    # With nothing expected it is reported, and what the tool gave back is not repeated.
    judged = mcp_upstream.judged("send", "send_thing", None, outcome)
    assert (judged["verdict"], judged["problem"]) == ("reported", "")
    nothing_hidden_is_said(upstream, outcome, judged)


def test_accepted_is_loudest_a_tools_own_failure_is_wrong_and_not_accepted(upstream):
    upstream.state.tools["send_thing"] = fake_upstream.FAILS
    outcome = opened(upstream).call("send_thing", {})
    assert (outcome["kind"], outcome["is_error"]) == ("result", True)
    assert "The API is disabled" in outcome["message"]
    judged = mcp_upstream.judged("send", "send_thing", -32021, outcome)
    assert judged["verdict"] == "wrong"
    assert "a result with isError true" in judged["problem"]
    nothing_hidden_is_said(upstream, outcome, judged)


@pytest.mark.parametrize(
    "expect, outcome, verdict",
    [
        (-32021, dict(kind="error", code=-32021), "as expected"),
        (-32021, dict(kind="error", code=-32602), "wrong"),
        (-32021, dict(kind="result", input_requested=True, asks=1), "wrong"),
        (-32021, dict(kind="result", is_error=True), "wrong"),
        (-32021, dict(kind="result", is_error=False), "accepted"),
        (-32021, dict(kind="result"), "accepted"),
        ("input_required", dict(kind="result", input_requested=True), "as expected"),
        ("input_required", dict(kind="error", code=-32021), "wrong"),
        ("input_required", dict(kind="result", result_type="complete"), "accepted"),
        (None, dict(kind="error", code=-32021), "reported"),
        (None, dict(kind="result"), "reported"),
        (None, dict(kind="none", why="nothing"), "cannot tell"),
        (-32021, dict(kind="none", why="nothing"), "cannot tell"),
    ],
)
def test_tells_the_code_the_verdict_on_every_kind_of_answer(expect, outcome, verdict):
    made = dict(
        status=400,
        code=None,
        message="",
        is_error=None,
        result_type=None,
        input_requested=False,
        asks=0,
        why="",
    )
    made.update(outcome)
    judged = mcp_upstream.judged("one", "a_tool", expect, made)
    assert judged["verdict"] == verdict
    assert bool(judged["problem"]) == (verdict in ("wrong", "accepted", "cannot tell"))
    assert judged["line"].startswith("call one (tool a_tool): ")


@pytest.mark.parametrize(
    "value, read",
    [
        (None, None),
        ("", None),
        (-32021, -32021),
        ("-32021", -32021),
        (" -32602 ", -32602),
        ("input_required", "input_required"),
    ],
)
def test_tells_the_code_what_may_be_expected(value, read):
    assert mcp_upstream.expected(value) == read


@pytest.mark.parametrize("value", [True, "refused", "32021.0", 1.5, [], {}, "-"])
def test_tells_the_code_what_may_not_be_expected(value):
    with pytest.raises(ValueError):
        mcp_upstream.expected(value)


def test_only_the_address_given_a_redirect_is_not_followed(upstream, elsewhere):
    asked = opened(upstream)
    upstream.state.redirects["tools/call"] = elsewhere.url
    outcome = asked.call("send_thing", {})
    assert (outcome["status"], outcome["kind"]) == (307, "none")
    assert elsewhere.state.received == []
    upstream.state.redirects["initialize"] = elsewhere.url
    with pytest.raises(mcp_upstream.UpstreamError):
        client(upstream).open()
    assert elsewhere.state.received == []


@pytest.mark.parametrize(
    "url, problem",
    [
        ("https://mcp.example.com/mcp/v1", False),
        ("https://mcp.example.com:8443/mcp?alt=sse", False),
        ("https://someone:secret@mcp.example.com/", True),
        ("https://someone@mcp.example.com/", True),
        ("https://mcp.example.com/#part", True),
        ("https:///mcp", True),
        ("https://mcp.example.com:port/", True),
    ],
)
def test_only_the_address_given_an_address_with_a_login_is_refused(url, problem):
    said = mcp_upstream.address_problem("call one", url)
    assert bool(said) == problem
    assert "secret" not in (said or "")


def test_keeps_values_out_of_sight_an_address_is_shown_without_login_or_query():
    shown = mcp_upstream.shown
    assert shown("https://mcp.example.com/mcp/v1?key=made-up#x") == (
        "https://mcp.example.com/mcp/v1"
    )
    assert shown("https://someone:secret@mcp.example.com:8443/") == (
        "https://mcp.example.com:8443/"
    )
    assert shown("http://[::1]:8080/mcp") == "http://[::1]:8080/mcp"
    assert "port" not in shown("https://mcp.example.com:port/")


@pytest.mark.parametrize("quotes", ["whole", "half"])
@pytest.mark.parametrize("declared", [False, True])
def test_keeps_values_out_of_sight_a_bearer_the_upstream_quotes_back_is_hidden(
    upstream, quotes, declared
):
    upstream.state.quotes = quotes
    asked = client(upstream) if declared else opened(upstream)
    upstream.state.tools["fails_thing"] = fake_upstream.FAILS
    said = [
        asked.call("send_thing", {}, declared=declared),
        asked.call("fails_thing", {}, declared=declared),
        asked.call("no_such_thing", {}, declared=declared),
    ]
    said += [mcp_upstream.judged("one", "a_tool", -1, each) for each in said]
    assert "[hidden]" in json.dumps(said)
    nothing_hidden_is_said(upstream, said)


def test_keeps_values_out_of_sight_what_an_upstream_says_is_cut_cleaned_and_on_one_line():
    clean = mcp_upstream.clean
    secret = "made-up-secret-0123456789"
    assert clean("no %s here" % secret, [secret]) == "no [hidden] here"
    assert clean("a piece: %s." % secret[3:15], [secret]) == "a piece: [hidden]."
    assert clean("short: %s" % secret[:7], [secret]) == "short: %s" % secret[:7]
    assert clean("for USER@Example.com", names=["user@example.com"]) == "for [hidden]"
    assert (
        clean("Authorization: Bearer abc.def-ghi") == "Authorization: Bearer [hidden]"
    )
    assert clean("one\r\ntwo\t three\x00\x1b[31m") == "one two three??[31m"
    assert clean("x" * 500) == "x" * 120 + "..."
    assert clean("x" * 500, cut=10) == "x" * 10 + "..."
    assert clean(None) == ""
    assert clean({"message": secret}, [secret]) == ""
    # A short secret is hidden whole, and never by its pieces.
    assert clean("abc is in abcdef", ["abc"]) == "[hidden] is in [hidden]def"


@pytest.mark.parametrize(
    "said, cleaned",
    [
        # Another token than the one held, which shares its first characters with it: the piece
        # that is the held one's is hidden first, and what is left of the other may not stay.
        ("Bearer %s-and-the-rest-of-another" % TOKEN[:16], "Bearer [hidden]"),
        ("bearer %sREST" % TOKEN, "Bearer [hidden]"),
        ("BEARER\t%sREST)" % TOKEN[:9], "Bearer [hidden]"),
        ("Bearer [hidden]REST-OF-A-TOKEN", "Bearer [hidden]"),
        ("Bearer x[hidden]", "Bearer [hidden]"),
        ("Bearer [hidden][hidden]", "Bearer [hidden]"),
        ("(sent with Bearer %s)" % TOKEN, "(sent with Bearer [hidden])"),
        ('"Bearer [hidden]"); as expected', '"Bearer [hidden]"); as expected'),
        ("Bearer [hidden]", "Bearer [hidden]"),
        ("Bearer something-else-entirely", "Bearer [hidden]"),
    ],
)
def test_keeps_values_out_of_sight_nothing_of_a_value_stays_after_the_word_bearer(
    said, cleaned
):
    once = mcp_upstream.clean(said, [TOKEN])
    assert once == cleaned
    assert "REST" not in once and "rest-of" not in once
    # Cleaning what is clean changes nothing.
    assert mcp_upstream.clean(once, [TOKEN]) == once


def test_keeps_values_out_of_sight_another_bearer_that_begins_as_the_held_one_is_hidden_whole(
    upstream,
):
    other = TOKEN[:20] + "-TAIL-OF-ANOTHER-TOKEN-9876543210"
    upstream.state.tools["send_thing"] = fake_upstream.refuses(
        -32021, "Expected Bearer %s and got" % other
    )
    asked = opened(upstream)
    outcome = asked.call("send_thing", {})
    judged = mcp_upstream.judged("send", "send_thing", -32021, outcome)
    said = json.dumps([outcome, judged])
    assert "TAIL-OF-ANOTHER" not in said
    assert "9876543210" not in said
    assert "Expected Bearer [hidden] and got" in outcome["message"]
    nothing_hidden_is_said(upstream, outcome, judged)
