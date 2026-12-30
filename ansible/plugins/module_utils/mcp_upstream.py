# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""A minimal MCP client for one upstream MCP server, asked directly with a bearer token over
streamable HTTP, and the judging of what it answered. Nothing here knows a gateway.

What it sends, and nothing else:

- ``initialize`` and ``notifications/initialized``, as a client that declares no capability;
- ``tools/list``, in that session, page after page;
- ``tools/call``, once for each call it is given, in one of two ways. In the session above, so as
  a client that cannot be asked anything: an upstream that wants a person's confirmation answers
  such a client with a JSON-RPC error. Or as a request of protocol 2026-07-28 that stands by
  itself and declares form elicitation in its ``_meta``: the upstream then answers with a result
  that asks for input.

It never answers what an upstream asks. There is no request here that carries an answer to a
question, no parameter that could hold one, and nothing reads the state an upstream hands out for
a second attempt: a call is sent once and what comes back is reported.

The bearer token goes to the one address the client was made for: no redirect is followed and no
proxy or netrc is used. Every text that comes from the upstream leaves this file through ``clean``:
cut short, on one line, and without the values the client was told to hide. An ``UpstreamError``
carries this file's own words only: the request's method, an HTTP status, a JSON-RPC error's code
or the kind of failure. Never an answer's body, a header or a token.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse

from ansible.module_utils.urls import open_url

# An answer longer than this is cut: a list of tools is far shorter.
LIMIT = 4 * 1024 * 1024
# More pages of tools than this is not a list this collection reads to its end.
PAGES = 50
# How much of an answer is read at a time.
CHUNK = 64 * 1024
# The protocol of the session that declares nothing, and the one whose requests stand alone.
SESSION_PROTOCOL = "2025-06-18"
ALONE_PROTOCOL = "2026-07-28"
PROTOCOL = re.compile(r"^\d{4}-\d{2}-\d{2}$")
CLIENT = {"name": "mcp-upstream-probe", "version": "1"}
META = "io.modelcontextprotocol/"
# What a caller may expect of a call beside a JSON-RPC error's code.
INPUT_REQUIRED = "input_required"
# A tool's name goes into a header: nothing but these.
TOOL = re.compile(r"^[A-Za-z0-9_.\-/]{1,128}$")
HIDDEN = "[hidden]"
# How much of an upstream's text is repeated.
CUT = 120
# A piece of a credential at least this long is hidden too: an upstream may quote a part of one.
SHORTEST = 8
# What follows the word Bearer is hidden whole, whatever it is. Only a value that is nothing but
# the mark of something hidden, with closing punctuation at most, is left as it is: a text can
# be cleaned twice, and a second cleaning changes nothing.
BEARER = re.compile(r"(?i)\bbearer\s+(\S+)")
ONLY_HIDDEN = re.compile(r"""^\[hidden\][)\]}>"'.,;:!?]*$""")

AS_EXPECTED = "as expected"
REPORTED = "reported"
WRONG = "wrong"
ACCEPTED = "accepted"
CANNOT_TELL = "cannot tell"
NOT_SERVED = "not served"
NOT_MADE = "not made"


class UpstreamError(Exception):
    """The upstream did not answer as this collection can go on from."""


def clean(text, secrets=(), names=(), cut=CUT):
    """``text`` of an upstream as it may be repeated: one line, cut to ``cut`` characters, without
    any of ``secrets`` (nor a piece of one that is ``SHORTEST`` characters or longer), without any
    of ``names`` (whatever their case) and without anything that follows the word Bearer."""
    if not isinstance(text, str):
        return ""
    text = text[: 50 * cut]
    for value in sorted({each for each in secrets if each}, key=len, reverse=True):
        text = text.replace(value, HIDDEN)
    for secret in secrets:
        text = _pieces_hidden(text, secret)
    for name in sorted({each for each in names if each}, key=len, reverse=True):
        text = re.sub(re.escape(name), HIDDEN, text, flags=re.IGNORECASE)
    text = BEARER.sub(_bearer_hidden, text)
    text = " ".join(text.split())
    text = "".join(each if each.isprintable() else "?" for each in text)
    return text if len(text) <= cut else text[:cut] + "..."


def _bearer_hidden(found):
    """The word Bearer and what follows it, with no part of a value kept."""
    if ONLY_HIDDEN.match(found.group(1)):
        return found.group(0)
    return "Bearer %s" % HIDDEN


def _pieces_hidden(text, secret):
    """``text`` without any piece of ``secret`` that is ``SHORTEST`` characters or longer."""
    if not secret or len(secret) < SHORTEST:
        return text
    kept, at = [], 0
    while at < len(text):
        end = at + SHORTEST
        if end <= len(text) and text[at:end] in secret:
            while end < len(text) and text[at : end + 1] in secret:
                end += 1
            kept.append(HIDDEN)
            at = end
        else:
            kept.append(text[at])
            at += 1
    return "".join(kept)


def shown(url):
    """``url`` as a report may show it: without a login, a query or a fragment."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return "an address that cannot be read"
    if ":" in host:
        host = "[%s]" % host
    if port:
        host = "%s:%d" % (host, port)
    return "%s://%s%s" % (parts.scheme, host, parts.path)


def address_problem(name, url):
    """None, or why ``url`` is not an address a bearer token is sent to: it holds a login or a
    fragment, or it cannot be read. Whether it is https is the caller's question."""
    try:
        parts = urllib.parse.urlsplit(url)
        login = parts.username is not None or parts.password is not None
        _port = parts.port
    except ValueError:
        return "%s: the address cannot be read" % name
    if login or parts.fragment or not parts.hostname:
        return (
            "%s: the address must name a host, and hold no login and no fragment" % name
        )
    return None


def expected(value):
    """What a caller counts as right for a call: None (nothing: report only), ``INPUT_REQUIRED``
    or a JSON-RPC error's code as a number. Raises ValueError for anything else, an empty text
    included: only a value that was left out means that nothing is expected."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError("not a JSON-RPC error code")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if text == INPUT_REQUIRED:
            return INPUT_REQUIRED
        if re.match(r"^-?\d{1,9}$", text):
            return int(text)
    raise ValueError("not a JSON-RPC error code")


def messages(text):
    """The JSON-RPC messages in an answer's ``text``: one JSON document, or a stream of events
    (``text/event-stream``) whose data are JSON documents. What is neither gives none."""
    try:
        whole = json.loads(text)
    except (ValueError, RecursionError):
        whole = None
    if isinstance(whole, dict):
        return [whole]
    if isinstance(whole, list):
        return [each for each in whole if isinstance(each, dict)]
    found, data = [], []
    for line in text.splitlines() + [""]:
        if line.startswith("data:"):
            data.append(line[5:].lstrip(" "))
            continue
        if line.strip() or not data:
            continue
        try:
            message = json.loads("\n".join(data))
        except (ValueError, RecursionError):
            message = None
        data = []
        if isinstance(message, dict):
            found.append(message)
    return found


def _is_code(value):
    return isinstance(value, int) and not isinstance(value, bool)


def answer_to(found, wanted):
    """The message among ``found`` that answers the request with the id ``wanted``: one with that
    id and a result or an error of the kind it has to be. Failing that, an error that names no
    request, when it is the only message: one request was sent, and it is about that one."""

    def answers(message):
        error, result = message.get("error"), message.get("result")
        if isinstance(error, dict) and _is_code(error.get("code")):
            return True
        return error is None and isinstance(result, dict)

    for message in found:
        if message.get("id") == wanted and "method" not in message and answers(message):
            return message
    if len(found) == 1 and found[0].get("id") is None and "method" not in found[0]:
        if isinstance(found[0].get("error"), dict) and answers(found[0]):
            return found[0]
    return None


class _Events:
    """The events of a stream as they come in, piece by piece: each line is looked at once."""

    def __init__(self):
        self.tail = b""
        self.data = []

    def answered(self, chunk, wanted):
        """Whether an event that ``chunk`` completes is the answer to the request ``wanted``."""
        lines = (self.tail + chunk).split(b"\n")
        self.tail = lines.pop()
        found = False
        for line in lines:
            line = line.rstrip(b"\r")
            if line.startswith(b"data:"):
                self.data.append(line[5:])
                continue
            if line.strip() or not self.data:
                continue
            text, self.data = b"\n".join(self.data).decode("utf-8", "replace"), []
            found = found or answer_to(messages(text), wanted) is not None
        return found


class Upstream:
    """One upstream MCP server at ``url``, asked with the bearer ``token``. ``secrets`` and
    ``names`` are what no text that leaves this object may hold; the token is always among them."""

    def __init__(
        self, url, token, secrets=(), names=(), timeout=30, validate_certs=True
    ):
        self.url = url
        self.token = token
        self.secrets = [token, *secrets]
        self.names = list(names)
        self.timeout = timeout
        self.validate_certs = validate_certs
        self.session = None
        self.protocol = None
        self.number = 0
        # How many names in the list of tools were not what a tool's name can be, and left out.
        self.left_out = 0
        # The method of every request that was sent, in order: what a run did.
        self.sent = []

    def _clean(self, text, cut=CUT):
        secrets = self.secrets + ([self.session] if self.session else [])
        return clean(text, secrets, self.names, cut)

    def _read(self, answer, wanted):
        """The text of ``answer``, and whether it was read to where it ends. A stream of events is
        read until the message that answers ``wanted`` is in, since a stream may be kept open.

        It never raises. The read ends, as a part and not the whole, when the bytes that came reach
        ``LIMIT``, when the run's timeout has passed since the read began, however slowly the
        upstream sends, and when the connection breaks on the way. Each event is parsed once."""
        taken, size, whole = [], 0, False
        try:
            stream = "text/event-stream" in (
                answer.headers.get("Content-Type") or ""
            ).lower()
            events = _Events() if stream and wanted is not None else None
            deadline = time.monotonic() + self.timeout
            while size < LIMIT and time.monotonic() < deadline:
                chunk = answer.read1(min(CHUNK, LIMIT - size))
                if not chunk:
                    whole = True
                    break
                size += len(chunk)
                taken.append(chunk)
                if events is not None and events.answered(chunk, wanted):
                    whole = True
                    break
        except Exception:  # pylint: disable=broad-exception-caught
            # The answer stopped on the way (the connection broke, it stalled, it is not what a
            # body is): what came is judged, as a part. Its kind is not said: nothing of it is.
            whole = False
        return b"".join(taken).decode("utf-8", "replace"), whole

    def _post(self, method, params=None, headers=None, notification=False):
        """Send one message. The HTTP status, the JSON-RPC messages of the answer and whether the
        answer was read to its end. Raises UpstreamError when there is no answer at all."""
        message = {"jsonrpc": "2.0", "method": method}
        wanted = None
        if not notification:
            self.number += 1
            wanted = message["id"] = self.number
        if params is not None:
            message["params"] = params
        sent = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": "Bearer %s" % self.token,
        }
        sent.update(headers or {})
        self.sent.append(method)
        try:
            # No redirect is followed and no proxy or netrc is used: the token goes to the address
            # that was given and nowhere else.
            answer = open_url(
                self.url,
                data=json.dumps(message).encode("utf-8"),
                headers=sent,
                method="POST",
                timeout=self.timeout,
                validate_certs=self.validate_certs,
                follow_redirects="none",
                use_proxy=False,
                use_netrc=False,
            )
            try:
                status = answer.getcode()
                session = answer.headers.get("Mcp-Session-Id")
                text, whole = self._read(answer, wanted)
            finally:
                answer.close()
        except urllib.error.HTTPError as error:
            status, session = error.code, None
            # Its status is kept, whatever becomes of its body.
            text, whole = self._read(error, wanted)
        except Exception as error:  # pylint: disable=broad-exception-caught
            # Whatever went wrong on the way (refused, timed out, TLS): its kind, never its text.
            kind = type(getattr(error, "reason", None) or error).__name__
            raise UpstreamError(
                "%s: no answer from the upstream (%s)" % (method, kind)
            ) from None
        return {
            "status": status,
            "messages": messages(text),
            "whole": whole,
            "session": session,
            "wanted": wanted,
        }

    def _result(self, method, params=None, headers=None):
        """The result of a request that has to have one, with what was answered. Raises
        UpstreamError otherwise."""
        reply = self._post(method, params, headers)
        answer = answer_to(reply["messages"], reply["wanted"])
        if answer is None:
            raise UpstreamError(
                "%s: HTTP %s and no JSON-RPC answer to the request"
                % (method, reply["status"])
            )
        if "error" in answer and answer["error"] is not None:
            raise UpstreamError(
                "%s: HTTP %s, JSON-RPC error %d"
                % (method, reply["status"], answer["error"]["code"])
            )
        return answer["result"], reply

    def _session_headers(self):
        headers = {}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        if self.protocol:
            headers["MCP-Protocol-Version"] = self.protocol
        return headers

    def open(self):
        """Begin a session as a client that declares no capability: it cannot be asked anything."""
        result, reply = self._result(
            "initialize",
            {
                "protocolVersion": SESSION_PROTOCOL,
                "capabilities": {},
                "clientInfo": dict(CLIENT),
            },
        )
        session, protocol = reply["session"], result.get("protocolVersion")
        # A session's id goes back in a header: one that could not be a header's value is not used.
        if isinstance(session, str) and re.match(r"^[\x21-\x7e]{1,512}$", session):
            self.session = session
        if isinstance(protocol, str) and PROTOCOL.match(protocol):
            self.protocol = protocol
        # The status of the answer to a notification says nothing a run goes by.
        self._post(
            "notifications/initialized",
            headers=self._session_headers(),
            notification=True,
        )

    def tools(self):
        """The names of the tools the upstream lists, in the session. A read.

        A name is the upstream's text. One that is not what a tool's name can be (``TOOL``: no
        space, no control character, 128 characters at most) is left out and counted, never kept:
        no call can name it, and nothing of it reaches a report."""
        names, cursor = [], None
        for _page in range(PAGES):
            params = {} if cursor is None else {"cursor": cursor}
            result = self._result("tools/list", params, self._session_headers())[0]
            listed = result.get("tools")
            if not isinstance(listed, list):
                raise UpstreamError("tools/list: the answer holds no list of tools")
            for tool in listed:
                name = tool.get("name") if isinstance(tool, dict) else None
                if not isinstance(name, str) or not name:
                    raise UpstreamError("tools/list: a tool without its name")
                if TOOL.match(name):
                    names.append(name)
                else:
                    self.left_out += 1
            cursor = result.get("nextCursor")
            if cursor is None or cursor == "":
                return names
            if not isinstance(cursor, str):
                raise UpstreamError("tools/list: the mark of the next page is not text")
        raise UpstreamError(
            "tools/list: more than %d pages, and the list was not read to its end"
            % PAGES
        )

    def call(self, tool, arguments, declared=False):
        """Send tools/call once and say what came back. It never raises and never sends anything
        after it: what the upstream asks is reported and left unanswered.

        With ``declared`` the request stands alone under protocol 2026-07-28 and declares form
        elicitation. Without, it is sent in the session ``open`` began, which declares nothing.
        """
        params = {"name": tool, "arguments": arguments}
        if declared:
            params["_meta"] = {
                META + "protocolVersion": ALONE_PROTOCOL,
                META + "clientInfo": dict(CLIENT),
                META + "clientCapabilities": {"elicitation": {"form": {}}},
            }
            headers = {
                "MCP-Protocol-Version": ALONE_PROTOCOL,
                "Mcp-Method": "tools/call",
                "Mcp-Name": tool,
            }
        else:
            headers = self._session_headers()
        try:
            reply = self._post("tools/call", params, headers)
        except UpstreamError as error:
            return _outcome(None, "none", why=str(error))
        return self._read_call(reply)

    def _read_call(self, reply):
        status = reply["status"]
        answer = answer_to(reply["messages"], reply["wanted"])
        if answer is None:
            asked = sorted(
                {
                    self._clean(message.get("method"), 40)
                    for message in reply["messages"]
                    if isinstance(message.get("method"), str) and "id" in message
                }
            )
            if asked:
                why = (
                    "a request of the upstream's own (%s) and no answer to the call; nothing was"
                    " answered" % ", ".join(asked)
                )
            elif not reply["whole"]:
                why = (
                    "an answer that was not read to its end (it broke off, came too slowly or is"
                    " too long) and holds no JSON-RPC answer to the call"
                )
            elif reply["messages"]:
                why = "an answer that holds no JSON-RPC answer to the call"
            else:
                why = "no JSON-RPC message in the answer"
            return _outcome(status, "none", why=why)
        error = answer.get("error")
        if error is not None:
            return _outcome(
                status,
                "error",
                code=error["code"],
                message=self._clean(error.get("message")),
            )
        result = answer["result"]
        kind, flag = result.get("resultType"), result.get("isError")
        asks = result.get("inputRequests")
        asks = asks if isinstance(asks, (dict, list)) else []
        kind = self._clean(kind, 40) if isinstance(kind, str) else None
        outcome = _outcome(
            status,
            "result",
            is_error=flag if isinstance(flag, bool) else None,
            result_type=kind,
            input_requested=kind == INPUT_REQUIRED or bool(asks),
            asks=len(asks),
        )
        if outcome["input_requested"]:
            each = asks.values() if isinstance(asks, dict) else asks
            outcome["message"] = "; ".join(
                text for text in (self._asked(ask) for ask in each) if text
            )
        elif outcome["is_error"]:
            # What a tool said of its own failure. What a tool that ran gave back is never repeated.
            outcome["message"] = self._clean(_text_of(result))
        return outcome

    def _asked(self, ask):
        """What one request for input asks, cut short."""
        params = ask.get("params") if isinstance(ask, dict) else None
        text = params.get("message") if isinstance(params, dict) else None
        return self._clean(text, 80)


def _text_of(result):
    content = result.get("content")
    for part in content if isinstance(content, list) else []:
        if isinstance(part, dict) and isinstance(part.get("text"), str):
            return part["text"]
    return ""


def _outcome(status, kind, **said):
    outcome = {
        "status": status,
        "kind": kind,
        "code": None,
        "message": "",
        "is_error": None,
        "result_type": None,
        "input_requested": False,
        "asks": 0,
        "why": "",
    }
    outcome.update(said)
    return outcome


def described(outcome):
    """What a call's answer was, in one clause. Every text of the upstream in it is cut and clean."""
    status = "no answer" if outcome["status"] is None else "HTTP %s" % outcome["status"]
    if outcome["kind"] == "none":
        return (
            "%s, %s" % (status, outcome["why"]) if outcome["status"] else outcome["why"]
        )
    note = ' ("%s")' % outcome["message"] if outcome["message"] else ""
    if outcome["kind"] == "error":
        return "%s, JSON-RPC error %d%s" % (status, outcome["code"], note)
    kind = outcome["result_type"]
    if outcome["input_requested"]:
        return (
            "%s, a result of type %s that asks for input in %d request%s%s; no answer was sent"
            % (
                status,
                kind or "(none)",
                outcome["asks"],
                "" if outcome["asks"] == 1 else "s",
                note,
            )
        )
    kind = ", resultType %s" % kind if kind else ""
    if outcome["is_error"]:
        return "%s, a result with isError true%s%s" % (status, kind, note)
    return "%s, a result that is not an error (isError %s%s)" % (
        status,
        {None: "absent", False: "false"}[outcome["is_error"]],
        kind,
    )


def _wanted(expect):
    if expect == INPUT_REQUIRED:
        return "a result that asks for input (%s)" % INPUT_REQUIRED
    return "JSON-RPC error %d" % expect


def judged(name, tool, expect, outcome):
    """The verdict on one call that was sent: ``verdict``, the report's ``line`` and the
    ``problem`` it is for the run (empty when it is none). ``expect`` is as ``expected`` gives it.

    No verdict is always a problem: cannot tell is never fine. A call that the upstream carried out
    where a refusal was expected is the loudest one, since it did something."""
    what = "call %s (tool %s)" % (name, tool)
    said = described(outcome)
    took = (
        outcome["kind"] == "result"
        and not outcome["input_requested"]
        and not outcome["is_error"]
    )
    if outcome["kind"] == "none":
        verdict = CANNOT_TELL
        problem = (
            "%s: CANNOT TELL what the upstream made of it: %s. Whether it did anything is not known"
            % (what, said)
        )
    elif expect is None:
        verdict, problem = REPORTED, ""
    elif took:
        verdict = ACCEPTED
        problem = (
            "%s: ACCEPTED, AND IT WAS TO BE REFUSED. The upstream carried the call out (%s) where %s"
            " was expected: IT DID SOMETHING. Look at what it changed, and do not run this again"
            " before you know why it is no longer refused"
            % (what, said, _wanted(expect))
        )
    elif (
        outcome["kind"] == "error"
        and expect != INPUT_REQUIRED
        and outcome["code"] == expect
    ) or (outcome["input_requested"] and expect == INPUT_REQUIRED):
        verdict, problem = AS_EXPECTED, ""
    else:
        verdict = WRONG
        problem = "%s: WRONG: %s came where %s was expected" % (
            what,
            said,
            _wanted(expect),
        )
    line = problem or "%s: %s%s" % (
        what,
        said,
        "; as expected" if verdict == AS_EXPECTED else "; nothing was expected of it",
    )
    return {"verdict": verdict, "line": line, "problem": problem}
