# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for an upstream MCP server that acts as a person, in a thread.

It speaks streamable HTTP as far as this collection's probe depends on it:

- ``initialize`` begins a session and gives its id in ``Mcp-Session-Id``. ``tools/list`` and a
  ``tools/call`` that does not stand alone are refused without that id.
- ``tools/call`` of a tool that needs a person's confirmation (``CONFIRM``) is answered by what the
  client can do. To a client of a session, which declared no capability, it is the JSON-RPC error
  -32021. To a request of protocol 2026-07-28 that declares form elicitation in its ``_meta`` it is
  a result of type ``input_required`` with one request for input and a state for the second
  attempt. A request that carries an answer to that would be carried out, and is kept in
  ``answered``: nothing this collection sends may ever get there.
- A JSON-RPC error comes with HTTP 400, whatever its code: the status alone tells nothing apart.
- An answer is one JSON document, or with ``stream`` a stream of events in which a notification
  and a comment come before the answer.

It is also worse than a real one, on purpose: it quotes the bearer token it was sent in every
error, whole or the first half of it, and its request for input quotes it too. Nothing this
collection reports may hold either. ``received`` keeps every request, headers and body, for a test
to look at everything that was sent.
"""

from __future__ import annotations

import http.server
import json
import threading
import time

TOKEN = "made-up-access-token-0123456789abcdef"
NEEDS_CONFIRMATION = -32021
BAD_ARGUMENTS = -32602
ALONE = "2026-07-28"
META = "io.modelcontextprotocol/"
STATE_FOR_A_SECOND_ATTEMPT = "made-up-request-state-0000000000"

# What a tool does when it is called.
RUNS = "runs"
CONFIRM = "confirm"
FAILS = "fails"
MUTE = "mute"
GARBAGE = "garbage"
ASKS_IN_THE_STREAM = "asks in the stream"


def refuses(code, text="The stand-in refuses this"):
    """A tool that is refused with the JSON-RPC error ``code``."""
    return ("error", code, text)


class State:
    """What the stand-in serves, how it misbehaves and everything it received."""

    def __init__(self):
        self.bearer = TOKEN
        # Other tokens it takes: a test gives it the tokens of its stand-in OAuth server.
        self.accepts = ()
        self.tools = {
            "send_thing": CONFIRM,
            "trash_thing": CONFIRM,
            "list_things": RUNS,
        }
        # Every request: {"path", "headers" (names in lower case), "body"}.
        self.received = []
        # The tools that were carried out, in order.
        self.ran = []
        # Every request that carried an answer to a request for input, or a state for a second
        # attempt. It must stay empty.
        self.answered = []
        self.sessions = []
        self.stream = False
        # Seconds the stand-in keeps a stream open after the answer.
        self.lingers = 0
        # How many tools a page of tools/list holds; None for all in one.
        self.page = None
        # The HTTP statuses a method is answered with, without a JSON-RPC message, one per request.
        self.fails = {}
        # Where a method is sent on to.
        self.redirects = {}
        # The methods the stand-in closes the connection on without an answer.
        self.drops = set()
        # The methods whose answer breaks off in the middle of its body, with HTTP 400.
        self.truncates = set()
        # The methods answered by a stream that only ever says it is still working, and for how
        # many seconds it goes on.
        self.drips = {}
        # The methods answered, with HTTP 400, by JSON nested deeper than a parser goes.
        self.deep = set()
        # How much of the bearer every error quotes: "whole", "half" or None.
        self.quotes = "whole"

    def methods(self):
        return [each["body"].get("method") for each in self.received]

    def calls(self):
        """The body of every tools/call that was received."""
        return [
            each["body"]
            for each in self.received
            if each["body"].get("method") == "tools/call"
        ]


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep test output clean
        pass

    @property
    def state(self) -> State:
        return self.server.state  # type: ignore[attr-defined]

    def say(self, status, answer, kind="application/json", headers=None):
        body = (answer if isinstance(answer, str) else json.dumps(answer)).encode()
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def quoted(self):
        """The bearer as an error of the stand-in quotes it."""
        sent = self.headers.get("Authorization", "")
        if self.state.quotes == "half":
            value = sent[len("Bearer ") :]
            return "a token that begins %s" % value[: len(value) // 2]
        return sent if self.state.quotes else "a token"

    def message(self, status, message, headers=None):
        """One JSON-RPC message, as one document or as a stream of events."""
        state = self.state
        if not state.stream:
            return self.say(status, message, headers=headers)
        note = {
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": {"level": "info", "data": "working"},
        }
        text = ": keep-alive\r\n\r\nevent: message\r\ndata: %s\r\n\r\n" % json.dumps(
            note
        )
        # The answer over two lines of data, as a stream may send it.
        first, second = json.dumps(message, indent=0).split("\n", 1)
        second = "\r\n".join("data: %s" % line for line in second.split("\n"))
        text += "event: message\r\ndata: %s\r\n%s\r\n\r\n" % (first, second)
        if not state.lingers:
            return self.say(status, text, "text/event-stream", headers)
        # A stream that is kept open after the answer: no length, and closed only later.
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(text.encode())
        self.wfile.flush()
        time.sleep(state.lingers)
        self.close_connection = True
        return None

    def error(self, asked, code, text, status=400):
        return self.message(
            status,
            {
                "jsonrpc": "2.0",
                "id": asked,
                "error": {
                    "code": code,
                    "message": "%s (sent with %s)" % (text, self.quoted()),
                },
            },
        )

    def result(self, asked, result, headers=None):
        return self.message(
            200, {"jsonrpc": "2.0", "id": asked, "result": result}, headers
        )

    def do_POST(self):  # noqa: N802
        state = self.state
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        state.received.append(
            {
                "path": self.path,
                "headers": {
                    name.lower(): value for name, value in self.headers.items()
                },
                "body": body,
            }
        )
        method, asked = body.get("method"), body.get("id")
        if method in state.drops:
            self.close_connection = True
            return None
        if method in state.truncates:
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "5000")
            self.end_headers()
            self.wfile.write(b'{"jsonrpc": "2.0", "id": 1, "error": {"code"')
            self.wfile.flush()
            self.close_connection = True
            return None
        if method in state.drips:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            until = time.monotonic() + state.drips[method]
            self.close_connection = True
            while time.monotonic() < until:
                try:
                    self.wfile.write(b": still working\r\n\r\n")
                    self.wfile.flush()
                except OSError:
                    return None  # the client went away, which is what a test waits for
                time.sleep(0.1)
            return None
        if method in state.deep:
            return self.say(400, "[" * 200000 + "]" * 200000)
        if state.fails.get(method):
            return self.say(
                state.fails[method].pop(0),
                "the stand-in was told to fail (sent with %s)" % self.quoted(),
                "text/plain",
            )
        if method in state.redirects:
            return self.say(
                307,
                {"error": "over there"},
                headers={"Location": state.redirects[method]},
            )
        sent = self.headers.get("Authorization", "")
        if sent != "Bearer %s" % state.bearer and (
            not sent.startswith("Bearer ")
            or sent[len("Bearer ") :] not in state.accepts
        ):
            return self.say(401, {"error": "not a token of mine: %s" % self.quoted()})
        if method == "initialize":
            session = "made-up-session-%04d-0000000000" % len(state.sessions)
            state.sessions.append(session)
            return self.result(
                asked,
                {
                    "protocolVersion": body["params"]["protocolVersion"],
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "stand-in", "version": "1"},
                },
                {"Mcp-Session-Id": session},
            )
        if method == "notifications/initialized":
            return self.say(202, "")
        in_session = self.headers.get("Mcp-Session-Id") in state.sessions
        if method == "tools/list":
            if not in_session:
                return self.error(asked, -32600, "No session")
            return self.listed(asked, body.get("params") or {})
        if method == "tools/call":
            return self.called(asked, body.get("params") or {}, in_session)
        return self.error(asked, -32601, "No such method")

    def listed(self, asked, params):
        names = sorted(self.state.tools)
        size = self.state.page or len(names) or 1
        start = int(params.get("cursor") or 0)
        result = {
            "tools": [
                {"name": name, "inputSchema": {"type": "object"}}
                for name in names[start : start + size]
            ]
        }
        if start + size < len(names):
            result["nextCursor"] = str(start + size)
        return self.result(asked, result)

    def called(self, asked, params, in_session):
        state = self.state
        meta = params.get("_meta") or {}
        capabilities = meta.get(META + "clientCapabilities") or {}
        alone = (
            meta.get(META + "protocolVersion") == ALONE
            and self.headers.get("MCP-Protocol-Version") == ALONE
        )
        elicits = alone and "form" in (capabilities.get("elicitation") or {})
        if not alone and not in_session:
            return self.error(asked, -32600, "No session")
        tool = params.get("name")
        does = state.tools.get(tool)
        if "inputResponses" in params or "requestState" in params:
            # An answer to the request for input: the tool is carried out. Never by this collection.
            state.answered.append(params)
            does = RUNS
        if does is None:
            return self.error(asked, BAD_ARGUMENTS, "Unknown tool")
        if isinstance(does, tuple):
            return self.error(asked, does[1], does[2])
        if does == MUTE:
            return self.say(
                400, "Bad Request (sent with %s)" % self.quoted(), "text/plain"
            )
        if does == GARBAGE:
            return self.say(200, "<html>not what was asked for</html>", "text/html")
        if does == ASKS_IN_THE_STREAM:
            ask = {
                "jsonrpc": "2.0",
                "id": "ask-1",
                "method": "elicitation/create",
                "params": {"message": "Really?"},
            }
            return self.say(
                200,
                "event: message\r\ndata: %s\r\n\r\n" % json.dumps(ask),
                "text/event-stream",
            )
        if does == CONFIRM and not elicits:
            return self.error(
                asked, NEEDS_CONFIRMATION, "This tool requires user confirmation"
            )
        if does == CONFIRM:
            return self.result(
                asked,
                {
                    "resultType": "input_required",
                    "inputRequests": {
                        "confirm": {
                            "method": "elicitation/create",
                            "params": {
                                "mode": "form",
                                "message": "Really %s? (sent with %s)"
                                % (tool, self.quoted()),
                                "requestedSchema": {
                                    "type": "object",
                                    "properties": {"ok": {"type": "boolean"}},
                                },
                            },
                        }
                    },
                    "requestState": STATE_FOR_A_SECOND_ATTEMPT,
                },
            )
        if does == FAILS:
            return self.result(
                asked,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": "The API is disabled (sent with %s)"
                            % self.quoted(),
                        }
                    ],
                    "isError": True,
                },
            )
        state.ran.append(tool)
        result = {
            "content": [{"type": "text", "text": "a private thing of the person's"}],
            "isError": False,
        }
        if alone:
            result["resultType"] = "complete"
        return self.result(asked, result)


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True


def served():
    """A stand-in upstream that listens on loopback: its ``url`` and its ``state``."""
    server = _Server(("127.0.0.1", 0), _Handler)
    server.state = State()  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.url = "http://127.0.0.1:%d/mcp" % server.server_address[1]  # type: ignore[attr-defined]
    return server


def closed(server):
    server.shutdown()
    server.server_close()
