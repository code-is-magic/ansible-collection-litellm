# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for an OAuth 2.0 authorization server, in a thread: authorize, token and userinfo.

Import it as a plain module, wherever the tests run::

    from ansible_collections.richard_lynch.litellm.tests.unit import fake_oauth

    oauth_stand_in = fake_oauth.oauth_stand_in  # the fixture, under the name the tests ask for

``oauth_stand_in`` is a pytest fixture: a test file takes it by that assignment (an import of the
name alone is an unused import to pylint). ``served()`` is the same thing as a context manager.
Both give the server, with:

- ``authorization_url``, ``token_url``, ``userinfo_url``: its three addresses, on 127.0.0.1;
- ``state``: what it has, what it was asked and how it misbehaves (``State`` below).

What it does as a real one does:

- ``GET /authorize`` with a request for a code (``response_type=code``, PKCE S256, ``state``)
  answers with a redirect to the redirect URI, with a code and the ``state`` it was given. Nobody
  is asked anything: whoever asks for the address has consented, as ``state.account``.
- ``POST /token`` with ``grant_type=authorization_code`` checks the client's id and secret, the
  code (good once), the redirect URI and the PKCE verifier, and answers with an access token, a
  refresh token, ``expires_in`` and the ``scope`` that was granted.
- ``POST /token`` with ``grant_type=refresh_token`` answers with a new access token and the
  ``scope`` of the refresh token. ``REFRESH`` is a refresh token it has from the start, granted
  ``SCOPES``, so a test that only redeems needs no consent first.
- ``GET /userinfo`` with an access token of its own answers with the account's ``email``.

How a test makes it misbehave, each by one field of ``state``:

- grant a subset of the scopes asked: ``state.grants = ["openid", "email"]``;
- answer as another account: ``state.account = fake_oauth.OTHER_ACCOUNT``;
- give no refresh token: ``state.gives_refresh = False``;
- refuse a grant: ``state.refuses = "consent"`` (the redirect carries ``error=access_denied``),
  ``"code"`` or ``"refresh"`` (the token endpoint says ``invalid_grant``);
- answer without a ``scope``: ``state.says_scope = False``;
- send back another ``state`` than it was given: ``state.returns_state = "..."``;
- userinfo with an address that is not verified: ``state.verified = False`` (or any other value;
  ``None`` leaves the claim out);
- userinfo that cannot be read: ``state.userinfo = "no email"``, ``"not JSON"``, ``"an error"``
  or ``"too deep"`` (JSON nested deeper than a reader goes);
- replace the refresh token when it is redeemed, as a provider that rotates does:
  ``state.rotates = "new"`` (the one that was sent stops working, and the answer carries another),
  or ``"same"`` (the answer carries back the one that was sent, and nothing is replaced);
- any address answering with a status, once per entry: ``state.fails[("POST", "/token")] = [500]``;
- any address sending its asker elsewhere: ``state.redirects[("POST", "/token")] = "http://..."``.

It is also worse than a real one, on purpose: every error it gives quotes back what it was sent,
the client's secret, the code, the verifier and the tokens included, and ``state.error_code`` puts
any text in the place of the OAuth error code. Nothing this collection says may hold any of it:
``state.issued`` lists every code and token it ever made, for a test to look for.

The "browser" is the test's: ``browse(url)`` asks for an address and follows the redirects it is
answered with, as a person's browser does with the consent address, and ``Person`` does that in a
thread once the consent address is in the file a run writes it to.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import http.server
import json
import os
import socket
import threading
import time
import urllib.parse

import pytest

CLIENT_ID = "made-up-client-id"
CLIENT_SECRET = "made-up-oauth-client-secret-0000000000"
ACCOUNT = "user@example.com"
OTHER_ACCOUNT = "other@example.com"
SCOPES = [
    "email",
    "https://scopes.example.com/things.read",
    "https://scopes.example.com/things.write",
    "openid",
]
# A refresh token the stand-in has from the start, granted SCOPES as ACCOUNT.
REFRESH = "made-up-refresh-token-from-the-start-0000"
LASTS = 3599
# JSON nested deeper than a reader goes: reading it raises RecursionError, not ValueError.
TOO_DEEP = '{"a":' * 100000 + "1" + "}" * 100000


class State:
    """What the stand-in has, what it was asked, and how it misbehaves."""

    def __init__(self):
        self.client_id = CLIENT_ID
        self.client_secret = CLIENT_SECRET
        self.account = ACCOUNT  # the account that consents, and that userinfo names
        self.grants = None  # None: every scope asked for; a list: only those of them
        self.gives_refresh = True  # whether a code is answered with a refresh token
        self.says_scope = True  # whether a token answer holds a scope
        self.refuses = None  # "consent", "code" or "refresh"
        self.rotates = None  # "new" or "same": what a redeem's answer has as its refresh token
        self.returns_state = (
            None  # the state the redirect carries instead of the one given
        )
        self.verified = True  # what userinfo says of email_verified; None: nothing
        self.userinfo = "an account"  # or: "no email", "not JSON", "an error"
        self.error_code = (
            None  # what a refusal of the token endpoint has as its error code
        )
        self.fails = {}  # (method, path) -> statuses to answer with, before doing anything
        self.redirects = {}  # (method, path) -> the address it sends the asker on to
        self.on_request = {}  # (method, path) -> called once when such a request has come, before
        # anything is done with it; if it gives "no answer", the connection is closed without one
        self.calls = []  # (method, path without its query), in order
        self.asked = []  # the query of each GET /authorize, as a mapping
        self.forms = []  # the form of each POST /token, as a mapping
        self.headers = []  # each request's headers, names in lowercase
        self.codes = {}  # code -> its challenge, redirect URI and scopes, until it is used
        self.refresh_tokens = {REFRESH: {"scopes": list(SCOPES)}}
        self.access_tokens = {}  # access token -> its scopes
        self.issued = [REFRESH]  # every code and token it ever made
        self._made = 0

    def make(self, kind):
        """A new code or token of ``kind``, unlike every other one."""
        self._made += 1
        value = "made-up-%s-%04d-%s" % (
            kind,
            self._made,
            hashlib.sha256(b"%d" % self._made).hexdigest()[:24],
        )
        self.issued.append(value)
        return value

    def granted(self, asked):
        """What is granted of the scopes ``asked``."""
        if self.grants is None:
            return list(asked)
        return [scope for scope in asked if scope in self.grants]

    def secrets(self):
        """Every value that must never be seen in anything the collection says: the client's
        secret, and every code and token that was made. A test adds the verifier and the state
        it finds in ``asked`` and ``forms``."""
        found = [self.client_secret, *self.issued]
        found += [
            form["code_verifier"] for form in self.forms if "code_verifier" in form
        ]
        found += [asked["state"] for asked in self.asked if "state" in asked]
        return found


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep test output clean
        pass

    @property
    def state(self) -> State:
        return self.server.state  # type: ignore[attr-defined]

    def say(self, status, answer, kind="application/json", location=None):
        body = (answer if isinstance(answer, str) else json.dumps(answer)).encode()
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def refuse(self, status, code, sent):
        """Say no as a real server does at its worst: with everything it was sent quoted back."""
        if self.state.error_code is not None:
            code = self.state.error_code
        return self.say(
            status,
            {"error": code, "error_description": "refused: %s" % json.dumps(sent)},
        )

    def handle_one(self):
        state = self.state
        path, _mark, query = self.path.partition("?")
        length = int(self.headers.get("Content-Length") or 0)
        sent = self.rfile.read(length).decode() if length else ""
        state.calls.append((self.command, path))
        state.headers.append(
            {name.lower(): value for name, value in self.headers.items()}
        )
        happens = state.on_request.pop((self.command, path), None)
        if happens and happens() == "no answer":
            self.close_connection = True
            return None
        queued = state.fails.get((self.command, path))
        if queued:
            return self.refuse(queued.pop(0), "server_error", sent or query)
        onward = state.redirects.get((self.command, path))
        if onward:
            return self.say(307, {"error": "it is over there"}, location=onward)
        if (self.command, path) == ("GET", "/authorize"):
            return self.authorize(dict(urllib.parse.parse_qsl(query)))
        if (self.command, path) == ("POST", "/token"):
            return self.token(dict(urllib.parse.parse_qsl(sent)))
        if (self.command, path) == ("GET", "/userinfo"):
            return self.account()
        return self.say(404, {"error": "the stand-in knows no such address"})

    def authorize(self, asked):
        state = self.state
        state.asked.append(asked)
        wrong = (
            asked.get("client_id") != state.client_id
            or asked.get("response_type") != "code"
            or asked.get("code_challenge_method") != "S256"
            or not asked.get("code_challenge")
            or not asked.get("state")
            or not asked.get("redirect_uri")
            or not asked.get("scope")
        )
        if wrong:
            # No redirect for a request it cannot trust, as a real server shows a page of its own.
            return self.say(
                400, "not a request for a code: %s" % json.dumps(asked), "text/plain"
            )
        back = {"state": state.returns_state or asked["state"]}
        if state.refuses == "consent":
            back["error"] = "access_denied"
        else:
            code = state.make("code")
            state.codes[code] = {
                "challenge": asked["code_challenge"],
                "redirect_uri": asked["redirect_uri"],
                "scopes": asked["scope"].split(),
            }
            back["code"] = code
        return self.say(
            302,
            "",
            "text/plain",
            location=asked["redirect_uri"] + "?" + urllib.parse.urlencode(back),
        )

    def token(self, form):
        state = self.state
        state.forms.append(form)
        if (
            form.get("client_id") != state.client_id
            or form.get("client_secret") != state.client_secret
        ):
            return self.refuse(401, "invalid_client", form)
        grant = form.get("grant_type")
        if grant == "authorization_code":
            held = state.codes.pop(form.get("code"), None)
            challenge = (
                base64.urlsafe_b64encode(
                    hashlib.sha256(form.get("code_verifier", "").encode()).digest()
                )
                .rstrip(b"=")
                .decode()
            )
            if (
                state.refuses == "code"
                or held is None
                or held["redirect_uri"] != form.get("redirect_uri")
                or held["challenge"] != challenge
            ):
                return self.refuse(400, "invalid_grant", form)
            scopes = state.granted(held["scopes"])
            answer = self.tokens(scopes)
            if state.gives_refresh:
                answer["refresh_token"] = state.make("refresh-token")
                state.refresh_tokens[answer["refresh_token"]] = {"scopes": scopes}
            return self.say(200, answer)
        if grant == "refresh_token":
            held = state.refresh_tokens.get(form.get("refresh_token"))
            if state.refuses == "refresh" or held is None:
                return self.refuse(400, "invalid_grant", form)
            answer = self.tokens(state.granted(held["scopes"]))
            if state.rotates == "new":
                # The one that was sent stops working, and another is given in its place.
                del state.refresh_tokens[form["refresh_token"]]
                answer["refresh_token"] = state.make("refresh-token")
                state.refresh_tokens[answer["refresh_token"]] = held
            elif state.rotates == "same":
                answer["refresh_token"] = form["refresh_token"]
            return self.say(200, answer)
        return self.refuse(400, "unsupported_grant_type", form)

    def tokens(self, scopes):
        """A token answer with a new access token for ``scopes``."""
        state = self.state
        access = state.make("access-token")
        state.access_tokens[access] = list(scopes)
        answer = {"access_token": access, "token_type": "Bearer", "expires_in": LASTS}
        if state.says_scope:
            answer["scope"] = " ".join(scopes)
        return answer

    def account(self):
        state = self.state
        bearer = self.headers.get("Authorization", "")
        if bearer[len("Bearer ") :] not in state.access_tokens:
            return self.refuse(401, "invalid_token", bearer)
        if state.userinfo == "an error":
            return self.refuse(500, "server_error", bearer)
        if state.userinfo == "not JSON":
            return self.say(200, "<html>%s</html>" % bearer, "text/html")
        if state.userinfo == "too deep":
            return self.say(200, TOO_DEEP)
        if state.userinfo == "no email":
            return self.say(200, {"sub": "made-up-subject"})
        answer = {"sub": "made-up-subject", "email": state.account}
        if state.verified is not None:
            answer["email_verified"] = state.verified
        return self.say(200, answer)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_one  # noqa: N815


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True


@contextlib.contextmanager
def served():
    """The stand-in, listening on a port of its own on 127.0.0.1 for as long as the block runs."""
    server = _Server(("127.0.0.1", 0), _Handler)
    server.state = State()  # type: ignore[attr-defined]
    server.url = "http://127.0.0.1:%d" % server.server_address[1]  # type: ignore[attr-defined]
    server.authorization_url = server.url + "/authorize"  # type: ignore[attr-defined]
    server.token_url = server.url + "/token"  # type: ignore[attr-defined]
    server.userinfo_url = server.url + "/userinfo"  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def oauth_stand_in():
    """An OAuth server that grants whatever is asked of it, as ``ACCOUNT``."""
    with served() as server:
        yield server


def free_port():
    """A port on 127.0.0.1 that nothing listens on now: for a redirect URI of a test's own."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def browse(url, timeout=10, hops=3):
    """What a browser does with an address: asks for it, and for each address it is sent on to.
    The status and the text of the last answer."""
    status, text = None, ""
    for _hop in range(hops + 1):
        parts = urllib.parse.urlsplit(url)
        connection = http.client.HTTPConnection(
            parts.hostname, parts.port, timeout=timeout
        )
        try:
            connection.request(
                "GET", parts.path + ("?" + parts.query if parts.query else "")
            )
            answer = connection.getresponse()
            status, text = answer.status, answer.read().decode("utf-8", "replace")
            onward = answer.getheader("Location")
        finally:
            connection.close()
        if status not in (301, 302, 303, 307, 308) or not onward:
            break
        url = urllib.parse.urljoin(url, onward)
    return status, text


def consent_address(url_file, wait=30):
    """The consent address, once a run has written it to ``url_file``. None when ``wait`` seconds
    pass without one."""
    until = time.monotonic() + wait
    while time.monotonic() < until:
        try:
            with open(url_file, encoding="utf-8") as stream:
                address = stream.read().strip()
        except OSError:
            address = ""
        if address:
            return address
        time.sleep(0.02)
    return None


class Person(threading.Thread):
    """The person at the browser, in a thread: waits for the consent address in ``url_file`` and
    opens it. ``does`` is what is done with the address instead, when a test plays someone else:
    it takes the address. ``address`` is what was found, ``mode`` the file's permissions as they
    were then and ``outcome`` what ``browse`` (or ``does``) gave."""

    def __init__(self, url_file, does=None, wait=30):
        super().__init__(daemon=True)
        self.url_file = str(url_file)
        self.does = does or browse
        self.wait = wait
        self.address = None
        self.mode = None
        self.parent_mode = None
        self.outcome = None
        self.start()

    def run(self):
        self.address = consent_address(self.url_file, self.wait)
        if self.address is None:
            return
        # A file that went away meanwhile ends the thread here: outcome stays None, as a test sees.
        self.mode = os.stat(self.url_file).st_mode & 0o777
        self.parent_mode = os.stat(os.path.dirname(self.url_file)).st_mode & 0o777
        self.outcome = self.does(self.address)
