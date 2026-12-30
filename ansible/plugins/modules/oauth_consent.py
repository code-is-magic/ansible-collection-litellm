#!/usr/bin/python
# -*- coding: utf-8 -*-

# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: oauth_consent
short_description: Get a refresh token from a person's consent, on a loopback redirect with PKCE
version_added: "1.1.0"
description:
  - Runs the OAuth 2.0 authorization code flow with PKCE (S256) and a random C(state) for a person
    at a browser on this machine, and returns the refresh token to the caller.
  - It listens on 127.0.0.1 at the port of O(redirect_uri) only, and accepts exactly one C(GET) on
    the redirect URI's path whose C(state) is this run's. Any other request is refused and waited
    past.
  - The address to give consent at is written to O(url_file), which only this user can read, and
    is opened in a browser unless O(open_browser) is false. The file is removed when the run ends,
    also when it fails. The address is never in what the module returns.
  - It exchanges the code at O(token_url), with the client's secret and the PKCE verifier, and
    reads the account from O(userinfo_url).
  - It refuses, and returns no token, unless a refresh token came back, every scope of O(scopes)
    was granted, the account is O(expected_account) and its address is verified, and, when
    O(servers) is given, the granted scopes cover every tool those servers serve by
    O(tool_scopes). A refusal names the scopes and the tools. It never says either account.
  - It stores nothing. The access token is discarded. The refresh token is in RV(refresh_token)
    and nowhere else, and keeping it is the caller's job.
  - What it says is in its own words only. It never holds the client's secret, the code, the
    verifier, the C(state), a token, an account's address or an answer of the provider.
author:
  - code-is-magic (@code-is-magic)
attributes:
  check_mode:
    support: full
    description:
      - In check mode it listens on nothing, opens nothing and sends nothing. It checks what it
        was given and reports what a run would ask for.
      - It does not fail because consent was not given, and its report says that nothing was
        proved.
  diff_mode:
    support: none
    description:
      - No diff is produced. What a run obtains is a credential.
options:
  client_id:
    description: The id of the OAuth client.
    type: str
    required: true
  client_secret:
    description:
      - The secret of the OAuth client. It is sent to O(token_url) only, in the body of the
        request.
    type: str
    required: true
  authorization_url:
    description:
      - The provider's authorization endpoint, C(https://). The person's browser is sent there.
    type: str
    required: true
  token_url:
    description:
      - The provider's token endpoint, C(https://). No redirect is followed and no proxy is used.
    type: str
    required: true
  userinfo_url:
    description:
      - The provider's userinfo endpoint, C(https://). Its answer must hold the account's
        C(email) and say that it is verified (C(email_verified)), so O(scopes) must include
        what the provider needs for that, usually C(openid) and C(email).
    type: str
    required: true
  redirect_uri:
    description:
      - The redirect URI that is registered with the OAuth client, exactly as it is registered.
      - It must be C(http://) on C(127.0.0.1) or C(localhost), with a port and a path, for example
        C(http://127.0.0.1:8765/callback). The module listens on 127.0.0.1 at that port.
    type: str
    required: true
  scopes:
    description:
      - The scopes to ask for. At least one. Every one of them must be granted.
    type: list
    elements: str
    required: true
  expected_account:
    description:
      - The address of the account that has to give the consent, as userinfo names it (C(email)).
        Case does not count.
      - A consent that another account gave is refused. Neither address is ever said.
    type: str
    required: true
  url_file:
    description:
      - Where the address to give consent at is written for as long as the run waits. An absolute
        path.
      - The file is created with mode C(0600) and must not be there already. Its directory is
        created with mode C(0700) when it is not there. A directory that is there must be this
        user's own and closed to everyone else, and is not changed.
    type: path
    required: true
  open_browser:
    description:
      - Whether the address is opened in a browser (with C(open) on macOS, C(xdg-open) elsewhere).
      - The address is then an argument of that command. It holds the client's id, the C(state)
        and the PKCE challenge, and no secret. Set this to false to keep it in O(url_file) only.
    type: bool
    default: true
  extra_authorization_params:
    description:
      - The provider's own parameters of the authorization request, for example what makes it
        give a refresh token.
      - It may not set what this module sets itself, which is C(client_id), C(redirect_uri),
        C(response_type), C(scope), C(state), C(code_challenge) and C(code_challenge_method).
    type: dict
    default: {}
  timeout:
    description: Seconds to wait for the person's consent.
    type: int
    default: 300
  http_timeout:
    description: Seconds to wait for each answer of the token and userinfo endpoints.
    type: int
    default: 30
  validate_certs:
    description: Whether the certificates of the token and userinfo endpoints are checked.
    type: bool
    default: true
  servers:
    description:
      - The MCP servers the token is for. When given, the scopes that are asked for, and then
        the scopes that were granted, must cover every tool each server serves by O(tool_scopes).
      - Each is a mapping with the server's C(name), as O(tool_scopes) has it, and its
        C(allowed_tools), the list of the tools the gateway serves. A server with an empty or
        missing list is refused before anybody is asked, since the scope of no tool of it could
        be checked.
      - Any other field of a server is ignored, so the list that is declared for the gateway can
        be given as it is.
    type: list
    elements: dict
    default: []
  tool_scopes:
    description:
      - For each server of O(servers), by its name, the scopes each of its tools needs, as a
        mapping of the tool's name to a list of scopes. An empty list says the tool needs none.
      - A server without an entry, and an allowed tool without one, is a refusal.
    type: dict
    default: {}
notes:
  - Run it on the controller, where the person's browser is, and give the task C(no_log=true).
    The module marks the secret and the account itself, but what it returns holds the refresh
    token.
  - With O(open_browser), and without C(no_log) on the task, a run at C(-vvv) also writes the
    command that opens the browser, the address included, to the controller's system log.
  - A refusal after the code was exchanged leaves the provider's grant as it is. The module
    discards what it got and revokes nothing.
"""

EXAMPLES = r"""
- name: Ask the person at the browser for consent
  richard_lynch.litellm.oauth_consent:
    client_id: "{{ oauth_client_id }}"
    client_secret: "{{ oauth_client_secret }}"
    authorization_url: https://auth.example.com/authorize
    token_url: https://auth.example.com/token
    userinfo_url: https://auth.example.com/userinfo
    redirect_uri: http://127.0.0.1:8765/callback
    scopes: [openid, email, "https://scopes.example.com/things.read"]
    expected_account: "{{ oauth_account }}"
    url_file: "{{ lookup('ansible.builtin.env', 'HOME') }}/.cache/oauth-consent/url.txt"
  delegate_to: localhost
  no_log: true
  failed_when: false
  register: consent

- name: Say what was asked for and what came back
  ansible.builtin.debug:
    var: consent.report
"""

RETURN = r"""
report:
  description:
    - What was asked for, what came back and why it was refused. Names and scopes only.
  returned: always
  type: list
  elements: str
  sample:
    - "consent: a redirect with this run's state came, with a code"
refusals:
  description: The reasons for which what came back was refused. Empty when it was not.
  returned: always
  type: list
  elements: str
refresh_token:
  description:
    - The refresh token. An empty string when the run failed or only looked.
    - It is a credential. Keep the task C(no_log).
  returned: always
  type: str
granted_scopes:
  description: The scopes the token was granted, sorted. Empty when the run failed or only looked.
  returned: always
  type: list
  elements: str
proved:
  description:
    - Whether a consent was given and everything asked of it was seen. False in check mode.
  returned: always
  type: bool
failure:
  description:
    - Why the run stopped, in the module's own words. Empty when it did not.
    - The same text as C(msg) of a failed run. A caller that hides the task's own output
      (C(no_log)) and lets it pass (C(failed_when=false)) reads it from here.
  returned: always
  type: str
"""

import errno
import hmac
import http.server
import os
import secrets
import signal
import socket
import stat
import sys
import threading
import traceback
import urllib.parse

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.richard_lynch.litellm.plugins.module_utils import oauth

HIDDEN = "[hidden]"
LISTENS_ON = "127.0.0.1"
# A connection to the listener is cut after this many seconds, whatever it sends.
WHOLE = 10
# The connections to the listener that are handled at one time. One more is closed unanswered.
CONNECTIONS = 16
# How long the opener of the browser is waited for before the run goes on without its answer.
OPENS = 3
# A connection that sends nothing for this many seconds is closed. It holds nobody else up.
SLOW = 5
LOOKED = (
    "Only looked (check mode): nothing was listened on, opened or sent. Nothing was proved: no"
    " consent was asked for, and no token, scope or account was seen."
)
DISCARDED = (
    "What came back was discarded here and not revoked at the provider, which may hold a grant for"
    " this client all the same. Give consent again as asked, or revoke the grant there."
)
RECEIVED = (
    "The answer was received. You can close this tab and go back to the terminal, where the run"
    " says whether it was accepted.\n"
)
IGNORED = "This is not the redirect this run waits for. It was ignored.\n"


class Stop(Exception):
    """The run cannot go on: the message is this module's own words. ``advice`` is what to do
    about it, when there is something to do."""

    def __init__(self, message, advice=None):
        super().__init__(message)
        self.advice = advice


def argument_spec():
    return dict(
        client_id=dict(type="str", required=True),
        client_secret=dict(type="str", required=True, no_log=True),
        authorization_url=dict(type="str", required=True),
        token_url=dict(type="str", required=True, no_log=False),
        userinfo_url=dict(type="str", required=True),
        redirect_uri=dict(type="str", required=True),
        scopes=dict(type="list", elements="str", required=True),
        expected_account=dict(type="str", required=True, no_log=True),
        url_file=dict(type="path", required=True),
        open_browser=dict(type="bool", default=True),
        extra_authorization_params=dict(type="dict", default={}),
        timeout=dict(type="int", default=300),
        http_timeout=dict(type="int", default=30),
        validate_certs=dict(type="bool", default=True),
        servers=dict(type="list", elements="dict", default=[]),
        tool_scopes=dict(type="dict", default={}, no_log=False),
    )


def open_in_browser(module, url):
    """Hand ``url`` to this machine's opener of addresses. False when there is no opener or it
    said no. It is not waited for beyond a moment: an opener that starts the first window of a
    browser can stay until that window closes, and the wait for the redirect must go on."""
    opener = "open" if sys.platform == "darwin" else "xdg-open"
    outcome = []

    def opens():
        try:
            outcome.append(
                module.run_command([opener, url], handle_exceptions=False)[0]
            )
        except (OSError, ValueError):
            outcome.append(None)  # no opener on this machine: the run's report says so

    thread = threading.Thread(target=opens, daemon=True)
    thread.start()
    thread.join(OPENS)
    return not outcome or outcome[0] == 0


class _Quiet(http.server.ThreadingHTTPServer):
    """The listener's server. Each connection is handled in a thread of its own, so that one
    that stalls holds up neither the wait nor the real redirect. The threads are not waited for
    when the server closes, and no more than ``CONNECTIONS`` are handled at a time: one more is
    closed unanswered. A request that broke off says nothing: its traceback is not for stderr."""

    daemon_threads = True
    block_on_close = False

    def __init__(self, address, handler):
        super().__init__(address, handler)
        self.slots = threading.BoundedSemaphore(CONNECTIONS)

    def handle_error(self, request, client_address):
        """Nothing: a connection that broke off is not this run's redirect."""

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()  # no thread was started, so none gives the slot back
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class Listener:
    """The one listener for the redirect: 127.0.0.1 at ``port``, for one ``GET`` on ``path``
    whose ``state`` is this run's. The first such request is the result, and there is no second."""

    def __init__(self, port, path, state):
        self.path = path
        self.state = state.encode("utf-8")
        self.result = None
        self.refused = 0
        self.cuts = 0  # the connections that were cut for taking too long
        self.lock = threading.Lock()
        self.came = threading.Event()
        self.serving = None
        listener = self

        class Callback(http.server.BaseHTTPRequestHandler):
            # A read that waits longer than this ends the connection.
            timeout = SLOW

            def setup(self):
                super().setup()
                # However slowly its bytes come, a connection is cut after WHOLE seconds.
                self.limit = threading.Timer(WHOLE, listener.cut, [self.connection])
                self.limit.daemon = True
                self.limit.start()

            def finish(self):
                self.limit.cancel()
                super().finish()

            def log_message(self, format, *args):  # pylint: disable=redefined-builtin
                """Nothing: the address of a request holds the code."""

            def do_GET(self):  # pylint: disable=invalid-name
                listener.got(self)

        self.server = _Quiet((LISTENS_ON, port), Callback)

    def cut(self, connection):
        """End a connection that took too long, so that its thread and its place are free."""
        with self.lock:
            self.cuts += 1
        try:
            connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            with self.lock:
                self.cuts -= 1  # it had ended by itself meanwhile: nothing was cut

    @staticmethod
    def say(request, status, text):
        body = text.encode("utf-8")
        request.close_connection = True
        request.send_response(status)
        request.send_header("Content-Type", "text/plain; charset=utf-8")
        request.send_header("Content-Length", str(len(body)))
        request.send_header("Cache-Control", "no-store")
        request.send_header("Referrer-Policy", "no-referrer")
        request.send_header("Connection", "close")
        request.end_headers()
        request.wfile.write(body)

    def got(self, request):
        """Take one ``GET``: the redirect this run waits for, or something to refuse."""
        parts = urllib.parse.urlsplit(request.path)
        try:
            query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        except ValueError:
            query = {}  # not a query at all: it has no state, and is refused as such below
        states = query.get("state") or []
        errors, codes = query.get("error") or [], query.get("code") or []
        with self.lock:
            ours = (
                self.result is None
                and parts.path == self.path
                and len(states) == 1
                and hmac.compare_digest(states[0].encode("utf-8"), self.state)
            )
            if not ours:
                self.refused += 1
            elif errors:
                self.result = {"error": oauth.error_code(errors[0])}
            elif len(codes) == 1 and codes[0]:
                self.result = {"code": codes[0]}
            else:
                self.result = {"malformed": True}
        if not ours:
            return self.say(request, 404 if parts.path != self.path else 400, IGNORED)
        try:
            # Answered before the wait is told, so that the person's tab has its answer before
            # the run can end.
            return self.say(request, 200, RECEIVED)
        finally:
            self.came.set()

    def wait(self, seconds):
        """The redirect, or None when ``seconds`` pass without it, whatever any connection does:
        the wait is on this thread and every connection is on one of its own."""
        self.serving = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True
        )
        self.serving.start()
        self.came.wait(seconds)
        with self.lock:
            # What is there now is the result. A request that comes later is refused.
            got, self.result = self.result, self.result or {"late": True}
        return got

    def close(self):
        """Stop listening. Connections that are still open are left to end by themselves."""
        if self.serving is not None:
            self.server.shutdown()
            self.serving.join(SLOW)
            self.serving = None
        self.server.server_close()


class Run:
    """One run of the module: what it was given, what it asked and what it says."""

    def __init__(self, params, check_mode, opener=None):
        self.params = params
        self.check_mode = check_mode
        # What opens an address in a browser and says whether it did. Without one, none is opened.
        self.opener = opener or (lambda url: False)
        self.scopes = list(dict.fromkeys(params["scopes"] or []))
        self.expected = str(params["expected_account"] or "").strip().lower()
        self.url_file = params["url_file"]
        # Of each server only its name and the tools it serves: nothing else of it is read.
        self.servers = [
            {"name": each.get("name"), "allowed_tools": each.get("allowed_tools") or []}
            for each in params.get("servers") or []
        ]
        self.tool_scopes = params.get("tool_scopes") or {}
        # Every value that is never said: the last line of defence is to take each out of the text.
        self.known = [
            params["client_secret"],
            params["expected_account"],
            self.expected,
        ]
        self.written = False
        # What became of the file with the consent address, when it could not be removed.
        self.left_behind = ""
        self.result = {
            "changed": False,
            "report": [],
            "refusals": [],
            "refresh_token": "",
            "granted_scopes": [],
            "proved": False,
        }

    def hide(self, text):
        """``text`` without any value this run was given, made or got."""
        values = {str(each) for each in self.known if each}
        for value in sorted(values, key=len, reverse=True):
            text = text.replace(value, HIDDEN)
        return text

    def finished(self):
        """The result as it leaves the module: nothing in what it says holds a value."""
        result = dict(self.result)
        for field in ("report", "refusals"):
            result[field] = [self.hide(line) for line in result[field]]
        return result

    def refuse(self, problems, message, advice=None):
        self.result["refusals"] = list(problems)
        self.result["report"] += ["REFUSED: %s" % problem for problem in problems]
        raise Stop(message, advice)

    def check_inputs(self):
        """Refuse what cannot be asked for, before anything is listened on, opened or sent."""
        params, problems = self.params, []
        for name in ("authorization_url", "token_url", "userinfo_url"):
            problem = oauth.url_problem(name, params[name])
            if problem:
                problems.append(problem)
        problem = oauth.redirect_problem("redirect_uri", params["redirect_uri"])
        if problem:
            problems.append(problem)
        if not params["client_id"] or not params["client_secret"]:
            problems.append("the client's id and its secret must both be given")
        if not self.scopes or not all(
            scope and scope == "".join(scope.split()) for scope in self.scopes
        ):
            problems.append(
                "scopes: at least one scope, and none that is empty or holds a space"
            )
        if "@" not in self.expected or self.expected != "".join(self.expected.split()):
            problems.append(
                "expected_account: not an address as userinfo names an account (its email)"
            )
        if not os.path.isabs(self.url_file):
            problems.append("url_file: not an absolute path")
        if params["timeout"] <= 0 or params["http_timeout"] <= 0:
            problems.append("timeout and http_timeout: each must be above 0 seconds")
        extra = params.get("extra_authorization_params") or {}
        taken = sorted(set(extra) & set(oauth.RESERVED))
        if taken:
            problems.append(
                "extra_authorization_params: may not set %s, which the request sets itself"
                % ", ".join(taken)
            )
        if not all(
            isinstance(name, str) and name and isinstance(value, (str, int, float))
            for name, value in extra.items()
        ):
            problems.append(
                "extra_authorization_params: each must be a name with one value, a text or a number"
            )
        for server in self.servers:
            tools = server["allowed_tools"]
            if not isinstance(server["name"], str) or not server["name"]:
                problems.append("servers: a server without a name")
            elif not isinstance(tools, list) or not all(
                isinstance(tool, str) and tool for tool in tools
            ):
                problems.append(
                    "servers: the allowed_tools of %s is not a list of names"
                    % server["name"]
                )
            elif not tools:
                problems.append(
                    "servers: the allowed_tools of %s is empty, so the scope of no tool of it"
                    " can be checked: name the tools the gateway serves of it"
                    % server["name"]
                )
        if problems:
            self.refuse(
                problems,
                "What was given cannot be asked for, and nothing was listened on, opened or sent.",
            )
        # What can be known before a person is asked: whether the scopes that are asked for would
        # cover the tools at all.
        if self.servers:
            uncovered = oauth.scope_problems(
                self.servers, self.tool_scopes, self.scopes
            )
            if uncovered:
                self.refuse(
                    uncovered,
                    "The scopes that are asked for do not cover the tools of the servers given, so no"
                    " consent to them could. Nothing was listened on, opened or sent.",
                )

    def asks(self, would):
        """What a run asks for, said as what it does or as what it would do."""
        redirect = urllib.parse.urlsplit(self.params["redirect_uri"])
        does = "would " if would else ""
        lines = [
            "%slisten on %s port %d for one redirect to %s with this run's state, for at most %d"
            " seconds"
            % (
                does,
                LISTENS_ON,
                redirect.port,
                redirect.path,
                self.params["timeout"],
            ),
            "%sask for %d scopes: %s"
            % (does, len(self.scopes), ", ".join(self.scopes)),
        ]
        if would:
            lines.append(
                "would write the address to give consent at to %s (mode 0600), %s, and remove the"
                " file when the run ends"
                % (
                    self.url_file,
                    "open it in a browser"
                    if self.params["open_browser"]
                    else "open no browser",
                )
            )
            lines.append(
                "would return a refresh token only if one comes back, every scope is granted and"
                " the account is the expected one with a verified address%s"
                % (
                    ", and the granted scopes cover the tools of the %d servers given"
                    % len(self.servers)
                    if self.servers
                    else ""
                )
            )
        if self.servers:
            lines.append(
                "the scopes that are asked for cover the tools of the %d servers given"
                % len(self.servers)
            )
        return lines

    def write_url(self, url):
        """Put the consent address in the file, for this user's eyes only."""
        parent = os.path.dirname(self.url_file)
        try:
            if not os.path.isdir(parent):
                os.makedirs(parent, mode=0o700)
            held = os.stat(parent)
        except OSError as error:
            raise Stop(
                "The directory of url_file could not be made or looked at (%s)."
                % errno.errorcode.get(error.errno, "OSError")
            ) from None
        if held.st_uid != os.geteuid() or stat.S_IMODE(held.st_mode) & 0o077:
            raise Stop(
                "The directory of url_file is there and is not this user's own, or is open to others."
                " It is not changed, and the consent address is not written there",
                "Name a file in a directory of mode 0700, or in one that is not there yet: it is"
                " made so.",
            )
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            handle = os.open(self.url_file, flags, 0o600)
        except FileExistsError:
            raise Stop(
                "Something is at the path of url_file already, and it is not overwritten",
                "Remove it if it is the leftover of a run that was killed, or name another file.",
            ) from None
        except OSError as error:
            raise Stop(
                "The file url_file could not be made (%s)."
                % errno.errorcode.get(error.errno, "OSError")
            ) from None
        self.written = True
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), 0o600)  # whatever the umask says
            stream.write(url + "\n")

    def remove_url(self):
        """Take the file with the consent address away again. What is left is said, not hidden."""
        if not self.written:
            return
        try:
            os.unlink(self.url_file)
        except FileNotFoundError:
            self.result["report"].append(
                "the file with the consent address was gone before the run removed it"
            )
        except OSError as error:
            self.left_behind = (
                "The file with the consent address could not be removed (%s): remove %s by hand."
                % (errno.errorcode.get(error.errno, "OSError"), self.url_file)
            )
        self.written = False

    def consent(self):
        """Ask the person, and give back what the token endpoint answered for their code."""
        params, report = self.params, self.result["report"]
        redirect = urllib.parse.urlsplit(params["redirect_uri"])
        verifier, challenge = oauth.pkce_pair()
        state = secrets.token_urlsafe(32)
        self.known += [verifier, challenge, state]
        url = oauth.consent_url(
            params["authorization_url"],
            params["client_id"],
            params["redirect_uri"],
            self.scopes,
            state,
            challenge,
            params.get("extra_authorization_params"),
        )
        try:
            listener = Listener(redirect.port, redirect.path, state)
        except OSError as error:
            raise Stop(
                "Cannot listen on %s port %d (%s), so no consent was asked for"
                % (
                    LISTENS_ON,
                    redirect.port,
                    errno.errorcode.get(error.errno, "OSError"),
                ),
                "Something else has the port: end it, or register another redirect URI.",
            ) from None
        try:
            self.write_url(url)
            report += self.asks(False)
            if not params["open_browser"]:
                report.append(
                    "no browser was opened, as asked: the address was in url_file"
                )
            elif self.opener(url):
                report.append("the address to give consent at was opened in a browser")
            else:
                report.append(
                    "no browser could be opened on this machine: the address was in url_file"
                )
            got = listener.wait(params["timeout"])
        finally:
            self.remove_url()
            listener.close()
        others = (
            " %d other requests were refused." % listener.refused
            if listener.refused
            else ""
        )
        if got is None:
            raise Stop(
                "No redirect with this run's state came within %d seconds, so no consent was given"
                " to this run.%s" % (params["timeout"], others)
            )
        if "code" not in got:
            said = got.get("error")
            raise Stop(
                "Consent was not given: the provider's redirect carried %s.%s"
                % ("the error %s" % said if said else "no code and no error that can be said", others)
            )
        self.known.append(got["code"])
        report.append(
            "consent: a redirect with this run's state came, with a code%s"
            % (
                " (%d other requests were refused)" % listener.refused
                if listener.refused
                else ""
            )
        )
        try:
            token = oauth.exchange(
                params["token_url"],
                params["client_id"],
                params["client_secret"],
                got["code"],
                verifier,
                params["redirect_uri"],
                params["http_timeout"],
                params["validate_certs"],
            )
        except oauth.OAuthError as error:
            raise Stop("The code was not exchanged for a token (%s)" % error) from None
        self.known += [token["access_token"], token["refresh_token"]]
        return token

    def judge(self, token):
        """Refuse what came back unless it is all that was asked for. Every reason is said."""
        params, report, refusals = self.params, self.result["report"], []
        if token["refresh_token"]:
            report.append("token: a refresh token came back")
        else:
            refusals.append(
                "no refresh token came back: the provider gave a token for now only (see what its"
                " authorization request needs in extra_authorization_params)"
            )
        granted = token["scopes"]
        if granted is None:
            refusals.append(
                "the token answer names no scope, so it is not seen that every scope asked for was"
                " granted"
            )
        else:
            missing = [scope for scope in self.scopes if scope not in granted]
            refusals += [
                "the scope %s was asked for and not granted" % scope
                for scope in missing
            ]
            if not missing:
                report.append(
                    "scopes: every one of the %d asked for was granted"
                    % len(self.scopes)
                )
        try:
            account = oauth.account_of(
                params["userinfo_url"],
                token["access_token"],
                params["http_timeout"],
                params["validate_certs"],
            )
        except oauth.OAuthError as error:
            refusals.append(
                "the account of the token could not be established (%s)" % error
            )
        else:
            self.known.append(account)
            if hmac.compare_digest(
                account.encode("utf-8"), self.expected.encode("utf-8")
            ):
                report.append("account: the consent was given by the expected account")
            else:
                refusals.append(
                    "the consent was given by another account than the expected one"
                )
        if self.servers and granted is not None:
            uncovered = oauth.scope_problems(self.servers, self.tool_scopes, granted)
            refusals += uncovered
            if not uncovered:
                report.append(
                    "tools: the granted scopes cover the tools of the %d servers given"
                    % len(self.servers)
                )
        if refusals:
            self.refuse(
                refusals,
                "Refused, and no token is returned: %s" % "; ".join(refusals),
                DISCARDED,
            )
        self.result.update(
            changed=True,
            proved=True,
            refresh_token=token["refresh_token"],
            granted_scopes=sorted(granted),
        )
        report.append(
            "the refresh token is returned to the caller and stored nowhere by this run; the access"
            " token was discarded"
        )

    def run(self):
        self.check_inputs()
        if self.check_mode:
            self.result["report"] = self.asks(True) + [LOOKED]
            return
        self.judge(self.consent())


def carried_out(run):
    """Run it. The result as it leaves the module: ``failure`` says why it stopped, or nothing."""
    try:
        run.run()
        failure = ""
    except Stop as stop:
        failure = (str(stop).rstrip(".") + ". " + (stop.advice or "")).rstrip()
    except Exception as error:  # pylint: disable=broad-exception-caught
        # Its kind and where, never its text: an error can quote what it was handling.
        where = traceback.extract_tb(error.__traceback__)[-1]
        failure = "The module failed: %s at %s line %s." % (
            type(error).__name__,
            where.name,
            where.lineno,
        )
    finally:
        run.remove_url()
    if run.left_behind:
        failure = (failure + " " + run.left_behind).strip()
    if failure:
        # A run that failed returns no token, whatever it had got by then.
        run.result.update(
            changed=False, proved=False, refresh_token="", granted_scopes=[]
        )
    result = run.finished()
    result["failure"] = run.hide(failure)
    return result


def _ended(signum, _frame):
    """The run was told to end while it waited: stop as a failure, so that the file is removed."""
    raise Stop("The run was ended from outside (signal %d) before it was done" % signum)


def main():
    module = AnsibleModule(argument_spec=argument_spec(), supports_check_mode=True)
    for each in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(each, _ended)
    run = Run(
        module.params, module.check_mode, lambda url: open_in_browser(module, url)
    )
    result = carried_out(run)
    if result["failure"]:
        module.fail_json(msg=result["failure"], **result)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
