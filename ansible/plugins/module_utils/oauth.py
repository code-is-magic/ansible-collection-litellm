# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""What this collection asks of an OAuth 2.0 authorization server, and what it concludes from it.

Three requests: a refresh token redeemed for an access token (``redeem``), an authorization code
exchanged for tokens (``exchange``) and the account an access token is of (``account_of``). Beside
them, what needs no request: the PKCE pair and the address a person gives consent at, whether an
address may be sent a credential (``url_problem``, ``redirect_problem``), and whether the scopes a
token was granted cover the tools a server serves (``scope_problems``).

No redirect is followed and no proxy or netrc is used: a credential goes to the address that was
given and nowhere else. An address that is not ``https://``, or ``http://`` on a loopback host, is
never sent anything.

An ``OAuthError`` carries this file's own words only: the step, an HTTP status or the kind of
failure, and at most the OAuth ``error`` code of the answer. Never an answer's body, a header, a
token, a code or a secret.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import urllib.error
import urllib.parse

from ansible.module_utils.urls import open_url

# An answer longer than this is cut: a token answer is far shorter.
LIMIT = 1024 * 1024
OK = 200
# The longest a token answer may say an access token lasts, in seconds (some thirty years). A
# number beyond it is not a time, like one below nothing: it is read as "not said" and never
# handed on, so that no caller is given a number of any size an answer cared to send.
LONGEST = 10**9
# The hosts an http:// address may name: what never leaves this machine.
LOOPBACK = ("127.0.0.1", "::1", "localhost")
# The hosts a redirect URI may name: where the listener for it is (127.0.0.1) and its name.
REDIRECT_HOSTS = ("127.0.0.1", "localhost")
# An OAuth error code as it may be said: lowercase letters and underscores (RFC 6749 section 5.2
# names its own that way), no longer than this. One of another shape is not said at all.
ERROR_CODE = re.compile(r"[a-z_]{1,60}")
# The parameters of the authorization request that are this file's to set, and nobody else's.
RESERVED = (
    "client_id",
    "redirect_uri",
    "response_type",
    "scope",
    "state",
    "code_challenge",
    "code_challenge_method",
)
REFRESH = "refresh token grant"
CODE = "authorization code grant"
USERINFO = "userinfo"
# What reading an answer as JSON can raise: text that is no JSON, and JSON nested too deep to read.
UNREADABLE = (ValueError, RecursionError)
# What a module says, and stops with, when ``redeem`` says the refresh token was replaced.
ROTATED = (
    "the OAuth server replaced the refresh token when it was redeemed. Providers that rotate"
    " refresh tokens are not supported (%s): the replacement was not kept, and the refresh token"
    " that was given may no longer work, so a new consent may be needed"
    % "https://github.com/code-is-magic/ansible-collection-litellm/issues/13"
)
IN_CLEAR = (
    "%s: the address must be https://, or http:// only on a loopback host (127.0.0.1, ::1,"
    " localhost), without a login in it, so a credential never crosses the network in clear"
)
NOT_LOOPBACK = (
    "%s: the redirect URI must be http:// on 127.0.0.1 or localhost with a port and a path, and"
    " without a login, a query or a fragment: the listener for it is on 127.0.0.1 only"
)


class OAuthError(Exception):
    """Own words only: the step, an HTTP status or the kind of failure, and at most the OAuth
    `error` code of the answer cut to 60 chars of [a-z_]. Never a body, token, code or secret.

    ``status`` is the HTTP status of the answer, or None when there was none or it could not be
    read. ``code`` is the OAuth ``error`` code that was said, or an empty string.
    """

    def __init__(self, message, status=None, code=""):
        super().__init__(message)
        self.status = status
        self.code = code


def error_code(value):
    """``value`` as an OAuth error code that may be said, or an empty string: lowercase letters
    and underscores, at most 60 of them. Anything of another shape is not said at all, so that an
    answer cannot have a value repeated in an error."""
    if isinstance(value, str) and ERROR_CODE.fullmatch(value):
        return value
    return ""


def url_problem(name, url):
    """None, or a line: the address must be https://, or http:// only on a loopback host
    (127.0.0.1, ::1, localhost), so a credential never crosses the network in clear."""
    try:
        parts = urllib.parse.urlsplit(url)
        host, login = parts.hostname, parts.username or parts.password
        port = parts.port  # a port that is no number is found here
    except (ValueError, TypeError, AttributeError):
        return IN_CLEAR % name
    if not host or login is not None or parts.fragment or port == 0:
        return IN_CLEAR % name
    if parts.scheme == "https" or (parts.scheme == "http" and host in LOOPBACK):
        return None
    return IN_CLEAR % name


def redirect_problem(name, url):
    """None, or a line: a redirect URI must be http:// on 127.0.0.1 or localhost, with a port and
    a path, so that the code comes back to this machine and to the one listener."""
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname, parts.port
        login = parts.username or parts.password
    except (ValueError, TypeError, AttributeError):
        return NOT_LOOPBACK % name
    if (
        parts.scheme != "http"
        or host not in REDIRECT_HOSTS
        or not port
        or not parts.path.startswith("/")
        or login is not None
        or parts.query
        or parts.fragment
        or "?" in url
        or "#" in url
    ):
        return NOT_LOOPBACK % name
    return None


def pkce_pair():
    """A PKCE code verifier and its S256 challenge (RFC 7636): ``(verifier, challenge)``."""
    verifier = secrets.token_urlsafe(72)[:96]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def consent_url(
    authorization_url, client_id, redirect_uri, scopes, state, challenge, extra=None
):
    """The address a person gives consent at: the authorization endpoint with the request for a
    code, PKCE S256 and ``state``. ``extra`` is the provider's own parameters; one that names a
    parameter this request sets itself is an ``OAuthError``."""
    extra = dict(extra or {})
    taken = sorted(set(extra) & set(RESERVED))
    if taken:
        raise OAuthError(
            "authorization request: an extra parameter may not set %s"
            % ", ".join(taken)
        )
    asked = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(scopes),
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    asked.update({str(name): str(value) for name, value in extra.items()})
    joined = "&" if urllib.parse.urlsplit(authorization_url).query else "?"
    return authorization_url + joined + urllib.parse.urlencode(asked)


def _ask(step, url, form=None, bearer=None, timeout=30, validate_certs=True):
    """The status and the text of the answer of ``url``, whatever the status. ``form`` is sent as
    a POST; without one it is a GET."""
    if url_problem(step, url):
        raise OAuthError(url_problem(step, url))
    headers = {"Accept": "application/json"}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if bearer is not None:
        headers["Authorization"] = "Bearer %s" % bearer
    try:
        # No redirect is followed and no proxy or netrc is used: the secret and the tokens go to
        # the address that was given and nowhere else.
        answer = open_url(
            url,
            data=data,
            headers=headers,
            method="GET" if form is None else "POST",
            timeout=timeout,
            validate_certs=validate_certs,
            follow_redirects="none",
            use_proxy=False,
            use_netrc=False,
        )
        return answer.getcode(), answer.read(LIMIT).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        try:
            text = error.read(LIMIT).decode("utf-8", "replace")
        except (OSError, ValueError, AttributeError):
            text = ""  # an answer without a body: its status is what is acted on
        return error.code, text
    except Exception as error:  # pylint: disable=broad-exception-caught
        # Whatever went wrong on the way (refused, timed out, TLS): its kind, never its text.
        kind = type(getattr(error, "reason", None) or error).__name__
        raise OAuthError("%s: no answer (%s)" % (step, kind)) from None


def _object(text):
    """``text`` as the JSON object it is, or None."""
    try:
        answer = json.loads(text)
    except UNREADABLE:
        return None
    return answer if isinstance(answer, dict) else None


def _granted(step, token_url, form, timeout, validate_certs):
    """The token endpoint's answer to one grant, as what this collection goes on from: the access
    token, how long it lasts, the scopes it was granted and the refresh token that came with it
    (None when none did)."""
    status, text = _ask(
        step, token_url, form=form, timeout=timeout, validate_certs=validate_certs
    )
    answer = _object(text)
    if status != OK:
        code = error_code((answer or {}).get("error"))
        said = " (%s)" % code if code else ""
        raise OAuthError("%s: HTTP %s%s" % (step, status, said), status, code)
    if answer is None:
        raise OAuthError("%s: the answer is not a JSON object" % step, status)
    access = answer.get("access_token")
    if not isinstance(access, str) or not access:
        raise OAuthError("%s: the answer holds no access token" % step, status)
    lasts = answer.get("expires_in")
    # Comparisons only, which no value JSON can carry makes raise: a whole number of any size
    # (math.isfinite and float() raise OverflowError on one beyond a float), 1e999 and Infinity
    # (above LONGEST) and NaN (in no range at all).
    if (
        isinstance(lasts, bool)
        or not isinstance(lasts, (int, float))
        or not 0 <= lasts <= LONGEST
    ):
        lasts = 0  # not said, or not a time: nothing is known of how long it lasts
    scope = answer.get("scope")
    if scope is not None and not isinstance(scope, str):
        raise OAuthError("%s: the answer's scope is not text" % step, status)
    refresh = answer.get("refresh_token")
    if refresh is not None and not (isinstance(refresh, str) and refresh):
        raise OAuthError("%s: the answer's refresh token is not text" % step, status)
    return {
        "access_token": access,
        "expires_in": int(lasts),
        "scopes": None if scope is None else sorted(set(scope.split())),
        "refresh_token": refresh,
    }


def redeem(
    token_url, client_id, client_secret, refresh_token, timeout=30, validate_certs=True
):
    """POST grant_type=refresh_token. Returns {"access_token": str, "expires_in": int,
    "scopes": list[str] | None, "refresh_token_replaced": bool}: scopes is the answer's `scope`
    split on spaces and sorted, None when the answer has none. Raises OAuthError.

    ``refresh_token_replaced`` says that the answer carried a refresh token other than the one
    that was sent: the provider rotates refresh tokens, and the one sent may no longer work. The
    replacement itself is dropped here and is in nothing that is returned. This collection does
    not support such providers (``ROTATED``): a caller stops on the flag. An answer that carries
    the same refresh token back, or none, is not a replacement."""
    form = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client_id,
        "client_secret": client_secret,
    }
    granted = _granted(REFRESH, token_url, form, timeout, validate_certs)
    # One that came is not this call's to hand on: only whether it is another one is kept.
    came = granted.pop("refresh_token")
    granted["refresh_token_replaced"] = came is not None and came != refresh_token
    return granted


def exchange(
    token_url,
    client_id,
    client_secret,
    code,
    verifier,
    redirect_uri,
    timeout=30,
    validate_certs=True,
):
    """POST grant_type=authorization_code with the PKCE verifier. Returns what ``redeem`` returns
    and "refresh_token": str | None, None when the answer has none. Raises OAuthError."""
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "client_secret": client_secret,
        "code_verifier": verifier,
    }
    return _granted(CODE, token_url, form, timeout, validate_certs)


def account_of(userinfo_url, access_token, timeout=30, validate_certs=True):
    """The `email` claim of userinfo, lower-cased. Raises OAuthError when it cannot be read.

    The address counts only when the answer says that it is verified: ``email_verified`` is true
    (the boolean, or the text "true" as some providers send it). One that is there and not true is
    refused as not verified: a provider that lets an account claim an address it does not hold
    would otherwise pass for someone else. An answer with no ``email_verified`` at all is refused
    too (fail closed): whether the address is the account's own was not said, and a check that
    could not be made is not a pass. A provider that never sends the claim cannot be used here.
    """
    if not isinstance(access_token, str) or not access_token:
        raise OAuthError("%s: there is no access token to ask with" % USERINFO)
    status, text = _ask(
        USERINFO,
        userinfo_url,
        bearer=access_token,
        timeout=timeout,
        validate_certs=validate_certs,
    )
    if status != OK:
        raise OAuthError("%s: HTTP %s" % (USERINFO, status), status)
    answer = _object(text) or {}
    email = answer.get("email")
    if not isinstance(email, str) or not email.strip():
        raise OAuthError(
            "%s: the answer names no account (no email claim)" % USERINFO, status
        )
    if "email_verified" not in answer:
        raise OAuthError(
            "%s: the answer does not say whether the account's address is verified (no"
            " email_verified claim), so it is not taken for the account's own" % USERINFO,
            status,
        )
    verified = answer["email_verified"]
    if verified is not True and verified != "true":
        raise OAuthError("%s: the account's address is not verified" % USERINFO, status)
    return email.strip().lower()


def scope_problems(servers, tool_scopes, granted):
    """Pure. servers: [{"name": str, "allowed_tools": [str]}]; tool_scopes: {server name: {tool:
    [scope, ...]}}; granted: list[str] | None. Returns a list of lines, empty when fine, each
    naming the server, the tool and the scope: an allowed tool whose scope is not granted; an
    allowed tool with no entry in tool_scopes (fail closed; an entry of [] means it needs none); a
    server with no entry; granted None (the token's scopes could not be read); a server whose
    allowed_tools is empty or missing, since no tool of it was checked then (fail closed: a
    server is never passed with nothing checked, whatever tool_scopes maps for it).
    """
    problems = []
    if granted is None:
        problems.append(
            "the token's scopes could not be read, so no tool's scope is seen to be granted"
        )
    has = set(granted or [])
    mapped = tool_scopes if isinstance(tool_scopes, dict) else {}
    for server in servers or []:
        name = server.get("name")
        tools = mapped.get(name)
        if not isinstance(tools, dict):
            problems.append(
                "server %s: no entry in tool_scopes, so the scope of none of its tools is known"
                % name
            )
            continue
        allowed = list(server.get("allowed_tools") or [])
        if not allowed:
            problems.append(
                "server %s: allowed_tools is empty, so the scope of no tool of it was checked:"
                " name the tools the gateway serves of it" % name
            )
            continue
        for tool in allowed:
            if tool not in tools:
                problems.append(
                    "server %s: the tool %s has no entry in tool_scopes, so the scope it needs is"
                    " not known (an entry of [] says that it needs none)" % (name, tool)
                )
                continue
            needs = tools[tool]
            if not isinstance(needs, list) or not all(
                isinstance(scope, str) and scope for scope in needs
            ):
                problems.append(
                    "server %s: the entry of the tool %s in tool_scopes is not a list of scopes"
                    % (name, tool)
                )
                continue
            if granted is None:
                continue
            problems += [
                "server %s: the tool %s needs the scope %s, which the token was not granted"
                % (name, tool, scope)
                for scope in needs
                if scope not in has
            ]
    return problems
