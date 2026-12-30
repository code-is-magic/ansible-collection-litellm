#!/usr/bin/python
# -*- coding: utf-8 -*-

# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: mcp_oauth_seed
short_description: Store a person's upstream OAuth token in a LiteLLM gateway for the user who owns the agent keys
version_added: "1.1.0"
description:
  - For MCP servers that act as a person (OAuth authorization code) and that the gateway already
    serves, stores that person's upstream token for one gateway user. The gateway keeps such a
    token per user and server and finds it by the user of the key that calls, so it is stored for
    the user who owns the agent keys.
  - It never registers or changes a server. A server is declared in the gateway's C(config.yaml)
    or its database by other tooling, and is addressed here by its name and its pinned id.
  - Before the gateway is asked anything, each refresh token is redeemed, the account it belongs
    to must be the expected one, and every scope that an allowed tool needs (O(tool_scopes)) must
    be among the scopes the token was granted. A failure names the server, the tool and the scope.
    A token whose scopes cannot be read fails.
  - Providers that rotate refresh tokens are not supported
    (U(https://github.com/code-is-magic/ansible-collection-litellm/issues/13)). When the OAuth
    server answers a redeem with another refresh token than the one it was sent, the run stops
    before the gateway is asked anything and names the credential. The replacement is not kept,
    and the refresh token that was given may no longer work.
  - Then the gateway's list of servers must show every declared O(servers[].server_id) under the
    declared name. One it does not show fails the run.
  - The gateway stores a credential for the user of the key that asks, and takes no user. So the
    module makes a seeding key for O(user_id) with the master key. The key lasts O(key_lifetime),
    has no model, and is let reach the gateway's server-management routes only (C(/v1/mcp/server)
    and what is under it, which holds the credential routes and is wider than them) and, of the
    MCP servers, the seeded ones only. The module stores each credential with it and then always
    deletes it.
  - The key counts as gone only when the gateway confirmed the delete and the key, which was seen
    to be admitted to the credential route before, is refused there afterwards. When the delete
    was not confirmed, or the key was never seen admitted, the gateway's list of keys is read
    with the master key and must show no key of that name and no key with the seeding key's id.
    A key that is not established gone either way fails the run, also when the seed worked.
  - A run that is told to end (C(SIGTERM), C(SIGHUP)) before it asks for the key starts no
    further request and fails saying that it was ended. From the request that makes the key on,
    the signal is only recorded. No further credential is stored, the key is deleted and looked
    for, and the run then fails saying that it was ended and what became of the key. A run that
    is killed outright cannot do that. It leaves a key whose name begins C(oauth-seed-), which
    lasts O(key_lifetime) at most.
  - A seed is a real write. An apply stores each credential again every time and reports
    C(changed), whatever was stored before. The gateway does not show whose token it holds, so
    after an apply the stored one is the checked one by construction.
  - What it returns holds names and statuses only. It never holds a key (the seeding key's value
    included), a token, a client secret, an account, or an answer of the gateway or of the OAuth
    server.
author:
  - code-is-magic (@code-is-magic)
attributes:
  check_mode:
    support: full
    description:
      - In check mode every check is made and nothing that writes is sent to the gateway. No key
        is made and nothing is stored. The report says what an apply would seed.
      - The refresh tokens are redeemed in check mode too. That is a C(POST) to the OAuth server
        by protocol. It yields a short-lived access token, and it stores nothing anywhere at a
        provider that does not rotate refresh tokens. At one that does, the redeem itself replaces
        the refresh token, in check mode too. The run stops on that and says so.
  diff_mode:
    support: none
    description: No diff is produced. What is stored is a token.
options:
  api_url:
    description:
      - The address of the gateway's admin API, for example C(http://127.0.0.1:4000).
      - It must be C(https://), or C(http://) on a loopback host. The master key and a person's
        refresh token go to it, and the module refuses to send them over the network in clear.
      - No redirect is followed and no proxy is used. The keys go to this address only.
    type: str
    required: true
  master_key:
    description:
      - The gateway's master key. It reads the list of servers, and makes and deletes the seeding
        key. It cannot store the credential itself, since the gateway stores for the caller's user.
    type: str
    required: true
  user_id:
    description:
      - The gateway user the tokens are stored for. It is the user who owns the keys that are to
        reach the servers. A key of another user does not find the token.
      - It must not be an admin of the gateway. The seeding key is a key of this user, and the
        gateway lets an admin's key reach more than a key's own limits say. The module does not
        check this.
    type: str
    required: true
  servers:
    description: The servers to seed. Each must already be served by the gateway.
    type: list
    elements: dict
    required: true
    suboptions:
      name:
        description: The server's name in the gateway.
        type: str
        required: true
      server_id:
        description:
          - The server's id in the gateway, as pinned in its C(config.yaml) or as the gateway gave
            it. Letters, digits, hyphens and underscores.
        type: str
        required: true
      allowed_tools:
        description:
          - The server's tools the gateway serves. Each must have an entry in O(tool_scopes), and
            the token must have been granted every scope of that entry.
          - At least one. A server without a list of its tools is refused before anybody is
            asked anything, since the scope of no tool of it could be checked.
        type: list
        elements: str
        required: true
      scopes:
        description:
          - The scopes the gateway is told the stored token has. At least one, and each must be
            among the scopes the token was granted.
        type: list
        elements: str
        required: true
      credential:
        description:
          - Whose token is stored for the server. The name of an entry of O(credentials), never a
            value.
        type: str
        required: true
  credentials:
    description:
      - What each name in O(servers[].credential) stands for. A mapping of names to mappings with
        C(client_id), C(client_secret), C(refresh_token), C(token_url), C(userinfo_url) and
        C(account), each required.
      - C(token_url) is where the refresh token is redeemed, and C(userinfo_url) says whose the
        token is. Both must be C(https://), or C(http://) on a loopback host.
      - C(account) is the account the token must belong to (the C(email) that C(userinfo_url)
        gives), compared without regard to case. Neither it nor the account found is ever said.
    type: dict
    required: true
  tool_scopes:
    description:
      - The scopes each tool needs, by the server's name and then the tool's. An empty list says
        that a tool needs none.
      - An allowed tool without an entry fails the run, and so does a server without one.
    type: dict
    required: true
  key_lifetime:
    description:
      - How long the seeding key lasts if it is not deleted, as LiteLLM reads a lifetime (a number
        and one of C(s), C(m), C(h), C(d)). One hour at most. It is deleted by the same run.
    type: str
    default: 15m
  timeout:
    description: Seconds to wait for each answer, of the gateway and of the OAuth server.
    type: int
    default: 30
  validate_certs:
    description: Whether certificates are checked, the gateway's and the OAuth server's.
    type: bool
    default: true
notes:
  - Give the task that calls this module C(no_log=true). The module marks its keys and
    credentials itself, and its results hold none, but a task without it still shows where each
    value came from.
  - The seeding key's value never leaves the module. A report calls it by its name, which begins
    C(oauth-seed-). That name is what to find it by in the gateway if a run says it was not deleted.
"""

EXAMPLES = r"""
- name: Store the token of one account for the user who owns the agent keys
  richard_lynch.litellm.mcp_oauth_seed:
    api_url: http://127.0.0.1:4000
    master_key: "{{ gateway_master_key }}"
    user_id: agent-key-owner
    servers:
      - name: example_mail
        server_id: example-mail
        allowed_tools: [search_threads, get_thread]
        scopes: ["https://mail.example.com/auth/mail.readonly"]
        credential: mail
    credentials:
      mail:
        client_id: "{{ oauth_client_id }}"
        client_secret: "{{ oauth_client_secret }}"
        refresh_token: "{{ oauth_refresh_token }}"
        token_url: https://auth.example.com/token
        userinfo_url: https://auth.example.com/userinfo
        account: user@example.com
    tool_scopes:
      example_mail:
        search_threads: ["https://mail.example.com/auth/mail.readonly"]
        get_thread: ["https://mail.example.com/auth/mail.readonly"]
  no_log: true
  failed_when: false
  register: seeded

- name: Say what was checked and stored
  ansible.builtin.debug:
    var: seeded.report
"""

RETURN = r"""
report:
  description:
    - What was checked, what an apply seeds or seeded, and what became of the seeding key.
    - Names and statuses only.
  returned: always
  type: list
  elements: str
  sample:
    - "server example_mail (example-mail): seeded for the user agent-key-owner"
problems:
  description: Why the run failed, one line per reason. Empty when it did not.
  returned: always
  type: list
  elements: str
seeded:
  description: The names of the servers this run stored a credential for.
  returned: always
  type: list
  elements: str
would_seed:
  description: The names of the servers an apply would store a credential for. In check mode only.
  returned: always
  type: list
  elements: str
seeding_key:
  description: The name of the seeding key this run asked the gateway to make. Empty when it asked for none.
  returned: always
  type: str
  sample: oauth-seed-20260102T030405-1a2b3c4d
seeding_key_gone:
  description:
    - Whether this run established that the seeding key it asked for is not there. True only
      then. False when that could not be established. False also in a run that asked for no key
      (check mode, or a run that stopped before), where RV(seeding_key) is empty.
  returned: always
  type: bool
failure:
  description:
    - Why the run failed, in the module's own words. Empty when it did not.
    - The same text as C(msg) of a failed run. A caller that hides the task's own output
      (C(no_log)) and lets it pass (C(failed_when=false)) reads it from here.
  returned: always
  type: str
"""

import re
import secrets
import signal
import time
import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.richard_lynch.litellm.plugins.module_utils import (
    mcp_oauth,
    mcp_plan,
    oauth,
)
from ansible_collections.richard_lynch.litellm.plugins.module_utils.gateway import (
    Gateway,
    GatewayError,
    refused,
)

HIDDEN = "[hidden]"
# What an id of a key looks like: the gateway makes it from the key's value (its SHA-256). Nothing
# of that shape leaves the module.
ID_OF_A_KEY = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
NOTHING_ASKED = "nothing was asked of the gateway, and nothing was seeded"
NOTHING_WRITTEN = "Nothing that writes was sent to the gateway: no key was made and nothing was seeded."
LOOKED = (
    "Only looked (check mode): no request that writes was sent to the gateway, no key was made and"
    " nothing was seeded."
)
EVERY_TIME = (
    "A seed is a real write: an apply stores each credential again and reports changed every"
    " time, whatever was stored before. The gateway does not show whose token it holds."
)


class Stop(Exception):
    """The run cannot go on: the message is this module's own words."""


class Ended(BaseException):
    """The run was told to end from outside (SIGTERM, SIGHUP) before a seeding key was asked for.

    It is no ``Exception`` on purpose: what catches every error of a request and says "no answer"
    (``Gateway._ask``, ``oauth._ask``) must not take it for one and let the run go on to its next
    request. It passes through all of that to ``carried_out``, which says that the run was ended.
    """


ENDED = "The run was ended from outside (signal %d) before it was done"
# What the gateway's list of keys does when it has a key of the seeding key's name.
SHOWN = "still shows it"


def argument_spec():
    server = dict(
        name=dict(type="str", required=True),
        server_id=dict(type="str", required=True),
        allowed_tools=dict(type="list", elements="str", required=True),
        scopes=dict(type="list", elements="str", required=True),
        credential=dict(type="str", required=True, no_log=False),
    )
    return dict(
        api_url=dict(type="str", required=True),
        master_key=dict(type="str", required=True, no_log=True),
        user_id=dict(type="str", required=True),
        servers=dict(type="list", elements="dict", required=True, options=server),
        credentials=dict(type="dict", required=True, no_log=True),
        tool_scopes=dict(type="dict", required=True),
        key_lifetime=dict(type="str", default="15m", no_log=False),
        timeout=dict(type="int", default=30),
        validate_certs=dict(type="bool", default=True),
    )


class Run:
    """One run of the module: what it checked, what it stored and what it says."""

    def __init__(self, params, check_mode, gateway=None):
        self.servers = params["servers"]
        self.credentials = params["credentials"]
        self.tool_scopes = params["tool_scopes"]
        self.user_id = params["user_id"]
        self.lifetime = params["key_lifetime"]
        self.check_mode = check_mode
        self.master_key = params["master_key"]
        self.api_url = params["api_url"]
        self.timeout = params["timeout"]
        self.validate_certs = params["validate_certs"]
        self.gateway = gateway or Gateway(
            self.api_url, self.master_key, self.timeout, self.validate_certs
        )
        self.cautions = mcp_plan.cautions(self.api_url, self.validate_certs)
        self.asked = False
        # Every value that was made or found on the way (a token, the account a token is of, the
        # seeding key): none of them is ever said.
        self.learned = []
        # Whether the seeding key was seen to be admitted to the credential route: a store with
        # it was answered otherwise than 401 or 403.
        self.admitted = False
        # Whether a signal is only recorded. It is, from before the request that makes the
        # seeding key is sent and for the rest of the run: the signal is kept in ``interrupted``,
        # no further store is started, and the run goes to the cleanup of the key and then fails
        # saying that it was ended. Before that, a signal ends the run where it is (``Ended``).
        self.holding = False
        self.interrupted = None
        self.result = {
            "changed": False,
            "report": [],
            "problems": [],
            "seeded": [],
            "would_seed": [],
            "seeding_key": "",
            # True only once this run has established that the key it asked for is not there.
            "seeding_key_gone": False,
        }

    def hide(self, text):
        """``text`` without any value this run was given, made or found: the last line of defence,
        for an answer that gave a value back as the name of something."""
        hidden = [self.master_key, *self.learned]
        for credential in self.credentials.values():
            if isinstance(credential, dict):
                hidden += [
                    str(credential.get(field) or "")
                    for field in ("client_secret", "refresh_token", "account")
                ]
        hidden += [mcp_plan.key_id(value) for value in hidden if value]
        for value in sorted((each for each in hidden if each), key=len, reverse=True):
            text = text.replace(value, HIDDEN)
        return ID_OF_A_KEY.sub(HIDDEN, text)

    def finished(self):
        result = dict(self.result)
        report = list(result["report"])
        if not self.asked:
            report.append(NOTHING_ASKED)
        result["report"] = [
            self.hide(line) for line in (self.cautions if self.asked else []) + report
        ]
        for field in ("problems", "seeded", "would_seed"):
            result[field] = [self.hide(line) for line in result[field]]
        result["seeding_key"] = self.hide(result["seeding_key"])
        return result

    def ended(self, signum):
        """The run was told to end from outside (SIGTERM, SIGHUP).

        Before a seeding key is asked for there is nothing to clean up: the run ends where it is,
        and no further request is started. From then on (``holding``) the signal raises nothing,
        wherever it comes: it is recorded, and ``seed`` acts on it at its safe points."""
        if self.holding:
            self.interrupted = signum
            return
        raise Ended(ENDED % signum)

    def stop(self, problems, summary, mark="REFUSED"):
        self.result["problems"] += problems
        self.result["report"] += ["%s: %s" % (mark, problem) for problem in problems]
        raise Stop("%s: %s" % (summary, "; ".join(problems)))

    def check_declaration(self):
        """Step 1: what was given, before anyone is asked anything."""
        problems = mcp_oauth.seed_problems(
            self.servers,
            self.credentials,
            self.tool_scopes,
            self.user_id,
            self.lifetime,
            oauth.url_problem,
        )
        # The master key and a person's refresh token go there: never in clear over a network.
        problem = oauth.url_problem("the gateway's address", self.api_url)
        if problem:
            problems.append(problem)
        if problems:
            self.stop(
                problems,
                "What was declared cannot be seeded, and nobody was asked anything",
            )

    def redeemed(self):
        """Step 2: each credential that a server names, redeemed, and of the expected account.
        The grants by the credential's name. A redeem is a POST by protocol, and it stores nothing
        at a provider that does not replace the refresh token on redeem. One that does is not
        supported: the run stops on it, before the gateway is asked anything."""
        grants, problems = {}, []
        for ref in sorted({server["credential"] for server in self.servers}):
            credential = self.credentials[ref]
            try:
                grant = oauth.redeem(
                    credential["token_url"],
                    credential["client_id"],
                    credential["client_secret"],
                    credential["refresh_token"],
                    self.timeout,
                    self.validate_certs,
                )
                self.learned.append(str(grant.get("access_token") or ""))
                if grant.get("refresh_token_replaced"):
                    problems.append("credential %s: %s" % (ref, oauth.ROTATED))
                    continue
                account = oauth.account_of(
                    credential["userinfo_url"],
                    grant["access_token"],
                    self.timeout,
                    self.validate_certs,
                )
                self.learned.append(str(account or ""))
            except oauth.OAuthError as error:
                problems.append("credential %s: %s" % (ref, error))
                continue
            if not account or account != credential["account"].strip().lower():
                problems.append(
                    "credential %s: the refresh token is not a token of the expected account"
                    " (neither account is said)" % ref
                )
                continue
            grants[ref] = grant
            self.result["report"].append(
                "credential %s: the refresh token was redeemed and is of the expected account"
                % ref
            )
        if problems:
            self.stop(
                problems,
                "A token could not be checked, was replaced when it was redeemed or is not the"
                " expected account's, and nothing was asked of the gateway",
            )
        return grants

    def check_scopes(self, grants):
        """Step 3: every scope an allowed tool needs, and every scope a server declares, is among
        the scopes its token was granted."""
        problems = []
        for ref in sorted(grants):
            mine = [server for server in self.servers if server["credential"] == ref]
            granted = grants[ref].get("scopes")
            problems += oauth.scope_problems(
                [
                    {"name": each["name"], "allowed_tools": each["allowed_tools"]}
                    for each in mine
                ],
                self.tool_scopes,
                granted,
            )
            problems += mcp_oauth.declared_scope_problems(mine, granted)
        if problems:
            self.stop(
                problems,
                "The scope check failed, and nothing was asked of the gateway",
            )
        self.result["report"].append(
            "scopes: every scope that an allowed tool needs, and every scope a server declares, was"
            " granted to its token"
        )

    def check_gateway(self):
        """Step 4: the gateway serves every declared server under its declared id."""
        self.asked = True
        try:
            listed = self.gateway.servers()
        except GatewayError as error:
            self.result["report"].append(NOTHING_WRITTEN)
            self.stop(
                [
                    "the gateway's list of servers could not be read (%s), so no declared"
                    " server is seen to be served" % error
                ],
                "Nothing was seeded",
            )
        problems = mcp_oauth.gateway_problems(self.servers, listed)
        if problems:
            self.result["report"].append(NOTHING_WRITTEN)
            self.stop(problems, "The gateway does not serve what was declared")

    def called(self, server):
        return "server %s (%s)" % (server["name"], server["server_id"])

    def listed(self, name, value=None):
        """What the gateway's list of keys, read with the master key, says of the seeding key
        called ``name``: None when it shows that the key is not there, or else how it does not,
        as the words that follow "the gateway's list of keys".

        A list shows a key by its name or by its id, which the gateway makes from the key's
        ``value``. With the value known, the key is not there only when no row has its name and
        no row has its id: a key that is left can be listed without its name. With the value not
        known there is the name alone to go by, so a list that holds any row without a name does
        not show that the key is gone. A list that cannot be read shows nothing."""
        try:
            rows = self.gateway.keys()
        except Exception:  # pylint: disable=broad-exception-caught
            # Whatever went wrong reading it: nothing is concluded from a list that was not read.
            return "could not be read"
        if any(row.get("key_alias") == name for row in rows):
            return SHOWN
        if value:
            if any(row.get("token") == mcp_plan.key_id(value) for row in rows):
                return "still shows it, by its id and without its name"
            return None
        if any(
            not isinstance(row.get("key_alias"), str) or not row.get("key_alias")
            for row in rows
        ):
            return (
                "holds a key without a name, so it does not show that the key of this name is"
                " gone"
            )
        return None

    def delete_by_name(self, name, made, said):
        """The cleanup of a seeding key whose value was never read: the gateway did not say
        whether it made it (``made`` None), or refused to (False), and ``said`` is how. A key
        that may be there cannot be deleted by value or presented. What is known is its name: a
        delete by that name is sent, and the gateway's list of keys is read for the name. None
        when the list shows no such key, or the failure. It raises nothing."""
        try:
            try:
                deleted = "HTTP %s" % self.gateway.delete_key(alias=name)
            except Exception:  # pylint: disable=broad-exception-caught
                deleted = "no answer"
            listed = self.listed(name)
        except Exception as error:  # pylint: disable=broad-exception-caught
            # Its kind, never its text. The key is not established gone, and that is what is said.
            return mcp_oauth.not_deleted(
                name,
                self.lifetime,
                "could not be seen to be gone (%s)" % type(error).__name__,
            )
        if made is False:
            # A refusal says that none was made, and the delete was sent all the same. So a list
            # that cannot rule the name out (a key without a name in it, a list nobody could
            # read) is no reason to say that a key may exist. A list that shows a key of this
            # name is: then the refusal was not what it said.
            sent = (
                "the gateway refused to make it (%s); a delete by its name was sent all the same"
                " and answered %s" % (said, deleted)
            )
            if listed == SHOWN:
                return mcp_oauth.not_deleted(
                    name,
                    self.lifetime,
                    "exists: %s, and the gateway's list of keys %s" % (sent, listed),
                )
            if listed is None:
                self.result["seeding_key_gone"] = True
                sent += ", and the gateway's list of keys shows no key of that name"
            self.result["report"].append("seeding key %s: %s" % (name, sent))
            return None
        how = (
            "the gateway did not confirm making it (%s), so its value was never read and it could"
            " not be presented to prove it refused; a delete by its name answered %s"
            % (said, deleted)
        )
        if listed is None:
            self.result["seeding_key_gone"] = True
            self.result["report"].append(
                "seeding key %s: %s, and the gateway's list of keys shows no key of that name"
                % (name, how)
            )
            return None
        return mcp_oauth.not_deleted(
            name,
            self.lifetime,
            "may exist: %s, and the gateway's list of keys %s" % (how, listed),
        )

    def delete(self, name, value):
        """Step 8: delete the seeding key and establish that it is gone. None when it is, or the
        failure. It raises nothing: it runs whatever became of the seed.

        A refusal on the credential route proves the key gone only when the gateway confirmed the
        delete and the key was seen to be admitted to that route before (``self.admitted``): a
        key the route never admitted is refused there whether it exists or not. In every other
        case the gateway's list of keys is read with the master key and must show no key of that
        name and no key with this key's id, and a key that still gets past the route's door is
        never taken for gone."""
        try:
            try:
                status = self.gateway.delete_key(value=value)
                deleted = "HTTP %s" % status
            except GatewayError:
                status, deleted = None, "no answer"
            # With an empty body: a key that still works reaches validation and stores nothing.
            proof = self.gateway.credential_route(self.servers[0]["server_id"], value)
            after = "HTTP %s" % proof if proof is not None else "nothing"
            refused_now = proof in mcp_oauth.DENIED
            if status == mcp_oauth.OK and self.admitted and refused_now:
                self.result["seeding_key_gone"] = True
                self.result["report"].append(
                    "seeding key %s: deleted (the delete answered %s) and proved gone: it was"
                    " admitted to the credential route before, and presented once more it is"
                    " refused (%s)" % (name, deleted, after)
                )
                return None
            if proof is not None and not refused_now:
                return mcp_oauth.not_deleted(
                    name,
                    self.lifetime,
                    "still gets past the door of the credential route: the delete answered %s, and"
                    " presented once more with an empty body it was answered %s, not 401 or 403"
                    % (deleted, after),
                )
            why = (
                "the gateway did not confirm the delete (%s)" % deleted
                if status != mcp_oauth.OK
                else (
                    "the key was never seen to be admitted to the credential route, so its"
                    " refusal there proves nothing"
                    if refused_now
                    else "the key could not be presented once more (no answer)"
                )
            )
            listed = self.listed(name, value)
        except Exception as error:  # pylint: disable=broad-exception-caught
            # Its kind, never its text. The key is not established gone, and that is what is said.
            return mcp_oauth.not_deleted(
                name,
                self.lifetime,
                "could not be seen to be gone (%s)" % type(error).__name__,
            )
        if listed is None:
            self.result["seeding_key_gone"] = True
            self.result["report"].append(
                "seeding key %s: gone. %s (presented once more: %s), so the gateway's list of"
                " keys was read with the master key, and it shows no key of that name or with"
                " its id" % (name, why[0].upper() + why[1:], after)
            )
            return None
        return mcp_oauth.not_deleted(
            name,
            self.lifetime,
            "is not established gone: %s (presented once more: %s), and the gateway's list of"
            " keys %s" % (why, after, listed),
        )

    def store(self, value, grants):
        """Step 7: each server's credential, with the seeding key. The failure, or None. No
        store is started once a signal to end the run was recorded."""
        for place, server in enumerate(self.servers):
            if self.interrupted is not None:
                self.result["report"] += [
                    "%s: not attempted, the run was ended from outside" % self.called(each)
                    for each in self.servers[place:]
                ]
                return None
            try:
                self.gateway.store_credential(
                    server["server_id"],
                    value,
                    mcp_oauth.credential_body(
                        grants[server["credential"]],
                        self.credentials[server["credential"]]["refresh_token"],
                        server["scopes"],
                    ),
                )
            except GatewayError as error:
                if error.status is not None and error.status not in mcp_oauth.DENIED:
                    self.admitted = True
                if refused(error):
                    wrong = "%s: the gateway refused to store its credential (%s)" % (
                        self.called(server),
                        error,
                    )
                else:
                    wrong = (
                        "%s: the gateway did not confirm storing its credential (%s); it may have"
                        " been stored all the same" % (self.called(server), error)
                    )
                self.result["report"].append("WRONG: %s" % wrong)
                self.result["report"] += [
                    "%s: not attempted" % self.called(each)
                    for each in self.servers[place + 1 :]
                ]
                return wrong
            self.admitted = True
            self.result["seeded"].append(server["name"])
            self.result["report"].append(
                "%s: seeded for the user %s, with the token of the credential %s"
                % (self.called(server), self.user_id, server["credential"])
            )
        return None

    def seed(self, grants):
        """Steps 6 to 8: make the seeding key, store with it, and always delete it.

        From before the request that makes the key is sent, a signal to end the run raises
        nothing and is only recorded (``holding``). Everything from that request on is under one
        guard, whose cleanup deletes the key by its value when that was read and by its name
        otherwise, and judges whether it is gone, whatever happened in between. That goes for a
        mint that was answered HTTP 4xx too: a refusal is taken to mean that no key was made, but
        not every 4xx is the gateway's own (a 408, an answer of something in front of it), so the
        delete by name is sent all the same."""
        name = mcp_oauth.alias(
            time.strftime("%Y%m%dT%H%M%S", time.gmtime()), secrets.token_hex(4)
        )
        body = mcp_oauth.mint_body(
            self.user_id,
            self.lifetime,
            [server["server_id"] for server in self.servers],
            name,
        )
        self.holding = True
        self.result["seeding_key"] = name
        self.result["seeding_key_gone"] = False
        # made: True, False (the gateway refused: it made none) or None (it did not say).
        value, made, said, wrong, left = None, None, "nothing was read", None, None
        try:
            try:
                value = self.gateway.mint_key(body)
                made = True
            except GatewayError as error:
                made, said = (False if refused(error) else None), str(error)
            except Exception as error:  # pylint: disable=broad-exception-caught
                # An answer nobody could read, or anything else once the request was on its way:
                # the key may have been made. The error's kind is said, never its text.
                said = "POST /key/generate: %s" % type(error).__name__
            if value is not None:
                self.learned.append(value)
                self.result["changed"] = True
                self.result["report"].append(
                    "seeding key %s: made for the user %s, to last %s, let reach the gateway's"
                    " server-management routes (%s and under) and, of the servers, the declared"
                    " ones only"
                    % (name, self.user_id, self.lifetime, mcp_oauth.CREDENTIAL_ROUTES)
                )
                wrong = self.store(value, grants)
            elif made is None:
                self.result["changed"] = True
        finally:
            # Whatever became of the mint and of the seed, an error nobody expected included.
            try:
                if value is not None:
                    left = self.delete(name, value)
                else:
                    left = self.delete_by_name(name, made, said)
            except Exception as error:  # pylint: disable=broad-exception-caught
                left = mcp_oauth.not_deleted(
                    name,
                    self.lifetime,
                    "could not be seen to be gone (%s)" % type(error).__name__,
                )
            if left:
                self.result["seeding_key_gone"] = False
                self.result["problems"].append(left)
                self.result["report"].append("WRONG: %s" % left)
            if self.interrupted is not None:
                self.result["problems"].append(ENDED % self.interrupted)
        problems = []
        if self.interrupted is not None:
            problems.append(
                "%s; %s"
                % (
                    ENDED % self.interrupted,
                    "the seeding key %s is not established gone" % name
                    if left
                    else (
                        "the gateway had refused to make the seeding key"
                        if made is False
                        else "the seeding key %s was looked for and is gone" % name
                    ),
                )
            )
        if value is None and made is False and not left:
            problems.append(
                "the gateway refused to make the seeding key (%s), so none was made; a delete by"
                " its name was sent all the same" % said
            )
        elif value is None and made is None and not left:
            problems.append(
                "the gateway did not confirm making the seeding key %s (%s); no key of that name"
                " is listed now" % (name, said)
            )
        if value is None:
            self.result["report"] += ["REFUSED: %s" % each for each in problems]
        else:
            self.result["report"].append(EVERY_TIME)
        problems += [each for each in (wrong, left) if each]
        if problems:
            self.result["problems"] = problems
            raise Stop(
                ("Nothing was seeded: " if value is None else "") + "; ".join(problems)
            )

    def run(self):
        self.check_declaration()
        grants = self.redeemed()
        self.check_scopes(grants)
        self.check_gateway()
        if self.check_mode:
            self.result["would_seed"] = [server["name"] for server in self.servers]
            self.result["changed"] = True
            self.result["report"] += [
                "%s: served by the gateway; an apply seeds it for the user %s, with the token of"
                " the credential %s"
                % (self.called(server), self.user_id, server["credential"])
                for server in self.servers
            ]
            self.result["report"] += [LOOKED, EVERY_TIME]
            return
        self.seed(grants)


def carried_out(run):
    """Run it. The result as it leaves the module: ``failure`` says why it failed, or nothing."""
    try:
        run.run()
        failure = ""
    except (Stop, GatewayError, Ended) as stop:
        failure = str(stop).rstrip(".") + "."
        if isinstance(stop, (GatewayError, Ended)):
            run.result["problems"].append(str(stop))
    except Exception as error:  # pylint: disable=broad-exception-caught
        # Its kind and where, never its text: an error can quote what it was handling.
        where = traceback.extract_tb(error.__traceback__)[-1]
        failure = "The module failed: %s at %s line %s." % (
            type(error).__name__,
            where.name,
            where.lineno,
        )
        # What was already found stays said: a seeding key that is not proved gone above all.
        failure = " ".join([failure] + ["%s." % each for each in run.result["problems"]])
        run.result["problems"].append(failure)
    result = run.finished()
    result["failure"] = run.hide(failure)
    return result


def take_signals(run):
    """Let ``run`` take SIGTERM and SIGHUP, so that a run that is told to end after it asked for a
    seeding key still deletes the key (``Run.ended``)."""
    for each in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(each, lambda signum, _frame: run.ended(signum))


def main():
    module = AnsibleModule(argument_spec=argument_spec(), supports_check_mode=True)
    run = Run(module.params, module.check_mode)
    take_signals(run)
    result = carried_out(run)
    if result["failure"]:
        module.fail_json(msg=result["failure"], **result)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
