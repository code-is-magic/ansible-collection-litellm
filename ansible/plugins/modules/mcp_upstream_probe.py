#!/usr/bin/python
# -*- coding: utf-8 -*-

# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: mcp_upstream_probe
short_description: Call named tools of an upstream MCP server directly and report how each is refused
version_added: "1.1.0"
description:
  - Calls named tools of an MCP server that acts as a person, directly and past any gateway, with
    an access token it redeems from a refresh token. It reports for each call the HTTP status and
    the JSON-RPC error's code, so that a call refused for want of a person's confirmation (JSON-RPC
    error C(-32021)) is told apart from every other refusal that a gateway shows as the same HTTP
    400 (bad arguments, a missing scope, a disabled API).
  - B(The calls are real.) A call that the upstream accepts is carried out. Name tools and arguments
    that change nothing if they were ever accepted, and use the module to prove refusals.
  - It never answers a request for confirmation. A call is sent once. What the upstream asks is
    reported and left unanswered, and nothing in the module can send an answer.
  - Before anything goes upstream the refresh token is redeemed and the token's account is read. A
    token of another account than O(credential.account) stops the run with nothing sent upstream.
  - Providers that rotate refresh tokens are not supported
    (U(https://github.com/code-is-magic/ansible-collection-litellm/issues/13)). When the OAuth
    server answers the redeem with another refresh token than the one it was sent, the run stops
    with nothing sent upstream. The replacement is not kept, and the refresh token that was given
    may no longer work.
  - The access token goes to the addresses of O(calls) only. Each must be C(https://), or
    C(http://) on a loopback host. No redirect is followed and no proxy is used.
  - Each distinct upstream is asked for its tools first (C(tools/list), a read). A named tool the
    upstream does not list is a failure of its own, told apart from a refusal, and is not called.
  - A call whose answer gives no verdict (no JSON-RPC message, an answer that cannot be read, no
    answer) always fails the run. Cannot tell is never fine.
  - What it returns holds names, statuses and codes, and short cuts of the upstream's own words
    from which every value the module holds is removed. It never holds a token, a client secret,
    the account, or what a tool that ran gave back.
author:
  - code-is-magic (@code-is-magic)
attributes:
  check_mode:
    support: full
    description:
      - In check mode the refresh token is redeemed, the account is checked and each upstream's
        tools are listed. These are reads at a provider that does not rotate refresh tokens. At
        one that does, the redeem itself replaces the refresh token, in check mode too, and the
        run stops on that. No C(tools/call) is sent, and the report says of each call that it
        was not made and that nothing about it was proved.
  diff_mode:
    support: none
    description:
      - No diff is produced. The module changes nothing of its own.
options:
  credential:
    description:
      - The OAuth 2.0 client and the person's refresh token the access token is redeemed from.
      - It has no default, as nothing that holds a credential has.
    type: dict
    required: true
    suboptions:
      client_id:
        description: The OAuth client's id.
        type: str
        required: true
      client_secret:
        description: The OAuth client's secret.
        type: str
        required: true
      refresh_token:
        description: The person's refresh token. It is redeemed and never stored or returned.
        type: str
        required: true
      token_url:
        description: The address where the refresh token is redeemed.
        type: str
        required: true
      userinfo_url:
        description: The address that says which account an access token belongs to.
        type: str
        required: true
      account:
        description:
          - The account the token has to belong to, as the C(email) the userinfo address gives.
          - Compared without regard to case. It is never printed.
        type: str
        required: true
  calls:
    description: The calls to send, in order. At least one.
    type: list
    elements: dict
    required: true
    suboptions:
      name:
        description:
          - A label for the call in the report. Letters, digits, spaces, C(_), C(.) and C(-).
          - No two calls have the same.
        type: str
        required: true
      url:
        description: The address of the upstream MCP server (streamable HTTP).
        type: str
        required: true
      tool:
        description: The tool's name as the upstream lists it.
        type: str
        required: true
      arguments:
        description:
          - The tool's arguments. Choose them so that the call changes nothing if it is accepted.
        type: dict
        default: {}
      expect:
        description:
          - What counts as right. A JSON-RPC error's code such as C(-32021), or C(input_required)
            for a result that asks for input (only with O(elicitation=declared)).
          - Leave it out to report the answer without judging it. An empty text is not left
            out. It is refused before anything is sent.
          - With an expectation anything else fails the run, and a call that was carried out fails
            it in the loudest words. No call is sent after such a one.
        type: raw
  elicitation:
    description:
      - How the client presents itself when it calls.
      - V(none) is a client that declares no capability. An upstream that needs a confirmation
        answers it with a JSON-RPC error.
      - V(declared) sends each call as a request of MCP protocol 2026-07-28 that declares form
        elicitation. An upstream that needs a confirmation answers it with a result of type
        C(input_required). The module reports that and stops there.
    type: str
    choices: [none, declared]
    default: none
  timeout:
    description:
      - Seconds to wait for each answer. An answer that is still coming in after that many seconds
        is not read further, and counts as no verdict.
    type: int
    default: 30
  validate_certs:
    description: Whether the certificates of the addresses are checked.
    type: bool
    default: true
notes:
  - Give the task that calls this module C(no_log=true). The module marks its credential itself, and
    its results hold none, but a task without it still shows where each value came from.
  - The tools of an upstream are always listed in a session that declares no capability, whatever
    O(elicitation) is.
"""

EXAMPLES = r"""
- name: Prove that a send to a third party is refused for want of confirmation
  richard_lynch.litellm.mcp_upstream_probe:
    credential:
      client_id: "{{ oauth_client_id }}"
      client_secret: "{{ oauth_client_secret }}"
      refresh_token: "{{ oauth_refresh_token }}"
      token_url: https://oauth.example.com/token
      userinfo_url: https://oauth.example.com/userinfo
      account: user@example.com
    calls:
      - name: third-party send
        url: https://mcp.example.com/mail/v1
        tool: send_message
        arguments:
          to: [nobody@example.com]
          subject: Must be refused
          body: A reserved domain that takes no mail.
        expect: -32021
  no_log: true
  register: probed
  failed_when: false

- name: Say what each call was answered
  ansible.builtin.debug:
    var: probed.report
"""

RETURN = r"""
report:
  description:
    - What was redeemed, what each upstream lists and what each call was answered.
    - Names, statuses, codes and cleaned cuts of the upstream's words only.
  returned: always
  type: list
  elements: str
  sample:
    - "call third-party send (tool send_message): HTTP 400, JSON-RPC error -32021; as expected"
problems:
  description: Every reason for which the run failed. Empty when it did not.
  returned: always
  type: list
  elements: str
calls:
  description: What became of each call, in the order given.
  returned: always
  type: list
  elements: dict
  contains:
    name:
      description: The call's label.
      type: str
    tool:
      description: The tool that was named.
      type: str
    made:
      description: Whether C(tools/call) was sent.
      type: bool
    verdict:
      description:
        - V(as expected), V(reported) (nothing was expected), V(wrong), V(accepted) (carried out
          where a refusal was expected), V(cannot tell), V(not served) or V(not made).
      type: str
    http_status:
      description: The HTTP status of the answer. None when there was none.
      type: int
    jsonrpc_code:
      description: The JSON-RPC error's code. None when the answer was not an error.
      type: int
    is_error:
      description: The result's C(isError). None when the answer was not a result or had none.
      type: bool
    result_type:
      description: The result's C(resultType), such as C(input_required). None when it had none.
      type: str
    input_requested:
      description: Whether the answer asked for input. It was not answered.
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
import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.richard_lynch.litellm.plugins.module_utils import (
    mcp_upstream,
)
from ansible_collections.richard_lynch.litellm.plugins.module_utils.oauth import (
    ROTATED,
    OAuthError,
    account_of,
    redeem,
    url_problem,
)

LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,63}$")
FIELDS = (
    "client_id",
    "client_secret",
    "refresh_token",
    "token_url",
    "userinfo_url",
    "account",
)
NOTHING_SENT = "Nothing was sent upstream."
LOOKED = (
    "Only looked (check mode): the token was redeemed and each upstream's tools were listed; no"
    " tools/call was sent, and nothing about a call was proved."
)
NEVER_ANSWERED = (
    "No request for confirmation or input was answered: each call was sent once."
)


class Stop(Exception):
    """The run cannot go on: the message is this module's own words."""


def argument_spec():
    credential = dict(
        client_id=dict(type="str", required=True),
        client_secret=dict(type="str", required=True, no_log=True),
        refresh_token=dict(type="str", required=True, no_log=True),
        token_url=dict(type="str", required=True, no_log=False),
        userinfo_url=dict(type="str", required=True),
        account=dict(type="str", required=True),
    )
    call = dict(
        name=dict(type="str", required=True),
        url=dict(type="str", required=True),
        tool=dict(type="str", required=True),
        arguments=dict(type="dict", default={}),
        expect=dict(type="raw"),
    )
    return dict(
        credential=dict(type="dict", required=True, no_log=True, options=credential),
        calls=dict(type="list", elements="dict", required=True, options=call),
        elicitation=dict(type="str", choices=["none", "declared"], default="none"),
        timeout=dict(type="int", default=30),
        validate_certs=dict(type="bool", default=True),
    )


class Run:
    """One run of the module: what it redeemed, what it asked and what it says."""

    def __init__(self, params, check_mode):
        self.credential = {
            name: str((params["credential"] or {}).get(name) or "").strip()
            for name in FIELDS
        }
        self.calls = params["calls"] or []
        self.declared = params["elicitation"] == "declared"
        self.check_mode = check_mode
        self.timeout = params["timeout"]
        self.validate_certs = params["validate_certs"]
        self.token = None
        # The account the token was found to belong to: never said, whoever's it is.
        self.found = None
        # What each call expects, by its place, once the declaration is read.
        self.expects = []
        # By address: the client, and its tools or why they could not be listed.
        self.upstreams = {}
        self.result = {"changed": False, "report": [], "problems": [], "calls": []}

    def secrets(self):
        credential = self.credential
        held = (credential["client_secret"], credential["refresh_token"], self.token)
        return [each for each in held if each]

    def names(self):
        return [each for each in (self.credential["account"], self.found) if each]

    def hide(self, text):
        """``text`` without any value this run was given or made: the last line of defence."""
        return mcp_upstream.clean(text, self.secrets(), self.names(), cut=4000)

    def finished(self):
        result = dict(self.result)
        for field in ("report", "problems"):
            result[field] = [self.hide(line) for line in result[field]]
        result["calls"] = [
            dict(each, name=self.hide(each["name"]), tool=self.hide(each["tool"]))
            for each in result["calls"]
        ]
        return result

    def check_declaration(self):
        credential, problems = self.credential, []
        problems += [
            "the credential's %s is empty" % name
            for name in FIELDS
            if not credential[name]
        ]
        for what, name in (
            ("the token address", "token_url"),
            ("the userinfo address", "userinfo_url"),
        ):
            if credential[name]:
                problems += _address_problems(what, credential[name])
        if not self.calls:
            problems.append("no call is named: there is nothing to probe")
        seen = set()
        for place, call in enumerate(self.calls, 1):
            label = str(call.get("name") or "")
            if not LABEL.match(label):
                label = "no. %d" % place
                problems.append(
                    "call %s: its name must be 1 to 64 letters, digits, spaces, _ . or -, a letter"
                    " or digit first" % label
                )
            elif label in seen:
                problems.append("call %s: the name is used twice" % label)
            seen.add(label)
            what = "call %s" % label
            if not mcp_upstream.TOOL.match(str(call.get("tool") or "")):
                problems.append(
                    "%s: the tool's name must be 1 to 128 letters, digits, _ . - or /"
                    % what
                )
            problems += _address_problems(what, str(call.get("url") or ""))
            try:
                expect = mcp_upstream.expected(call.get("expect"))
            except ValueError:
                expect = None
                problems.append(
                    "%s: expect must be a JSON-RPC error code such as -32021, or %s"
                    % (what, mcp_upstream.INPUT_REQUIRED)
                )
            if expect == mcp_upstream.INPUT_REQUIRED and not self.declared:
                problems.append(
                    "%s: expect is %s, which only a client that declares elicitation is"
                    " answered (elicitation: declared)"
                    % (what, mcp_upstream.INPUT_REQUIRED)
                )
            self.expects.append(expect)
        if problems:
            self.result["problems"] = problems
            self.result["report"] = ["REFUSED: %s" % problem for problem in problems]
            raise Stop(
                "What was declared cannot be probed: %s. Nothing was sent anywhere"
                % "; ".join(problems)
            )

    def stop_at_the_token(self, mark, line):
        self.result["report"].append("token: %s: %s" % (mark, line))
        self.result["problems"].append(line)
        return Stop("%s. %s" % (line[0].upper() + line[1:], NOTHING_SENT))

    def redeem(self):
        """The access token of the expected account, or a stop with nothing sent upstream."""
        credential = self.credential
        try:
            grant = redeem(
                credential["token_url"],
                credential["client_id"],
                credential["client_secret"],
                credential["refresh_token"],
                timeout=self.timeout,
                validate_certs=self.validate_certs,
            )
            self.token = grant["access_token"]
            if grant.get("refresh_token_replaced"):
                raise self.stop_at_the_token("WRONG", ROTATED)
            self.found = account_of(
                credential["userinfo_url"],
                self.token,
                timeout=self.timeout,
                validate_certs=self.validate_certs,
            )
        except OAuthError as error:
            raise self.stop_at_the_token(
                "CANNOT TELL",
                "the refresh token was not redeemed, or its account could not be read (%s)"
                % error,
            ) from None
        if not self.token or self.found != credential["account"].lower():
            raise self.stop_at_the_token(
                "WRONG", "the token does not belong to the expected account"
            )
        scopes = grant.get("scopes")
        self.result["report"].append(
            "token: redeemed, and it belongs to the expected account; %s"
            % (
                "its answer named no scopes"
                if scopes is None
                else "scopes: %s" % (", ".join(scopes) or "none")
            )
        )

    def list_tools(self):
        """Ask each distinct upstream for its tools, in the order the calls name them. A read."""
        for call in self.calls:
            url = call["url"]
            if url in self.upstreams:
                continue
            client = mcp_upstream.Upstream(
                url,
                self.token,
                secrets=self.secrets(),
                names=self.names(),
                timeout=self.timeout,
                validate_certs=self.validate_certs,
            )
            entry = self.upstreams[url] = {"client": client, "tools": None, "why": ""}
            try:
                client.open()
                entry["tools"] = client.tools()
                line = "lists %d tool%s" % (
                    len(entry["tools"]),
                    "" if len(entry["tools"]) == 1 else "s",
                )
                if client.left_out:
                    line += (
                        ", beside %d whose name is not what a tool's name can be and is not"
                        " repeated" % client.left_out
                    )
            except mcp_upstream.UpstreamError as error:
                entry["why"] = str(error)
                line = "CANNOT TELL what it serves (%s)" % error
            self.result["report"].append(
                "upstream %s: %s" % (mcp_upstream.shown(url), line)
            )

    def probe(self):
        """Send each call once, as far as it may be sent, and judge what came back."""
        stopped = False
        for call, expect in zip(self.calls, self.expects):
            name, tool = call["name"], call["tool"]
            what = "call %s (tool %s)" % (name, tool)
            upstream = self.upstreams[call["url"]]
            said = {
                "name": name,
                "tool": tool,
                "made": False,
                "verdict": mcp_upstream.NOT_MADE,
                "http_status": None,
                "jsonrpc_code": None,
                "is_error": None,
                "result_type": None,
                "input_requested": False,
            }
            self.result["calls"].append(said)
            problem = ""
            if upstream["tools"] is None:
                said["verdict"] = mcp_upstream.CANNOT_TELL
                line = problem = (
                    "%s: CANNOT TELL: not made, since its upstream's tools could not be listed (%s)"
                    % (what, upstream["why"])
                )
            elif tool not in upstream["tools"]:
                said["verdict"] = mcp_upstream.NOT_SERVED
                line = problem = (
                    "%s: NOT SERVED: the upstream does not list a tool of that name, so the call was"
                    " not made. That is not a refusal of the call" % what
                )
            elif self.check_mode:
                line = (
                    "%s: not made (check mode): the upstream lists the tool, and nothing about the"
                    " call was proved" % what
                )
            elif stopped:
                line = (
                    "%s: not made: an earlier call was carried out where a refusal was expected, and"
                    " nothing was sent after it" % what
                )
            else:
                outcome = upstream["client"].call(
                    tool, call.get("arguments") or {}, declared=self.declared
                )
                judged = mcp_upstream.judged(name, tool, expect, outcome)
                line, problem = judged["line"], judged["problem"]
                said.update(
                    made=True,
                    verdict=judged["verdict"],
                    http_status=outcome["status"],
                    jsonrpc_code=outcome["code"],
                    is_error=outcome["is_error"],
                    result_type=outcome["result_type"],
                    input_requested=outcome["input_requested"],
                )
                if outcome["kind"] == "result" and not outcome["input_requested"]:
                    # The upstream took the call: whatever the tool does was done, or tried.
                    self.result["changed"] = True
                stopped = judged["verdict"] == mcp_upstream.ACCEPTED
            self.result["report"].append(line)
            if problem:
                self.result["problems"].append(problem)

    def run(self):
        self.check_declaration()
        self.redeem()
        self.list_tools()
        self.probe()
        self.result["report"].append(LOOKED if self.check_mode else NEVER_ANSWERED)
        problems = self.result["problems"]
        if problems:
            raise Stop(
                "%d of %d calls did not go as they have to: %s"
                % (len(problems), len(self.calls), "; ".join(problems))
            )


def _address_problems(what, url):
    """Why a credential may not be sent to ``url``: an empty list when it may."""
    problems = [url_problem(what, url), mcp_upstream.address_problem(what, url)]
    return [each for each in problems if each]


def carried_out(run):
    """Run it. The result as it leaves the module: ``failure`` says why it failed, or nothing."""
    try:
        run.run()
        failure = ""
    except Stop as stop:
        failure = str(stop).rstrip(".") + "."
    except Exception as error:  # pylint: disable=broad-exception-caught
        # Its kind and where, never its text: an error can quote what it was handling.
        where = traceback.extract_tb(error.__traceback__)[-1]
        failure = "The module failed: %s at %s line %s." % (
            type(error).__name__,
            where.name,
            where.lineno,
        )
    result = run.finished()
    result["failure"] = run.hide(failure)
    return result


def main():
    module = AnsibleModule(argument_spec=argument_spec(), supports_check_mode=True)
    result = carried_out(Run(module.params, module.check_mode))
    if result["failure"]:
        module.fail_json(msg=result["failure"], **result)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
