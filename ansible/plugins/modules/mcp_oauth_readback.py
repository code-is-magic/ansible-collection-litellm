#!/usr/bin/python
# -*- coding: utf-8 -*-

# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: mcp_oauth_readback
short_description: Prove what each key reaches of the MCP servers that act as a person
version_added: "1.1.0"
description:
  - Asks a LiteLLM gateway, with each key itself, what the key reaches of each declared MCP server
    that acts as a person (OAuth authorization code), and fails unless all of it is as declared.
  - Every key of O(keys) is judged against every server of O(servers), whoever is granted what. A
    key that is granted a server must list at least one tool of it, and no tool outside the
    server's O(servers[].allowed_tools). A key that is not granted a server must be refused it
    for lack of access, in the gateway's own words for that. No key may reach the credential
    route of any server, where the token that is stored for the key's user could be replaced.
  - A granted key's tools count as inside the allow-list only when the whole list was seen. An
    answer that says there is more (a C(nextCursor)) is not followed, and fails the pair as one
    that could not be judged.
  - It fails closed. A pair of key and server that could not be judged (no answer, an error of
    the gateway's own, a refusal for another reason than lack of access) is a failure, not a
    pass and not a skip.
  - It takes no master key and changes nothing. It sends two requests per key and server,
    C(tools/list) and an empty-bodied C(POST) to the credential route. Both are sent in check
    mode too.
  - What it returns holds names and statuses only. It never holds a key, an answer of the
    gateway, or the id of any key.
author:
  - code-is-magic (@code-is-magic)
attributes:
  check_mode:
    support: full
    description:
      - All of it runs in check mode, with the same requests. Neither writes. C(tools/list) is a
        C(POST) by protocol and only reads. The request to the credential route has an empty
        body. A gateway that refuses the key answers 401 or 403, and one that wrongly admits it
        finds no token in the body and refuses the request as invalid before it stores anything.
  diff_mode:
    support: none
    description: Nothing is changed, so there is no diff.
options:
  api_url:
    description:
      - The address of the gateway, for example C(http://127.0.0.1:4000).
      - It must be C(https://), or C(http://) on a loopback host. The keys go to it, and the
        module refuses to send them over the network in clear.
      - No redirect is followed and no proxy is used. The keys go to this address only.
    type: str
    required: true
  keys:
    description:
      - The value of every key to judge, by a name of the caller's choosing. The name is what a
        report calls the key. Letters, digits, dots, hyphens and underscores.
      - Every key here is judged against every server of O(servers).
    type: dict
    required: true
  servers:
    description: The MCP servers that act as a person, and for each the keys that are granted it.
    type: list
    elements: dict
    required: true
    suboptions:
      name:
        description:
          - The server's name in the gateway. A key reaches it at C(<api_url>/mcp/<name>).
        type: str
        required: true
      server_id:
        description:
          - The server's id in the gateway, as it was pinned in the gateway's C(config.yaml) or
            as the gateway gave it. Letters, digits, hyphens and underscores.
          - It addresses the server's credential route.
        type: str
        required: true
      allowed_tools:
        description:
          - The only tools a key may list of the server. At least one. A tool's name is given
            without the server's name that the gateway puts before it.
        type: list
        elements: str
        required: true
      keys:
        description:
          - The names of the keys that are granted the server. Each is a name of an entry of
            O(keys). Every other key of O(keys) must be refused the server.
        type: list
        elements: str
        required: true
  access_denied_texts:
    description:
      - What the gateway says to a key that asks for a server it is not granted.
      - A refusal counts only when it holds one of these, whatever the case.
      - The default is what LiteLLM v1.112.2 says.
    type: list
    elements: str
    default:
      - not allowed to access the requested MCP servers
      - is not available to this key
  timeout:
    description: Seconds to wait for each answer of the gateway.
    type: int
    default: 30
  validate_certs:
    description: Whether the gateway's certificate is checked, when O(api_url) is C(https://).
    type: bool
    default: true
notes:
  - Give the task that calls this module C(no_log=true). The module marks its keys itself, and
    its results hold none, but a task without it still shows where each value came from.
  - The words for a refusal do not tell a server the key may not have from a server that is not
    there. LiteLLM v1.112.2 says the same of both. Run it once the servers are served, which
    M(richard_lynch.litellm.mcp_oauth_seed) checks.
"""

EXAMPLES = r"""
- name: Prove what two keys reach of one server that acts as a person
  richard_lynch.litellm.mcp_oauth_readback:
    api_url: http://127.0.0.1:4000
    keys:
      agent-one: "{{ key_of_agent_one }}"
      agent-two: "{{ key_of_agent_two }}"
    servers:
      - name: example_mail
        server_id: example-mail
        allowed_tools: [search_threads, get_thread]
        keys: [agent-one]
  no_log: true
  failed_when: false
  register: read_back

- name: Say what each key reaches
  ansible.builtin.debug:
    var: read_back.report
"""

RETURN = r"""
report:
  description:
    - A line for each judgement, per key and server. A line that begins C(WRONG) is a failure.
    - Names and statuses only.
  returned: always
  type: list
  elements: str
  sample:
    - "key agent-one lists 2 tools of example_mail, all in its allow-list: get_thread, search_threads"
    - "key agent-one is refused the credential route of example_mail (HTTP 403)"
problems:
  description: The failures alone. Empty when everything is as declared.
  returned: always
  type: list
  elements: str
proved:
  description: Whether every key was judged against every server and nothing was wrong.
  returned: always
  type: bool
tools:
  description: The tools each granted key listed, by the server's name and then the key's.
  returned: always
  type: dict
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
    mcp_oauth,
    mcp_plan,
    oauth,
)
from ansible_collections.richard_lynch.litellm.plugins.module_utils.gateway import (
    Gateway,
)

HIDDEN = "[hidden]"
# What an id of a key looks like: the gateway makes it from the key's value (its SHA-256). Nothing
# of that shape leaves the module.
ID_OF_A_KEY = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
NOTHING_ASKED = "nothing was asked of the gateway"
READ_ONLY = "Read back with the keys themselves: nothing was written, in check mode or out of it."


class Stop(Exception):
    """The run cannot go on: the message is this module's own words."""


def argument_spec():
    server = dict(
        name=dict(type="str", required=True),
        server_id=dict(type="str", required=True),
        allowed_tools=dict(type="list", elements="str", required=True),
        keys=dict(type="list", elements="str", required=True, no_log=False),
    )
    return dict(
        api_url=dict(type="str", required=True),
        keys=dict(type="dict", required=True, no_log=True),
        servers=dict(type="list", elements="dict", required=True, options=server),
        access_denied_texts=dict(
            type="list", elements="str", default=list(mcp_plan.ACCESS_DENIED_TEXTS)
        ),
        timeout=dict(type="int", default=30),
        validate_certs=dict(type="bool", default=True),
    )


def cautions(api_url, validate_certs):
    """What a report says first when the keys went somewhere they can be read. An address in
    clear is refused before anything is asked, so this is about the certificate alone."""
    if api_url.lower().startswith("https://") and not validate_certs:
        return [
            "CAUTION: the gateway's certificate is not checked (validate_certs is false): every"
            " key that is asked with goes to whoever answers at that address"
        ]
    return []


class Run:
    """One run of the module: what it asked and what it says."""

    def __init__(self, params, gateway=None):
        self.servers = params["servers"]
        self.texts = params["access_denied_texts"]
        self.values = {name: str(value) for name, value in params["keys"].items()}
        self.api_url = params["api_url"]
        # No master key: nothing here is asked with one, and the gateway's own class refuses to
        # send what needs it.
        self.gateway = gateway or Gateway(
            self.api_url, None, params["timeout"], params["validate_certs"]
        )
        self.cautions = cautions(self.api_url, params["validate_certs"])
        self.asked = False
        self.result = {
            "changed": False,
            "report": [],
            "problems": [],
            "proved": False,
            "tools": {},
        }

    def hide(self, text):
        """``text`` without any value this run was given, or made from one: the last line of
        defence, for a gateway that gave a value back as the name of something."""
        hidden = list(self.values.values())
        hidden += [mcp_plan.key_id(value) for value in self.values.values()]
        for value in sorted((each for each in hidden if each), key=len, reverse=True):
            text = text.replace(value, HIDDEN)
        return ID_OF_A_KEY.sub(HIDDEN, text)

    def finished(self):
        result = dict(self.result)
        report = list(result["report"])
        report.append(READ_ONLY if self.asked else NOTHING_ASKED)
        result["report"] = [
            self.hide(line) for line in (self.cautions if self.asked else []) + report
        ]
        result["problems"] = [self.hide(line) for line in result["problems"]]
        result["tools"] = {
            self.hide(server): {
                self.hide(key): [self.hide(tool) for tool in tools]
                for key, tools in by_key.items()
            }
            for server, by_key in result["tools"].items()
        }
        return result

    def check_declaration(self):
        problems = mcp_oauth.readback_problems(self.servers, sorted(self.values))
        # The keys go there: never in clear over a network.
        problem = oauth.url_problem("the gateway's address", self.api_url)
        if problem:
            problems.append(problem)
        for key in sorted(self.values):
            if mcp_plan.KEY_NAME.match(key) and not self.values[key].startswith("sk-"):
                problems.append(
                    "the value given for the key %s is not a LiteLLM key: it does not begin sk-"
                    % key
                )
        if problems:
            self.result["problems"] = problems
            self.result["report"] = ["REFUSED: %s" % problem for problem in problems]
            raise Stop(
                "What was declared cannot be read back, and nothing was asked of the gateway: %s"
                % "; ".join(problems)
            )

    def run(self):
        self.check_declaration()
        self.asked = True
        replies, routes = {}, {}
        for server in self.servers:
            for key in sorted(self.values):
                pair = (key, server["name"])
                replies[pair] = self.gateway.tools_list(
                    server["name"], self.values[key]
                )
                routes[pair] = self.gateway.credential_route(
                    server["server_id"], self.values[key]
                )
        judged = mcp_oauth.judge(
            self.servers, sorted(self.values), replies, routes, self.texts
        )
        self.result.update(
            report=judged["report"],
            problems=judged["problems"],
            tools=judged["tools"],
            proved=not judged["problems"],
        )
        if judged["problems"]:
            raise Stop(
                "The read-back failed, %d of %d judgements: %s"
                % (
                    len(judged["problems"]),
                    2 * len(self.servers) * len(self.values),
                    "; ".join(judged["problems"]),
                )
            )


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
        run.result["proved"] = False
    result = run.finished()
    result["failure"] = run.hide(failure)
    return result


def main():
    module = AnsibleModule(argument_spec=argument_spec(), supports_check_mode=True)
    result = carried_out(Run(module.params))
    if result["failure"]:
        module.fail_json(msg=result["failure"], **result)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
