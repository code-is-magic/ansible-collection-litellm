#!/usr/bin/python
# -*- coding: utf-8 -*-

# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: mcp_calls
short_description: See whether MCP servers answer through a LiteLLM gateway
version_added: "1.7.0"
description:
  - Lists the tools of each server with one key, and calls the tool that is named for it, if any.
  - It fails when a server lists no tool, and when a call has no result or an error for one.
  - What it returns holds names, statuses and numbers. It never holds the key or a part of a
    tool's answer, which can be somebody's data.
author:
  - code-is-magic (@code-is-magic)
attributes:
  check_mode:
    support: full
    description: The same requests are sent in check mode. Name tools that only read.
  diff_mode:
    support: none
    description: Nothing is changed, so there is no diff.
options:
  api_url:
    description:
      - The address of the gateway, for example C(http://127.0.0.1:4000).
      - It must be C(https://), or C(http://) on a loopback host.
    type: str
    required: true
  key:
    description: The key to ask with, the master key or a virtual key that reaches the servers.
    type: str
    required: true
  servers:
    description: The servers to ask.
    type: list
    elements: dict
    required: true
    suboptions:
      name:
        description: The server's name in the gateway.
        type: str
        required: true
      tool:
        description: A tool to call, without the server's name before it. Name one that only reads.
        type: str
      arguments:
        description: The arguments of that call.
        type: dict
        default: {}
      count:
        description: A list in the tool's structured answer. The report says how many entries it has.
        type: str
  timeout:
    description: Seconds to wait for each answer.
    type: int
    default: 60
"""

EXAMPLES = r"""
- name: See whether two servers answer
  richard_lynch.litellm.mcp_calls:
    api_url: http://127.0.0.1:4000
    key: "{{ vault_litellm_master_key }}"
    servers:
      - name: example_docs
      - name: example_mail
        tool: search_threads
        arguments: {pageSize: 5}
        count: threads
  no_log: true
"""

RETURN = r"""
report:
  description: A line for each server. One that begins C(WRONG) is a failure.
  returned: always
  type: list
  elements: str
  sample: ["example_mail lists 1 tools: search_threads. search_threads answers, with 5 threads"]
failure:
  description: The failures in one text. Empty when every server answers.
  returned: always
  type: str
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.richard_lynch.litellm.plugins.module_utils import (
    mcp_plan,
    oauth,
)
from ansible_collections.richard_lynch.litellm.plugins.module_utils.gateway import (
    Gateway,
)


def judge(gateway, key, server):
    """What ``server`` answers, as a sentence, and whether that is as it should be."""
    name, tool, count = server["name"], server.get("tool"), server.get("count")
    reply = gateway.tools_list(name, key)
    tools = [each.removeprefix(name + "-") for each in mcp_plan.tools_listed(reply)]
    if not tools:
        return False, "%s lists no tool (%s)" % (name, mcp_plan.said(reply))
    lists = "%s lists %d tools: %s" % (name, len(tools), ", ".join(tools))
    if not tool:
        return True, lists
    reply = gateway.tools_call(name, key, tool, server.get("arguments") or {})
    problem, size = mcp_plan.tool_called(reply, count)
    if problem:
        return False, "%s. %s %s" % (lists, tool, problem)
    return True, "%s. %s answers%s" % (
        lists,
        tool,
        ", with %d %s" % (size, count) if count else "",
    )


def main():
    server = dict(
        name=dict(type="str", required=True),
        tool=dict(type="str"),
        arguments=dict(type="dict", default={}),
        count=dict(type="str"),
    )
    module = AnsibleModule(
        argument_spec=dict(
            api_url=dict(type="str", required=True),
            key=dict(type="str", required=True, no_log=True),
            servers=dict(type="list", elements="dict", required=True, options=server),
            timeout=dict(type="int", default=60),
        ),
        supports_check_mode=True,
    )
    given = module.params
    # The key goes there: never in clear over a network.
    problem = oauth.url_problem("the gateway's address", given["api_url"])
    if problem or not given["servers"]:
        problem = problem or "no server was named"
        module.fail_json(msg=problem, report=["WRONG: " + problem], failure=problem)
    gateway = Gateway(given["api_url"], None, given["timeout"])
    judged = [judge(gateway, given["key"], each) for each in given["servers"]]
    result = dict(
        changed=False,
        report=[line if good else "WRONG: " + line for good, line in judged],
        failure="; ".join(line for good, line in judged if not good),
    )
    if result["failure"]:
        module.fail_json(msg=result["failure"], **result)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
