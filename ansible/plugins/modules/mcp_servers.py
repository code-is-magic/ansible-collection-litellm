#!/usr/bin/python
# -*- coding: utf-8 -*-

# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: mcp_servers
short_description: Add MCP servers to a LiteLLM gateway and grant each to named keys
version_added: "0.1.0"
description:
  - Adds each declared MCP server to a LiteLLM gateway, and one access group per server that holds
    that server and the keys it is granted to.
  - Additive only. It never changes or deletes a server or an access group, and it changes a key
    in one way only, which is the gateway's own. Adding an access group that names a key puts the
    new group's id in that key's own list of groups (C(access_group_ids)). Nothing else on the key
    changes. What the gateway already has must be exactly what this module would have added, or it
    refuses.
  - Before it adds anything it reads the gateway's lists of organisations, teams and keys, with
    the permissions each has of its own, and refuses, naming each one, when an organisation, a
    team or a key the declaration does not grant the server mentions it. That is a permission
    that names the server (also one left over from an earlier server of that name), a value that
    stands for every server, or the server's access group in the own list of a team or of another
    key. A mention is what is established, not that the gateway would let the record through.
  - The lists are read as the gateway's admin API serves them, page by page. That is not a
    snapshot. A list that is seen to change while it is read stops the run, and one that changes
    unseen can hide a record from the look. Do not run this beside another writer.
  - What the gateway gives is read as what it has to be. A field the look goes by that is missing
    or of another kind is a refusal that names the record and the field, never "no permission".
  - That look and the additions are not one step. What is granted between them is not seen before
    the additions, so the same look is made again after them, and the run fails on what it finds.
    A refusal that is found after an addition takes nothing back, and says what was added.
  - Some of what reaches a server is not looked at. Every report this module makes ends with a
    line that begins C(not looked at) and says what, also the report of a run that failed before
    it had read anything. A report never says that nobody else reaches a server. The role's README
    lists every way to a server and says for each whether it is read.
  - O(master_key) must be the master key or the key of a proxy admin. To a lesser key the gateway
    lists only what that key may see, and no look is whole then.
  - After an apply it proves each grant. Every key a server is granted to must list the server's
    tools, and every control key must be refused them for lack of access.
  - What it returns holds names and statuses only. It never holds a key, a client secret, an
    answer of the gateway, or the id of any key, given or found. The gateway makes a key's id from
    the key's value. A key of someone else's that has no name is called by its place among the
    keys without a name.
author:
  - code-is-magic (@code-is-magic)
attributes:
  check_mode:
    support: full
    description:
      - In check mode only C(GET) requests are sent. The report says what an apply would add,
        and which other record mentions a declared server, as an apply's report does.
        The proof of the grants is not run, since it asks with C(POST).
  diff_mode:
    support: none
    description:
      - No diff is produced. What is added holds a client's secret, and the one change to a
        record that was there is the gateway's own. The report says what was found and added.
options:
  api_url:
    description:
      - The address of the gateway's admin API, for example C(http://127.0.0.1:4000).
      - No redirect is followed and no proxy is used. The keys go to this address only.
    type: str
    required: true
  master_key:
    description: The gateway's master key. It reads the lists and adds the server and the group.
    type: str
    required: true
  servers:
    description: The MCP servers to register, and for each the keys that may use it.
    type: list
    elements: dict
    required: true
    suboptions:
      name:
        description:
          - The server's name and alias in the gateway. Lowercase letters, digits and
            underscores, a letter first.
          - An agent reaches the server at C(<api_url>/mcp/<name>).
        type: str
        required: true
      url:
        description: The address of the MCP server itself, C(http://) or C(https://).
        type: str
        required: true
      transport:
        description: How the gateway talks to the server.
        type: str
        required: true
        choices: [http, sse]
      description:
        description: A line about the server, for people. It is sent and not compared afterwards.
        type: str
        default: ""
      access_group:
        description:
          - The name of the access group that gives the server to its keys.
          - By default C(mcp-<name>).
        type: str
      auth:
        description:
          - The OAuth 2.0 client credentials the gateway uses towards the server.
          - Leave it out for a server that needs no credential.
          - The gateway does not give credentials back, so a registered server's are not compared.
        type: dict
        suboptions:
          client_id:
            description: The client's id.
            type: str
            required: true
          client_secret_ref:
            description:
              - Where the client's secret comes from. The name of an entry of O(client_secrets).
              - This is a name, never the secret itself.
            type: str
            required: true
          token_url:
            description: The address where the gateway gets a token for the client.
            type: str
            required: true
          scopes:
            description: The scopes the gateway asks for.
            type: list
            elements: str
            default: []
      static_headers:
        description:
          - Headers the gateway sends to the server with every request.
          - Not for credentials. The gateway gives them back in its list of servers, values
            included, and both their names and their values are compared here. A report names
            the setting that differs (C(static_headers)) and never a header or its value.
        type: dict
        default: {}
      allowed_tools:
        description: The server's tools the gateway serves. Empty means all of them.
        type: list
        elements: str
        default: []
      keys:
        description:
          - The keys that may use the server, each by the name (alias) the gateway knows it by.
          - Each is a name of an entry of O(keys). At least one.
        type: list
        elements: str
        required: true
      control_keys:
        description:
          - Keys that must not get the server. Each is a name of an entry of O(keys). At least one.
          - After an apply each must be refused the server's tools for lack of access.
        type: list
        elements: str
        required: true
  keys:
    description:
      - The value of every key that O(servers) names, by its name.
      - A name is the key's alias in the gateway. A value the gateway does not have, or has under
        another alias, is refused.
    type: dict
    required: true
  client_secrets:
    description:
      - The value of every client secret that O(servers) names, by its name.
      - An empty mapping when no server has a credential. It has no default, as nothing that holds a credential has.
    type: dict
    required: true
  access_denied_texts:
    description:
      - What the gateway says to a key that asks for a server it is not granted.
      - A control key's refusal counts only when it holds one of these, whatever the case.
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
  - Give the task that calls this module C(no_log=true). The module marks its keys and secrets
    itself, and its results hold none, but a task without it still shows where each value came from.
  - It must not run at the same time as another writer of the same keys' access groups.
"""

EXAMPLES = r"""
- name: Register one MCP server for one key, with another key as the control
  richard_lynch.litellm.mcp_servers:
    api_url: http://127.0.0.1:4000
    master_key: "{{ gateway_master_key }}"
    servers:
      - name: example_tools
        url: https://tools.example.com/mcp
        transport: http
        auth:
          client_id: example-gateway
          client_secret_ref: example_tools
          token_url: https://tools.example.com/oauth/token
        keys: [agent-one]
        control_keys: [agent-two]
    keys:
      agent-one: "{{ key_of_agent_one }}"
      agent-two: "{{ key_of_agent_two }}"
    client_secrets:
      example_tools: "{{ example_tools_client_secret }}"
  no_log: true
  register: registered

- name: Say what was found, added and proved
  ansible.builtin.debug:
    var: registered.report
"""

RETURN = r"""
report:
  description:
    - What the gateway has, what an apply adds or added, why it was refused, and what each key got.
    - Names and statuses only.
  returned: always
  type: list
  elements: str
  sample:
    - "server example_tools: not there; an apply adds it"
refusals:
  description:
    - The reasons for which the run refused. Empty when it did not stop on a refusal.
    - When the look before the first addition found them, nothing was added. A refusal that is
      found after an addition takes nothing back, and RV(added) says what this run added.
  returned: always
  type: list
  elements: str
added:
  description:
    - What this run added, in order.
    - It includes what the gateway did not confirm adding and was found there when it was looked
      for once more. The report says so for each.
  returned: always
  type: list
  elements: str
  sample: ["server example_tools", "access group mcp-example_tools"]
unconfirmed:
  description:
    - What this run asked the gateway to add without learning the outcome. The gateway did not
      answer or answered with an error of its own, and it was not there when looked for once more.
    - It may have been added all the same. Empty when every outcome is known.
  returned: always
  type: list
  elements: str
would_add:
  description: What an apply would add. In check mode only.
  returned: always
  type: list
  elements: str
proved:
  description: Whether every grant was proved. False in check mode, where the proof is not run.
  returned: always
  type: bool
tools:
  description: The names of the tools each server's keys listed, by the server's name.
  returned: always
  type: dict
failure:
  description:
    - Why the run stopped, in the module's own words. Empty when it did not.
    - The same text as C(msg) of a failed run. A caller that hides the task's own output
      (C(no_log)) and lets it pass (C(failed_when=false)) reads it from here.
  returned: always
  type: str
"""

import re
import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.richard_lynch.litellm.plugins.module_utils import (
    mcp_plan,
)
from ansible_collections.richard_lynch.litellm.plugins.module_utils.gateway import (
    Gateway,
    GatewayError,
    refused,
)

HIDDEN = "[hidden]"
# What an id of a key looks like: the gateway makes it from the key's value (its SHA-256). Nothing
# of that shape leaves the module, whoever's it is and wherever the gateway put it.
ID_OF_A_KEY = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
# An id shorter than this is not looked for in what the module says: it would be found in words.
SHORTEST_ID = 16
NOT_ASKED = "nothing was asked of the gateway: nobody's reach was looked at"
NOT_FINISHED = (
    "LOOK NOT FINISHED (%s): the gateway was not read to the end, so this report does not say who"
    " else reaches a declared server now"
)
FIRST = "before anything was added"
BETWEEN = "after an addition"
LAST = "after the additions"
LOOKED = "Only looked (check mode): no request that writes was sent, and no grant was proved."


AGAIN = "Run it again to go on: what is there as declared is left alone."
AFTER = (
    "What this run added is still there. Take away what the report names, or remove what was added"
    " by hand, the access group first and then the server (the role's README says how). Then run it"
    " again."
)
STANDS = (
    "Every server and access group is there as declared, so each grant stands, proved or not: nothing"
    " was taken back. To take one back, remove it by hand, the access group first and then the"
    " server (the role's README says how)."
)


class Stop(Exception):
    """The run cannot go on: the message is this module's own words. ``advice`` is what to do
    about it, when that is not to run it again."""

    def __init__(self, message, advice=None):
        super().__init__(message)
        self.advice = advice


def argument_spec():
    auth = dict(
        client_id=dict(type="str", required=True),
        client_secret_ref=dict(type="str", required=True, no_log=False),
        token_url=dict(type="str", required=True, no_log=False),
        scopes=dict(type="list", elements="str", default=[]),
    )
    server = dict(
        name=dict(type="str", required=True),
        url=dict(type="str", required=True),
        transport=dict(type="str", required=True, choices=["http", "sse"]),
        description=dict(type="str", default=""),
        access_group=dict(type="str"),
        auth=dict(type="dict", options=auth),
        static_headers=dict(type="dict", default={}),
        allowed_tools=dict(type="list", elements="str", default=[]),
        keys=dict(type="list", elements="str", required=True, no_log=False),
        control_keys=dict(type="list", elements="str", required=True, no_log=False),
    )
    return dict(
        api_url=dict(type="str", required=True),
        master_key=dict(type="str", required=True, no_log=True),
        servers=dict(type="list", elements="dict", required=True, options=server),
        keys=dict(type="dict", required=True, no_log=True),
        client_secrets=dict(type="dict", required=True, no_log=True),
        access_denied_texts=dict(
            type="list",
            elements="str",
            default=list(mcp_plan.ACCESS_DENIED_TEXTS),
        ),
        timeout=dict(type="int", default=30),
        validate_certs=dict(type="bool", default=True),
    )


class Run:
    """One run of the module: what it read, what it added and what it says."""

    def __init__(self, params, check_mode, gateway=None):
        self.servers = params["servers"]
        self.check_mode = check_mode
        self.texts = params["access_denied_texts"]
        self.values = {name: str(value) for name, value in params["keys"].items()}
        self.secrets = {
            name: str(value) for name, value in params["client_secrets"].items()
        }
        self.tokens = {
            name: mcp_plan.key_id(value) for name, value in self.values.items()
        }
        self.master_key = params["master_key"]
        self.api_url = params["api_url"]
        self.gateway = gateway or Gateway(
            self.api_url, self.master_key, params["timeout"], params["validate_certs"]
        )
        # What every report begins with, once the gateway is asked anything.
        self.cautions = mcp_plan.cautions(self.api_url, params["validate_certs"])
        self.asked = False
        # What a run says of an addition the gateway did not confirm.
        self.notes = []
        # The organisations, teams and keys as the gateway's admin API served them when they were
        # last read: the keys and the teams page by page, the organisations in one answer, and the
        # permissions of a team or an organisation each in a request of its own. Not a snapshot.
        self.others = None
        # Which look was begun last, and whether it was read to its end.
        self.looking, self.whole = None, False
        # The id of every key the gateway listed: none of them is ever said.
        self.found = set()
        self.result = {
            "changed": False,
            "report": [],
            "refusals": [],
            "added": [],
            "unconfirmed": [],
            "would_add": [],
            "proved": False,
            "tools": {},
        }

    def hide(self, text):
        """``text`` without any value this run was given, or made from one: the last line of defence,
        for a gateway that gave a value back as the name of something."""
        hidden = [
            self.master_key,
            *self.values.values(),
            *self.secrets.values(),
            *self.tokens.values(),
            *self.found,
        ]
        for value in sorted((each for each in hidden if each), key=len, reverse=True):
            text = text.replace(value, HIDDEN)
        return ID_OF_A_KEY.sub(HIDDEN, text)

    def finished(self):
        """The result as it leaves the module. Its report ends with how far the last look got,
        when it did not get to its end, and with what no look looks at: whatever became of the
        run, and whether or not it got as far as a plan."""
        result = dict(self.result)
        report = list(result["report"])
        if not self.asked:
            report.append(NOT_ASKED)
        elif not self.whole:
            report.append(NOT_FINISHED % self.looking)
        report.append(mcp_plan.NOT_LOOKED_AT)
        result["report"] = (self.cautions if self.asked else []) + report
        for field in ("report", "refusals", "added", "unconfirmed", "would_add"):
            result[field] = [self.hide(line) for line in result[field]]
        result["tools"] = {
            self.hide(server): [self.hide(tool) for tool in tools]
            for server, tools in result["tools"].items()
        }
        return result

    def check_declaration(self):
        problems = mcp_plan.declaration_problems(
            self.servers, self.values, self.secrets
        )
        if not mcp_plan.ADDRESS.match(self.api_url):
            problems.append(
                "the gateway's address is not an http or https address without a login"
            )
        named = {
            key
            for server in self.servers
            for key in server["keys"] + server["control_keys"]
        }
        for key in sorted(named & set(self.values)):
            if not self.values[key].startswith("sk-"):
                problems.append(
                    "the value given for the key %s is not a LiteLLM key: it does not begin sk-"
                    % key
                )
        if problems:
            self.result["refusals"] = problems
            self.result["report"] = ["REFUSED: %s" % problem for problem in problems]
            raise Stop(
                "What was declared cannot be registered, and nothing was asked of the gateway."
            )

    def look(self, when, again=True):
        """The plan from what the gateway has now. Its organisations, its teams and its keys are
        read again unless ``again`` is false: between two additions the run goes by the lists it
        read a moment ago. ``when`` is what a report calls this look if it does not get to its end."""
        self.asked = True
        self.looking, self.whole = when, False
        named = sorted(
            {
                key
                for server in self.servers
                for key in server["keys"] + server["control_keys"]
            }
        )
        keys = {key: self.gateway.key(self.tokens[key]) for key in named}
        if again or self.others is None:
            others = {
                "teams": self.gateway.teams(),
                "keys": self.gateway.keys(),
                "organisations": self.gateway.organisations(),
                "toolsets": None,
            }
            self.found |= {
                row["token"]
                for row in others["keys"]
                if isinstance(row.get("token"), str)
                and len(row["token"]) >= SHORTEST_ID
            }
            if mcp_plan.names_toolsets(others):
                others["toolsets"] = self.gateway.toolsets()
            self.others = others
        plan = mcp_plan.plan(
            self.servers,
            self.gateway.servers(),
            self.gateway.groups(),
            keys,
            self.others,
        )
        self.whole = True
        return plan

    def body(self, server):
        """The server as it is sent: its settings, and its client's id and secret."""
        body = mcp_plan.wanted_server(server)
        auth = server.get("auth")
        if auth:
            body["credentials"] = {
                "client_id": auth["client_id"],
                "client_secret": self.secrets[auth["client_secret_ref"]],
                "scopes": list(auth.get("scopes") or []),
            }
        return body

    def send(self, what, request, found):
        """Send one addition, and say what became of it when the gateway does not.

        A request the gateway refuses outright (HTTP 4xx) was not carried out. Of any other failure
        (no answer, an error of the gateway's own) the outcome is unknown: the gateway may have
        added it before it failed. So it is looked for once more. Found, it counts as added and
        the run goes on. Not found, the run stops and says that it may have been added.
        ``found`` takes a plan and says whether ``what`` is in it. The plan made here is returned.
        """
        failed = None
        try:
            request()
        except GatewayError as error:
            if refused(error):
                raise
            failed = str(error)
        self.result["changed"] = True
        if failed is None:
            self.result["added"].append(what)
            return self.look(BETWEEN, again=False)
        try:
            now = self.look(BETWEEN, again=False)
        except GatewayError as error:
            now, failed = None, "%s; then %s" % (failed, error)
        if now is None or not found(now):
            self.result["unconfirmed"].append(what)
            if now is not None:
                self.result["report"] = now["report"]
            raise Stop(
                "The gateway did not confirm adding the %s (%s), and it was not found when looked for"
                " once more. It may have been added all the same" % (what, failed),
                "Look at the gateway before running this again. A run finds what is there and goes"
                " on from it, or refuses and says why.",
            )
        self.notes.append(
            "%s: the gateway did not confirm adding it (%s); it was looked for once more and is"
            " there" % (what, failed)
        )
        self.result["added"].append(what)
        return now

    def add(self, plan):
        """Add what the plan says is missing: each server, then its group once the server is there
        as declared. Stopping in between leaves a server whose group this run did not add. A
        group that was there before and names the server may give it to its keys from that
        moment, and so may whatever else mentions a server of that name. The look before the first
        addition refuses on what it sees of that. The look after the last one makes the same
        inspection again, with the same limits: it reads lists, and can miss a record too."""
        declared = {server["name"]: server for server in self.servers}

        def entry(now, name):
            return [each for each in now["servers"] if each["name"] == name][0]

        for each in plan["servers"]:
            name, server = each["name"], declared[each["name"]]
            if each["add_server"]:
                kept = self.send(
                    "server %s" % name,
                    lambda server=server: self.gateway.add_server(self.body(server)),
                    lambda now, name=name: entry(now, name)["server_found"],
                )
                if kept["refusals"] or not entry(kept, name)["server_there"]:
                    self.result["report"] = self.notes + kept["report"]
                    self.result["refusals"] = kept["refusals"]
                    raise Stop(
                        "The gateway does not have the server %s as it was declared after adding it, so"
                        " this run added no access group for it and put no group in any key's own"
                        " list. What was there before may already give keys this server: an access"
                        " group that holds its name does so from the moment the server is there"
                        % name,
                        AFTER,
                    )
            if each["add_group"]:
                self.send(
                    "access group %s" % each["group"],
                    lambda server=server: self.gateway.add_group(
                        mcp_plan.wanted_group(server, self.tokens)
                    ),
                    lambda now, name=name: entry(now, name)["group_found"],
                )

    def prove(self, plan):
        """Ask for each registered server's tools with each of its keys."""
        proved = bool(plan["servers"])
        for server in self.servers:
            name = server["name"]
            granted = {
                key: self.gateway.tools_list(name, self.values[key])
                for key in server["keys"]
            }
            control = {
                key: self.gateway.tools_list(name, self.values[key])
                for key in server["control_keys"]
            }
            read = mcp_plan.read_back(name, granted, control, self.texts)
            self.result["report"] += read["report"]
            self.result["tools"][name] = read["tools"]
            proved = proved and read["proved"]
        self.result["proved"] = proved
        return proved

    def said_of_additions(self):
        """What this run did to the keys: the one change to a record that was there before."""
        lines = list(self.notes)
        if self.result["added"]:
            lines.append("added by this run: %s" % ", ".join(self.result["added"]))
        groups = {
            server["name"]: mcp_plan.group_name(server) for server in self.servers
        }
        for server in self.servers:
            if "access group %s" % groups[server["name"]] in self.result["added"]:
                lines += [
                    "key %s: the access group %s was added to this key's own list of groups; nothing else on"
                    " the key was changed" % (key, groups[server["name"]])
                    for key in sorted(server["keys"])
                ]
        return lines

    def run(self):
        self.check_declaration()
        plan = self.look(FIRST)
        self.result["report"] = list(plan["report"])
        self.result["refusals"] = list(plan["refusals"])
        if plan["refusals"]:
            raise Stop(
                "Refused, and nothing was added: %s" % "; ".join(plan["refusals"])
            )
        missing = [
            "server %s" % each["name"] for each in plan["servers"] if each["add_server"]
        ]
        missing += [
            "access group %s" % each["group"]
            for each in plan["servers"]
            if each["add_group"]
        ]
        if self.check_mode:
            self.result["would_add"] = missing
            self.result["changed"] = bool(missing)
            self.result["report"].append(LOOKED)
            return
        if missing:
            self.add(plan)
            plan = self.look(LAST)
            self.result["report"] = self.said_of_additions() + plan["report"]
            self.result["refusals"] = list(plan["refusals"])
        if plan["refusals"] or not all(each["registered"] for each in plan["servers"]):
            raise Stop(
                "After the apply the gateway does not have every server and access group as declared, or"
                " something else mentions a declared server: %s"
                % ("; ".join(plan["refusals"]) or "see the report"),
                AFTER,
            )
        if not self.prove(plan):
            raise Stop(
                "The grants are not proved: a key that is granted a server does not list its tools, or a"
                " control key is not refused it for lack of access.",
                STANDS,
            )


def carried_out(run):
    """Run it. The result as it leaves the module: ``failure`` says why it stopped, or nothing."""
    try:
        run.run()
        failure = ""
    except (Stop, GatewayError) as stop:
        done = ""
        if run.result["added"]:
            done += " Added before that: %s." % ", ".join(run.result["added"])
        if run.result["unconfirmed"]:
            done += " May have been added: %s." % ", ".join(run.result["unconfirmed"])
        advice = getattr(stop, "advice", None) or (AGAIN if done else "")
        failure = (str(stop).rstrip(".") + "." + done + " " + advice).rstrip()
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
