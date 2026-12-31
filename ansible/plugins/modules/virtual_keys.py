#!/usr/bin/python
# -*- coding: utf-8 -*-

# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: virtual_keys
short_description: Declare the virtual keys of a LiteLLM gateway with their models and limits
version_added: "1.2.0"
description:
  - Makes each declared virtual key exist in a LiteLLM gateway with the models and the limits it is
    declared with, or removes it. A key is found again by its alias.
  - The caller supplies the value of each key, from its own secret store. This module never makes
    up a value, and never returns or prints one.
  - It changes a key only in a field the declaration names. What a key holds beside that is left
    alone and shown in the report.
  - It refuses, before it writes anything, when an alias is there with another value than the one
    given, when the value is there under another alias, when the key is blocked, and when the key
    can get models that are not declared from an access group that names models, a team or a
    C(config) of its own. One refusal stops the whole run.
  - A new value for an alias is a rotation, which O(rotate) asks for by name. The key is deleted and
    added again, because the gateway gives an existing key a new value only with an Enterprise
    licence.
  - After an apply it reads the keys back, and asks the gateway with each key itself. The key must
    be let through for each of its models, refused a model it is not declared, and refused an admin
    route.
author:
  - code-is-magic (@code-is-magic)
attributes:
  check_mode:
    support: full
    description:
      - In check mode only C(GET) requests are sent, with the master key. The report says what an
        apply would change. The proof is not run.
  diff_mode:
    support: none
    description: No diff is produced. The report says what was found and what was changed.
options:
  api_url:
    description:
      - The address of the gateway, for example C(http://127.0.0.1:4000).
      - It must be C(https://), or C(http://) on a loopback host. Any other is refused before
        anything is sent.
    type: str
    required: true
  master_key:
    description: The gateway's master key, or the key of a proxy admin.
    type: str
    required: true
  keys:
    description: The virtual keys.
    type: list
    elements: dict
    required: true
    suboptions:
      alias:
        description:
          - The key's name in the gateway (C(key_alias)). Letters, digits, dots, hyphens and
            underscores.
        type: str
        required: true
      state:
        description:
          - V(absent) removes the key with this alias, whatever its value. No value is needed, and
            the other fields are not read.
        type: str
        choices: [present, absent]
        default: present
      models:
        description:
          - The models the key may call, as the gateway names them. A pattern such as
            C(openai/*) and a model access group are names too.
          - A key that is present needs this or O(keys[].all_models). An empty list is refused,
            because the gateway reads it as every model.
        type: list
        elements: str
      all_models:
        description: Whether the key may call every model of the gateway.
        type: bool
        default: false
      refused_models:
        description:
          - Models the proof must see refused, beside a made-up name that is always asked. Name
            models the gateway serves and this key must not call.
        type: list
        elements: str
        default: []
      max_budget:
        description: What the key may spend, in US dollars.
        type: float
      budget_duration:
        description:
          - After how long the budget starts again, such as V(30d) or V(1mo). Without it the budget
            is for the key's whole life.
        type: str
      tpm_limit:
        description: The most tokens a minute.
        type: int
      rpm_limit:
        description: The most requests a minute.
        type: int
      max_parallel_requests:
        description: The most requests at one time.
        type: int
      expires:
        description:
          - When the key stops working, as a moment with a time zone, such as
            V(2030-01-31T00:00:00Z). One the key holds within five minutes of it counts as the same.
        type: str
      allowed_routes:
        description:
          - The groups of routes, or the routes, the key may ask, such as V(llm_api_routes).
          - It must hold C(llm_api_routes), C(llm_api_routes_without_mcp), C(openai_routes) or
            C(/utils/token_counter), because the proof asks the last, which each of them covers.
        type: list
        elements: str
  values:
    description: The value of each key that is present, by its alias. Each begins C(sk-).
    type: dict
    required: true
  rotate:
    description:
      - The aliases whose value is to be replaced by the one given. An alias that has that value
        already is left alone.
      - Give it for the one run that rotates, and do not keep it in the declaration.
    type: list
    elements: str
    default: []
  timeout:
    description: Seconds to wait for each answer of the gateway.
    type: int
    default: 30
  validate_certs:
    description: Whether the gateway's certificate is checked, when O(api_url) is C(https://).
    type: bool
    default: true
notes:
  - Give the task that calls this module C(no_log=true). The module marks its keys itself, and its
    results hold none, but a task without it still shows where each value came from.
  - It must not run at the same time as another writer of the same keys.
"""

EXAMPLES = r"""
- name: Declare one key per client
  richard_lynch.litellm.virtual_keys:
    api_url: http://127.0.0.1:4000
    master_key: "{{ gateway_master_key }}"
    keys:
      - alias: client-a
        models: [small-model, embedding-model]
        refused_models: [large-model]
        max_budget: 20
        budget_duration: 30d
        rpm_limit: 60
        allowed_routes: [llm_api_routes]
      - alias: client-gone
        state: absent
    values:
      client-a: "{{ key_of_client_a }}"
  no_log: true
  failed_when: false
  register: declared

- name: Say what was found, changed and proved
  ansible.builtin.debug:
    var: declared.report
"""

RETURN = r"""
report:
  description:
    - What the gateway holds for each declared key, what an apply changes or changed, and what the
      proof saw. A line that begins C(WRONG) is a failure.
  returned: always
  type: list
  elements: str
  sample:
    - "key client-a: there; models small-model; rpm_limit 60; not blocked"
    - "key client-a is let through for small-model"
held:
  description:
    - What the gateway held for each declared key when it was last read. For each its C(alias) and
      whether it was C(found), and for one that was its C(models), whether it may call
      C(every_model), its C(limits), whether it is C(blocked), and what else it has that decides
      what it reaches (C(beside)).
  returned: always
  type: list
  elements: dict
steps:
  description: What was changed, or in check mode what an apply would change.
  returned: always
  type: list
  elements: str
  sample: ["add key client-a"]
problems:
  description: Every reason the run failed for. Empty when it did not.
  returned: always
  type: list
  elements: str
proved:
  description: Whether every judgement of the proof was as declared. False in check mode.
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

import datetime
import re
import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.richard_lynch.litellm.plugins.module_utils import key_plan
from ansible_collections.richard_lynch.litellm.plugins.module_utils.gateway import (
    OK,
    Gateway,
    GatewayError,
    refused,
)

HIDDEN = "[hidden]"
# What a key looks like, and its id: the gateway makes that from the value (its SHA-256). Nothing
# of either shape leaves the module, whoever's it is and wherever the gateway put it: a key is
# hidden inside a longer name too. For what is said only, never for what is compared or sent.
LIKE_A_KEY = re.compile(
    r"%s|(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])" % key_plan.KEY
)
LOOKED = "Only looked (check mode): nothing was written, and nothing was proved."
UNCHECKED = (
    "CAUTION: the gateway's certificate is not checked (validate_certs is false): every key goes to"
    " whoever answers at that address"
)


class Stop(Exception):
    """The run cannot go on, for these reasons, each in this module's own words."""

    def __init__(self, what, problems):
        super().__init__("%s: %s" % (what, "; ".join(problems)))
        self.problems = problems


def argument_spec():
    key = dict(
        alias=dict(type="str", required=True),
        state=dict(type="str", choices=["present", "absent"], default="present"),
        models=dict(type="list", elements="str"),
        all_models=dict(type="bool", default=False),
        refused_models=dict(type="list", elements="str", default=[]),
        max_budget=dict(type="float"),
        budget_duration=dict(type="str"),
        tpm_limit=dict(type="int"),
        rpm_limit=dict(type="int"),
        max_parallel_requests=dict(type="int"),
        expires=dict(type="str"),
        allowed_routes=dict(type="list", elements="str"),
    )
    return dict(
        api_url=dict(type="str", required=True),
        master_key=dict(type="str", required=True, no_log=True),
        keys=dict(
            type="list", elements="dict", required=True, options=key, no_log=False
        ),
        values=dict(type="dict", required=True, no_log=True),
        rotate=dict(type="list", elements="str", default=[]),
        timeout=dict(type="int", default=30),
        validate_certs=dict(type="bool", default=True),
    )


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


class Run:
    """One run of the module: what it read, what it changed and what it says."""

    def __init__(self, params, check_mode):
        self.keys = params["keys"]
        self.values = {name: str(value) for name, value in params["values"].items()}
        self.rotate = params["rotate"]
        self.master_key = params["master_key"]
        self.api_url = params["api_url"]
        self.validate_certs = params["validate_certs"]
        self.check_mode = check_mode
        self.gateway = Gateway(
            self.api_url, self.master_key, params["timeout"], self.validate_certs
        )
        self.result = {
            "changed": False,
            "report": [],
            "held": [],
            "steps": [],
            "problems": [],
            "proved": False,
        }

    def hide(self, said):
        """``said`` without any value this run was given, or made from one: the last line of
        defence, for a gateway that gave a value back as the name of something."""
        if isinstance(said, dict):
            return {name: self.hide(value) for name, value in said.items()}
        if isinstance(said, list):
            return [self.hide(each) for each in said]
        if not isinstance(said, str):
            return said
        values = [self.master_key, *self.values.values()]
        for value in sorted((each for each in values if each), key=len, reverse=True):
            said = said.replace(value, HIDDEN)
        return LIKE_A_KEY.sub(HIDDEN, said)

    def look(self):
        """What the gateway holds now for each declared key, and what is still to be done."""
        rows = self.gateway.keys()
        present = {key["alias"] for key in self.keys if key["state"] == "present"}
        grouped = [
            row
            for row in rows
            if row.get("key_alias") in present and row.get("access_group_ids")
        ]
        groups = self.gateway.groups() if grouped else []
        plan = key_plan.plan(self.keys, self.values, self.rotate, rows, groups)
        self.result["held"] = [held for _key, held in plan["held"]]
        plan["report"] = [key_plan.line(key, held) for key, held in plan["held"]]
        return plan

    def carry_out(self, step):
        key, alias = step["key"], step["key"]["alias"]
        if step["do"] == "change":
            self.gateway.update_key(
                step["token"], key_plan.sent(step["changes"], _now())
            )
            return
        if step["do"] in ("remove", "rotate"):
            status = self.gateway.delete_key(alias=alias)
            if status != OK:
                raise GatewayError("POST /key/delete: HTTP %s" % status, status)
            self.result["changed"] = True
        if step["do"] in ("add", "rotate"):
            # The value it answers with is the caller's own. The look that follows sees whether
            # the gateway kept it.
            self.gateway.mint_key(key_plan.body_of(key, self.values[alias], _now()))

    def apply(self, steps):
        for step in steps:
            try:
                self.carry_out(step)
            except GatewayError as error:
                outcome = "the gateway refused it"
                if not refused(error):
                    self.result["changed"] = True
                    outcome = (
                        "the gateway did not confirm it, and it may have been done"
                    )
                if step["do"] == "rotate":
                    outcome += "; the old key may be gone, and then the next run adds the new one"
                done = ", ".join(self.result["steps"]) or "nothing"
                raise Stop(
                    "Not everything was carried out (done before that: %s)" % done,
                    ["%s: %s (%s)" % (step["say"], outcome, error)],
                ) from None
            self.result["changed"] = True
            self.result["steps"].append(step["say"])
            self.result["report"].append("done: %s" % step["say"])

    def prove(self):
        """Ask the gateway with each key itself."""
        judged = []
        for key in self.keys:
            alias = key["alias"]
            if key["state"] == "absent":
                continue
            value = self.values[alias]
            # A key for every model is asked for a name no gateway serves: that passes the same
            # check as any other name, and shows that the key works.
            allowed = key["models"] or [key_plan.NO_SUCH_MODEL]
            not_declared = [] if key["all_models"] else [key_plan.NO_SUCH_MODEL]
            judged += [
                key_plan.judge_allowed(
                    alias, model, self.gateway.ask_model(model, value)
                )
                for model in allowed
            ]
            judged += [
                key_plan.judge_refused(
                    alias, model, self.gateway.ask_model(model, value)
                )
                for model in not_declared + key["refused_models"]
            ]
            judged.append(key_plan.judge_admin(alias, self.gateway.ask_admin(value)))
        self.result["report"] += [said for good, said in judged if good]
        problems = [said for good, said in judged if not good]
        if problems:
            raise Stop("The keys are there and the proof failed", problems)
        self.result["proved"] = True

    def run(self):
        problems = key_plan.declaration_problems(
            self.keys,
            self.values,
            self.rotate,
            self.master_key,
            self.api_url,
            _now(),
        )
        if problems:
            raise Stop("Nothing was asked of the gateway", problems)
        if self.api_url.lower().startswith("https://") and not self.validate_certs:
            self.result["report"].append(UNCHECKED)
        plan = self.look()
        self.result["report"] += plan["report"]
        if plan["refusals"]:
            raise Stop("Refused, and nothing was written", plan["refusals"])
        if self.check_mode:
            self.result["steps"] = [step["say"] for step in plan["steps"]]
            self.result["changed"] = bool(plan["steps"])
            self.result["report"] += [
                "an apply would %s" % say for say in self.result["steps"]
            ]
            self.result["report"].append(LOOKED)
            return
        if plan["steps"]:
            self.apply(plan["steps"])
            plan = self.look()
            self.result["report"] += plan["report"]
            left = plan["refusals"] + [
                "still to do: %s" % step["say"] for step in plan["steps"]
            ]
            if left:
                raise Stop("The gateway does not hold what it was asked to", left)
        self.prove()


def carried_out(run):
    """Run it. The result as it leaves the module: ``failure`` says why it failed, or nothing."""
    try:
        run.run()
        failure = ""
    except (Stop, GatewayError) as stop:
        failure = "%s." % str(stop).rstrip(".")
        problems = getattr(stop, "problems", [str(stop)])
        run.result["problems"] = problems
        run.result["report"] += ["WRONG: %s" % each for each in problems]
    except Exception as error:  # pylint: disable=broad-exception-caught
        # Its kind and where, never its text: an error can quote what it was handling.
        where = traceback.extract_tb(error.__traceback__)[-1]
        failure = "The module failed: %s at %s line %s." % (
            type(error).__name__,
            where.name,
            where.lineno,
        )
        run.result["problems"] = [failure]
    return run.hide(dict(run.result, failure=failure))


def main():
    module = AnsibleModule(argument_spec=argument_spec(), supports_check_mode=True)
    result = carried_out(Run(module.params, module.check_mode))
    if result["failure"]:
        module.fail_json(msg=result["failure"], **result)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
