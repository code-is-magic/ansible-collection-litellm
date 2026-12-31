# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""What ``virtual_keys`` decides, from a declaration and what the gateway lists. It sends nothing.

What it relies on, read from LiteLLM v1.112.2's source:

- A key without a list of models may call every model, and so may one whose list names
  ``all-proxy-models``, ``*`` or, for a key of no team, ``all-team-models``.
- A key made with a value the gateway already has is answered as made and nothing is written. So
  a value is looked for under every name before it is added.
- A key's expiry is given as a lifetime from now and kept as a moment.
- A key without ``allowed_routes`` may ask every route that is open to a key at all.
- Only an Enterprise licence gives an existing key a new value, so a rotation deletes and adds.
- Beside a key's own list of models, three things on the key let it call more (``auth_checks.py``
  and ``user_api_key_auth.py``): an access group that names models, a team (through its model
  aliases, which the list of keys does not show) and a ``config`` of its own, with which its models
  are not checked at all. A user, an organisation, a project and an agent only narrow.
"""

from __future__ import annotations

import datetime
import math
import re

from ansible_collections.richard_lynch.litellm.plugins.module_utils import oauth
from ansible_collections.richard_lynch.litellm.plugins.module_utils.mcp_plan import (
    KEY_NAME,
    key_id,
)

EVERY_MODEL = "all-proxy-models"
UNLIMITED = (EVERY_MODEL, "all-team-models")
# A name no gateway serves: a key with a list of models must be refused it.
NO_SUCH_MODEL = "a-model-that-no-key-is-declared"
# What a key is, for a value that is given and for one that is hidden wherever it turns up. The
# gateway takes a value of its caller's from 16 characters on.
KEY = r"sk-[!-~]{13,}"
VALUE = re.compile(KEY + r"\Z")
PERIOD = re.compile(r"[1-9][0-9]{0,5}(s|m|h|d|w|mo)\Z")
NUMBERS = ("max_budget", "tpm_limit", "rpm_limit", "max_parallel_requests")
LIMITS = NUMBERS + ("budget_duration", "expires", "allowed_routes")
# What lets a key ask the route the proof asks (gateway.COUNT).
PROVABLE = (
    "llm_api_routes",
    "llm_api_routes_without_mcp",
    "openai_routes",
    "/utils/token_counter",
)
# Two moments this close are one expiry: the gateway counts it from when the request arrives.
SAME_MOMENT = 300
# What else a key can hold that decides what it reaches, and is not declared here.
BESIDE = (
    ("access_group_ids", "access groups"),
    ("object_permission_id", "permissions of its own"),
    ("team_id", "a team"),
    ("user_id", "a user"),
)
OK = 200
FORBIDDEN = 403
MODEL_DENIED = "key_model_access_denied"
# How the gateway says that a key may not ask an admin's route: to a key with no list of routes, and
# to one whose list leaves the route out. For each status the kind of error, which the second does
# not have, and the words. The words decide: a blocked key gets the first status and kind too.
ADMIN_DENIED = {
    401: ("auth_error", "Only proxy admin can be used to"),
    FORBIDDEN: (None, "Virtual key is not allowed to call this route"),
}


def moment(text):
    """``text`` as a moment in time, or None when it is not one with a time zone."""
    try:
        read = datetime.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    return read if read.tzinfo else None


def models_of(key):
    return [EVERY_MODEL] if key["all_models"] else list(key["models"] or [])


def _present_problems(key, values, master_key, now):
    models, routes = key["models"] or [], key["allowed_routes"]
    if bool(models) == bool(key["all_models"]):
        yield (
            "names both models and all_models"
            if models
            else "has no list of models, which the gateway reads as every model: name its models,"
            " or declare all_models"
        )
    for model in models:
        if model in UNLIMITED or not model.strip("*/ "):
            yield (
                "names %r as a model, which is every model: declare all_models" % model
            )
    if key["all_models"] and key["refused_models"]:
        yield "is declared for every model and names refused_models"
    for model in sorted(set(models) & set(key["refused_models"])):
        yield "names %s in both models and refused_models" % model
    for name in NUMBERS:
        if key[name] is not None and not (key[name] >= 0 and math.isfinite(key[name])):
            yield "has a %s that is not a number from 0 on" % name
    if key["budget_duration"] is not None and not PERIOD.match(key["budget_duration"]):
        yield "has a budget_duration that is not a period such as 30d or 1mo"
    if key["expires"] is not None:
        until = moment(key["expires"])
        if until is None:
            yield "has an expires that is not a moment with a time zone, such as 2030-01-31T00:00:00Z"
        elif until <= now:
            yield "has an expires that has passed: declare a later one, or the key absent"
    if routes is not None and not set(routes) & set(PROVABLE):
        yield (
            "has allowed_routes without one of %s: the proof could not ask about its models"
            % ", ".join(PROVABLE)
        )
    value = values.get(key["alias"])
    if value is None:
        yield "has no value in values"
    elif not VALUE.match(value):
        yield "has a value the gateway does not take: sk- and 13 or more plain characters after it"
    elif value == master_key:
        yield "has the master key as its value"


def declaration_problems(keys, values, rotate, master_key, api_url, now):
    """Why the declaration cannot be carried out, before the gateway is asked anything."""
    problems, seen, owners = [], set(), {}
    problem = oauth.url_problem("the gateway's address", api_url)
    if problem:
        problems.append(problem)
    for key in keys:
        alias = key["alias"]
        if not KEY_NAME.match(alias):
            problems.append(
                "an alias is not letters, digits, dots, hyphens and underscores"
            )
            continue
        if alias in seen:
            problems.append("key %s is declared twice" % alias)
        seen.add(alias)
        if key["state"] == "absent":
            continue
        problems += [
            "key %s %s" % (alias, each)
            for each in _present_problems(key, values, master_key, now)
        ]
        if owners.setdefault(values.get(alias), alias) != alias and values.get(alias):
            problems.append(
                "keys %s and %s have the same value" % (owners[values[alias]], alias)
            )
    present = {key["alias"] for key in keys if key["state"] == "present"}
    problems += [
        "rotate names %s, which is not declared present" % alias
        for alias in sorted(set(rotate) - present)
    ]
    return problems


def _names(value):
    return isinstance(value, list) and all(isinstance(each, str) for each in value)


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def unread(row):
    """The fields of a listed key that are missing or not what they have to be."""
    good = {
        "models": _names,
        "blocked": lambda value: value is None or isinstance(value, bool),
        "allowed_routes": lambda value: value is None or _names(value),
        "budget_duration": lambda value: value is None or isinstance(value, str),
        "expires": lambda value: value is None or moment(value) is not None,
        "access_group_ids": lambda value: value is None or _names(value),
        "team_id": lambda value: value is None or isinstance(value, str),
        "config": lambda value: value is None or isinstance(value, dict),
    }
    good.update(
        (name, lambda value: value is None or _number(value)) for name in NUMBERS
    )
    return sorted(
        name
        for name, is_good in good.items()
        if name not in row or not is_good(row[name])
    )


def _same(name, declared, held):
    if name in ("models", "allowed_routes"):
        return set(declared) == set(held or [])
    if name == "expires" and held is not None:
        apart = moment(declared) - moment(held)
        return abs(apart.total_seconds()) <= SAME_MOMENT
    return declared == held


def _said(value):
    if isinstance(value, list):
        return ", ".join(value) or "none"
    return "none" if value is None else str(value)


def _declared(key):
    """The fields the declaration sets, by the gateway's name for each."""
    fields = {"models": models_of(key)}
    fields.update((name, key[name]) for name in LIMITS if key[name] is not None)
    return fields


def differences(key, row):
    return {
        name: value
        for name, value in _declared(key).items()
        if not _same(name, value, row[name])
    }


def sent(fields, now):
    """``fields`` as the gateway takes them: an expiry as a lifetime from now."""
    body = dict(fields)
    if "expires" in body:
        left = moment(body.pop("expires")) - now
        body["duration"] = "%ds" % max(1, round(left.total_seconds()))
    return body


def body_of(key, value, now):
    """The request that adds the key, its value included."""
    return dict(sent(_declared(key), now), key=value, key_alias=key["alias"])


def shown(key, row):
    """What the gateway holds for a declared key, as data: never its value or its id."""
    if row is None:
        return {"alias": key["alias"], "found": False}
    return {
        "alias": key["alias"],
        "found": True,
        "models": sorted(row["models"]),
        "every_model": not row["models"] or bool(set(UNLIMITED) & set(row["models"])),
        "limits": {name: row[name] for name in LIMITS if row[name] not in (None, [])},
        "blocked": bool(row["blocked"]),
        "beside": [what for name, what in BESIDE if row.get(name)],
    }


def line(key, held):
    """The same in one line. A limit the declaration does not name is marked: it is left alone."""
    if not held["found"]:
        return "key %s: not there" % held["alias"]
    named = _declared(key) if key["state"] == "present" else held["limits"]
    parts = [
        "models %s"
        % (_said(held["models"]) if held["models"] else "every model (it has no list)")
    ]
    parts += [
        "%s %s%s" % (name, _said(value), "" if name in named else " (not declared)")
        for name, value in held["limits"].items()
    ]
    parts.append("blocked" if held["blocked"] else "not blocked")
    if held["beside"]:
        parts.append("it also has %s" % ", ".join(held["beside"]))
    return "key %s: there; %s" % (held["alias"], "; ".join(parts))


def more_models(row, groups):
    """What lets a listed key call models beside its own list, or may: see the top of this file.
    ``groups`` is the gateway's list of access groups."""
    listed = {
        each.get("access_group_id"): each for each in groups if isinstance(each, dict)
    }
    for group_id in row["access_group_ids"] or []:
        group = listed.get(group_id)
        if group is None:
            yield "the access group %s, which the gateway does not list" % group_id
        elif group.get("access_model_names") != []:
            yield "the access group %s" % (group.get("access_group_name") or group_id)
    if row["team_id"]:
        yield "its team %s" % row["team_id"]
    if row["config"]:
        yield "a config of its own"


def plan(keys, values, rotate, rows, groups):
    """What an apply does for each declared key (``steps``), what the gateway holds for each
    (``held``) and why the run must not go on (``refusals``). ``rows`` is the gateway's list of
    keys, ``groups`` its list of access groups."""
    steps, held, refusals = [], [], []
    for key in keys:
        alias = key["alias"]
        named = [row for row in rows if row.get("key_alias") == alias]
        if len(named) > 1:
            refusals.append("key %s: %d keys have this alias" % (alias, len(named)))
            continue
        row = named[0] if named else None
        wrong = unread(row) if row else []
        if wrong:
            refusals.append(
                "key %s: the gateway does not show it as it has to: %s"
                % (alias, ", ".join(wrong))
            )
            continue
        held.append((key, shown(key, row)))
        if key["state"] == "absent":
            if row:
                steps.append(
                    {"do": "remove", "key": key, "say": "remove key %s" % alias}
                )
            continue
        token = key_id(values[alias])
        if [each for each in rows if each["token"] == token and each is not row]:
            refusals.append(
                "key %s: its value is there already, under another alias or none"
                % alias
            )
        elif row is None:
            steps.append({"do": "add", "key": key, "say": "add key %s" % alias})
        elif row["token"] != token:
            if alias in rotate:
                steps.append(
                    {
                        "do": "rotate",
                        "key": key,
                        "say": "rotate key %s: delete it and add it with the new value, as"
                        " declared; its spend and what is not declared here are not carried over"
                        % alias,
                    }
                )
            else:
                refusals.append(
                    "key %s: it is there with another value than the one given; to replace the"
                    " value, name the key in rotate" % alias
                )
        elif row["blocked"]:
            refusals.append("key %s: it is blocked, and this does not unblock" % alias)
        elif not key["all_models"] and (more := list(more_models(row, groups))):
            refusals.append(
                "key %s: it can get models that are not declared from %s; take the key out of"
                " that in the gateway" % (alias, ", ".join(more))
            )
        else:
            changes = differences(key, row)
            if changes:
                steps.append(
                    {
                        "do": "change",
                        "key": key,
                        "token": token,
                        "changes": changes,
                        "say": "change key %s: %s"
                        % (
                            alias,
                            "; ".join(
                                "%s from %s to %s"
                                % (name, _said(row[name]), _said(changes[name]))
                                for name in changes
                            ),
                        ),
                    }
                )
    return {"steps": steps, "held": held, "refusals": refusals}


def _how(reply):
    return "no answer" if reply["status"] is None else "HTTP %s" % reply["status"]


def judge_allowed(alias, model, reply):
    """A judgement is a pair: whether it is as declared, and the line that says it."""
    if reply["status"] == OK:
        return True, "key %s is let through for %s" % (alias, model)
    return False, "key %s is not let through for %s (%s)" % (alias, model, _how(reply))


def judge_refused(alias, model, reply):
    if reply["status"] == OK:
        return False, "key %s is let through for %s, which is not declared" % (
            alias,
            model,
        )
    if (reply["status"], reply["kind"]) == (FORBIDDEN, MODEL_DENIED):
        return True, "key %s is refused %s" % (alias, model)
    return False, "key %s and %s could not be judged (%s)" % (alias, model, _how(reply))


def judge_admin(alias, reply):
    kind, words = ADMIN_DENIED.get(reply["status"], (None, None))
    if words and reply["kind"] == kind and words in reply["said"]:
        return True, "key %s is refused an admin route (%s)" % (alias, _how(reply))
    if reply["status"] == OK:
        return False, "key %s reaches an admin route" % alias
    return False, "key %s and an admin route could not be judged (%s)" % (
        alias,
        _how(reply),
    )
