# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The virtual_keys module against the stand-in gateway (tests/unit/conftest.py).

Every run of every test passes through ``carried_out`` below, which fails on a key's value or id
in the result, on a value in a request's address, and in check mode on any request but a GET.
"""

from __future__ import annotations

import copy
import datetime
import json
import re
import secrets

import pytest
from ansible.module_utils.testing import patch_module_args
from ansible_collections.richard_lynch.litellm.plugins.module_utils import key_plan
from ansible_collections.richard_lynch.litellm.plugins.module_utils.gateway import (
    Gateway,
)
from ansible_collections.richard_lynch.litellm.plugins.modules import virtual_keys

HASH_SHAPED = re.compile(r"[0-9A-Fa-f]{64}")
WRITES = ("/key/generate", "/key/update", "/key/delete")
# Made for this run of the tests and written nowhere.
VALUE = "sk-" + secrets.token_urlsafe(24)
OTHER = "sk-" + secrets.token_urlsafe(24)


def declared(**changed):
    key = {
        "alias": "client-a",
        "state": "present",
        "models": ["small-model", "embedding-model"],
        "all_models": False,
        "refused_models": ["large-model"],
        "max_budget": None,
        "budget_duration": None,
        "tpm_limit": None,
        "rpm_limit": 60,
        "max_parallel_requests": None,
        "expires": None,
        "allowed_routes": None,
    }
    key.update(changed)
    return key


def later(days=30):
    now = datetime.datetime.now(datetime.timezone.utc)
    return (now + datetime.timedelta(days=days)).isoformat()


def carried_out(stand_in, kit, *keys, check=False, **changed):
    given = {
        "api_url": stand_in.url,
        "master_key": kit.MASTER,
        "keys": list(keys) or [declared()],
        "values": {"client-a": VALUE},
        "rotate": [],
        "timeout": 10,
        "validate_certs": True,
    }
    given.update(changed)
    state = stand_in.state
    del state.calls[:]
    result = virtual_keys.carried_out(virtual_keys.Run(given, check))
    said = json.dumps(result)
    for value in (*kit.VALUES, VALUE, OTHER, *state.keys):
        assert value not in said
        assert value not in json.dumps(state.addresses)
    assert not HASH_SHAPED.search(said)
    if check:
        assert {method for method, _path in state.calls} <= {"GET"}
        assert result["proved"] is False
    return result


def written(state):
    return [path for _method, path in state.calls if path in WRITES]


def mine(state, alias="client-a"):
    return [row for row in state.keys.values() if row["key_alias"] == alias]


def test_create_adds_the_key_with_the_callers_value_and_proves_it(stand_in, kit):
    state = stand_in.state
    result = carried_out(
        stand_in,
        kit,
        declared(
            max_budget=20.0,
            budget_duration="30d",
            expires=later(),
            allowed_routes=["llm_api_routes"],
        ),
    )
    assert result["failure"] == ""
    assert (result["changed"], result["proved"]) == (True, True)
    assert result["steps"] == ["add key client-a"]
    [sent] = state.asked_to_mint
    assert sent["key"] == VALUE
    assert sent["key_alias"] == "client-a"
    assert sent["models"] == ["small-model", "embedding-model"]
    assert (sent["max_budget"], sent["budget_duration"]) == (20.0, "30d")
    assert sent["rpm_limit"] == 60
    assert abs(int(sent["duration"][:-1]) - 30 * 86400) < 60
    assert "tpm_limit" not in sent
    assert key_plan.key_id(VALUE) in state.keys
    assert result["report"][0] == "key client-a: not there"
    assert result["report"][-5:] == [
        "key client-a is let through for small-model",
        "key client-a is let through for embedding-model",
        "key client-a is refused a-model-that-no-key-is-declared",
        "key client-a is refused large-model",
        "key client-a is refused an admin route (HTTP 403)",
    ]


def test_read_back_shows_models_limits_and_whether_it_is_blocked(stand_in, kit):
    carried_out(stand_in, kit)
    [row] = mine(stand_in.state)
    row.update(tpm_limit=7, access_group_ids=["id-of-everyone"])
    result = carried_out(stand_in, kit)
    # A group that names no model, such as one of config_mcp, takes nothing from the proof.
    assert (result["failure"], result["proved"]) == ("", True)
    assert result["held"] == [
        {
            "alias": "client-a",
            "found": True,
            "models": ["embedding-model", "small-model"],
            "every_model": False,
            "limits": {"tpm_limit": 7, "rpm_limit": 60},
            "blocked": False,
            "beside": ["access groups"],
        }
    ]
    assert result["report"][0] == (
        "key client-a: there; models embedding-model, small-model; tpm_limit 7 (not declared);"
        " rpm_limit 60; not blocked; it also has access groups"
    )


def test_repeat_changes_nothing_and_proves_again(stand_in, kit):
    key = declared(expires=later(), max_budget=20.0, allowed_routes=["llm_api_routes"])
    assert carried_out(stand_in, kit, key)["failure"] == ""
    before = copy.deepcopy(stand_in.state.keys)
    for check in (False, True):
        result = carried_out(stand_in, kit, key, check=check)
        assert (result["failure"], result["changed"]) == ("", False)
        assert (result["steps"], written(stand_in.state)) == ([], [])
        assert result["proved"] is not check
    assert stand_in.state.keys == before


def test_changed_limit_only_the_declared_field_that_differs_is_sent(stand_in, kit):
    carried_out(stand_in, kit)
    [row] = mine(stand_in.state)
    row["tpm_limit"] = 7  # set by hand, not declared: left alone
    result = carried_out(stand_in, kit, declared(rpm_limit=30))
    assert (result["failure"], result["changed"]) == ("", True)
    assert result["steps"] == ["change key client-a: rpm_limit from 60 to 30"]
    assert stand_in.state.asked_to_update == [
        {"key": key_plan.key_id(VALUE), "rpm_limit": 30}
    ]
    [row] = mine(stand_in.state)
    assert (row["rpm_limit"], row["tpm_limit"]) == (30, 7)


@pytest.mark.parametrize(
    ("changed", "field"),
    [
        ({"models": ["small-model"]}, "models"),
        ({"expires": later(60)}, "duration"),
        ({"allowed_routes": ["llm_api_routes"]}, "allowed_routes"),
        ({"budget_duration": "7d"}, "budget_duration"),
    ],
)
def test_changed_each_declared_field_is_brought_back(stand_in, kit, changed, field):
    carried_out(stand_in, kit)
    result = carried_out(stand_in, kit, declared(**changed))
    assert (result["failure"], result["changed"]) == ("", True)
    [sent] = stand_in.state.asked_to_update
    assert set(sent) == {"key", field}
    assert carried_out(stand_in, kit, declared(**changed))["changed"] is False


def test_foreign_value_is_refused_with_nothing_written_for_any_key(stand_in, kit):
    state = stand_in.state
    state.key("client-a", OTHER)
    before = copy.deepcopy(state.keys)
    result = carried_out(
        stand_in,
        kit,
        declared(alias="client-b"),
        declared(),
        values={"client-a": VALUE, "client-b": "sk-" + secrets.token_urlsafe(24)},
    )
    assert "client-a: it is there with another value" in result["failure"]
    assert (result["changed"], written(state)) == (False, [])
    assert state.keys == before


def test_foreign_alias_a_value_that_is_there_under_another_name_is_refused(
    stand_in, kit
):
    stand_in.state.key("someone-else", VALUE)
    result = carried_out(stand_in, kit)
    assert "its value is there already, under another alias" in result["failure"]
    assert written(stand_in.state) == []


def test_blocked_key_is_refused_and_not_unblocked(stand_in, kit):
    carried_out(stand_in, kit)
    mine(stand_in.state)[0]["blocked"] = True
    result = carried_out(stand_in, kit, declared(rpm_limit=30))
    assert "key client-a: it is blocked" in result["failure"]
    assert result["held"][0]["blocked"] is True
    assert written(stand_in.state) == []


def test_rotation_happens_only_for_the_alias_that_is_named(stand_in, kit):
    state = stand_in.state
    state.key("client-a", OTHER, blocked=True)
    result = carried_out(stand_in, kit, rotate=["client-a"], check=True)
    assert result["steps"][0].startswith("rotate key client-a")
    result = carried_out(stand_in, kit, rotate=["client-a"])
    assert (result["failure"], result["changed"]) == ("", True)
    assert written(state) == ["/key/delete", "/key/generate"]
    assert key_plan.key_id(OTHER) not in state.keys
    assert key_plan.key_id(VALUE) in state.keys
    # Named again, with the value it has already: nothing to rotate.
    result = carried_out(stand_in, kit, rotate=["client-a"])
    assert (result["failure"], written(state)) == ("", [])


def test_rotation_that_stops_halfway_says_so_and_the_next_run_goes_on(stand_in, kit):
    state = stand_in.state
    state.key("client-a", OTHER)
    state.fails = {("POST", "/key/generate"): [403]}
    result = carried_out(stand_in, kit, rotate=["client-a"])
    assert "the old key may be gone" in result["failure"]
    assert result["changed"] is True
    assert carried_out(stand_in, kit)["failure"] == ""


def test_absent_removes_the_named_key_and_no_other(stand_in, kit):
    state = stand_in.state
    others = copy.deepcopy(state.keys)
    state.key("client-a", OTHER)
    gone = declared(state="absent", models=None)
    result = carried_out(stand_in, kit, gone, values={}, check=True)
    assert result["steps"] == ["remove key client-a"]
    result = carried_out(stand_in, kit, gone, values={})
    assert (result["failure"], result["changed"]) == ("", True)
    assert state.keys == others
    assert state.asked_to_delete == [{"key_aliases": ["client-a"]}]
    result = carried_out(stand_in, kit, gone, values={})
    assert (result["failure"], result["changed"]) == ("", False)


def test_absent_fails_when_the_gateway_says_deleted_and_keeps_the_key(stand_in, kit):
    stand_in.state.key("client-a", OTHER)
    stand_in.state.keeps_deleted_keys = True
    result = carried_out(stand_in, kit, declared(state="absent"), values={})
    assert "still to do: remove key client-a" in result["failure"]


def test_check_mode_says_what_would_change_and_writes_nothing(stand_in, kit):
    before = copy.deepcopy(stand_in.state.keys)
    result = carried_out(stand_in, kit, check=True)
    assert (result["failure"], result["changed"]) == ("", True)
    assert "an apply would add key client-a" in result["report"]
    assert stand_in.state.keys == before
    carried_out(stand_in, kit)
    result = carried_out(stand_in, kit, declared(rpm_limit=30), check=True)
    assert result["steps"] == ["change key client-a: rpm_limit from 60 to 30"]


@pytest.mark.parametrize(
    ("changed", "said"),
    [
        ({"models": None}, "has no list of models"),
        ({"models": []}, "has no list of models"),
        ({"models": ["*"]}, "declare all_models"),
        ({"models": ["all-proxy-models"]}, "declare all_models"),
        ({"all_models": True}, "names both models and all_models"),
        ({"refused_models": ["small-model"]}, "in both models and refused_models"),
        ({"rpm_limit": -1}, "rpm_limit that is not a number from 0 on"),
        ({"max_budget": float("nan")}, "max_budget that is not a number from 0 on"),
        ({"budget_duration": "monthly"}, "not a period"),
        ({"expires": "2030-01-31"}, "not a moment with a time zone"),
        ({"expires": "2020-01-31T00:00:00Z"}, "has passed"),
        ({"allowed_routes": []}, "allowed_routes without one of"),
        ({"allowed_routes": ["info_routes"]}, "allowed_routes without one of"),
        ({"alias": "client-b"}, "client-b has no value in values"),
    ],
)
def test_declaration_that_cannot_be_carried_out_is_refused_before_anything_is_asked(
    stand_in, kit, changed, said
):
    result = carried_out(stand_in, kit, declared(**changed))
    assert said in result["failure"]
    assert stand_in.state.calls == []


@pytest.mark.parametrize(
    ("changed", "said"),
    [
        ({"values": {"client-a": "sk-short"}}, "a value the gateway does not take"),
        ({"values": {"client-a": VALUE + "\n"}}, "a value the gateway does not take"),
        ({"master_key": VALUE}, "has the master key as its value"),
        ({"rotate": ["client-b"]}, "rotate names client-b"),
        ({"api_url": "http://gateway.example.com"}, "https"),
    ],
)
def test_arguments_that_cannot_be_right_are_refused_before_anything_is_asked(
    stand_in, kit, changed, said
):
    result = carried_out(stand_in, kit, **changed)
    assert said in result["failure"]
    assert stand_in.state.calls == []


def test_all_models_is_sent_by_name_and_never_as_an_empty_list(stand_in, kit):
    key = declared(models=None, all_models=True, refused_models=[])
    result = carried_out(stand_in, kit, key)
    assert (result["failure"], result["proved"]) == ("", True)
    assert stand_in.state.asked_to_mint[0]["models"] == ["all-proxy-models"]
    assert result["held"][0]["every_model"] is True


@pytest.mark.parametrize(
    ("answers", "said"),
    [
        ({"keeps_of_key": {"rpm_limit": 1}}, "rpm_limit from 1 to 60"),
        ({"keeps_of_key": {"models": []}}, "models from none to"),
        (
            {"keeps_of_key": {"key": OTHER}},
            "key client-a: it is there with another value",
        ),
        ({"shows_of_key": {"models": "small-model"}}, "does not show it as it has to"),
        ({"shows_of_key": {"blocked": "no"}}, "does not show it as it has to: blocked"),
    ],
)
def test_wrong_answer_a_gateway_that_does_not_hold_what_it_was_sent_fails_the_run(
    stand_in, kit, answers, said
):
    for name, value in answers.items():
        setattr(stand_in.state, name, value)
    result = carried_out(stand_in, kit)
    assert said in result["failure"]
    assert result["proved"] is False


@pytest.mark.parametrize(
    ("how", "said", "changed"),
    [
        ({"fails": {("GET", "/key/list"): [500]}}, "GET /key/list: HTTP 500", False),
        (
            {"fails": {("POST", "/key/generate"): [400]}},
            "the gateway refused it",
            False,
        ),
        (
            {"breaks": {("POST", "/key/generate"): ["no answer"]}},
            "it may have been done",
            True,
        ),
        (
            {"breaks": {("POST", "/key/generate"): ["an error"]}},
            "it may have been done",
            True,
        ),
    ],
)
def test_wrong_answer_a_gateway_that_fails_stops_the_run_and_the_next_goes_on(
    stand_in, kit, how, said, changed
):
    for name, value in how.items():
        setattr(stand_in.state, name, value)
    result = carried_out(stand_in, kit)
    assert said in result["failure"]
    assert result["changed"] is changed
    assert carried_out(stand_in, kit)["failure"] == ""


@pytest.mark.parametrize("model", ["large-model", key_plan.NO_SUCH_MODEL])
def test_proof_fails_when_the_key_may_call_a_model_that_is_not_declared(
    stand_in, kit, model
):
    stand_in.state.lets_call = {model}
    result = carried_out(stand_in, kit)
    assert result["proved"] is False
    assert result["problems"] == [
        "key client-a is let through for %s, which is not declared" % model
    ]


@pytest.mark.parametrize(
    ("has", "source"),
    [
        ({"access_group_ids": ["id-of-more"]}, "the access group more-models"),
        ({"team_id": "team-1"}, "its team team-1"),
        ({"config": {"model_list": []}}, "a config of its own"),
    ],
)
def test_proof_fails_when_the_key_gets_a_model_from_beside_its_list(
    stand_in, kit, has, source
):
    state = stand_in.state
    group = {"access_group_id": "id-of-more", "access_group_name": "more-models"}
    state.groups.append(dict(state.groups[0], access_model_names=["extra"], **group))
    state.teams["team-1"] = {"model_aliases": {"extra": "large-model"}}
    assert carried_out(stand_in, kit)["failure"] == ""
    mine(state)[0].update(has)
    before = copy.deepcopy(state.keys)
    # The key may call a model that is neither declared nor one the proof asks for.
    assert Gateway(stand_in.url, kit.MASTER).ask_model("extra", VALUE)["status"] == 200
    for check in (True, False):
        result = carried_out(stand_in, kit, declared(rpm_limit=30), check=check)
        assert result["proved"] is False
        assert result["problems"] == [
            "key client-a: it can get models that are not declared from %s; take the key out of"
            " that in the gateway" % source
        ]
        assert (written(state), state.keys) == ([], before)


def test_proof_fails_when_a_group_of_the_key_is_not_listed(stand_in, kit):
    carried_out(stand_in, kit)
    mine(stand_in.state)[0]["access_group_ids"] = ["id-of-nothing"]
    result = carried_out(stand_in, kit)
    assert "id-of-nothing, which the gateway does not list" in result["failure"]


def test_proof_fails_when_the_key_reaches_an_admin_route(stand_in, kit):
    stand_in.state.lets_admin = True
    result = carried_out(stand_in, kit)
    assert result["problems"] == ["key client-a reaches an admin route"]


@pytest.mark.parametrize(
    ("status", "answer"),
    [
        (401, ""),
        (401, "<html>Sign in</html>"),
        (401, {"error": {"type": "auth_error", "message": "Authentication Error"}}),
        # What a real v1.112.2 says to a blocked key.
        (
            401,
            {
                "error": {
                    "type": "auth_error",
                    "message": "Authentication Error, Key is blocked. Update via `/key/unblock`",
                }
            },
        ),
        (403, {"error": {"type": "key_model_access_denied", "message": "no"}}),
        (403, {"detail": "Forbidden"}),
        (500, {"error": {"type": "auth_error", "message": "Only proxy admin can be"}}),
    ],
)
def test_proof_fails_on_an_admin_answer_that_shows_nothing(
    stand_in, kit, status, answer
):
    stand_in.state.says_to_admin = (status, answer)
    result = carried_out(stand_in, kit)
    assert "an admin route could not be judged (HTTP %d)" % status in result["failure"]
    assert result["proved"] is False


@pytest.mark.parametrize(
    ("statuses", "said"),
    [
        ([401], "is not let through for small-model (HTTP 401)"),
        # A refusal that is not for want of the model proves nothing about the model.
        ([200, 200, 403], "could not be judged (HTTP 403)"),
    ],
)
def test_proof_fails_on_an_answer_that_shows_nothing(stand_in, kit, statuses, said):
    stand_in.state.fails = {("POST", "/utils/token_counter"): statuses}
    result = carried_out(stand_in, kit)
    assert said in result["failure"]
    assert result["proved"] is False


def test_values_a_gateway_that_gives_a_value_back_as_a_name_does_not_get_it_said(
    stand_in, kit
):
    stand_in.state.shows_of_key = {"models": [VALUE, OTHER, key_plan.key_id(VALUE)]}
    result = carried_out(stand_in, kit)
    assert "[hidden]" in json.dumps(result)


@pytest.mark.parametrize("before", ["", "prefix-", "prefix_", "prefix"])
@pytest.mark.parametrize("field", ["models", "budget_duration", "access group"])
def test_values_a_foreign_key_of_any_shape_does_not_get_said(
    stand_in, kit, field, before
):
    # Every sign a key may have, in short pieces, and nobody gave it to this run.
    parts = [secrets.token_hex(3) for _each in range(6)]
    foreign = "sk-%s.%s/%s+%s=%s~%s" % tuple(parts)
    assert key_plan.VALUE.match(foreign)
    name, state = before + foreign, stand_in.state
    if field == "access group":
        group = {"access_group_id": "id-of-more", "access_group_name": name}
        state.groups.append(dict(state.groups[0], access_model_names=["extra"], **group))
        state.shows_of_key = {"access_group_ids": ["id-of-more"]}
    else:
        state.shows_of_key = {
            field: [name, "small-model"] if field == "models" else name
        }
    result = carried_out(stand_in, kit, declared(budget_duration="30d"))
    said = json.dumps(result)
    assert before + "[hidden]" in said
    assert result["proved"] is False
    assert not [part for part in parts if part in said]


def test_values_that_are_hidden_are_compared_and_sent_as_they_are(stand_in, kit):
    model = "task-embedding-model"
    result = carried_out(stand_in, kit, declared(models=[model]))
    assert (result["failure"], result["proved"]) == ("", True)
    assert stand_in.state.asked_to_mint[0]["models"] == [model]
    assert result["held"][0]["models"] == ["ta[hidden]"]
    result = carried_out(stand_in, kit, declared(models=[model]))
    assert (result["failure"], result["changed"]) == ("", False)


def test_values_the_module_itself_prints_none(stand_in, kit, capsys):
    given = {
        "api_url": stand_in.url,
        "master_key": kit.MASTER,
        "keys": [{"alias": "client-a", "models": ["small-model"]}],
        "values": {"client-a": VALUE},
    }
    for lets, code in ((set(), 0), ({key_plan.NO_SUCH_MODEL}, 1)):
        stand_in.state.lets_call = lets
        with patch_module_args(given), pytest.raises(SystemExit) as ended:
            virtual_keys.main()
        printed = capsys.readouterr().out
        assert ended.value.code == code
        assert "client-a" in printed
        for value in (kit.MASTER, VALUE, key_plan.key_id(VALUE)):
            assert value not in printed
