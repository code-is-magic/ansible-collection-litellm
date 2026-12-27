# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The config_mcp role, run by ansible-playbook against the stand-in gateway (tests/unit/conftest.py).

Each test's name begins with the point it proves:

- ``declared_not_scripted``: the role's arguments are the declaration, the address and the values.
- ``looks_before_it_changes``: ``--check`` sends no request that writes and says what an apply adds.
- ``additive_only``: a refusal stops the play, by name, with nothing written.
- ``says_the_one_change``: the play's output names the one change to a key.
- ``proves_the_grant``: a grant that is not proved fails the play.
- ``safe_to_run_again``: a second apply reports changed=0.
- ``keeps_values_out_of_sight``: every task that touches a value is no_log, and no value is printed.
- ``documents``: the role's README says what a user has to know, and its sample reports are real.
- ``reached_only_as_declared``: the play stops when a team or another key would reach a declared
  server, says in every report what it does not look at, and looks again after its additions.

Every play of every test passes through ``play`` below, which fails on a value in what was printed.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

import pytest
import yaml
from ansible_collections.richard_lynch.litellm.plugins.modules import mcp_servers

_HERE = os.path.dirname(os.path.abspath(__file__))
ROLE = os.path.abspath(os.path.join(_HERE, "..", "..", "..", "roles", "config_mcp"))
ADDED = [("POST", "/v1/mcp/server"), ("POST", "/v1/access_group")]
VALUED = ("config_mcp_master_key", "config_mcp_keys", "config_mcp_client_secrets")
PLAYBOOK = """\
- name: Register the declared MCP servers
  hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - name: Register the declared MCP servers and grant them
      ansible.builtin.include_role:
        name: richard_lynch.litellm.config_mcp
"""


def given(kit, url, **changed):
    """The role's variables for the stand-in at ``url``."""
    variables = {
        "ansible_python_interpreter": sys.executable,
        "config_mcp_api_url": url,
        "config_mcp_master_key": kit.MASTER,
        "config_mcp_servers": [
            {
                "name": "example_tools",
                "url": "https://tools.example.com/mcp",
                "transport": "http",
                "description": "Example tools.",
                "auth": {
                    "client_id": "example-gateway",
                    "client_secret_ref": "example_tools",
                    "token_url": "https://tools.example.com/oauth/token",
                },
                "keys": ["agent-one"],
                "control_keys": ["agent-two"],
            }
        ],
        "config_mcp_keys": dict(kit.KEYS),
        "config_mcp_client_secrets": {"example_tools": kit.SECRET},
        "config_mcp_timeout": 10,
    }
    variables.update(changed)
    return {name: value for name, value in variables.items() if value is not None}


def play(tmp_path, kit, variables, *arguments):
    """Run the role. Whether the play went well, and what it printed on one line: never a value."""
    (tmp_path / "play.yml").write_text(PLAYBOOK)
    (tmp_path / "given.json").write_text(json.dumps(variables))
    env = dict(
        os.environ,
        ANSIBLE_COLLECTIONS_PATH=kit.COLLECTIONS_ROOT,
        ANSIBLE_LOCAL_TEMP=str(tmp_path / "local"),
        ANSIBLE_REMOTE_TEMP=str(tmp_path / "remote"),
        ANSIBLE_NOCOLOR="1",
        ANSIBLE_HOME=str(tmp_path / "home"),
    )
    env.pop("ANSIBLE_FORCE_COLOR", None)
    # By its module, not `python -m ansible playbook`: that form needs the installed package's
    # entry points, which the environment ansible-test runs unit tests in does not have.
    argv = [
        sys.executable,
        "-m",
        "ansible.cli.playbook",
        "-i",
        "localhost,",
        "-e",
        "@given.json",
        *arguments,
        "play.yml",
    ]
    done = subprocess.run(
        argv,
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    printed = done.stdout + done.stderr
    for value in kit.VALUES:
        assert value not in printed
    return done.returncode == 0, " ".join(printed.split())


def tasks():
    with open(os.path.join(ROLE, "tasks", "main.yml"), encoding="utf-8") as stream:
        return yaml.safe_load(stream)


def readme():
    with open(os.path.join(ROLE, "README.md"), encoding="utf-8") as stream:
        return stream.read()


def test_keeps_values_out_of_sight_every_task_that_touches_a_value_is_no_log():
    touching = [
        task for task in tasks() if any(name in json.dumps(task) for name in VALUED)
    ]
    assert len(touching) == 1
    for task in touching:
        assert task.get("no_log") is True, task["name"]
    # What the hidden task registers is used afterwards only for what it reports: no later task
    # is given a value, and none of them is hidden, so a refusal can be read.
    later = [task for task in tasks() if task not in touching]
    assert len(later) == 2
    for task in later:
        assert "no_log" not in task
        mentioned = set(re.findall(r"config_mcp_[a-z_]+", json.dumps(task)))
        assert mentioned == {"config_mcp_registered"}, task["name"]


def test_keeps_values_out_of_sight_the_roles_arguments_mark_each_value_and_none_has_a_default():
    with open(
        os.path.join(ROLE, "meta", "argument_specs.yml"), encoding="utf-8"
    ) as stream:
        options = yaml.safe_load(stream)["argument_specs"]["main"]["options"]
    with open(os.path.join(ROLE, "defaults", "main.yml"), encoding="utf-8") as stream:
        defaults = yaml.safe_load(stream)
    for name in VALUED:
        assert options[name].get("no_log") is True, name
        assert options[name].get("required") is True, name
        assert "default" not in options[name], name
        assert name not in defaults, name
    assert not [
        name
        for name, option in options.items()
        if option.get("no_log") and name not in VALUED
    ]


def test_declared_not_scripted_the_roles_arguments_are_the_declaration_and_what_the_caller_supplies():
    with open(
        os.path.join(ROLE, "meta", "argument_specs.yml"), encoding="utf-8"
    ) as stream:
        options = yaml.safe_load(stream)["argument_specs"]["main"]["options"]
    required = sorted(
        name for name, option in options.items() if option.get("required")
    )
    assert required == [
        "config_mcp_api_url",
        "config_mcp_client_secrets",
        "config_mcp_keys",
        "config_mcp_master_key",
        "config_mcp_servers",
    ]
    server = options["config_mcp_servers"]["options"]
    assert sorted(
        name for name, option in server.items() if option.get("required")
    ) == [
        "control_keys",
        "keys",
        "name",
        "transport",
        "url",
    ]
    # The role's and the module's idea of a server are one: a field of one is a field of the other.
    module = mcp_servers.argument_spec()["servers"]["options"]
    assert sorted(server) == sorted(module)
    assert sorted(server["auth"]["options"]) == sorted(module["auth"]["options"])
    assert server["auth"]["options"]["client_secret_ref"]["type"] == "str"


def test_declared_not_scripted_a_declaration_with_a_field_missing_stops_before_the_gateway_is_asked(
    stand_in, kit, tmp_path
):
    variables = given(kit, stand_in.url)
    del variables["config_mcp_servers"][0]["control_keys"]
    went_well, printed = play(tmp_path, kit, variables)
    assert not went_well
    assert "control_keys" in printed
    assert stand_in.state.calls == []


def test_looks_before_it_changes_the_role_in_check_mode_writes_nothing_and_says_what_an_apply_adds(
    stand_in, kit, tmp_path
):
    state = stand_in.state
    went_well, printed = play(tmp_path, kit, given(kit, stand_in.url), "--check")
    assert went_well, printed
    assert {method for method, _path in state.calls} == {"GET"}
    assert (len(state.servers), len(state.groups)) == (1, 1)
    assert "server example_tools: not there; an apply adds it" in printed
    assert "access group mcp-example_tools: not there; an apply adds it" in printed
    assert "Only looked (check mode): no request that writes was sent" in printed


def test_safe_to_run_again_the_role_applies_once_and_then_reports_no_change(
    stand_in, kit, tmp_path
):
    state = stand_in.state
    went_well, printed = play(tmp_path, kit, given(kit, stand_in.url))
    assert went_well, printed
    assert "changed=1" in printed.partition("PLAY RECAP")[2]
    assert state.writes() == ADDED
    for arguments in ((), ("--check",), ()):
        went_well, printed = play(tmp_path, kit, given(kit, stand_in.url), *arguments)
        assert went_well, printed
        assert "changed=0" in printed.partition("PLAY RECAP")[2]
        assert "server example_tools: there as declared" in printed
        assert state.writes() == ADDED


def test_says_the_one_change_and_proves_the_grant_in_what_the_play_prints(
    stand_in, kit, tmp_path
):
    went_well, printed = play(tmp_path, kit, given(kit, stand_in.url))
    assert went_well, printed
    assert (
        "key agent-one: the access group mcp-example_tools was added to this key's own list of groups;"
        " nothing else on the key was changed"
    ) in printed
    assert "key agent-one lists 2 tools of example_tools" in printed
    assert (
        "control key agent-two is refused example_tools for lack of access" in printed
    )
    assert stand_in.state.keys[kit.TOKENS["agent-one"]]["access_group_ids"] == [
        "id-of-everyone",
        "id-of-mcp-example_tools",
    ]


def test_additive_only_a_refusal_stops_the_play_by_name_and_writes_nothing(
    stand_in, kit, tmp_path
):
    state = stand_in.state
    state.register()
    state.servers[1]["allow_all_keys"] = True
    went_well, printed = play(tmp_path, kit, given(kit, stand_in.url))
    assert not went_well
    last = printed.rpartition("TASK [")[2]
    assert last.startswith(
        "richard_lynch.litellm.config_mcp : Stop unless everything declared is there"
    )
    assert (
        "the server example_tools is given to every key: allow_all_keys is true for it"
        in last
    )
    assert "REFUSED: the server example_tools is given to every key" in printed
    assert state.writes() == []


def test_proves_the_grant_a_control_key_that_gets_the_tools_fails_the_play(
    stand_in, kit, tmp_path
):
    stand_in.state.serves = "anyone"
    went_well, printed = play(tmp_path, kit, given(kit, stand_in.url))
    assert not went_well
    assert (
        "WRONG: control key agent-two is not refused example_tools (HTTP 200, 2 tools)"
        in printed
    )
    assert "The grants are not proved" in printed.rpartition("TASK [")[2]


@pytest.mark.parametrize(
    "scenario", ["an apply", "a look", "a wrong master key", "a refusal", "no gateway"]
)
def test_keeps_values_out_of_sight_nothing_the_play_prints_holds_a_value_at_any_verbosity(
    stand_in, kit, tmp_path, scenario
):
    variables, arguments, fails = given(kit, stand_in.url), ["-vvv"], True
    if scenario == "an apply":
        fails = False
    elif scenario == "a look":
        arguments, fails = ["-vvv", "--check", "--diff"], False
    elif scenario == "a wrong master key":
        # The stand-in quotes the key it was sent back in its answer.
        variables["config_mcp_master_key"] = kit.KEYS["agent-three"]
    elif scenario == "a refusal":
        stand_in.state.groups[0].update(
            access_group_name=kit.KEYS["agent-three"],
            access_mcp_server_ids=["example_tools"],
        )
    else:
        stand_in.shutdown()
        stand_in.server_close()
    went_well, printed = play(tmp_path, kit, variables, *arguments)
    assert went_well is not fails, printed
    # The task that was given the values showed nothing of its own.
    assert "censored" in printed or "no_log: true" in printed
    if scenario == "a wrong master key":
        assert "GET /key/info: HTTP 401." in printed
    if scenario == "a refusal":
        assert (
            "the access group [hidden] holds the server example_tools already"
            in printed
        )


@pytest.mark.parametrize(
    ("what", "said"),
    [
        ("the address an agent uses", "/mcp/<server name>"),
        ("the header an agent sends", "x-litellm-api-key: Bearer <key>"),
        ("removal by hand, the group first", "the group first, then the server"),
        ("how the group is removed", "-X DELETE"),
        ("that a regenerated key keeps the server", "The key keeps the server."),
        (
            "that a key made again does not get the server",
            "The new key does not get the server",
        ),
        ("what to do after a key was made again", "Delete the group by hand"),
        ("which side of the grant counts", "The key's own list is the grant."),
        (
            "that it promises nobody else reaches a server in no report",
            "The role cannot promise that, and no report of it says so.",
        ),
        ("that an admin's keys are not looked at", "Keys of an admin, and the master key."),
        (
            "that the submitter of a server is not looked at",
            "Whoever submitted a server that was there before the run.",
        ),
        (
            "that the look and the additions are not one step",
            "The look and the additions are not one step",
        ),
        ("what an addition of unknown outcome is called", "`May have been added:`"),
        (
            "that a failed proof takes nothing back",
            "A proof that fails takes nothing back.",
        ),
        (
            "that the denial's words do not tell a missing server apart",
            'Those words do not tell "not granted" from "no such server"',
        ),
        (
            "not beside another writer",
            "Do not run the role while anything else writes the same keys' access groups",
        ),
        ("the one change to a key", "adds the new group's id to each named key's"),
        ("that nothing else on the key changes", "Nothing else on the key changes"),
        ("that check mode writes nothing", "it sends no request that writes"),
        (
            "that credentials are not compared",
            "a changed client id or secret is not detected",
        ),
    ],
)
def test_documents_what_a_user_of_the_role_has_to_know(what, said):
    assert said in " ".join(readme().split()), what


def test_documents_the_reports_the_readme_shows_are_what_a_run_prints(stand_in, kit):
    text = readme()
    look = mcp_servers.carried_out(mcp_servers.Run(kit.params(stand_in.url), True))
    apply = mcp_servers.carried_out(mcp_servers.Run(kit.params(stand_in.url), False))
    assert (look["failure"], apply["failure"]) == ("", "")
    for line in look["report"] + apply["report"]:
        assert line in text, line
    stand_in.state.groups[1]["assigned_key_ids"] = [
        kit.TOKENS["agent-three"]
    ]  # as after the key was deleted and made again
    rotated = mcp_servers.carried_out(mcp_servers.Run(kit.params(stand_in.url), False))
    assert [
        line
        for line in rotated["report"]
        if line.startswith("REFUSED: ") and line in text
    ]


def test_reached_only_as_declared_a_team_that_would_reach_the_server_stops_the_play_by_name(
    stand_in, kit, tmp_path
):
    state = stand_in.state
    state.permit(state.team("ops"), mcp_servers=[kit.ALL_SERVERS])
    went_well, printed = play(tmp_path, kit, given(kit, stand_in.url))
    assert not went_well
    assert (
        "the team ops is permitted every MCP server (all-proxy-mcpservers in its own permissions)"
        in printed
    )
    assert "Refused, and nothing was added" in printed
    assert state.writes() == []


def test_reached_only_as_declared_every_play_prints_what_was_not_looked_at(
    stand_in, kit, tmp_path
):
    said = "not looked at: the keys of an admin and the master key, which reach every server"
    went_well, printed = play(tmp_path, kit, given(kit, stand_in.url), "--check")
    assert went_well and said in printed
    went_well, printed = play(tmp_path, kit, given(kit, stand_in.url))
    assert went_well and said in printed
    assert "looked at: 0 teams and 3 keys" in printed
