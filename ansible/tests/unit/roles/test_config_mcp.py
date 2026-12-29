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
- ``reached_only_as_declared``: the play stops when an organisation, a team or another key would
  reach a declared server, ends every report with what it does not look at, and the README lists
  every way to a server with whether it is read.

Every play of every test passes through ``play`` below, which fails on a value in what was printed
and on anything that is shaped like the id of a key.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys

import pytest
import yaml
from ansible_collections.richard_lynch.litellm.plugins.module_utils import mcp_plan
from ansible_collections.richard_lynch.litellm.plugins.modules import mcp_servers

_HERE = os.path.dirname(os.path.abspath(__file__))
ROLE = os.path.abspath(os.path.join(_HERE, "..", "..", "..", "roles", "config_mcp"))
ADDED = [("POST", "/v1/mcp/server"), ("POST", "/v1/access_group")]
VALUED = ("config_mcp_master_key", "config_mcp_keys", "config_mcp_client_secrets")
# What an id of a key looks like: the gateway makes it from the key's value.
HASH_SHAPED = re.compile(r"[0-9A-Fa-f]{64}")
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


def play(tmp_path, kit, variables, *arguments, playbook=PLAYBOOK):
    """Run the role. Whether the play went well, and what it printed on one line: never a value."""
    (tmp_path / "play.yml").write_text(playbook)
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
    assert not HASH_SHAPED.search(printed), HASH_SHAPED.search(printed).group(0)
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
        # Beside what the hidden task registered, only the role's own fixed line of what is not
        # looked at, which the first of the two prints when the module gave no report.
        assert mentioned - {"config_mcp_not_looked_at"} == {"config_mcp_registered"}, (
            task["name"]
        )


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
            "the access group [hidden] names the server example_tools already"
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
        (
            "that every report ends with what is not looked at, a failed one too",
            "Every report the module makes ends with a line that begins `not looked at` and names"
            " each of these. That goes for a look (`--check`) and for a run that failed, also one"
            " that failed before it had read anything.",
        ),
        (
            "what happens when the module gives no report",
            "When the module gives no report at all, because it refused its arguments, the role"
            " prints that line itself.",
        ),
        (
            "that a play that stops on the role's own check prints no such line",
            "A play that stops earlier still, on the role's own check of its arguments, prints no"
            " report and no such line.",
        ),
        (
            "that the look is a read of lists and no snapshot",
            "That is a read of lists, page by page, and not a snapshot.",
        ),
        (
            "that the look does not prove a list whole",
            "So the look does not prove that it read a list whole.",
        ),
        (
            "that a grant can be missed and then made to work",
            "A grant that was there before the look can be missed, and the additions then make it"
            " work.",
        ),
        (
            "the one way in which it changes a key",
            "It changes a key in one way only: adding the group makes the gateway",
        ),
        (
            "what the next apply does after one that stopped halfway",
            "the next one goes on with the additions, as long as what is there is still what the"
            " role would have added.",
        ),
        (
            "which refusals come before any request that writes",
            "A refusal that the look before the first addition finds is decided before any request"
            " that writes",
        ),
        (
            "that a later refusal takes nothing back",
            "A refusal that is found later takes nothing back",
        ),
        (
            "what a refusal establishes",
            "What a refusal establishes is that a record mentions the server, or holds a value for"
            " every server.",
        ),
        (
            "that the role sets no issuer and the gateway may find one",
            "The role does not configure an issuer; the gateway may discover one.",
        ),
        (
            "that an organisation that names the server is refused",
            "An organisation that names a declared server is always refused.",
        ),
        (
            "that it refuses where the gateway would narrow",
            "It refuses more than the gateway grants.",
        ),
        (
            "that a field of another kind is not no permission",
            'none is taken for "no permission"',
        ),
        (
            "that a lesser key's look is not whole",
            "The master key must be the master key, or a proxy admin's key.",
        ),
        (
            "what stops a read of a list that changes",
            "when a later page says another number, when a page is not full, when a record comes"
            " twice or without its id",
        ),
        ("what reading by pages cannot prove", "What reading by pages cannot prove."),
        (
            "that a swap that keeps the number is not seen",
            "Nothing a reader of pages can do rules this out.",
        ),
        (
            "what a look that did not end says",
            "The report then holds a line that begins `LOOK NOT FINISHED`",
        ),
        (
            "which token address counts",
            "The token address that counts is the one the gateway really asks for a token.",
        ),
        (
            "that a server with an issuer is refused",
            "a server that is there with an `issuer` is refused",
        ),
        (
            "that no id of a key is printed",
            "No id of a key is printed, of a key you gave or of any other.",
        ),
        (
            "what a key without a name is called",
            "A key without an alias is called by its place among the keys without one",
        ),
        ("how to find a key without a name", "count the ones that have no `key_alias`"),
        (
            "what a look costs after each addition",
            "After each addition it also asks again for the named keys, the servers and the access"
            " groups.",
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
        "the team ops mentions every MCP server (all-proxy-mcpservers in its own permissions)"
        in printed
    )
    assert "Refused, and nothing was added" in printed
    assert state.writes() == []


def test_reached_only_as_declared_every_play_prints_what_was_not_looked_at(
    stand_in, kit, tmp_path
):
    said = mcp_plan.NOT_LOOKED_AT.split(";")
    assert said[0].startswith("not looked at: a user's own record")
    went_well, printed = play(tmp_path, kit, given(kit, stand_in.url), "--check")
    assert went_well
    for part in said:
        assert part in printed
    went_well, printed = play(tmp_path, kit, given(kit, stand_in.url))
    assert went_well
    for part in said:
        assert part in printed
    assert "looked at: 0 organisations, 0 teams and 3 keys" in printed


@pytest.mark.parametrize("mode", ["a look", "an apply"])
def test_reached_only_as_declared_a_play_whose_look_failed_prints_that_and_what_is_not_looked_at(
    stand_in, kit, tmp_path, mode
):
    state = stand_in.state
    state.fails[("GET", "/key/list")] = [500]
    arguments = ["--check"] if mode == "a look" else []
    went_well, printed = play(tmp_path, kit, given(kit, stand_in.url), *arguments)
    assert not went_well
    assert "GET /key/list: HTTP 500." in printed
    assert (
        "LOOK NOT FINISHED (before anything was added): the gateway was not read to the end, so"
        " this report does not say who else reaches a declared server now" in printed
    )
    for part in mcp_plan.NOT_LOOKED_AT.split(";"):
        assert part in printed
    assert state.writes() == []


def test_reached_only_as_declared_an_organisation_that_would_reach_the_server_stops_the_play(
    stand_in, kit, tmp_path
):
    state = stand_in.state
    state.permit(state.organisation("acme"), mcp_servers=["example_tools"])
    went_well, printed = play(tmp_path, kit, given(kit, stand_in.url))
    assert not went_well
    assert (
        "the organisation acme mentions the server example_tools in its own permissions"
        " (mcp_servers)" in printed
    )
    assert "Refused, and nothing was added" in printed
    assert state.writes() == []


def test_keeps_values_out_of_sight_no_id_of_a_key_is_printed_at_any_verbosity(
    stand_in, kit, tmp_path
):
    # A key of someone else's without a name reaches the server, and the gateway gives the id of
    # that key back as the name of a team. ``play`` fails on anything shaped like the id of a key.
    state = stand_in.state
    value = "sk-made-up-key-of-a-stranger-000"
    its_id = hashlib.sha256(value.encode()).hexdigest()
    state.permit(state.key(None, value), mcp_servers=["example_tools"])
    state.permit(state.team(its_id), mcp_servers=["example_tools"])
    for arguments in (["-vvv"], ["-vvv", "--check", "--diff"]):
        went_well, printed = play(tmp_path, kit, given(kit, stand_in.url), *arguments)
        assert not went_well
        assert its_id not in printed
        assert (
            "a key without a name (no. 1 of the 1 keys without a name, in the order the gateway"
            " lists its keys) mentions the server example_tools" in printed
        )
        assert "the team [hidden] mentions the server example_tools" in printed
    assert state.writes() == []


def test_documents_every_way_to_a_server_with_whether_the_role_reads_it():
    text = " ".join(readme().split())
    rows = re.findall(r"\| ([^|]+) \| (read|not looked at) \| [^|]+ \|", text)
    assert rows == [(words, how) for _way, how, words in mcp_plan.LAYERS]
    # The line every report ends with is in the README as a report prints it.
    assert mcp_plan.NOT_LOOKED_AT in readme()
    assert readme().count(mcp_plan.NOT_LOOKED_AT) == 2


UNCHECKED = PLAYBOOK + "        rolespec_validate: false\n"


def test_reached_only_as_declared_a_module_that_gives_no_report_leaves_the_line_to_the_role(
    stand_in, kit, tmp_path
):
    # The module refuses its arguments before it has a report to end: a declaration with a field
    # missing, in a play that turned the role's own check of its arguments off. The role then says
    # what is not looked at in the module's place.
    variables = given(kit, stand_in.url)
    del variables["config_mcp_servers"][0]["control_keys"]
    went_well, printed = play(tmp_path, kit, variables, playbook=UNCHECKED)
    assert not went_well
    assert stand_in.state.calls == []
    assert "The module gave no report." in printed
    for part in mcp_plan.NOT_LOOKED_AT.split(";"):
        assert part in printed
    assert "control_keys" in printed


def test_reached_only_as_declared_the_line_the_role_says_itself_is_the_modules_word_for_word():
    with open(os.path.join(ROLE, "vars", "main.yml"), encoding="utf-8") as stream:
        own = yaml.safe_load(stream)
    assert own == {"__config_mcp_not_looked_at": mcp_plan.NOT_LOOKED_AT}
    report = [task for task in tasks() if "ansible.builtin.debug" in task]
    assert len(report) == 1
    assert "__config_mcp_not_looked_at" in report[0]["ansible.builtin.debug"]["msg"]
