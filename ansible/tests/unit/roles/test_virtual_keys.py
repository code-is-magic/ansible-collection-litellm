# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The virtual_keys role, run by ansible-playbook against the stand-in gateway
(tests/unit/conftest.py).

Every play of every test passes through ``play`` below, which searches everything the run printed
and every file it left for the planted keys and for anything shaped like the id of a key.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys

import pytest
import yaml
from ansible_collections.richard_lynch.litellm.plugins.modules import virtual_keys

_HERE = os.path.dirname(os.path.abspath(__file__))
ROLE = os.path.abspath(os.path.join(_HERE, "..", "..", "..", "roles", "virtual_keys"))
HASH_SHAPED = re.compile(r"[0-9A-Fa-f]{64}")
# Made for this run of the tests and written nowhere but in the variables of a play.
VALUE = "sk-" + secrets.token_urlsafe(24)
OTHER = "sk-" + secrets.token_urlsafe(24)
PLAYBOOK = """\
- name: Declare the keys
  hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - name: Declare one key per client
      ansible.builtin.include_role:
        name: richard_lynch.litellm.virtual_keys
"""


def given(kit, url, **changed):
    variables = {
        "ansible_python_interpreter": sys.executable,
        "virtual_keys_api_url": url,
        "virtual_keys_master_key": kit.MASTER,
        "virtual_keys_keys": [
            {
                "alias": "client-a",
                "models": ["small-model"],
                "refused_models": ["large-model"],
                "rpm_limit": 60,
            }
        ],
        "virtual_keys_values": {"client-a": VALUE},
        "virtual_keys_timeout": 10,
    }
    variables.update(changed)
    return variables


def play(tmp_path, kit, variables, *arguments):
    """Run the role. Whether the play went well, and what it printed on one line."""
    (tmp_path / "play.yml").write_text(PLAYBOOK)
    (tmp_path / "given.json").write_text(json.dumps(variables))
    env = dict(
        os.environ,
        ANSIBLE_COLLECTIONS_PATH=kit.COLLECTIONS_ROOT,
        ANSIBLE_LOCAL_TEMP=str(tmp_path / "local"),
        ANSIBLE_REMOTE_TEMP=str(tmp_path / "remote"),
        ANSIBLE_LOG_PATH=str(tmp_path / "ansible.log"),
        ANSIBLE_NOCOLOR="1",
        ANSIBLE_HOME=str(tmp_path / "home"),
    )
    env.pop("ANSIBLE_FORCE_COLOR", None)
    argv = [sys.executable, "-m", "ansible.cli.playbook", "-i", "localhost,"]
    argv += ["-e", "@given.json", *arguments, "play.yml"]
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
    left = [
        path.read_text(errors="replace")
        for path in tmp_path.rglob("*")
        if path.is_file() and path.name != "given.json"
    ]
    assert (tmp_path / "ansible.log").is_file()
    for said in (printed, *left):
        for value in (*kit.VALUES, VALUE, OTHER):
            assert value not in said
    assert not HASH_SHAPED.search(printed)
    return done.returncode == 0, " ".join(printed.split())


def loaded(*path):
    with open(os.path.join(ROLE, *path), encoding="utf-8") as stream:
        return yaml.safe_load(stream)


def options():
    return loaded("meta", "argument_specs.yml")["argument_specs"]["main"]["options"]


def recap(printed):
    return printed.partition("PLAY RECAP")[2]


def test_check_create_and_repeat(stand_in, kit, tmp_path):
    state = stand_in.state
    variables = given(kit, stand_in.url)
    went_well, printed = play(tmp_path, kit, variables, "--check")
    assert went_well, printed
    assert "an apply would add key client-a" in printed
    assert "changed=1" in recap(printed)
    assert state.writes() == []
    went_well, printed = play(tmp_path, kit, variables)
    assert went_well, printed
    assert "changed=1" in recap(printed)
    assert "key client-a is refused large-model" in printed
    went_well, printed = play(tmp_path, kit, variables)
    assert went_well, printed
    assert "changed=0" in recap(printed)


def test_planted_keys_are_in_no_output_of_any_run_at_any_verbosity(
    stand_in, kit, tmp_path
):
    """``play`` does the search: of what was printed, the log and every file left behind."""
    state = stand_in.state
    # A gateway that gives the values back wherever it can.
    state.shows_of_key = {"budget_duration": VALUE}
    variables = given(kit, stand_in.url)
    for arguments in (("-vvv", "--check"), ("-vvv", "--diff"), ("-vvv",)):
        went_well, printed = play(tmp_path, kit, variables, *arguments)
        assert went_well, printed
        assert "client-a" in printed
    state.lets_call = {"large-model"}
    went_well, printed = play(tmp_path, kit, variables, "-vvv", "--diff")
    assert not went_well
    assert "is let through for large-model, which is not declared" in printed
    variables["virtual_keys_values"] = {"client-a": OTHER}
    went_well, printed = play(tmp_path, kit, variables, "-vvv", "--diff")
    assert not went_well
    assert "it is there with another value than the one given" in printed
    variables["virtual_keys_values"] = {"client-a": "x" + OTHER}
    went_well, printed = play(tmp_path, kit, variables, "-vvv")
    assert not went_well
    assert "a value the gateway does not take" in printed


def test_a_key_that_is_declared_absent_is_removed(stand_in, kit, tmp_path):
    stand_in.state.key("client-a", OTHER)
    variables = given(
        kit,
        stand_in.url,
        virtual_keys_keys=[{"alias": "client-a", "state": "absent"}],
        virtual_keys_values={},
    )
    went_well, printed = play(tmp_path, kit, variables)
    assert went_well, printed
    assert "done: remove key client-a" in printed
    assert "client-a" not in [row["key_alias"] for row in stand_in.state.keys.values()]


def test_the_one_task_that_is_given_a_value_is_no_log():
    tasks = loaded("tasks", "main.yml")
    touching = [task for task in tasks if "virtual_keys_values" in json.dumps(task)]
    assert touching == tasks[:1]
    assert (touching[0]["no_log"], touching[0]["failed_when"]) == (True, False)
    for task in tasks[1:]:
        mentioned = set(re.findall(r"virtual_keys_[a-z_]+", json.dumps(task)))
        assert mentioned == {"virtual_keys_result"}


def test_the_roles_arguments_are_the_modules():
    spec, module = options(), virtual_keys.argument_spec()
    assert sorted(name[len("virtual_keys_") :] for name in spec) == sorted(module)
    assert sorted(spec["virtual_keys_keys"]["options"]) == sorted(
        module["keys"]["options"]
    )
    for name in ("virtual_keys_master_key", "virtual_keys_values"):
        assert (spec[name]["no_log"], spec[name]["required"]) == (True, True)
        assert name not in loaded("defaults", "main.yml")


@pytest.mark.parametrize(
    "said",
    [
        "The role never makes one up, prints, returns or stores one",
        "**No list, or an empty one, is refused**",
        "What it establishes, and what it does not",
        "no model is called and nothing is billed",
        "The limits are read back, not run into",
        "deletes the key and adds it again",
        "was tried once, by hand, against a throwaway LiteLLM v1.112.2",
    ],
)
def test_the_readme_says_what_the_role_establishes_and_what_it_does_not(said):
    with open(os.path.join(ROLE, "README.md"), encoding="utf-8") as stream:
        text = " ".join(stream.read().split())
    assert said in text
    for name in (*options(), *options()["virtual_keys_keys"]["options"]):
        assert "`%s`" % name in text, name
