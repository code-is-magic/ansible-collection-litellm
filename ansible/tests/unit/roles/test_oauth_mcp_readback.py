# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The oauth_mcp_readback role, run by ansible-playbook against the stand-in gateway
(tests/unit/conftest.py).

Each test's name begins with the point it proves:

- ``proves_the_reach``: the play passes when every key reaches what is declared and no more.
- ``fails_closed``: each thing that is wrong, and what could not be judged, stops the play by name.
- ``writes_nothing``: the play runs in full with ``--check`` and stores nothing either way.
- ``keeps_values_out_of_sight``: every task that touches a key is no_log, and no value is printed.
- ``documents``: the README says what a user has to know.

Every play of every test passes through ``play`` below, which fails on a value in what was printed
and on anything that is shaped like the id of a key.
"""

from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import sys

import pytest
import yaml
from ansible_collections.richard_lynch.litellm.plugins.modules import (
    mcp_oauth_readback,
)

_HERE = os.path.dirname(os.path.abspath(__file__))
ROLE = os.path.abspath(
    os.path.join(_HERE, "..", "..", "..", "roles", "oauth_mcp_readback")
)
HASH_SHAPED = re.compile(r"[0-9A-Fa-f]{64}")
PLAYBOOK = """\
- name: Read back what each key reaches
  hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - name: Prove what each key reaches of the servers that act as a person
      ansible.builtin.include_role:
        name: richard_lynch.litellm.oauth_mcp_readback
"""


def given(kit, url, **changed):
    """The role's variables for the stand-in at ``url``."""
    variables = {
        "ansible_python_interpreter": sys.executable,
        "oauth_mcp_readback_api_url": url,
        "oauth_mcp_readback_keys": dict(kit.KEYS),
        "oauth_mcp_readback_servers": [
            {
                "name": kit.PERSONAL,
                "server_id": kit.PERSONAL_ID,
                "allowed_tools": list(kit.PERSONAL_TOOLS),
                "keys": ["agent-one"],
            }
        ],
        "oauth_mcp_readback_timeout": 10,
    }
    variables.update(changed)
    return variables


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
    assert not HASH_SHAPED.search(printed), HASH_SHAPED.search(printed).group(0)
    return done.returncode == 0, " ".join(printed.split())


def tasks():
    with open(os.path.join(ROLE, "tasks", "main.yml"), encoding="utf-8") as stream:
        return yaml.safe_load(stream)


def options():
    with open(
        os.path.join(ROLE, "meta", "argument_specs.yml"), encoding="utf-8"
    ) as stream:
        return yaml.safe_load(stream)["argument_specs"]["main"]["options"]


def readme():
    with open(os.path.join(ROLE, "README.md"), encoding="utf-8") as stream:
        return " ".join(stream.read().split())


def test_keeps_values_out_of_sight_the_one_task_that_touches_a_key_is_no_log():
    touching = [
        task for task in tasks() if "oauth_mcp_readback_keys" in json.dumps(task)
    ]
    assert len(touching) == 1
    assert touching[0]["no_log"] is True
    assert touching[0]["failed_when"] is False
    later = [task for task in tasks() if task not in touching]
    assert len(later) == 2
    for task in later:
        assert "no_log" not in task
        mentioned = set(re.findall(r"oauth_mcp_readback_[a-z_]+", json.dumps(task)))
        assert mentioned == {"oauth_mcp_readback_read"}, task["name"]


def test_keeps_values_out_of_sight_the_roles_arguments_mark_the_keys_and_take_no_master_key():
    spec = options()
    with open(os.path.join(ROLE, "defaults", "main.yml"), encoding="utf-8") as stream:
        defaults = yaml.safe_load(stream)
    assert spec["oauth_mcp_readback_keys"]["no_log"] is True
    assert spec["oauth_mcp_readback_keys"]["required"] is True
    assert "oauth_mcp_readback_keys" not in defaults
    assert not [name for name in spec if "master" in name]
    assert sorted(name for name, option in spec.items() if option.get("required")) == [
        "oauth_mcp_readback_api_url",
        "oauth_mcp_readback_keys",
        "oauth_mcp_readback_servers",
    ]
    # The role's and the module's idea of a server are one, and so are their arguments.
    module = mcp_oauth_readback.argument_spec()
    assert sorted(spec["oauth_mcp_readback_servers"]["options"]) == sorted(
        module["servers"]["options"]
    )
    assert sorted(name[len("oauth_mcp_readback_") :] for name in spec) == sorted(module)
    assert (
        defaults["oauth_mcp_readback_access_denied_texts"]
        == module["access_denied_texts"]["default"]
    )


def test_proves_the_reach_and_writes_nothing_with_check_and_without(
    stand_in, kit, tmp_path
):
    state = stand_in.state
    state.personal()
    stored = copy.deepcopy(state.stored)
    for arguments in ((), ("--check",)):
        del state.calls[:]
        went_well, printed = play(tmp_path, kit, given(kit, stand_in.url), *arguments)
        assert went_well, printed
        assert "changed=0" in printed.partition("PLAY RECAP")[2]
        assert (
            "key agent-one lists 2 tools of example_mail, all in its allow-list: get_thread,"
            " search_threads"
        ) in printed
        assert "key agent-two is refused example_mail for lack of access" in printed
        assert (
            "key agent-two is refused the credential route of example_mail (HTTP 403)"
            in printed
        )
        # The same six requests either way: the read-back is not skipped in check mode.
        assert len(state.calls) == 6
        assert state.stored == stored


@pytest.mark.parametrize(
    ("what", "said"),
    [
        (
            "reaches the credential route",
            "key agent-two reaches the credential route of example_mail (HTTP 422, not 401 or 403)",
        ),
        (
            "reaches a server it is not granted",
            "key agent-two is not granted example_mail and lists 2 tools of it",
        ),
        (
            "a tool outside the allow-list",
            "key agent-one lists tools of example_mail outside its allow-list: send_message",
        ),
        (
            "no token stored",
            "key agent-one is granted example_mail and is turned away from it (HTTP 401); likely"
            " causes: no token is stored for the key's user",
        ),
        (
            "could not be judged",
            "key agent-two and example_mail could not be judged: the gateway did not refuse the"
            " key and listed no tool (HTTP 502)",
        ),
    ],
)
def test_fails_closed_what_is_wrong_stops_the_play_by_name(
    stand_in, kit, tmp_path, what, said
):
    state = stand_in.state
    state.personal()
    if what == "reaches the credential route":
        state.owned("agent-two", routes=None)
    elif what == "reaches a server it is not granted":
        state.permit(state.keys[kit.TOKENS["agent-two"]], mcp_servers=[kit.PERSONAL_ID])
    elif what == "a tool outside the allow-list":
        state.leaks = {"example_mail": ["send_message"]}
    elif what == "no token stored":
        state.stored.clear()
    else:
        state.serves = "broken"
    stored = copy.deepcopy(state.stored)
    for arguments in ((), ("--check",)):
        went_well, printed = play(tmp_path, kit, given(kit, stand_in.url), *arguments)
        assert not went_well
        assert "WRONG: %s" % said in printed
        assert "failed=1" in printed.partition("PLAY RECAP")[2]
        assert state.stored == stored


def test_fails_closed_a_gateway_that_does_not_answer_stops_the_play(
    stand_in, kit, tmp_path
):
    stand_in.state.personal()
    url = stand_in.url
    stand_in.shutdown()
    stand_in.server_close()
    went_well, printed = play(
        tmp_path, kit, given(kit, url, oauth_mcp_readback_timeout=2)
    )
    assert not went_well
    assert "could not be judged: no answer" in printed


def test_fails_closed_a_declaration_with_a_field_missing_stops_before_the_gateway_is_asked(
    stand_in, kit, tmp_path
):
    stand_in.state.personal()
    variables = given(kit, stand_in.url)
    del variables["oauth_mcp_readback_servers"][0]["allowed_tools"]
    went_well, printed = play(tmp_path, kit, variables)
    assert not went_well
    assert "allowed_tools" in printed
    assert stand_in.state.calls == []
    variables = given(kit, stand_in.url)
    variables["oauth_mcp_readback_servers"][0]["allowed_tools"] = []
    went_well, printed = play(tmp_path, kit, variables)
    assert not went_well
    assert "allowed_tools is empty" in printed
    assert stand_in.state.calls == []


def test_keeps_values_out_of_sight_nothing_the_play_prints_holds_a_value_at_any_verbosity(
    stand_in, kit, tmp_path
):
    state = stand_in.state
    state.personal()
    state.owned("agent-two", routes=None)
    for arguments in (("-vvv",), ("-vvv", "--check"), ("-vvv", "--diff")):
        went_well, printed = play(tmp_path, kit, given(kit, stand_in.url), *arguments)
        assert not went_well
        assert "agent-two reaches the credential route" in printed
    state.owned("agent-two")
    went_well, printed = play(tmp_path, kit, given(kit, stand_in.url), "-vvv")
    assert went_well, printed


@pytest.mark.parametrize(
    "said",
    [
        "It takes no master key",
        "`https://`, or `http://` on a loopback host",
        "refused before a key is sent",
        "Every key you give is judged against every server you declare",
        "lists at least one tool, and no tool outside",
        "refused the server for lack of access",
        "No key reaches the credential route",
        "A pair that could not be judged is a failure",
        "runs in full with `--check`",
        "refuses the request as invalid before it stores anything",
        "no token is stored for the key's user",
        "the key belongs to another user than the one the token was seeded for",
        "only in the gateway's `config.yaml`",
        "`/mcp/<name>`",
        "LiteLLM v1.112.2",
    ],
)
def test_documents_what_a_user_of_the_role_has_to_know(said):
    assert said in readme()


def test_documents_every_argument_of_the_role():
    text = readme()
    for name in options():
        assert "`%s`" % name in text, name
