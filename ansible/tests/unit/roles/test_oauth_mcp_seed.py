# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The oauth_mcp_seed role, run by ansible-playbook against the stand-in gateway
(tests/unit/conftest.py) and the stand-in OAuth server (tests/unit/fake_oauth.py).

Each test's name begins with the point it proves:

- ``seeds``: an apply stores the checked token for the user, and reports changed every time.
- ``looks_before_it_changes``: ``--check`` sends the gateway nothing that writes.
- ``checks_before_it_seeds``: each refusal stops the play by name, with nothing written.
- ``always_deletes_the_key``: a seeding key that is not established gone fails the play.
- ``keeps_values_out_of_sight``: every task that touches a value is no_log, and none is printed.
- ``documents``: the README says what a user has to know.

Every play of every test passes through ``play`` below, which fails on a value in what was printed
and on anything that is shaped like the id of a key.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

import pytest
import yaml
from ansible_collections.richard_lynch.litellm.plugins.modules import mcp_oauth_seed
from ansible_collections.richard_lynch.litellm.tests.unit import fake_oauth

oauth_stand_in = fake_oauth.oauth_stand_in

_HERE = os.path.dirname(os.path.abspath(__file__))
ROLE = os.path.abspath(os.path.join(_HERE, "..", "..", "..", "roles", "oauth_mcp_seed"))
HASH_SHAPED = re.compile(r"[0-9A-Fa-f]{64}")
READ = "https://scopes.example.com/things.read"
VALUED = ("oauth_mcp_seed_master_key", "oauth_mcp_seed_credentials")
SERVERS = ("GET", "/v1/mcp/server")
MINT = ("POST", "/key/generate")
DELETE = ("POST", "/key/delete")
STORE = ("POST", "/v1/mcp/server/pinned-id-of-example_mail/oauth-user-credential")
PLAYBOOK = """\
- name: Seed the token of the servers that act as a person
  hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - name: Check each token and store it for the user who owns the agent keys
      ansible.builtin.include_role:
        name: richard_lynch.litellm.oauth_mcp_seed
"""


def given(kit, url, oauth, **changed):
    """The role's variables for the stand-ins."""
    variables = {
        "ansible_python_interpreter": sys.executable,
        "oauth_mcp_seed_api_url": url,
        "oauth_mcp_seed_master_key": kit.MASTER,
        "oauth_mcp_seed_user_id": kit.OWNER,
        "oauth_mcp_seed_servers": [
            {
                "name": kit.PERSONAL,
                "server_id": kit.PERSONAL_ID,
                "allowed_tools": list(kit.PERSONAL_TOOLS),
                "scopes": [READ],
                "credential": "mail",
            }
        ],
        "oauth_mcp_seed_credentials": {
            "mail": {
                "client_id": fake_oauth.CLIENT_ID,
                "client_secret": fake_oauth.CLIENT_SECRET,
                "refresh_token": fake_oauth.REFRESH,
                "token_url": oauth.token_url,
                "userinfo_url": oauth.userinfo_url,
                "account": fake_oauth.ACCOUNT,
            }
        },
        "oauth_mcp_seed_tool_scopes": {
            kit.PERSONAL: {"search_threads": [READ], "get_thread": [READ]}
        },
        "oauth_mcp_seed_timeout": 10,
    }
    variables.update(changed)
    return variables


def play(tmp_path, kit, stand_in, oauth, variables, *arguments):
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
    hidden = [
        *kit.VALUES,
        *stand_in.state.minted,
        *oauth.state.secrets(),
        fake_oauth.ACCOUNT,
        fake_oauth.OTHER_ACCOUNT,
    ]
    for value in hidden:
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


def test_keeps_values_out_of_sight_the_one_task_that_touches_a_value_is_no_log():
    touching = [
        task for task in tasks() if any(name in json.dumps(task) for name in VALUED)
    ]
    assert len(touching) == 1
    assert touching[0]["no_log"] is True
    assert touching[0]["failed_when"] is False
    later = [task for task in tasks() if task not in touching]
    assert len(later) == 2
    for task in later:
        assert "no_log" not in task
        mentioned = set(re.findall(r"oauth_mcp_seed_[a-z_]+", json.dumps(task)))
        # Only what the hidden task registered: the seeding key is never a fact or an argument.
        assert mentioned == {"oauth_mcp_seed_seeded"}, task["name"]


def test_keeps_values_out_of_sight_the_roles_arguments_mark_each_value_and_none_has_a_default():
    spec = options()
    with open(os.path.join(ROLE, "defaults", "main.yml"), encoding="utf-8") as stream:
        defaults = yaml.safe_load(stream)
    for name in VALUED:
        assert spec[name].get("no_log") is True, name
        assert spec[name].get("required") is True, name
        assert "default" not in spec[name], name
        assert name not in defaults, name
    assert sorted(name for name, option in spec.items() if option.get("required")) == [
        "oauth_mcp_seed_api_url",
        "oauth_mcp_seed_credentials",
        "oauth_mcp_seed_master_key",
        "oauth_mcp_seed_servers",
        "oauth_mcp_seed_tool_scopes",
        "oauth_mcp_seed_user_id",
    ]
    # The role's and the module's idea of a server are one, and so are their arguments.
    module = mcp_oauth_seed.argument_spec()
    assert sorted(spec["oauth_mcp_seed_servers"]["options"]) == sorted(
        module["servers"]["options"]
    )
    assert sorted(name[len("oauth_mcp_seed_") :] for name in spec) == sorted(module)
    assert defaults["oauth_mcp_seed_key_lifetime"] == module["key_lifetime"]["default"]


def test_looks_before_it_changes_then_seeds_and_reports_changed_on_every_apply(
    stand_in, kit, oauth_stand_in, tmp_path
):
    state = stand_in.state
    state.configure()
    variables = given(kit, stand_in.url, oauth_stand_in)
    went_well, printed = play(
        tmp_path, kit, stand_in, oauth_stand_in, variables, "--check"
    )
    assert went_well, printed
    assert state.calls == [SERVERS]
    assert (state.stored, state.minted) == ({}, [])
    assert (
        "server example_mail (pinned-id-of-example_mail): served by the gateway; an apply seeds"
        " it for the user %s" % kit.OWNER
    ) in printed
    assert "Only looked (check mode): no request that writes was sent" in printed
    for _again in range(2):
        del state.calls[:]
        went_well, printed = play(tmp_path, kit, stand_in, oauth_stand_in, variables)
        assert went_well, printed
        assert "changed=1" in printed.partition("PLAY RECAP")[2]
        assert state.calls == [SERVERS, MINT, STORE, DELETE, STORE]
        assert (
            "server example_mail (pinned-id-of-example_mail): seeded for the user %s"
            % kit.OWNER
        ) in printed
        assert "proved gone" in printed
        assert "A seed is a real write" in printed
    assert len(state.minted) == 2
    assert list(state.stored) == [(kit.OWNER, kit.PERSONAL_ID)]
    assert not [row for row in state.keys.values() if row.get("metadata")]


@pytest.mark.parametrize(
    ("what", "said", "asked"),
    [
        (
            "missing scope",
            "server example_mail: the tool get_thread needs the scope mail.all, which the token"
            " was not granted",
            [],
        ),
        (
            "wrong account",
            "credential mail: the refresh token is not a token of the expected account",
            [],
        ),
        ("refresh token refused", "credential mail: ", []),
        (
            "server id not served",
            "server example_mail: the gateway's list of servers shows no server with the declared"
            " server_id (pinned-id-of-example_mail)",
            [SERVERS],
        ),
        (
            "address in clear",
            "the gateway's address: the address must be https://, or http:// only on a loopback"
            " host",
            [],
        ),
    ],
)
def test_checks_before_it_seeds_a_refusal_stops_the_play_by_name_with_nothing_written(
    stand_in, kit, oauth_stand_in, tmp_path, what, said, asked
):
    state = stand_in.state
    variables = given(kit, stand_in.url, oauth_stand_in)
    if what != "server id not served":
        state.configure()
    if what == "missing scope":
        variables["oauth_mcp_seed_tool_scopes"][kit.PERSONAL]["get_thread"] = [
            "mail.all"
        ]
    elif what == "wrong account":
        oauth_stand_in.state.account = fake_oauth.OTHER_ACCOUNT
    elif what == "refresh token refused":
        oauth_stand_in.state.refuses = "refresh"
    elif what == "address in clear":
        variables["oauth_mcp_seed_api_url"] = "http://gateway.example.com:4000"
    for arguments in (("--check",), ()):
        del state.calls[:]
        went_well, printed = play(
            tmp_path, kit, stand_in, oauth_stand_in, variables, *arguments
        )
        assert not went_well
        assert "REFUSED: %s" % said in printed
        assert "failed=1" in printed.partition("PLAY RECAP")[2]
        assert state.calls == asked
        assert (state.stored, state.minted) == ({}, [])


@pytest.mark.parametrize("how", ["the delete deletes nothing", "the delete errors"])
def test_always_deletes_the_key_a_key_that_is_not_gone_fails_the_play_though_the_seed_worked(
    stand_in, kit, oauth_stand_in, tmp_path, how
):
    state = stand_in.state
    state.configure()
    if how == "the delete deletes nothing":
        state.keeps_deleted_keys = True
    else:
        state.fails[DELETE] = [500]
    went_well, printed = play(
        tmp_path,
        kit,
        stand_in,
        oauth_stand_in,
        given(kit, stand_in.url, oauth_stand_in),
    )
    assert not went_well
    assert "seeding key not deleted: the key called oauth-seed-" in printed
    assert "It was made to last 15m" in printed
    assert DELETE in state.calls
    assert (kit.OWNER, kit.PERSONAL_ID) in state.stored
    assert "seeded for the user" in printed


def test_always_deletes_the_key_a_store_the_gateway_refuses_fails_the_play_and_leaves_no_key(
    stand_in, kit, oauth_stand_in, tmp_path
):
    state = stand_in.state
    state.configure()
    state.fails[STORE] = [403]
    went_well, printed = play(
        tmp_path,
        kit,
        stand_in,
        oauth_stand_in,
        given(kit, stand_in.url, oauth_stand_in),
    )
    assert not went_well
    assert "the gateway refused to store its credential" in printed
    assert DELETE in state.calls
    assert state.stored == {}
    assert not [row for row in state.keys.values() if row.get("metadata")]
    assert "shows no key of that name" in printed


def test_keeps_values_out_of_sight_nothing_the_play_prints_holds_a_value_at_any_verbosity(
    stand_in, kit, oauth_stand_in, tmp_path
):
    state = stand_in.state
    state.configure()
    variables = given(kit, stand_in.url, oauth_stand_in)
    for arguments in (("-vvv",), ("-vvv", "--check", "--diff")):
        went_well, printed = play(
            tmp_path, kit, stand_in, oauth_stand_in, variables, *arguments
        )
        assert went_well, printed
    state.keeps_deleted_keys = True
    went_well, printed = play(
        tmp_path, kit, stand_in, oauth_stand_in, variables, "-vvv"
    )
    assert not went_well
    assert "seeding key not deleted" in printed


def test_checks_before_it_seeds_a_declaration_with_a_field_missing_stops_before_anyone_is_asked(
    stand_in, kit, oauth_stand_in, tmp_path
):
    stand_in.state.configure()
    variables = given(kit, stand_in.url, oauth_stand_in)
    del variables["oauth_mcp_seed_servers"][0]["server_id"]
    went_well, printed = play(tmp_path, kit, stand_in, oauth_stand_in, variables)
    assert not went_well
    assert "server_id" in printed
    assert (stand_in.state.calls, oauth_stand_in.state.calls) == ([], [])


@pytest.mark.parametrize(
    "said",
    [
        "never registers or changes a server",
        "only in the gateway's `config.yaml`",
        "read from LiteLLM's source and not tested",
        "names the server, the tool and the scope",
        "A token whose scopes cannot be read fails",
        "Neither account is ever printed",
        "`--check` sends the gateway nothing that writes",
        "The refresh token is redeemed with `--check` too",
        "reports `changed` on every apply",
        "seeding key not deleted",
        "`https://`, or `http://` on a loopback host",
        "must not be an admin of the gateway",
        "does not check that",
        "wider than the credential routes",
        "One hour at most",
        "`no-default-models`",
        "the gateway confirmed the delete",
        "shows no key of that name",
        "LiteLLM v1.112.2",
    ],
)
def test_documents_what_a_user_of_the_role_has_to_know(said):
    assert said in readme()


def test_documents_every_argument_of_the_role():
    text = readme()
    for name in options():
        assert "`%s`" % name in text, name
