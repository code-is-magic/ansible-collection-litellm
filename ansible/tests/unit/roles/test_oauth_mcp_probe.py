# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The oauth_mcp_probe role, run by ansible-playbook against the stand-in upstream MCP server
(tests/unit/fake_upstream.py) and the stand-in OAuth server (tests/unit/fake_oauth.py).

Each test's name begins with the point it proves:

- ``tells_the_code``: the play prints each call's JSON-RPC code and stops on another than expected.
- ``never_answers``: a request for input is reported, and nothing the upstream received answers it.
- ``accepted_is_loudest``: a call that was carried out where a refusal was expected stops the play.
- ``checks_the_account_first``: a token of another account stops the play with nothing sent upstream.
- ``looks_before_it_calls``: ``--check`` sends no call and says that nothing was proved.
- ``keeps_values_out_of_sight``: the task that holds the credential is no_log, and no value is printed.
- ``documents``: the README says first that the calls are real, and names every variable.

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
from ansible_collections.richard_lynch.litellm.plugins.modules import (
    mcp_upstream_probe,
)
from ansible_collections.richard_lynch.litellm.tests.unit import (
    fake_oauth,
    fake_upstream,
)

oauth_stand_in = fake_oauth.oauth_stand_in
_HERE = os.path.dirname(os.path.abspath(__file__))
ROLE = os.path.abspath(
    os.path.join(_HERE, "..", "..", "..", "roles", "oauth_mcp_probe")
)
# tests/unit/roles -> tests/unit -> tests -> litellm -> richard_lynch -> ansible_collections -> root
COLLECTIONS_ROOT = os.path.abspath(os.path.join(_HERE, *[".."] * 6))
SESSION = ["initialize", "notifications/initialized", "tools/list"]
PLAYBOOK = """\
- name: Probe the upstream
  hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - name: Call the named tools upstream
      ansible.builtin.include_role:
        name: richard_lynch.litellm.oauth_mcp_probe
"""


@pytest.fixture
def upstream(oauth_stand_in):
    """An upstream that takes the tokens of the stand-in OAuth server."""
    server = fake_upstream.served()
    server.state.accepts = oauth_stand_in.state.access_tokens
    server.oauth = oauth_stand_in
    yield server
    fake_upstream.closed(server)


def given(upstream, calls=None, **changed):
    """The role's variables for the two stand-ins."""
    variables = {
        "ansible_python_interpreter": sys.executable,
        "oauth_mcp_probe_credential": {
            "client_id": fake_oauth.CLIENT_ID,
            "client_secret": fake_oauth.CLIENT_SECRET,
            "refresh_token": fake_oauth.REFRESH,
            "token_url": upstream.oauth.token_url,
            "userinfo_url": upstream.oauth.userinfo_url,
            "account": fake_oauth.ACCOUNT,
        },
        "oauth_mcp_probe_calls": calls
        or [
            {
                "name": "third-party send",
                "url": upstream.url,
                "tool": "send_thing",
                "arguments": {"to": ["nobody@example.com"]},
                "expect": -32021,
            }
        ],
        "oauth_mcp_probe_timeout": 10,
    }
    variables.update(changed)
    return variables


def play(tmp_path, upstream, variables, *arguments):
    """Run the role. Whether the play went well, and what it printed on one line: never a value."""
    (tmp_path / "play.yml").write_text(PLAYBOOK)
    (tmp_path / "given.json").write_text(json.dumps(variables))
    env = dict(
        os.environ,
        ANSIBLE_COLLECTIONS_PATH=COLLECTIONS_ROOT,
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
        fake_oauth.ACCOUNT,
        fake_oauth.OTHER_ACCOUNT,
        fake_upstream.TOKEN,
        fake_upstream.STATE_FOR_A_SECOND_ATTEMPT,
        *upstream.state.sessions,
        *upstream.oauth.state.secrets(),
    ]
    for value in hidden:
        assert value not in printed, value
    assert "a private thing" not in printed
    # Nothing the upstream received answers what it asked, whatever the play was.
    assert upstream.state.answered == []
    everything = json.dumps(upstream.state.received)
    for word in ("inputResponses", "requestState", "elicitation/create"):
        assert word not in everything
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
        return stream.read()


def test_keeps_values_out_of_sight_the_one_task_that_holds_the_credential_is_no_log():
    touching = [
        task for task in tasks() if "oauth_mcp_probe_credential" in json.dumps(task)
    ]
    assert len(touching) == 1
    assert touching[0].get("no_log") is True
    assert touching[0].get("failed_when") is False
    # What the hidden task registers is used afterwards only for what it reports: no later task is
    # given a value, and none of them is hidden, so a failure can be read.
    later = [task for task in tasks() if task not in touching]
    assert len(later) == 2
    for task in later:
        assert "no_log" not in task
        mentioned = set(re.findall(r"oauth_mcp_probe_[a-z_]+", json.dumps(task)))
        assert mentioned == {"oauth_mcp_probe_probed"}, task["name"]


def test_keeps_values_out_of_sight_the_roles_arguments_mark_the_credential_and_give_it_no_default():
    with open(os.path.join(ROLE, "defaults", "main.yml"), encoding="utf-8") as stream:
        defaults = yaml.safe_load(stream)
    declared = options()
    credential = declared["oauth_mcp_probe_credential"]
    assert credential.get("no_log") is True
    assert credential.get("required") is True
    assert "default" not in credential
    assert "oauth_mcp_probe_credential" not in defaults
    assert "oauth_mcp_probe_calls" not in defaults
    assert sorted(
        name for name, option in declared.items() if option.get("required")
    ) == ["oauth_mcp_probe_calls", "oauth_mcp_probe_credential"]
    for name in ("client_secret", "refresh_token"):
        assert credential["options"][name].get("no_log") is True, name
    # The role's and the module's idea of a credential and of a call are one.
    module = mcp_upstream_probe.argument_spec()
    assert sorted(credential["options"]) == sorted(module["credential"]["options"])
    assert sorted(declared["oauth_mcp_probe_calls"]["options"]) == sorted(
        module["calls"]["options"]
    )
    assert (
        declared["oauth_mcp_probe_elicitation"]["choices"]
        == module["elicitation"]["choices"]
    )
    # Every other variable has the module's default.
    for name in ("elicitation", "timeout", "validate_certs"):
        assert defaults["oauth_mcp_probe_%s" % name] == module[name]["default"], name


def test_keeps_values_out_of_sight_a_credential_with_a_field_missing_stops_before_anything_is_sent(
    upstream, tmp_path
):
    variables = given(upstream)
    del variables["oauth_mcp_probe_credential"]["account"]
    went_well, printed = play(tmp_path, upstream, variables)
    assert not went_well
    assert "account" in printed
    assert upstream.oauth.state.calls == []
    assert upstream.state.received == []


def test_tells_the_code_a_call_refused_for_want_of_confirmation_passes_and_is_printed(
    upstream, tmp_path
):
    went_well, printed = play(tmp_path, upstream, given(upstream))
    assert went_well, printed
    assert "token: redeemed, and it belongs to the expected account" in printed
    assert "upstream %s: lists 3 tools" % upstream.url in printed
    assert (
        "call third-party send (tool send_thing): HTTP 400, JSON-RPC error -32021"
        in printed
    )
    assert "as expected" in printed
    assert "No request for confirmation or input was answered" in printed
    assert "changed=0" in printed and "failed=0" in printed
    assert upstream.state.methods() == SESSION + ["tools/call"]
    assert upstream.state.ran == []


def test_tells_the_code_another_code_with_the_same_http_status_stops_the_play_naming_both(
    upstream, tmp_path
):
    upstream.state.tools["send_thing"] = fake_upstream.refuses(-32602, "Bad arguments")
    went_well, printed = play(tmp_path, upstream, given(upstream))
    assert not went_well
    assert (
        "call third-party send (tool send_thing): WRONG: HTTP 400, JSON-RPC error -32602"
        in printed
    )
    assert "where JSON-RPC error -32021 was expected" in printed
    assert "failed=1" in printed


def test_tells_the_code_an_http_400_without_a_json_rpc_message_stops_the_play_as_cannot_tell(
    upstream, tmp_path
):
    upstream.state.tools["send_thing"] = fake_upstream.MUTE
    went_well, printed = play(tmp_path, upstream, given(upstream))
    assert not went_well
    assert "CANNOT TELL" in printed
    assert "HTTP 400, no JSON-RPC message in the answer" in printed


def test_never_answers_a_declared_client_reports_input_required_and_nothing_is_answered(
    upstream, tmp_path
):
    variables = given(upstream, oauth_mcp_probe_elicitation="declared")
    variables["oauth_mcp_probe_calls"][0]["expect"] = "input_required"
    went_well, printed = play(tmp_path, upstream, variables)
    assert went_well, printed
    assert "a result of type input_required that asks for input in 1 request" in printed
    assert "no answer was sent; as expected" in printed
    # Everything the upstream received: the session that lists, and the one call. ``play`` has
    # looked through all of it for an answer.
    assert upstream.state.methods() == SESSION + ["tools/call"]
    assert upstream.state.ran == []


def test_accepted_is_loudest_a_call_that_was_carried_out_stops_the_play(
    upstream, tmp_path
):
    upstream.state.tools["send_thing"] = fake_upstream.RUNS
    went_well, printed = play(tmp_path, upstream, given(upstream))
    assert not went_well
    assert "ACCEPTED, AND IT WAS TO BE REFUSED" in printed
    assert "IT DID SOMETHING" in printed
    assert upstream.state.ran == ["send_thing"]


def test_checks_the_account_first_a_token_of_another_account_stops_the_play_with_nothing_sent_upstream(
    upstream, tmp_path
):
    upstream.oauth.state.account = fake_oauth.OTHER_ACCOUNT
    went_well, printed = play(tmp_path, upstream, given(upstream))
    assert not went_well
    assert "The token does not belong to the expected account" in printed
    assert "Nothing was sent upstream." in printed
    assert upstream.state.received == []


def test_checks_the_account_first_a_refresh_token_that_is_refused_stops_the_play(
    upstream, tmp_path
):
    upstream.oauth.state.refuses = "refresh"
    went_well, printed = play(tmp_path, upstream, given(upstream))
    assert not went_well
    assert "The refresh token was not redeemed" in printed
    assert upstream.state.received == []


def test_looks_before_it_calls_the_role_in_check_mode_sends_no_call_and_says_so(
    upstream, tmp_path
):
    upstream.state.tools["send_thing"] = fake_upstream.RUNS
    went_well, printed = play(tmp_path, upstream, given(upstream), "--check")
    assert went_well, printed
    assert "not made (check mode)" in printed
    assert "nothing about a call was proved" in printed
    assert upstream.state.methods() == SESSION
    assert upstream.state.ran == []


def test_looks_before_it_calls_a_tool_that_is_not_served_stops_the_play_and_is_not_called(
    upstream, tmp_path
):
    variables = given(upstream)
    variables["oauth_mcp_probe_calls"][0]["tool"] = "no_such_thing"
    went_well, printed = play(tmp_path, upstream, variables)
    assert not went_well
    assert "NOT SERVED" in printed
    assert "That is not a refusal of the call" in printed
    assert upstream.state.methods() == SESSION


def test_documents_the_readme_says_first_that_the_calls_are_real_and_names_every_variable():
    text = readme()
    first = text.split("\n\n")[1]
    assert first.startswith("**The calls this role sends are real.**")
    assert "change nothing if they were ever accepted" in text
    assert "never answers a request for confirmation" in text
    for name in options():
        assert "`%s`" % name in text, name
    for name in mcp_upstream_probe.FIELDS:
        assert "| `%s` |" % name in text, name
    # The words a report is read by are the module's own.
    for words in (
        "as expected",
        "WRONG",
        "ACCEPTED, AND IT WAS TO BE REFUSED",
        "CANNOT TELL",
        "NOT SERVED",
        mcp_upstream_probe.NEVER_ANSWERED,
    ):
        assert words in text, words
