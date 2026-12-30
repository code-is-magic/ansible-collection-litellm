# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The oauth_consent role, run by ansible-playbook against the stand-in OAuth server
(tests/unit/fake_oauth.py), with the test as the person at the browser.

Each test's name begins with the point it proves:

- ``hands_over_the_token``: the caller gets the refresh token in a fact, and nothing prints it.
- ``refuses``: a refusal stops the play, by name, and no fact is set.
- ``looks_before_it_asks``: ``--check`` listens on nothing, opens nothing and sends nothing.
- ``keeps_values_out_of_sight``: every task that touches a value is no_log, and no value is printed.
- ``runs_on_the_controller``: the module runs on localhost, once, whatever the play's hosts are.
- ``documents``: the README says what a user has to know, and its sample reports are real.

Every play of every test passes through ``play`` below, which fails on a secret, a code, a token,
the consent address or an account's address in what was printed.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.parse

import pytest
import yaml
from ansible_collections.richard_lynch.litellm.plugins.modules import oauth_consent
from ansible_collections.richard_lynch.litellm.tests.unit import fake_oauth

# The stand-in as a fixture of this file: pytest finds it by this name.
oauth_stand_in = fake_oauth.oauth_stand_in

_HERE = os.path.dirname(os.path.abspath(__file__))
ROLE = os.path.abspath(os.path.join(_HERE, "..", "..", "..", "roles", "oauth_consent"))
VALUED = ("oauth_consent_client_secret", "oauth_consent_expected_account")
READ = "https://scopes.example.com/things.read"
WRITE = "https://scopes.example.com/things.write"
SCOPES = ["openid", "email", READ, WRITE]
SERVERS = [{"name": "example_tools", "allowed_tools": ["list_things", "add_thing"]}]
TOOL_SCOPES = {"example_tools": {"list_things": [READ], "add_thing": [READ, WRITE]}}
# The caller's part: what a play does with the token, here a file that the test reads.
PLAYBOOK = """\
- name: Get a refresh token from a person's consent
  hosts: all
  connection: local
  gather_facts: false
  tasks:
    - name: Ask for consent
      ansible.builtin.include_role:
        name: richard_lynch.litellm.oauth_consent

    - name: Keep the refresh token as a caller would
      ansible.builtin.copy:
        content: "{{ oauth_consent_refresh_token }}"
        dest: "{{ kept_in }}.{{ inventory_hostname }}"
        mode: "0600"
      no_log: true
      when: oauth_consent_refresh_token is defined

    - name: Say how many scopes were granted
      ansible.builtin.debug:
        msg: "{{ inventory_hostname }} has {{ oauth_consent_granted_scopes | length }} scopes"
      when: oauth_consent_granted_scopes is defined
"""


def given(server, tmp_path, **changed):
    """The role's variables for the stand-in, with a redirect URI on a port of the test's."""
    variables = {
        "ansible_python_interpreter": sys.executable,
        "oauth_consent_client_id": fake_oauth.CLIENT_ID,
        "oauth_consent_client_secret": fake_oauth.CLIENT_SECRET,
        "oauth_consent_authorization_url": server.authorization_url,
        "oauth_consent_token_url": server.token_url,
        "oauth_consent_userinfo_url": server.userinfo_url,
        "oauth_consent_redirect_uri": "http://127.0.0.1:%d/callback"
        % fake_oauth.free_port(),
        "oauth_consent_scopes": list(SCOPES),
        "oauth_consent_expected_account": fake_oauth.ACCOUNT,
        "oauth_consent_url_file": str(tmp_path / "consent" / "url.txt"),
        "oauth_consent_open_browser": False,
        "oauth_consent_timeout": 60,
        "oauth_consent_http_timeout": 10,
        "kept_in": str(tmp_path / "kept"),
    }
    variables.update(changed)
    return {name: value for name, value in variables.items() if value is not None}


def play(tmp_path, server, variables, *arguments, person=True, hosts="localhost,"):
    """Run the role, with a person at the browser unless told otherwise. Whether the play went
    well, what it printed on one line, and the person: never a value in what was printed."""
    (tmp_path / "play.yml").write_text(PLAYBOOK)
    (tmp_path / "given.json").write_text(json.dumps(variables))
    root = os.path.abspath(os.path.join(_HERE, "..", "..", "..", "..", "..", ".."))
    env = dict(
        os.environ,
        ANSIBLE_COLLECTIONS_PATH=root,
        ANSIBLE_LOCAL_TEMP=str(tmp_path / "local"),
        ANSIBLE_REMOTE_TEMP=str(tmp_path / "remote"),
        ANSIBLE_NOCOLOR="1",
        ANSIBLE_HOME=str(tmp_path / "home"),
    )
    env.pop("ANSIBLE_FORCE_COLOR", None)
    someone = None
    if person:
        someone = fake_oauth.Person(variables["oauth_consent_url_file"], wait=120)
    # By its module, not `python -m ansible playbook`: that form needs the installed package's
    # entry points, which the environment ansible-test runs unit tests in does not have.
    argv = [
        sys.executable,
        "-m",
        "ansible.cli.playbook",
        "-i",
        hosts,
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
    for value in server.state.secrets():
        assert value not in printed
    for asked in server.state.asked:
        assert asked["code_challenge"] not in printed
    for account in (fake_oauth.ACCOUNT, fake_oauth.OTHER_ACCOUNT):
        assert account not in printed.lower()
    if someone and someone.address:
        assert someone.address not in printed
    assert not os.path.exists(variables["oauth_consent_url_file"])
    return done.returncode == 0, " ".join(printed.split()), someone


def kept(variables, host="localhost"):
    """The token the play's caller kept for ``host``, or None when it kept none."""
    path = "%s.%s" % (variables["kept_in"], host)
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as stream:
        return stream.read()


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


def test_hands_over_the_token_in_a_fact_that_the_caller_keeps_and_nothing_prints(
    oauth_stand_in, tmp_path
):
    state = oauth_stand_in.state
    variables = given(oauth_stand_in, tmp_path)
    went_well, printed, person = play(tmp_path, oauth_stand_in, variables)
    assert went_well, printed
    assert kept(variables) in state.refresh_tokens
    assert kept(variables) != fake_oauth.REFRESH
    assert "localhost has 4 scopes" in printed
    assert "consent: a redirect with this run's state came, with a code" in printed
    assert "scopes: every one of the 4 asked for was granted" in printed
    assert "account: the consent was given by the expected account" in printed
    assert (
        "the refresh token is returned to the caller and stored nowhere by this run"
        in printed
    )
    assert "Sign in as the expected account" in printed
    assert (person.mode, person.parent_mode) == (0o600, 0o700)
    assert state.calls == [
        ("GET", "/authorize"),
        ("POST", "/token"),
        ("GET", "/userinfo"),
    ]


def test_hands_over_the_token_with_the_providers_own_parameters_and_the_tools_checked(
    oauth_stand_in, tmp_path
):
    variables = given(
        oauth_stand_in,
        tmp_path,
        oauth_consent_extra_authorization_params={
            "access_type": "offline",
            "prompt": "consent",
        },
        oauth_consent_servers=[dict(SERVERS[0], url="https://mcp.example.com/")],
        oauth_consent_tool_scopes=TOOL_SCOPES,
    )
    went_well, printed, _person = play(tmp_path, oauth_stand_in, variables)
    assert went_well, printed
    asked = oauth_stand_in.state.asked[0]
    assert (asked["access_type"], asked["prompt"]) == ("offline", "consent")
    assert asked["code_challenge_method"] == "S256"
    assert "tools: the granted scopes cover the tools of the 1 servers given" in printed


@pytest.mark.parametrize(
    ("how", "said"),
    [
        ("a scope missing", "the scope %s was asked for and not granted" % WRITE),
        (
            "another account",
            "the consent was given by another account than the expected one",
        ),
        ("an address not verified", "userinfo: the account's address is not verified"),
        ("no refresh token", "no refresh token came back"),
        ("consent refused", "the provider's redirect carried the error access_denied"),
        ("a token error", "authorization code grant: HTTP 500 (server_error)"),
        (
            "userinfo unreadable",
            "userinfo: the answer names no account (no email claim)",
        ),
        (
            "a tool not covered",
            "server example_tools: the tool add_thing needs the scope %s" % WRITE,
        ),
    ],
)
def test_refuses_by_name_stops_the_play_and_sets_no_fact(
    oauth_stand_in, tmp_path, how, said
):
    state, changed = oauth_stand_in.state, {}
    if how in ("a scope missing", "a tool not covered"):
        state.grants = ["openid", "email", READ]
    if how == "a tool not covered":
        changed = {
            "oauth_consent_servers": SERVERS,
            "oauth_consent_tool_scopes": TOOL_SCOPES,
        }
    elif how == "another account":
        state.account = fake_oauth.OTHER_ACCOUNT
    elif how == "an address not verified":
        state.verified = False
    elif how == "no refresh token":
        state.gives_refresh = False
    elif how == "consent refused":
        state.refuses = "consent"
    elif how == "a token error":
        state.fails[("POST", "/token")] = [500]
    elif how == "userinfo unreadable":
        state.userinfo = "no email"
    variables = given(oauth_stand_in, tmp_path, **changed)
    went_well, printed, _person = play(tmp_path, oauth_stand_in, variables, "-vvv")
    assert not went_well
    last = printed.rpartition("TASK [")[2]
    assert last.startswith(
        "richard_lynch.litellm.oauth_consent : Stop unless consent was given as asked"
    )
    assert said in last
    assert kept(variables) is None
    assert "has 4 scopes" not in printed


def test_refuses_when_nobody_consents_in_time(oauth_stand_in, tmp_path):
    variables = given(oauth_stand_in, tmp_path, oauth_consent_timeout=1)
    went_well, printed, _person = play(
        tmp_path, oauth_stand_in, variables, person=False
    )
    assert not went_well
    assert "No redirect with this run's state came within 1 seconds" in printed
    assert kept(variables) is None
    assert oauth_stand_in.state.calls == []


@pytest.mark.parametrize(
    ("changed", "said"),
    [
        (
            {"oauth_consent_token_url": "http://auth.example.com/token"},
            "token_url: the address must be https://",
        ),
        (
            {"oauth_consent_redirect_uri": "http://app.example.com:8765/callback"},
            "redirect_uri: the redirect URI must be http:// on 127.0.0.1 or localhost",
        ),
    ],
)
def test_refuses_an_address_a_credential_or_the_code_would_leave_this_machine_to_in_clear(
    oauth_stand_in, tmp_path, changed, said
):
    variables = given(oauth_stand_in, tmp_path, **changed)
    for arguments in ((), ("--check",)):
        went_well, printed, _person = play(
            tmp_path, oauth_stand_in, variables, *arguments, person=False
        )
        assert not went_well
        assert said in printed
        assert "nothing was listened on, opened or sent" in printed
    assert oauth_stand_in.state.calls == []


def test_refuses_a_play_without_the_client_secret_before_anything_is_asked(
    oauth_stand_in, tmp_path
):
    variables = given(oauth_stand_in, tmp_path, oauth_consent_client_secret=None)
    went_well, printed, _person = play(
        tmp_path, oauth_stand_in, variables, person=False
    )
    assert not went_well
    assert "oauth_consent_client_secret" in printed
    assert oauth_stand_in.state.calls == []


def test_looks_before_it_asks_check_mode_sends_nothing_and_says_that_nothing_was_proved(
    oauth_stand_in, tmp_path
):
    variables = given(oauth_stand_in, tmp_path, oauth_consent_open_browser=True)
    went_well, printed, _person = play(
        tmp_path, oauth_stand_in, variables, "--check", "--diff", person=False
    )
    assert went_well, printed
    port = urllib.parse.urlsplit(variables["oauth_consent_redirect_uri"]).port
    assert (
        "would listen on 127.0.0.1 port %d for one redirect to /callback" % port
        in printed
    )
    assert "open it in a browser, and remove the file when the run ends" in printed
    assert (
        "Only looked (check mode): nothing was listened on, opened or sent." in printed
    )
    assert "Nothing was proved" in printed
    assert "changed=0" in printed.partition("PLAY RECAP")[2]
    assert oauth_stand_in.state.calls == []
    assert kept(variables) is None
    assert not os.path.exists(os.path.dirname(variables["oauth_consent_url_file"]))
    # The person is told what to do only when somebody is asked.
    assert "Sign in as the expected account" not in printed


@pytest.mark.parametrize(
    "scenario", ["a consent", "a look", "a wrong secret", "another account"]
)
def test_keeps_values_out_of_sight_nothing_the_play_prints_holds_a_value_at_any_verbosity(
    oauth_stand_in, tmp_path, scenario
):
    variables, arguments, fails, person = (
        given(oauth_stand_in, tmp_path),
        ["-vvv"],
        True,
        True,
    )
    if scenario == "a consent":
        fails = False
    elif scenario == "a look":
        arguments, fails, person = ["-vvv", "--check", "--diff"], False, False
    elif scenario == "a wrong secret":
        # The stand-in quotes back the form it was sent, the secret and the code included.
        variables["oauth_consent_client_secret"] = (
            "made-up-wrong-client-secret-00000000"
        )
    else:
        oauth_stand_in.state.account = fake_oauth.OTHER_ACCOUNT
    went_well, printed, _person = play(
        tmp_path, oauth_stand_in, variables, *arguments, person=person
    )
    assert went_well is not fails, printed
    # The task that was given the values showed nothing of its own.
    assert "censored" in printed or "no_log: true" in printed
    assert "made-up-wrong-client-secret-00000000" not in printed
    if scenario == "a wrong secret":
        assert "authorization code grant: HTTP 401 (invalid_client)" in printed
    if scenario == "a consent":
        # The token is where the caller put it, and nowhere in what was printed (``play``).
        assert kept(variables) in oauth_stand_in.state.refresh_tokens


def test_keeps_values_out_of_sight_every_task_that_touches_a_value_is_no_log():
    hidden = [task for task in tasks() if task.get("no_log") is True]
    assert [task["name"] for task in hidden] == [
        "Ask for consent, exchange the code and check the scopes and the account",
        "Hand the refresh token and the granted scopes to the caller",
    ]
    touching = [
        task for task in tasks() if any(name in json.dumps(task) for name in VALUED)
    ]
    assert touching == hidden[:1]
    # The token is read from what the hidden task registered by the one other hidden task. No
    # other task names it, and none of them is hidden, so a refusal can be read.
    for task in tasks():
        if task not in hidden:
            assert "no_log" not in task
            assert "refresh_token" not in json.dumps(task), task["name"]
    assert hidden[0]["failed_when"] is False
    assert hidden[0]["register"] == "oauth_consent_asked"
    assert sorted(hidden[1]["ansible.builtin.set_fact"]) == [
        "oauth_consent_granted_scopes",
        "oauth_consent_refresh_token",
    ]


def test_keeps_values_out_of_sight_the_roles_arguments_mark_each_value_and_none_has_a_default():
    with open(os.path.join(ROLE, "defaults", "main.yml"), encoding="utf-8") as stream:
        defaults = yaml.safe_load(stream)
    for name in VALUED:
        assert options()[name].get("no_log") is True, name
        assert options()[name].get("required") is True, name
        assert "default" not in options()[name], name
        assert name not in defaults, name
    assert sorted(
        name for name, option in options().items() if option.get("no_log")
    ) == sorted(VALUED)
    # What has a default in the arguments has the same one in defaults/main.yml, and nothing else.
    assert defaults == {
        name: option["default"]
        for name, option in options().items()
        if "default" in option
    }


def test_keeps_values_out_of_sight_the_roles_arguments_are_the_modules_under_the_roles_name():
    module = oauth_consent.argument_spec()
    assert sorted(options()) == sorted("oauth_consent_%s" % name for name in module)
    for name, option in module.items():
        ours = options()["oauth_consent_%s" % name]
        assert ours["type"] == option["type"], name
        assert ours.get("required", False) == option.get("required", False), name
        assert ours.get("default") == option.get("default"), name
    call = [task for task in tasks() if "richard_lynch.litellm.oauth_consent" in task][
        0
    ]
    assert call["richard_lynch.litellm.oauth_consent"] == {
        name: "{{ oauth_consent_%s }}" % name for name in module
    }


def test_runs_on_the_controller_the_module_is_delegated_to_localhost_and_runs_once():
    call = [task for task in tasks() if "richard_lynch.litellm.oauth_consent" in task][
        0
    ]
    assert call["delegate_to"] == "localhost"
    for task in tasks():
        assert task.get("run_once") is True, task["name"]


def test_runs_on_the_controller_a_play_on_two_hosts_asks_once_and_both_get_the_facts(
    oauth_stand_in, tmp_path
):
    variables = given(oauth_stand_in, tmp_path)
    went_well, printed, _person = play(
        tmp_path, oauth_stand_in, variables, hosts="one,two,"
    )
    assert went_well, printed
    assert oauth_stand_in.state.calls.count(("GET", "/authorize")) == 1
    assert len(oauth_stand_in.state.forms) == 1
    assert kept(variables, "one") == kept(variables, "two")
    assert kept(variables, "one") in oauth_stand_in.state.refresh_tokens
    assert "one has 4 scopes" in printed and "two has 4 scopes" in printed


@pytest.mark.parametrize(
    ("what", "said"),
    [
        (
            "that it stores nothing",
            "The role itself stores nothing and discards the access token.",
        ),
        ("whose job keeping the token is", "keeping it is the caller's job"),
        (
            "the fact the token is in",
            "| `oauth_consent_refresh_token` | The refresh token.",
        ),
        (
            "the other variable that holds it",
            "and `oauth_consent_asked`, which is what the role's",
        ),
        ("that a token not stored is gone", "a token that is not stored then is gone"),
        (
            "that no fact is set otherwise",
            "In check mode, and after a refusal, neither fact is set.",
        ),
        ("where it runs", "The role runs its one module call on `localhost` and once"),
        (
            "what check mode does",
            "it listens on nothing, opens nothing and sends nothing",
        ),
        ("what check mode proves", "It proves nothing about the client, the provider"),
        (
            "what is accepted",
            "exactly one `GET` on the redirect URI's path whose `state` is",
        ),
        ("the file's permissions", "mode `0600` in a directory of mode `0700`"),
        (
            "that the file is removed",
            "is removed when the step ends, also when it fails",
        ),
        (
            "that the address is not printed",
            "The address is never printed through Ansible.",
        ),
        (
            "that a file is never overwritten",
            "Something at its path is never overwritten.",
        ),
        ("that a directory is not changed", "The role does not change it."),
        (
            "who can see the address in argv",
            "other users of the controller can see it while that",
        ),
        (
            "that no scope in the answer is refused",
            "an answer without a `scope` is refused",
        ),
        ("that the address must be verified", "`email_verified` is true"),
        ("that no claim is refused too", "the role fails closed there"),
        (
            "who cannot use the role",
            "A provider that never sends the claim cannot be used",
        ),
        ("that neither address is said", "Neither address is said."),
        (
            "what is left at the provider",
            "The role discarded them and revoked nothing.",
        ),
        ("Google's own parameters", "access_type: offline"),
        ("Google's other parameter", "prompt: consent"),
        ("that every reason is said at once", "Every reason is said at once"),
        ("which redirect host to use", "Use `127.0.0.1` rather than `localhost`"),
        ("what an error holds", "It never repeats an answer."),
        ("that a secret is not looked up", "the role never looks a secret up itself"),
        ("that whole declarations can be given", "Other fields are ignored"),
        (
            "that a server needs its list of tools",
            "it never passes a server with nothing checked",
        ),
    ],
)
def test_documents_what_a_user_of_the_role_has_to_know(what, said):
    assert said in " ".join(readme().split()), what


def test_documents_every_variable_with_its_default():
    text = readme()
    for name, option in options().items():
        default = option.get("default", "none")
        shown = {True: "`true`", False: "`false`", "none": "none"}.get(
            default if isinstance(default, (bool, str)) else None,
            "`%s`" % json.dumps(default),
        )
        assert "| `%s` | %s |" % (name, shown) in text, name


def test_documents_the_reports_the_readme_shows_are_what_a_run_prints(
    oauth_stand_in, tmp_path
):
    text = readme()
    params = {
        "client_id": fake_oauth.CLIENT_ID,
        "client_secret": fake_oauth.CLIENT_SECRET,
        "authorization_url": oauth_stand_in.authorization_url,
        "token_url": oauth_stand_in.token_url,
        "userinfo_url": oauth_stand_in.userinfo_url,
        "redirect_uri": "http://127.0.0.1:8765/callback",
        "scopes": list(SCOPES),
        "expected_account": fake_oauth.ACCOUNT,
        "url_file": "/home/you/.cache/oauth-consent/url.txt",
        "open_browser": True,
        "extra_authorization_params": {},
        "timeout": 300,
        "http_timeout": 10,
        "validate_certs": True,
        "servers": SERVERS,
        "tool_scopes": TOOL_SCOPES,
    }
    look = oauth_consent.carried_out(oauth_consent.Run(params, True))
    assert look["failure"] == ""
    port = fake_oauth.free_port()
    params.update(
        redirect_uri="http://127.0.0.1:%d/callback" % port,
        url_file=str(tmp_path / "c" / "url.txt"),
    )
    person = fake_oauth.Person(params["url_file"])
    apply = oauth_consent.carried_out(
        oauth_consent.Run(params, False, lambda url: True)
    )
    person.join(15)
    assert apply["failure"] == ""
    shown = text.split("```text\n")
    assert shown[1].partition("```")[0].splitlines() == look["report"]
    assert shown[2].partition("```")[0].splitlines() == [
        line.replace("port %d " % port, "port 8765 ") for line in apply["report"]
    ]


def test_documents_each_refusal_the_readme_names_is_one_the_module_makes(
    oauth_stand_in, tmp_path
):
    text = " ".join(readme().split())
    state = oauth_stand_in.state
    state.grants, state.gives_refresh = ["openid", "email", READ], False
    state.account = fake_oauth.OTHER_ACCOUNT
    params = {
        "client_id": fake_oauth.CLIENT_ID,
        "client_secret": fake_oauth.CLIENT_SECRET,
        "authorization_url": oauth_stand_in.authorization_url,
        "token_url": oauth_stand_in.token_url,
        "userinfo_url": oauth_stand_in.userinfo_url,
        "redirect_uri": "http://127.0.0.1:%d/callback" % fake_oauth.free_port(),
        "scopes": list(SCOPES),
        "expected_account": fake_oauth.ACCOUNT,
        "url_file": str(tmp_path / "c" / "url.txt"),
        "open_browser": False,
        "extra_authorization_params": {},
        "timeout": 20,
        "http_timeout": 10,
        "validate_certs": True,
        "servers": SERVERS,
        "tool_scopes": TOOL_SCOPES,
    }
    person = fake_oauth.Person(params["url_file"])
    result = oauth_consent.carried_out(oauth_consent.Run(params, False))
    person.join(15)
    assert len(result["refusals"]) == 4
    named = [
        "no refresh token came back",
        "the scope <scope> was asked for and not granted",
        "the consent was given by another account than the expected one",
        "server <name>: the tool <tool> needs the scope <scope>, which the token was not granted",
    ]
    for refusal, phrase in zip(result["refusals"], named):
        general = refusal.replace(WRITE, "<scope>").replace("example_tools", "<name>")
        assert general.replace("add_thing", "<tool>").startswith(phrase), refusal
        assert phrase in text, phrase
