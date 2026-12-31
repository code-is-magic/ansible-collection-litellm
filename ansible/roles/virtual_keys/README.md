# virtual_keys

Declare the virtual keys of a [LiteLLM](https://docs.litellm.ai/) gateway: one key per client, with
the models it may call and the limits it has.

- **You bring the value.** Make the key's value and put it in your own secret store first, then
  hand it to the role from there. The role never makes one up, prints, returns or stores one.
- **A key is found by its alias.** It is added when it is not there, changed only in a field you
  declare, and removed when you declare it absent. Keys you do not name are never touched.
- **It refuses rather than guesses.** An alias that is there with another value stops the run
  before anything is written.
- **It proves the result** by asking the gateway with each key itself.
- **`--check` writes nothing** and says what an apply would change. A second run changes nothing.

## Usage

Run it on the gateway's own host, against the gateway's loopback address, or on any host that
reaches the gateway over `https://`.

```yaml
- name: Declare the gateway's keys
  hosts: gateway
  tasks:
    - name: One key per client
      ansible.builtin.include_role:
        name: richard_lynch.litellm.virtual_keys
      vars:
        virtual_keys_api_url: http://127.0.0.1:4000
        virtual_keys_master_key: "{{ gateway_master_key }}"
        virtual_keys_keys:
          - alias: client-a
            models: [small-model, embedding-model]
            refused_models: [large-model]
            max_budget: 20
            budget_duration: 30d
            rpm_limit: 60
            expires: "2030-01-31T00:00:00Z"
            allowed_routes: [llm_api_routes]
          - alias: client-gone
            state: absent
        virtual_keys_values:
          client-a: "{{ key_of_client_a }}"
```

A value begins `sk-` and has 13 or more plain characters after it. This makes one:

```sh
python3 -c 'import secrets; print("sk-" + secrets.token_urlsafe(32))'
```

Pipe that into your secret store, so that it is never on a screen or in a shell's history.

## Variables

| Variable | Required | What it is |
| --- | --- | --- |
| `virtual_keys_api_url` | yes | The gateway's address. It must be `https://`, or `http://` on a loopback host (`127.0.0.1`, `::1`, `localhost`). Any other is refused before anything is sent. |
| `virtual_keys_master_key` | yes | The gateway's master key, or the key of a proxy admin. Marked `no_log`. |
| `virtual_keys_keys` | yes | The keys. See below. |
| `virtual_keys_values` | yes | The value of each present key, by its alias. Marked `no_log`. `{}` when every key is absent. |
| `virtual_keys_rotate` | no | The aliases whose value this run replaces. See [A new value](#a-new-value). Default `[]`. |
| `virtual_keys_timeout` | no | Seconds to wait for each answer. Default 30. |
| `virtual_keys_validate_certs` | no | Whether the gateway's certificate is checked. Default true. |

Each entry of `virtual_keys_keys`:

| Field | What it is |
| --- | --- |
| `alias` | The key's name in the gateway. Letters, digits, dots, hyphens and underscores. |
| `state` | `present` (the default) or `absent`. |
| `models` | The models the key may call, as the gateway names them. A pattern (`openai/*`) and a model access group are names too. |
| `all_models` | `true` for a key that may call every model. A present key needs `models` or this, and not both. **No list, or an empty one, is refused**: the gateway would read it as every model. |
| `refused_models` | Models the proof must see refused. Name models the gateway serves and this key must not call. Default `[]`. |
| `max_budget` | What the key may spend, in US dollars. |
| `budget_duration` | After how long the budget starts again: `30d`, `1mo`. Without it the budget is for the key's whole life. |
| `tpm_limit`, `rpm_limit` | The most tokens, and requests, a minute. |
| `max_parallel_requests` | The most requests at one time. |
| `expires` | When the key stops working, as a moment with a time zone. The gateway takes a lifetime and not a moment, so one within five minutes counts as the same. One that has passed is refused. |
| `allowed_routes` | The groups of routes, or the routes, the key may ask. It must hold `llm_api_routes`, `llm_api_routes_without_mcp`, `openai_routes` or `/utils/token_counter`, because the proof asks the last. |

A limit you leave out is not declared: the role does not send it, and what the key holds there is
left alone and marked `(not declared)` in the report. So taking a limit out of the declaration does
not lift it. To lift one, declare another number, or remove the limit in the gateway.

## What a run reports

First what the gateway holds for each declared key, then what was done, then what it holds after
that, then the proof:

```text
key client-a: not there
done: add key client-a
key client-a: there; models embedding-model, small-model; max_budget 20.0; rpm_limit 60; not blocked
key client-a is let through for small-model
key client-a is let through for embedding-model
key client-a is refused a-model-that-no-key-is-declared
key client-a is refused large-model
key client-a is refused an admin route (HTTP 403)
```

A line that begins `WRONG:` is a failure, and the play stops with every one of them in its message.
`it also has ...` names what else the key holds that decides what it reaches: access groups,
permissions, a team or a user. The role does not declare those, and [refuses](#when-it-refuses) a
key that can get other models from them.

What the module returned is in `virtual_keys_result`, which the role registers. It holds no value:
`report`, `held` (the same as data, per key), `steps`, `problems`, `proved` and `failure`.

## What it establishes, and what it does not

After a run that did not fail, for each present key:

- The gateway holds a key with this alias and **your** value, and with every declared field.
- The key is let through for each declared model, and refused a made-up model name and each of
  `refused_models`.
- The key is refused one admin route (`GET /budget/list`), in the words LiteLLM has for that.
- Unless it is declared for every model: no access group of the key names a model, and the key has
  no team and no `config` of its own.

And for each absent key: the gateway lists no key with this alias.

It does **not** establish:

- **That a model answers.** The proof asks for a count of tokens (`POST /utils/token_counter`). The
  gateway checks the key and the model as for a completion, then counts by itself: no model is
  called and nothing is billed. A declared name the gateway does not serve passes too.
- **That the key is refused every other model.** Only the names asked are seen. What a declared
  pattern or model access group covers is not listed. Nor does the gateway's list of keys show a
  group it gives a key's user by a rule (`access_group_rules` in its settings). A model that comes
  from either is found when it is in `refused_models`.
- **That a limit is enforced.** The limits are read back, not run into.
- **That every admin route is refused.** One is asked.
- **Anything at all with `--check`.** It reads the list of keys and proves nothing.

## When it refuses

Nothing is written for any key when one of these holds:

| The report says | What to do |
| --- | --- |
| `it is there with another value than the one given` | Give the value the gateway has, or [rotate](#a-new-value). |
| `its value is there already, under another alias or none` | Give each key a value of its own, or remove the other key. |
| `it is blocked, and this does not unblock` | Somebody blocked it. Unblock it in the gateway, rotate it, or declare it absent. |
| `it can get models that are not declared from ...` | The key has an access group that names models, a team (whose model aliases add models) or a `config` of its own. Take the key out of it in the gateway. An access group without models, such as one of `config_mcp`, is fine. |
| `has no list of models` | Name the models, or declare `all_models`. |
| `the gateway does not show it as it has to` | The gateway's answer is not what LiteLLM v1.112.2 gives. Look at its version. |

A failure after something was written says what was done before it. Run the role again: it goes on
from what is there. Should the gateway store another value than it was sent, the run fails with
`key <alias>: it is there with another value than the one given`, and that key stays: remove it in
the gateway by its alias, or declare the alias absent for one run. A gateway with several workers can answer the proof from a cache for a moment
after a change. If only the proof failed right after one, run it again.

## A new value

Put the new value in your secret store, and name the alias for one run:

```sh
ansible-playbook keys.yml -e '{"virtual_keys_rotate": ["client-a"]}'
```

LiteLLM gives an existing key a new value only with an Enterprise licence, so the role **deletes the
key and adds it again** as declared. For that moment the client has no key. The old value stops
working, the spend starts at zero, and what the key held beside the declaration (a limit marked
`(not declared)`, access groups, permissions, a team, a user) is not carried over. An alias that
has the given value already is left alone. If [`config_mcp`](../config_mcp/README.md) grants the key
a server, its README says what to do
[after a key is rotated](../config_mcp/README.md#after-a-key-is-rotated).

## What is not verified against a real gateway

The role was tried once, by hand, against a throwaway LiteLLM v1.112.2 with made-up models: adding,
changing, rotating and removing keys, and the proof. Its tests run against a stand-in
(`tests/unit/conftest.py`), so another version of LiteLLM, or one with several workers, is not
covered.

Read from the source and not tried: a gateway with `disable_custom_api_keys` refuses every value a
caller brings, so this role cannot add a key there. A rotation there deletes the old key and then
fails.

## Values stay out of sight

The one task that is given a value is `no_log`, and is not let fail there, so nothing it holds is
printed. Two tasks after it print the report and stop the play, and are given no value. A value is
sent in a request's body or header, never in its address, and an error names the request and its
status alone. In reports the id of a key (the gateway makes it from the value) is hidden too.
Whatever looks like a key is hidden wherever it stands, so a long name with `sk-` in it, such as
`task-embedding-model`, is shown in part: `ta[hidden]`. Only the report is changed by that.

It must not run at the same time as another writer of the same keys.

## Requirements

- ansible-core 2.19 or newer on the controller, Python 3.11 or newer on the host the role runs on.
- A LiteLLM gateway with a database. The requests follow LiteLLM v1.112.2.
