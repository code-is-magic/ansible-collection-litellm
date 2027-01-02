<!-- Seeded by template-core: yours. -->

# richard_lynch.litellm

Roles that deploy and configure a [LiteLLM](https://docs.litellm.ai/) gateway: they
declare what the gateway serves and which keys may use it. The roles for MCP servers never change or
remove what is already there; `virtual_keys` changes and removes the keys its declaration names, and
no other.

## Install a release

Pin `richard_lynch.litellm` in your own requirements. With a configured Galaxy v3
server named `private`, install the release through its group endpoint.

```sh
ansible-galaxy collection install richard_lynch.litellm:1.2.0 --server private -p ./collections
```

A public Galaxy import can finish later than the internal release. Check the
destination before relying on a particular version. If your registry is unavailable,
use the original archive from [GitHub Releases](https://github.com/code-is-magic/ansible-collection-litellm/releases)
in an empty directory. Stop on any checksum mismatch.

```sh
gh release download v1.2.0 --repo code-is-magic/ansible-collection-litellm --pattern '*.tar.gz' --pattern SHA256SUMS
sha256sum --check --strict SHA256SUMS
ansible-galaxy collection install ./richard_lynch-litellm-1.2.0.tar.gz -p ./collections --offline
```

Keep the registry token in your approved credential store. Never put it in the
requirements file or a command line. Installing this collection requires no
LiteLLM administrator credentials.

## What is in it

| Kind | Name | What it does |
| --- | --- | --- |
| role | [`litellm`](roles/litellm/README.md) | Deploys LiteLLM, Postgres and Open WebUI as a Docker Compose stack, with optional Redis. |
| module | `mcp_calls` | What its entrypoint `mcp_calls` calls: whether MCP servers answer through the gateway. `ansible-doc richard_lynch.litellm.mcp_calls` |
| role | [`config_mcp`](roles/config_mcp/README.md) | Registers MCP servers in the gateway and grants each to named keys, through an access group per server. Additive only, with a check mode that writes nothing, a look at which other records mention a server (a read of the gateway's lists, not a snapshot), and a proof of each grant after an apply. It does not promise that nobody else reaches a server: its README lists [every way to a server and whether it is read](roles/config_mcp/README.md#every-way-to-a-server), and every report ends with what is not looked at. |
| module | `mcp_servers` | What the role calls. `ansible-doc richard_lynch.litellm.mcp_servers` |
| role | [`oauth_consent`](roles/oauth_consent/README.md) | Gets a refresh token from a person's consent, on the controller: the OAuth 2.0 authorization code flow with PKCE on a loopback redirect. It returns the token to the caller in one hidden fact and stores nothing. It refuses unless a refresh token came back, every requested scope was granted and the account is the expected one with a verified address. With `--check` it listens on nothing, opens nothing and sends nothing. |
| module | `oauth_consent` | What the role calls. `ansible-doc richard_lynch.litellm.oauth_consent` |
| role | [`oauth_mcp_seed`](roles/oauth_mcp_seed/README.md) | Stores a person's upstream token in the gateway, for the gateway user who owns the agent keys and for servers the gateway already serves. Before it stores, it redeems each refresh token, checks its account, and fails, naming the server, the tool and the scope, when an allowed tool needs a scope the token was not granted. Providers that rotate refresh tokens are [not supported](https://github.com/code-is-magic/ansible-collection-litellm/issues/13): the play stops on one. It stores through a short-lived seeding key that it always deletes, and fails when that key is not established gone. With `--check` it sends the gateway nothing that writes. |
| module | `mcp_oauth_seed` | What the role calls. `ansible-doc richard_lynch.litellm.mcp_oauth_seed` |
| role | [`oauth_mcp_readback`](roles/oauth_mcp_readback/README.md) | Proves, with the keys themselves, what each key reaches: a granted key lists at least one tool and none outside the server's allow-list, every other key is refused the server for lack of access, and no key reaches the credential route. It takes no master key, writes nothing and runs in full with `--check`. A pair that could not be judged is a failure. |
| module | `mcp_oauth_readback` | What the role calls. `ansible-doc richard_lynch.litellm.mcp_oauth_readback` |
| role | [`oauth_mcp_probe`](roles/oauth_mcp_probe/README.md) | Calls named tools on the upstream MCP server itself, past the gateway, and reports the JSON-RPC error's code of each answer, so a call refused for want of a person's confirmation (`-32021`) is told apart from every other HTTP 400. The calls are real: it is for proving refusals. It never answers a request for confirmation. With `--check` it sends no call. |
| module | `mcp_upstream_probe` | What the role calls. `ansible-doc richard_lynch.litellm.mcp_upstream_probe` |
| role | [`virtual_keys`](roles/virtual_keys/README.md) | Declares virtual keys: each with the models it may call, and a budget, rate limits, an expiry and routes when you name them. The caller brings each value from its own secret store. A key is found by its alias, changed only in a declared field, and removed when declared absent. It refuses, with nothing written, an alias that is there with another value and a key without a list of models. After an apply it proves with the key itself that each declared model is let through, and that a model it is not declared and an admin route are refused. It does not call a model or run into a limit. With `--check` it writes nothing. |
| module | `virtual_keys` | What the role calls. `ansible-doc richard_lynch.litellm.virtual_keys` |

The deployment role and the gateway management roles can be used independently.

What a role is given, a master key or a key's value included, reaches the host as the arguments of
its module, as with any Ansible module. With Ansible's default transport they are in a temporary
file there while the task runs;
[pipelining](https://docs.ansible.com/ansible/latest/reference_appendices/config.html#ansible-pipelining)
avoids it.

## MCP servers that act as a person

Some MCP servers act as a person (OAuth authorization code, such as a mail or a calendar server):
the gateway holds that person's refresh token, per gateway user and server, and uses it for every
call of a key of that user. `config_mcp` is for servers that need no such sign-in. For those that
do, four roles each do one step. They share no state: the caller's play carries what one gives to
the next, and supplies every address, name and secret value.

1. **Consent, on the controller.** [`oauth_consent`](roles/oauth_consent/README.md) asks the person
   at a browser, and sets the refresh token as a hidden fact only when every requested scope was
   granted and the account is the expected one.
2. **The caller stores the token.** In the very next task, with `no_log`, put
   `oauth_consent_refresh_token` in your own secret store. No role here keeps it; a token that is
   not stored then is gone with the play.
3. **Seed, with its scope check.** [`oauth_mcp_seed`](roles/oauth_mcp_seed/README.md) is given the
   token from your store. It checks the token's account, and that it was granted every scope the
   allowed tools need, before the gateway is asked anything. Then it stores the token for the user
   who owns the agent keys, through a seeding key it deletes. The servers must already be declared
   in the gateway, in its `config.yaml` or its database.
4. **Read back.** [`oauth_mcp_readback`](roles/oauth_mcp_readback/README.md) proves with each key
   what it reaches. Run it after every seed, and again whenever a key or a grant changes.
5. **Probe, when a call fails with HTTP 400.** A gateway shows every refusal of the upstream as
   the same HTTP 400. [`oauth_mcp_probe`](roles/oauth_mcp_probe/README.md) calls the tool upstream
   and reports the JSON-RPC error's code, which says whether the upstream wants a person's
   confirmation (`-32021`) or something else is wrong. Its calls are real: read its README first.

Steps 1 and 2 are needed once for an account, and again when the token is revoked or a scope is
added. Steps 3 and 4 can be run again at any time; `--check` on step 3 checks the token and the
scopes and writes nothing to the gateway.

A server is always named by its `name` and a `server_id` that the caller pins, so the roles work
for a server that exists only in the gateway's `config.yaml`. Each role's README says what it has
and has not been tried against: the tests run against stand-ins, never a real gateway, OAuth server
or upstream.

## Requirements

- ansible-core 2.19 or newer on the controller, Python 3.11 or newer on the host a role runs on.
- `community.docker` and `richard_lynch.common`, which only `litellm` uses. They are dependencies of the
  collection, so installing it installs them, and what they depend on, whichever role you run.
- A LiteLLM gateway with a database for the management roles. The requests follow the admin API of LiteLLM v1.112.2.
- `oauth_consent` runs on the controller and needs a browser there, or a way to open an address
  from a file on it. `oauth_mcp_probe` needs a host that reaches the upstream MCP server and its
  authorization server.

## Checked and released

[docs/template/ansible.md](../docs/template/ansible.md) says how the collection is checked and
released. Its unit tests run the modules and the roles against stand-ins: for the gateway's admin
API (`tests/unit/conftest.py`), for an OAuth server (`tests/unit/fake_oauth.py`) and for an upstream
MCP server (`tests/unit/fake_upstream.py`). Nothing in them reaches a real one.

## Licence

GPL-3.0-or-later. The text is in [LICENSE](LICENSE).
