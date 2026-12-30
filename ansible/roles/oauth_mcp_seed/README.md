# oauth_mcp_seed

Store a person's upstream OAuth token in a [LiteLLM](https://docs.litellm.ai/) gateway, for the
gateway user who owns the agent keys.

An MCP server that acts as a person (OAuth authorization code, such as a mail or a calendar
server) needs that person's token. The gateway keeps it per user and server and finds it by the
user of the key that calls. This role puts a token you already hold there, and checks it first:

- **Checks before it stores.** Each refresh token is redeemed, and the account it belongs to must
  be the one you expect. Neither account is ever printed.
- **No rotating refresh tokens.** [A provider that replaces the refresh token each time it is
  redeemed is not supported](#a-provider-that-rotates-refresh-tokens): the play stops on it.
- **Checks the scopes.** You say which scopes each tool needs. If an allowed tool needs a scope
  the token was not granted, the play fails before anything is stored, and the failure names the
  server, the tool and the scope. A token whose scopes cannot be read fails.
- **Stores through a short-lived key.** The gateway stores a credential for the user of the key
  that asks, so the master key cannot do it. The role makes a seeding key for the user, stores
  with it, and always deletes it. A key that is not established gone fails the play.
- **Looks before it changes.** `--check` sends the gateway nothing that writes.
- **Fails closed.** A check that could not be made is a failure, never a skip.

It never registers or changes a server. A server is declared in the gateway's `config.yaml` or
added through its API by other tooling. Getting the refresh token in the first place is
[`oauth_consent`](../oauth_consent/README.md)'s job, and proving what each key then reaches is
[`oauth_mcp_readback`](../oauth_mcp_readback/README.md)'s.

## Usage

Run it on the gateway's own host, against the gateway's loopback address, or on any host that
reaches the gateway over `https://`. That host also has to reach the OAuth server's token and
userinfo addresses.

```yaml
- name: Seed the token for the user who owns the agent keys
  hosts: gateway
  tasks:
    - name: Check the token and store it
      ansible.builtin.include_role:
        name: richard_lynch.litellm.oauth_mcp_seed
      vars:
        oauth_mcp_seed_api_url: http://127.0.0.1:4000
        oauth_mcp_seed_master_key: "{{ gateway_master_key }}"
        oauth_mcp_seed_user_id: agent-key-owner
        oauth_mcp_seed_servers:
          - name: example_mail
            server_id: example-mail
            allowed_tools: [search_threads, get_thread]
            scopes: ["https://mail.example.com/auth/mail.readonly"]
            credential: mail
        oauth_mcp_seed_credentials:
          mail:
            client_id: "{{ oauth_client_id }}"
            client_secret: "{{ oauth_client_secret }}"
            refresh_token: "{{ oauth_refresh_token }}"
            token_url: https://auth.example.com/token
            userinfo_url: https://auth.example.com/userinfo
            account: user@example.com
        oauth_mcp_seed_tool_scopes:
          example_mail:
            search_threads: ["https://mail.example.com/auth/mail.readonly"]
            get_thread: ["https://mail.example.com/auth/mail.readonly"]
```

Where the master key, the client secret and the refresh token come from is yours to decide: the
role never looks a secret up. The role is provider-neutral. For Google Workspace, as an example,
`token_url` is `https://oauth2.googleapis.com/token` and `userinfo_url` is
`https://openidconnect.googleapis.com/v1/userinfo`, and the consent must have included the `email`
scope for the account to be readable.

## Variables

| Variable | Required | What it is |
| --- | --- | --- |
| `oauth_mcp_seed_api_url` | yes | The gateway's address. It must be `https://`, or `http://` on a loopback host (`127.0.0.1`, `::1`, `localhost`): run the role on the gateway's own host against loopback, or over https. Any other address is refused before anything is sent, and there is no way to turn that off. |
| `oauth_mcp_seed_master_key` | yes | The gateway's master key. It reads the list of servers, and makes and deletes the seeding key. Marked `no_log`. |
| `oauth_mcp_seed_user_id` | yes | The gateway user the tokens are stored for: the user who owns the keys that are to reach the servers. It must not be an admin of the gateway; see [the seeding key](#the-seeding-key). |
| `oauth_mcp_seed_servers` | yes | The servers to seed. See below. |
| `oauth_mcp_seed_credentials` | yes | What each credential name stands for. See below. Marked `no_log`. |
| `oauth_mcp_seed_tool_scopes` | yes | The scopes each tool needs: server name, then tool name, then a list of scopes. An empty list says a tool needs none. |
| `oauth_mcp_seed_key_lifetime` | no | How long the seeding key lasts if it is not deleted. A number and one of `s`, `m`, `h`, `d`. One hour at most. Default `15m`. |
| `oauth_mcp_seed_timeout` | no | Seconds to wait for each answer, of the gateway and of the OAuth server. Default 30. |
| `oauth_mcp_seed_validate_certs` | no | Whether certificates are checked. Default true. |

Each entry of `oauth_mcp_seed_servers`:

| Field | What it is |
| --- | --- |
| `name` | The server's name in the gateway. |
| `server_id` | The server's id in the gateway: the id pinned in its `config.yaml`, or the one the gateway gave. Letters, digits, hyphens and underscores. |
| `allowed_tools` | The tools the gateway serves of it. Required, and at least one: each needs an entry in `oauth_mcp_seed_tool_scopes`. A server without a list of its tools is refused before anybody is asked anything, since the scope of no tool of it could be checked. |
| `scopes` | The scopes the gateway is told the stored token has. At least one, and each must have been granted to the token. |
| `credential` | The name of an entry of `oauth_mcp_seed_credentials`. A name, never a value. |

Each entry of `oauth_mcp_seed_credentials` has `client_id`, `client_secret`, `refresh_token`,
`token_url` (where the refresh token is redeemed), `userinfo_url` (which says whose the token is)
and `account` (the account the token must belong to, compared with the `email` userinfo gives,
without regard to case). All six are required. Both addresses must be `https://`, or `http://` on
a loopback host. Several servers may name one credential: it is redeemed once.

The `email` counts only when the userinfo answer says `email_verified` is true (the boolean, or
the text `"true"`). An answer that says anything else, or has no `email_verified` at all, fails
the play: the account could not be established. A provider that never sends the claim cannot be
used with this role.

## What a run does, in order

1. **Checks what you declared.** Names and ids are unique, every credential name resolves, every
   address is `https://` or loopback, the lifetime is an hour at most. Nobody is asked anything
   before this passes.
2. **Redeems each refresh token** and reads whose it is. The account must be the expected one.
   The refresh token is redeemed with `--check` too: that is a `POST` to the OAuth server by
   protocol, it yields a short-lived access token, and it stores nothing anywhere at a provider
   that does not rotate refresh tokens. At one that does, the run stops here
   ([below](#a-provider-that-rotates-refresh-tokens)).
3. **Checks the scopes**, before the gateway is asked anything. For each allowed tool, every
   scope `oauth_mcp_seed_tool_scopes` gives it must be among the scopes the token was granted. An
   allowed tool with no entry fails, and so does a server with no entry. Each scope in a server's
   `scopes` must have been granted too.
4. **Reads the gateway's list of servers.** Every declared `server_id` must be in it, under the
   declared name. See [below](#a-server-that-exists-only-in-configyaml).
5. With `--check` it stops here, and says what an apply would seed.
6. **Makes the seeding key**, with the master key.
7. **Stores each server's credential** with the seeding key: the access token, the refresh token,
   how long the access token lasts and the server's scopes. The gateway must answer that it holds
   a credential.
8. **Deletes the seeding key, always**, whatever became of steps 6 and 7, and establishes that it
   is gone.

A seed is a real write, and the gateway does not show whose token it holds. So the role does not
try to tell whether a seed is needed: it stores the checked token again and reports `changed` on
every apply. After an apply the stored token is the checked one by construction, whatever was
there before.

## A provider that rotates refresh tokens

Some OAuth servers answer a redeem with a new refresh token, and the one that was sent stops
working. Providers that rotate refresh tokens are not supported
([the follow-up](https://github.com/code-is-magic/ansible-collection-litellm/issues/13)). The role cannot hand a new token back to your secret store, so it does not go on with
one:

- The role notes that the answer carried another refresh token than the one it sent, and drops
  it. The replacement is in nothing the role prints or returns.
- The play stops before the gateway is asked anything, with `--check` too, and names the
  credential: `credential <name>: the OAuth server replaced the refresh token when it was
  redeemed`.
- **The redeem has happened by then.** At such a provider the refresh token you hold may no longer
  work, after a look with `--check` as after an apply. Run the consent again, and do not use this
  role with that provider.

An answer that carries the same refresh token back is not a replacement, and passes.

## A server that exists only in `config.yaml`

The role addresses a server by the `server_id` you pin, so it works for a server that is only in
the gateway's `config.yaml` and not in its database. Step 4 expects such a server in the gateway's
list of servers (`GET /v1/mcp/server`, asked with the master key) under its pinned id:

- the id is listed under the declared name: the server is seeded;
- the id is listed under another name: the play fails, since that is not the server you declared;
- the id is not listed: the play fails.

That a config-only server is in that list under its pinned id is read from LiteLLM's source and
not tested against a real gateway: LiteLLM v1.112.2 builds the list from its registry, which holds
the servers of `config.yaml` beside those of the database. If a gateway should leave such a server
out, this role fails closed rather than seed a server it cannot see. Storing a credential for a
config-only server under a pinned id, with a key limited to that id, did work on a real gateway.

## The seeding key

The gateway's credential route stores for the user of the key that asks and takes no user, so the
role needs a key of `oauth_mcp_seed_user_id`. It makes one for the length of one task and never
shows it: the key's value is not returned, not registered, not logged and in no error. What bounds
it:

- **Whose it is.** It is a key of `oauth_mcp_seed_user_id`. That user must not be an admin of the
  gateway, because the gateway lets an admin's key reach more than the key's own limits say. The
  role does not check that: how this LiteLLM version shows a user's role is not verified here, and
  the role already holds the master key. Pass the plain user who owns the agent keys.
- **What it reaches.** Its `allowed_routes` are `/v1/mcp/server` and what is under it. That is the
  gateway's server-management prefix, which holds the credential routes and is wider than the
  credential routes of the seeded servers. It is kept because it is the one value proven against a
  real LiteLLM v1.112.2; an exact path per server is not tested, and a guess that breaks the seed
  would be worse. Its own permissions name the seeded server ids only. It has no model
  (`no-default-models`: an empty list would mean every model).
- **How long it lasts.** `oauth_mcp_seed_key_lifetime`, 15 minutes by default. One hour at most.
- **That it is deleted.** The same module call deletes it, also when the seed failed or the module
  itself broke.

### How the role knows the key is gone

A refusal alone is not proof: a key the route never let in is refused there whether it exists or
not. So the key counts as gone in one of two ways only:

- the gateway confirmed the delete, the key had been seen to be admitted to the credential route
  (a store with it got past the door), and presented once more with an empty body it is refused
  (401 or 403); or
- in every other case (the delete was not confirmed, the key was never seen admitted, or it could
  not be presented), the gateway's list of keys, read with the master key, shows no key of that
  name and no key with the seeding key's id (the gateway makes a key's id from its value, so a
  key that is left is found also when its row shows no name).

When the key's value was never read (the gateway did not say whether it made the key), there is
the name alone to look for. A list that holds any key without a name then does not show that the
key is gone, and the run says so.

A key that still gets past the door after the delete is never taken for gone. When neither way
establishes it, the play fails with `seeding key not deleted`, naming the key and its lifetime,
even when the seed itself worked:

```text
seeding key not deleted: the key called oauth-seed-20260102T030405-1a2b3c4d still gets past the
door of the credential route: ... Delete it in the gateway now, by that name. It was made to last
15m, ...
```

Delete the key by that name in the gateway (its admin UI, or `POST /key/delete` with
`key_aliases`). Until it is gone or has run out, it can replace the stored credential of each
seeded server for its user.

### A run that is ended from outside

A run that is told to end (`SIGTERM`, `SIGHUP`) before it asks the gateway for the key starts no
further request, and fails with `The run was ended from outside (signal <n>) before it was done`.

From the request that makes the key on, such a signal is only recorded, wherever it comes: while
that request is under way, right after it, while a credential is stored or while the key is
deleted. The run starts no further store, deletes the key (by its value when the gateway gave it,
by its name otherwise) and looks whether it is gone. Then it fails with the same words and with
what became of the key: that it is gone, or `seeding key not deleted`.

A run that is killed outright (`SIGKILL`, a host that goes down) cannot clean up. What it leaves behind is one key of
`oauth_mcp_seed_user_id` whose name begins `oauth-seed-`, followed by the UTC time it was made
and eight random characters. It lasts `oauth_mcp_seed_key_lifetime` at most, 15 minutes by
default. Look for keys of that prefix in the gateway and delete them.

If the gateway does not say whether it made the key at all (no answer, an error of its own, or an
answer that cannot be read), the key's value was never read. The role then sends a delete by the key's name and reads the list
of keys for it. Nothing is seeded in that run, and it fails either way; it says whether a key of
that name is still listed.

## What a run reports

```text
credential mail: the refresh token was redeemed and is of the expected account
scopes: every scope that an allowed tool needs, and every scope a server declares, was granted to its token
seeding key oauth-seed-20260102T030405-1a2b3c4d: made for the user agent-key-owner, to last 15m, let reach the gateway's server-management routes (/v1/mcp/server and under) and, of the servers, the declared ones only
server example_mail (example-mail): seeded for the user agent-key-owner, with the token of the credential mail
seeding key oauth-seed-20260102T030405-1a2b3c4d: deleted (the delete answered HTTP 200) and proved gone: it was admitted to the credential route before, and presented once more it is refused (HTTP 401)
A seed is a real write: an apply stores each credential again and reports changed every time, whatever was stored before. The gateway does not show whose token it holds.
```

A line that begins `REFUSED:` or `WRONG:` is a failure, and the play stops after the report.

### What it returns

The role sets no fact. What the module returned is in `oauth_mcp_seed_seeded`, which the role
registers, and it holds no value: `report` (the lines above), `failure` (empty when all went
well), `seeded` (the names of the servers a credential was stored for), `would_seed` (the same
for a look with `--check`), `seeding_key` (the name of the key the run asked for, never its
value; empty when it asked for none) and `seeding_key_gone` (true only when this run established
that the key it asked for is not there; false in a run that asked for none, such as a look).

When the gateway refuses to make the key (HTTP 4xx), none was made. The role sends a delete by the
key's name all the same, since not every 4xx is the gateway's own, and fails saying that the
gateway refused. Only a list of keys that shows a key of that name afterwards makes it
`seeding key not deleted`.

| The failure says | What to do |
| --- | --- |
| `the tool <tool> needs the scope <scope>, which the token was not granted` | Run the consent again with that scope, or take the tool out of the server's allow-list in the gateway and here. |
| `the tool <tool> has no entry in tool_scopes` | Say which scopes the tool needs. `[]` says it needs none. |
| `allowed_tools is empty` | Name the tools the gateway serves of the server. |
| `the OAuth server replaced the refresh token when it was redeemed` | The provider rotates refresh tokens, which is not supported. The token you hold may no longer work: run the consent again. See [above](#a-provider-that-rotates-refresh-tokens). |
| `the token's scopes could not be read` | The OAuth server's answer held no `scope`. The check cannot be made, so nothing is seeded. |
| `is not a token of the expected account` | The refresh token belongs to another account than `account`. Run the consent as the right account. |
| `credential <name>: ...` with an OAuth error | The OAuth server refused the refresh token (revoked, expired, wrong client). Run the consent again. |
| `shows no server with the declared server_id` | Declare the server in the gateway first, or correct the id. |
| `the gateway refused to store its credential` | Nothing was stored for that server. The seeding key was still deleted. |
| `did not confirm storing its credential` | The outcome is unknown. Run it again: a seed replaces what is there. |
| `seeding key not deleted` | Delete the named key in the gateway now. See above. |

## Security

- Run the role on the gateway's own host against loopback, or over `https://`. The master key and
  a person's refresh token go to the gateway, and the role refuses any address that would send
  them over the network in clear (`https://`, or `http://` on a loopback host). No redirect is
  followed, and no proxy and no netrc is used.
- The user must not be an admin of the gateway, and the role does not check that
  ([the seeding key](#the-seeding-key)).
- The seeding key reaches the gateway's server-management routes for at most its lifetime, never
  leaves the module, and is deleted by the run that made it.
- The one task that is given a value is `no_log` and is not let fail there. Two tasks after it
  print the report and stop the play; they are given no value. The module returns names and
  statuses only: never a key, a token, a client secret, an account, an answer of the gateway or of
  the OAuth server, or anything shaped like the id of a key.
- After a seed, run [`oauth_mcp_readback`](../oauth_mcp_readback/README.md). It proves that no
  agent key can reach the credential route, where a key could replace the stored token with
  another account's.

## What is not verified against a real gateway

The role was written from LiteLLM v1.112.2's behaviour as its source and a working private
deployment show it, and is tested against stand-ins for the gateway and the OAuth server
(`tests/unit/conftest.py`, `tests/unit/fake_oauth.py`), never real ones:

- that the gateway's list of servers shows a config-only server under its pinned id (source-read);
- a narrower `allowed_routes` for the seeding key (the exact credential paths);
- that `oauth_mcp_seed_user_id` is not an admin;
- that `POST /key/delete` deletes by `key_aliases`, used only when the gateway did not say whether
  it made the key. If it does not, that path still fails closed: the list of keys is read.

## Requirements

- ansible-core 2.19 or newer on the controller, Python 3.11 or newer on the host the role runs on.
- A LiteLLM gateway that already serves the servers. The requests follow LiteLLM v1.112.2.
