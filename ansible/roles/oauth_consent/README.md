# oauth_consent

Get a refresh token from a person's consent, for MCP servers that act as that person.

Some MCP servers act as a person: the gateway holds a refresh token of that person's account and
uses it for every call. Somebody has to click "Allow" once to get that token. This role runs that
one step on the controller, where the person's browser is, and hands the refresh token to the
caller. It is the OAuth 2.0 authorization code flow with PKCE (S256) and a random `state`, on a
loopback redirect URI that you registered with the OAuth client.

- **Refuses what is not what was asked for.** No token is returned unless a refresh token came
  back, every requested scope was granted, the account is the expected one with a verified
  address and, when you give the servers, the scopes cover every tool they serve.
  [Each refusal says why](#when-it-refuses).
- **Stores nothing.** The role itself stores nothing and discards the access token. The refresh
  token is handed to the caller in one fact, and [keeping it is the caller's job](#keeping-the-token).
- **Prints no value.** Nothing a play prints holds the client's secret, the code, a token, the
  consent address or either account's address, at any verbosity.
- **Looks before it asks.** With `--check` it listens on nothing, opens nothing and sends
  nothing. It checks what it was given and reports what a run would ask for.
- **Provider-neutral.** The endpoints, the scopes and the provider's own parameters are yours to
  give. Google is [an example](#google-as-an-example), not a dependency.

## What a run does

1. It checks what it was given. An endpoint that is not `https://` (or `http://` on a loopback
   host) is refused, and so is a redirect URI that is not `http://` on `127.0.0.1` or `localhost`
   with a port and a path. With servers given, it also refuses when the scopes you ask for would
   not cover their tools, before anybody is asked anything.
2. It listens on 127.0.0.1, at the redirect URI's port only.
3. It writes the address to give consent at to the file you name, and opens it in a browser unless
   told not to. The file is created with mode `0600` in a directory of mode `0700`, and is removed
   when the step ends, also when it fails. The address is never printed through Ansible.
4. It accepts exactly one `GET` on the redirect URI's path whose `state` is this run's. Anything
   else is refused and waited past: another path, another or no `state`, another method. Each
   connection is handled by itself and is cut after ten seconds, so one that stalls holds up
   neither the real redirect nor the wait, which ends at its timeout whatever a connection does.
5. It exchanges the code at the token endpoint, with the client's secret and the PKCE verifier,
   and reads the account from the userinfo endpoint.
6. It refuses, or sets the two facts below.

## Use it

Run it in a play on the controller. The role runs its one module call on `localhost` and once,
whatever the play's hosts are: the person's browser is there, and one port takes one listener.

```yaml
- name: Get the refresh token for the MCP servers that act as a person
  hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - name: Ask for consent
      ansible.builtin.include_role:
        name: richard_lynch.litellm.oauth_consent
      vars:
        oauth_consent_client_id: "{{ my_oauth_client_id }}"
        oauth_consent_client_secret: "{{ my_oauth_client_secret }}"
        oauth_consent_authorization_url: https://auth.example.com/authorize
        oauth_consent_token_url: https://auth.example.com/token
        oauth_consent_userinfo_url: https://auth.example.com/userinfo
        oauth_consent_redirect_uri: http://127.0.0.1:8765/callback
        oauth_consent_scopes:
          - openid
          - email
          - https://scopes.example.com/things.read
          - https://scopes.example.com/things.write
        oauth_consent_expected_account: user@example.com
        oauth_consent_url_file: /home/you/.cache/oauth-consent/url.txt
        oauth_consent_servers:
          - name: example_tools
            allowed_tools: [list_things, add_thing]
        oauth_consent_tool_scopes:
          example_tools:
            list_things: [https://scopes.example.com/things.read]
            add_thing:
              - https://scopes.example.com/things.read
              - https://scopes.example.com/things.write
```

Where the client's id, its secret and the account's address come from is yours to decide: the
role never looks a secret up itself.

Once the token is in your store, [`oauth_mcp_seed`](../oauth_mcp_seed/README.md) checks it again
and puts it in the gateway, and [`oauth_mcp_readback`](../oauth_mcp_readback/README.md) proves
what each key then reaches.

### Keeping the token

After the role, two facts are set, and only when everything asked for was seen:

| Fact | What it holds |
| --- | --- |
| `oauth_consent_refresh_token` | The refresh token. A credential. |
| `oauth_consent_granted_scopes` | The scopes the token was granted, sorted. |

Hand the token to your own secret store in the next task, with `no_log`, and before anything else
can fail. The role keeps no copy, so a token that is not stored then is gone with the play, and
the person has to consent again. The module that writes to your store is yours; this one is made
up:

```yaml
    - name: Keep the refresh token in your own secret store
      my_namespace.my_collection.secret:
        name: mcp-refresh-token
        value: "{{ oauth_consent_refresh_token }}"
      no_log: true
```

Two variables hold the token until the play ends: the fact, and `oauth_consent_asked`, which is
what the role's module call registered. Print neither. A task that shows all of a host's
variables would show both.

In check mode, and after a refusal, neither fact is set.

### Google as an example

Google gives a refresh token only when the authorization request asks for offline access, and
gives one again for a client that was consented before only when the request forces the consent
page. Both are the provider's own parameters:

```yaml
        oauth_consent_authorization_url: https://accounts.google.com/o/oauth2/v2/auth
        oauth_consent_token_url: https://oauth2.googleapis.com/token
        oauth_consent_userinfo_url: https://openidconnect.googleapis.com/v1/userinfo
        oauth_consent_extra_authorization_params:
          access_type: offline
          prompt: consent
        oauth_consent_scopes:
          - openid
          - https://www.googleapis.com/auth/userinfo.email
          - https://www.googleapis.com/auth/gmail.readonly
```

On Google's consent page a person can untick a scope. The token then works for some tools and not
for others, which reads as a fault of the server. That is why a scope that was asked for and not
granted is a refusal here.

## The variables

`meta/argument_specs.yml` has every one with its type. Those without a default must be given.

| Variable | Default | What it is |
| --- | --- | --- |
| `oauth_consent_client_id` | none | The id of the OAuth client. |
| `oauth_consent_client_secret` | none | Its secret. Sent to the token endpoint only, in the body of the request. |
| `oauth_consent_authorization_url` | none | The provider's authorization endpoint, `https://`. |
| `oauth_consent_token_url` | none | The provider's token endpoint, `https://`. |
| `oauth_consent_userinfo_url` | none | The provider's userinfo endpoint, `https://`. |
| `oauth_consent_redirect_uri` | none | The redirect URI as it is registered with the client: `http://127.0.0.1:<port>/<path>`. |
| `oauth_consent_scopes` | none | The scopes to ask for. Every one must be granted. |
| `oauth_consent_expected_account` | none | The address of the account that has to consent. Never printed. |
| `oauth_consent_url_file` | none | The file the consent address is written to while the role waits. An absolute path on the controller. |
| `oauth_consent_open_browser` | `true` | Whether the address is opened in a browser. |
| `oauth_consent_extra_authorization_params` | `{}` | The provider's own parameters of the authorization request. |
| `oauth_consent_timeout` | `300` | Seconds to wait for the person. |
| `oauth_consent_http_timeout` | `30` | Seconds to wait for each answer of the token and userinfo endpoints. |
| `oauth_consent_validate_certs` | `true` | Whether those endpoints' certificates are checked. |
| `oauth_consent_servers` | `[]` | The MCP servers the token is for: each with its `name` and `allowed_tools`, at least one tool. Other fields are ignored, so the list you declare for the gateway can be given as it is. |
| `oauth_consent_tool_scopes` | `{}` | For each server, by name, the scopes each tool needs. |

`oauth_consent_extra_authorization_params` may not set what the request sets itself: `client_id`,
`redirect_uri`, `response_type`, `scope`, `state`, `code_challenge`, `code_challenge_method`.

## When it refuses

A refusal fails the play in the task `Stop unless consent was given as asked, or the run only
looked`, with the reason, and the report before it has a line that begins `REFUSED:` for each
reason. Every reason is said at once, so one round at the browser shows all that is wrong.

| What happened | What the refusal says |
| --- | --- |
| No refresh token came back. | `no refresh token came back`: the provider gave a token for now only. See what its authorization request needs. |
| A requested scope was not granted. | `the scope <scope> was asked for and not granted`, once for each. |
| The token answer names no scope. | It is not seen that every scope was granted. |
| Another account gave the consent. | `the consent was given by another account than the expected one`. Neither address is said. |
| Userinfo could not be read, or names no account. | `the account of the token could not be established`, with the step and the HTTP status. |
| The account's address is not verified. | The same, with `the account's address is not verified`. |
| An allowed tool needs a scope that was not granted. | `server <name>: the tool <tool> needs the scope <scope>, which the token was not granted`. |
| An allowed tool, or a server, has no entry in `oauth_consent_tool_scopes`. | The scope it needs is not known. An entry of `[]` says that a tool needs none. |
| A server has no `allowed_tools`. | `the allowed_tools of <name> is empty`. Nothing is listened on, opened or sent. |
| The person refused, or the provider did. | `Consent was not given`, with the provider's error code. |
| Nobody consented in time. | `No redirect with this run's state came within <n> seconds`. |
| The token endpoint did not give a token. | `The code was not exchanged for a token`, with the HTTP status and the provider's error code. |

**The token answer must name the scopes.** OAuth lets a provider leave `scope` out of its answer
when it granted exactly what was asked. The role does not take that on trust: an answer without a
`scope` is refused, since it cannot be seen what was granted.

**The account's address must be verified.** The account is the `email` of the userinfo answer,
and it counts only when the answer says `email_verified` is true (the boolean, or the text
`"true"`). An answer that says anything else is refused. So is an answer with no `email_verified`
at all: the role fails closed there, because a provider that lets an account claim an address it
does not hold would otherwise pass for someone else, and a check that could not be made is not a
pass. A provider that never sends the claim cannot be used with this role. Ask for the scopes
your provider needs to name the account, usually `openid` and `email`.

**A server needs its list of tools.** A server whose `allowed_tools` is empty or missing is
refused before anybody is asked: the role would have no tool of it to check, and it never passes a
server with nothing checked. Name the tools the gateway serves of it.

**After a refusal the provider may hold a grant all the same.** When the code was exchanged, the
provider issued tokens. The role discarded them and revoked nothing. Give consent again as asked,
or revoke the grant at the provider.

An error says the step and an HTTP status or the kind of failure, and at most the provider's OAuth
error code when that is lowercase letters and underscores. It never repeats an answer.

## What a run prints

A look, with `--check`:

```text
would listen on 127.0.0.1 port 8765 for one redirect to /callback with this run's state, for at most 300 seconds
would ask for 4 scopes: openid, email, https://scopes.example.com/things.read, https://scopes.example.com/things.write
would write the address to give consent at to /home/you/.cache/oauth-consent/url.txt (mode 0600), open it in a browser, and remove the file when the run ends
would return a refresh token only if one comes back, every scope is granted and the account is the expected one with a verified address, and the granted scopes cover the tools of the 1 servers given
the scopes that are asked for cover the tools of the 1 servers given
Only looked (check mode): nothing was listened on, opened or sent. Nothing was proved: no consent was asked for, and no token, scope or account was seen.
```

A look does not fail because consent was not given. It proves nothing about the client, the
provider or the account, and says so.

A run:

```text
listen on 127.0.0.1 port 8765 for one redirect to /callback with this run's state, for at most 300 seconds
ask for 4 scopes: openid, email, https://scopes.example.com/things.read, https://scopes.example.com/things.write
the scopes that are asked for cover the tools of the 1 servers given
the address to give consent at was opened in a browser
consent: a redirect with this run's state came, with a code
token: a refresh token came back
scopes: every one of the 4 asked for was granted
account: the consent was given by the expected account
tools: the granted scopes cover the tools of the 1 servers given
the refresh token is returned to the caller and stored nowhere by this run; the access token was discarded
```

## The consent address and its file

The address holds the client's id, the `state` and the PKCE challenge. It holds no secret, and it
is of no use once the run has ended. It is still kept out of what Ansible prints.

- The file must not be there already. Something at its path is never overwritten. If a run was
  killed and left its file, remove it.
- Its directory is created with mode `0700` when it is not there. A directory that is there must
  be your own and closed to everyone else. The role does not change it.
- With `oauth_consent_open_browser` the address is an argument of the command that opens it
  (`open` on macOS, `xdg-open` elsewhere), so other users of the controller can see it while that
  command runs. Set it to `false` to keep the address in the file only, and open it yourself.
  The role does not wait for that command beyond a moment, and goes on when it says nothing.
- A file that cannot be removed fails the run, and no token is returned.

## The redirect URI

Register exactly the URI you give the role, with the OAuth client. Use `127.0.0.1` rather than
`localhost`: the role listens on 127.0.0.1 only, and a browser may try `localhost` on IPv6 first.
When something else has the port, the run stops with `Cannot listen` before anything is written.

## Requirements

- ansible-core 2.19 or newer and Python 3.11 or newer on the controller.
- A browser on the controller, or a way to open the address from the file on it.
- An OAuth client with the loopback redirect URI registered, and a provider whose token answer
  names the granted scopes and whose userinfo names a verified `email`.
