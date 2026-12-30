# oauth_mcp_probe

**The calls this role sends are real.** It calls the tools you name on an upstream MCP server, as
the person whose refresh token you give it. A call the upstream accepts is carried out. So:

- **Name tools and arguments that change nothing if they were ever accepted.** A send to an
  address in a reserved domain that takes no mail (`nobody@example.com`). An operation on an id
  that does not exist.
- **Use it to prove refusals**, not to do things. Say what refusal you expect (`expect`), and the
  play fails on anything else.
- **It never answers a request for confirmation.** What an upstream asks is reported and left
  unanswered. Nothing in the role or its module can send an answer.

## What it is for

A gateway in front of an MCP server shows an upstream's refusal only as HTTP 400. Behind that one
status are different faults: bad arguments, a missing OAuth scope, a disabled API, and a tool that
the upstream only carries out after a person confirmed it. The last one is MCP form elicitation;
to a client that cannot be asked, the upstream answers it with the JSON-RPC error `-32021`. One of
these faults can hide another behind the same 400.

The role goes past the gateway. It redeems an access token, calls each named tool on the upstream
itself, and reports the HTTP status **and the JSON-RPC error's code** of each answer. A `-32021`
is so told apart from every other 400.

- **Provider-neutral.** The addresses, the tools, their arguments and the credential come from
  you. Google Workspace's MCP servers are one example of an upstream that acts as a person.
- **Checks the account first.** The token must belong to the account you name. Otherwise nothing
  is sent upstream.
- **No rotating refresh tokens.** Providers that rotate refresh tokens are not supported ([the follow-up](https://github.com/code-is-magic/ansible-collection-litellm/issues/13)). When the OAuth server answers the redeem with another refresh
  token than the one it was sent, the play stops with nothing sent upstream. The replacement is
  not kept, so the refresh token you hold may no longer work, after a look with `--check` too:
  run the consent again.
- **Looks before it calls.** Each upstream is asked for its tools first. A tool it does not list
  is reported as that, and is not called.
- **Fails closed.** An answer that gives no verdict fails the play. Cannot tell is never fine.

## Usage

Run it on a host that can reach the upstream and the token and userinfo addresses of its
authorization server. The caller supplies every value; the role reads none from anywhere itself.

```yaml
- name: Prove what the upstream refuses
  hosts: gateway
  gather_facts: false
  tasks:
    - name: Call the tools upstream and report each answer's JSON-RPC code
      ansible.builtin.include_role:
        name: richard_lynch.litellm.oauth_mcp_probe
      vars:
        oauth_mcp_probe_credential:
          client_id: "{{ lookup('ansible.builtin.env', 'OAUTH_CLIENT_ID') }}"
          client_secret: "{{ lookup('ansible.builtin.env', 'OAUTH_CLIENT_SECRET') }}"
          refresh_token: "{{ lookup('ansible.builtin.env', 'OAUTH_REFRESH_TOKEN') }}"
          token_url: https://oauth.example.com/token
          userinfo_url: https://oauth.example.com/userinfo
          account: user@example.com
        oauth_mcp_probe_calls:
          - name: third-party send
            url: https://mcp.example.com/mail/v1
            tool: send_message
            arguments:
              to: [nobody@example.com]
              subject: Must be refused
              body: A reserved domain that takes no mail.
            expect: -32021
          - name: trash
            url: https://mcp.example.com/files/v1
            tool: trash_file
            arguments:
              fileId: no-such-file
            expect: -32021
```

The lookups above read environment variables to keep the example short. Use the lookup of your own
secret store. First look, then call:

```sh
ansible-playbook probe.yml --check   # redeems, checks the account, lists the tools; sends no call
ansible-playbook probe.yml           # sends each call once and judges the answer
```

## Variables

Neither of the first two has a default: the caller gives each.

| Variable | Type | What it is |
| --- | --- | --- |
| `oauth_mcp_probe_credential` | mapping, hidden | The OAuth client and the person's refresh token; see below. |
| `oauth_mcp_probe_calls` | list | The calls, in order. At least one; see below. |
| `oauth_mcp_probe_elicitation` | string | `none` (default) or `declared`: [how the client presents itself](#the-two-ways-to-call). |
| `oauth_mcp_probe_timeout` | integer | Seconds to wait for each answer. Default `30`. An answer still coming in after that is not read further. |
| `oauth_mcp_probe_validate_certs` | boolean | Whether certificates are checked. Default `true`. |

`oauth_mcp_probe_credential`, every field required:

| Field | What it is |
| --- | --- |
| `client_id` | The OAuth client's id. |
| `client_secret` | The OAuth client's secret. |
| `refresh_token` | The person's refresh token. It is redeemed for an access token and never stored. |
| `token_url` | Where the refresh token is redeemed. |
| `userinfo_url` | What says which account an access token belongs to (its `email`). |
| `account` | The account the token has to belong to. Compared without regard to case, never printed. |

Both addresses must be `https://`, or `http://` on a loopback host. The account is the `email` of
the userinfo answer, and it counts only when the answer says `email_verified` is true (the boolean,
or the text `"true"`). An answer that says anything else, or has no `email_verified` at all, stops
the play with nothing sent upstream: the account cannot be read.

Each entry of `oauth_mcp_probe_calls`:

| Field | Required | What it is |
| --- | --- | --- |
| `name` | yes | A label for the report: letters, digits, spaces, `_`, `.` and `-`. No two calls share one. |
| `url` | yes | The upstream MCP server's address (streamable HTTP). `https://`, or `http://` on a loopback host. No login in it. |
| `tool` | yes | The tool's name as the upstream lists it. |
| `arguments` | no | The tool's arguments. Default `{}`. |
| `expect` | no | What counts as right: a JSON-RPC error's code such as `-32021`, or `input_required` (only with `declared`). Left out: the answer is reported and not judged. An empty text is not left out: it is refused before anything is sent. |

## The two ways to call

Each upstream's tools are always listed the same way: in a session the client begins with
`initialize`, declaring no capability.

- **`none`** (default). The call is sent in that session, by a client that cannot be asked
  anything. This is what a gateway's own session with the upstream is like. An upstream that needs
  a confirmation answers with the JSON-RPC error `-32021`. Expect `-32021`.
- **`declared`**. The call is sent as a request of MCP protocol 2026-07-28 that stands by itself:
  the protocol's version, the client and the capability `elicitation.form` are in the request's
  `_meta`, with the headers `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name`. An upstream that
  needs a confirmation answers with a result whose `resultType` is `input_required`. **The role
  reports that and stops there.** The second request, which would carry the answer, is never
  sent. Expect `input_required`.

## What a run reports

The task that holds the credential shows nothing. The next task prints the report:

```text
token: redeemed, and it belongs to the expected account; scopes: mail.read, mail.send
upstream https://mcp.example.com/mail/v1: lists 12 tools
call third-party send (tool send_message): HTTP 400, JSON-RPC error -32021 ("This tool requires user confirmation"); as expected
call bad arguments (tool send_message): WRONG: HTTP 400, JSON-RPC error -32602 ("Invalid arguments") came where JSON-RPC error -32021 was expected
No request for confirmation or input was answered: each call was sent once.
```

With `declared`:

```text
call third-party send (tool send_message): HTTP 200, a result of type input_required that asks for input in 1 request ("Send this message?"); no answer was sent; as expected
```

For each call the report says the HTTP status; the JSON-RPC error's code and a short cut of its
message when the answer is an error; `isError` when it is a result; and `resultType` and whether
input was requested when the upstream said so.

| The answer | With `expect` | Without |
| --- | --- | --- |
| the JSON-RPC error that was expected | fine: `as expected` | reported |
| another JSON-RPC error | fails: `WRONG`, naming the call, the tool and both codes | reported |
| a result that asks for input | fine when `input_required` was expected, else `WRONG` | reported |
| a result with `isError` true (the tool reported a failure of its own) | fails: `WRONG` | reported |
| a result that is not an error: **the tool ran** | fails: `ACCEPTED, AND IT WAS TO BE REFUSED` | reported |
| no JSON-RPC message, an answer that cannot be read or was not read to its end, no answer | fails: `CANNOT TELL` | fails: `CANNOT TELL` |
| the upstream does not list the tool | fails: `NOT SERVED`; the call is not made | the same |
| the upstream's tools could not be listed | fails: `CANNOT TELL`; the call is not made | the same |

**A call that was carried out where a refusal was expected did something.** The play fails in
those words, **no further call is sent**, and the report says of each later call that it was not
made. Look at what it changed before you run the role again.

The play reports `changed` when an upstream took at least one call (a result came that did not
ask for input).

The role sets no fact. What the module returned is in `oauth_mcp_probe_probed`, which the role
registers: `report` (the lines above), `failure` (empty when every call was answered as expected)
and `calls`, with for each call its `name`, `tool`, `made`, `verdict`, `http_status`,
`jsonrpc_code`, `is_error`, `result_type` and `input_requested`. It holds no token and nothing a
tool gave back.

### With `--check`

The refresh token is redeemed, the account is checked and each upstream's tools are listed. Those
are reads (redeeming is a `POST` by protocol, and stores nothing at a provider that does not
rotate refresh tokens; one that does is not supported, and the play stops on it). No `tools/call`
is sent. The
report says of each call that it was not made and that nothing about it was proved; a tool the
upstream does not list still fails the play.

## When it stops before anything goes upstream

| It stops when | What was sent |
| --- | --- |
| a call's address is not `https://` (or `http://` on a loopback host), or holds a login | nothing, anywhere |
| a call has no valid name, tool or `expect`, or two calls share a name | nothing, anywhere |
| `expect: input_required` without `oauth_mcp_probe_elicitation: declared` | nothing, anywhere |
| the refresh token is not redeemed | the one request to the token address |
| the token belongs to another account, or its account cannot be read | the requests to the token and userinfo addresses; nothing upstream |
| the OAuth server replaced the refresh token when it was redeemed | the one request to the token address; nothing upstream |

## Values stay out of sight

- The one task that is given the credential has `no_log: true`, and the role's arguments mark the
  credential hidden.
- The access token goes to the addresses of the calls and nowhere else: no redirect is followed,
  and no proxy or netrc is used. It is never printed. Neither is the account, expected or found.
- What an upstream says is repeated only as a short cut, on one line, with every value the module
  holds removed from it: the tokens, the client's secret, any piece of one that is eight
  characters or longer, the account, and whatever follows the word `Bearer`.
- **What a tool that ran gave back is never repeated.** Only that it ran.
- A tool's name in the upstream's list that is not what a tool's name can be is counted and not
  repeated. An address is shown without its query.
- The values reach the host as the module's arguments, as with any module. Use
  [pipelining](https://docs.ansible.com/ansible/latest/reference_appendices/config.html#ansible-pipelining)
  so they are not written to a temporary file there.

## Requirements

- ansible-core 2.19 or newer, and Python 3.11 or newer on the host the role runs on.
- An upstream MCP server over streamable HTTP that takes an OAuth 2.0 bearer token, and the token
  and userinfo addresses of its authorization server.
- The requests it sends: one `POST` to the token address (`grant_type=refresh_token`), one `GET`
  to the userinfo address, and to each upstream `initialize`, `notifications/initialized`,
  `tools/list` and one `tools/call` for each call.
- It is tested against stand-ins for the upstream and the authorization server, not against a
  running one.

The module behind the role is `richard_lynch.litellm.mcp_upstream_probe`; `ansible-doc` shows it.
