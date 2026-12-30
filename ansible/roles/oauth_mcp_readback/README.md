# oauth_mcp_readback

Prove, with the keys themselves, what each key reaches of the MCP servers that act as a person in
a [LiteLLM](https://docs.litellm.ai/) gateway.

A server that acts as a person (OAuth authorization code, such as a mail or a calendar server)
answers with one person's own data. The gateway holds that person's upstream token per user and
server, and finds it by the user of the key that calls. So it matters exactly which keys reach
such a server, which tools they see, and that none of them can replace the stored token. This role
asks the gateway and fails unless all of it is as you declared:

- **Every key you give is judged against every server you declare.** That is the whole matrix,
  whoever is granted what.
- **A key that is granted a server lists at least one tool, and no tool outside** the server's
  `allowed_tools`.
- **A key that is not granted a server is refused the server for lack of access**, in the
  gateway's own words for that.
- **No key reaches the credential route** of any server.
- **It fails closed.** A pair that could not be judged is a failure, never a pass and never a skip.
- **It takes no master key** and changes nothing. It runs in full with `--check`.

It does not register a server, grant one or store a token. A server is declared in the gateway's
`config.yaml` or added through its API by other tooling, and
[`oauth_mcp_seed`](../oauth_mcp_seed/README.md) stores the token. Run this role after both, and
again whenever a key or a grant changes.

## Usage

Run it on the gateway's own host, against the gateway's loopback address, or on any host that
reaches the gateway over `https://`.

```yaml
- name: Read back what each agent key reaches
  hosts: gateway
  tasks:
    - name: Prove what each key reaches of the servers that act as a person
      ansible.builtin.include_role:
        name: richard_lynch.litellm.oauth_mcp_readback
      vars:
        oauth_mcp_readback_api_url: http://127.0.0.1:4000
        oauth_mcp_readback_keys:
          agent-one: "{{ key_of_agent_one }}"
          agent-two: "{{ key_of_agent_two }}"
        oauth_mcp_readback_servers:
          - name: example_mail
            server_id: example-mail
            allowed_tools: [search_threads, get_thread]
            keys: [agent-one]
```

Where the key values come from is yours to decide: the role never looks a secret up. Give it every
key whose reach you care about, and not only the ones that are granted something. A key that
should reach nothing is proved to reach nothing only when it is in `oauth_mcp_readback_keys`.

## Variables

| Variable | Required | What it is |
| --- | --- | --- |
| `oauth_mcp_readback_api_url` | yes | The gateway's address, for example `http://127.0.0.1:4000`. It must be `https://`, or `http://` on a loopback host (`127.0.0.1`, `::1`, `localhost`): run the role on the gateway's own host against loopback, or over https. Any other address is refused before a key is sent, and there is no way to turn that off. |
| `oauth_mcp_readback_keys` | yes | The value of every key to judge, by a name of your choosing. The name is what a report calls the key. Marked `no_log`. |
| `oauth_mcp_readback_servers` | yes | The servers. See below. |
| `oauth_mcp_readback_access_denied_texts` | no | What the gateway says to a key that asks for a server it is not granted. The default is what LiteLLM v1.112.2 says. |
| `oauth_mcp_readback_timeout` | no | Seconds to wait for each answer. Default 30. |
| `oauth_mcp_readback_validate_certs` | no | Whether the gateway's certificate is checked. Default true. |

Each entry of `oauth_mcp_readback_servers`:

| Field | What it is |
| --- | --- |
| `name` | The server's name in the gateway. A key asks for its tools at `/mcp/<name>`. |
| `server_id` | The server's id in the gateway. It addresses the server's credential route. For a server that exists only in the gateway's `config.yaml` it is the id pinned there. Letters, digits, hyphens and underscores. |
| `allowed_tools` | The only tools a key may list of the server, each without the server's name that the gateway puts before it. Required, and at least one: with no allow-list there is nothing to hold a listed tool against, and the role refuses. |
| `keys` | The names of the keys that are granted the server. Every other key of `oauth_mcp_readback_keys` must be refused it. May be empty: then every key must be refused. |

## What it asks, and why that is safe with `--check`

For each key and each server the role sends two requests, with that key and no other credential:

1. `tools/list` of the server, at `/mcp/<name>`. It is a `POST` because MCP is, and it only reads.
2. A `POST` with an empty body to the server's credential route,
   `/v1/mcp/server/<server_id>/oauth-user-credential`. That is the route by which a key stores an
   upstream token for its own user. A gateway that refuses the key answers 401 or 403, and that
   is the proof. A gateway that wrongly admits the key finds no token in the body and refuses
   the request as invalid before it stores anything (LiteLLM v1.112.2 answers 422). So the request
   writes nothing, whoever asks and whatever the answer. Anything but 401 or 403 fails the run.

Neither request changes the gateway, so the role runs in full with `--check`: the same requests,
the same judgement, the same failure. It never reports a change.

## What a run reports

One line per judgement, then one line that says nothing was written:

```text
key agent-one lists 2 tools of example_mail, all in its allow-list: get_thread, search_threads
key agent-one is refused the credential route of example_mail (HTTP 403)
key agent-two is refused example_mail for lack of access (HTTP 200)
key agent-two is refused the credential route of example_mail (HTTP 403)
Read back with the keys themselves: nothing was written, in check mode or out of it.
```

A line that begins `WRONG:` is a failure, and the play stops after the report with every one of
them in its message. A failure names the key, by the name you gave it, and the server.

The role sets no fact. What the module returned is in `oauth_mcp_readback_read`, which the role
registers, and it holds no value: `report` (the lines above), `failure` (empty when nothing was
wrong), `proved` (whether every key was judged against every server and nothing was wrong) and
`tools` (the tools each granted key listed, by the server's name and then the key's).

| The line says | What it means | What to do |
| --- | --- | --- |
| `is granted <server> and is turned away from it` | The gateway said no to a key that should list tools. The likely causes: no token is stored for the key's user, or the key belongs to another user than the one the token was seeded for. | Seed the token for the user that owns the key ([`oauth_mcp_seed`](../oauth_mcp_seed/README.md)), or give the key to that user. Check the grant too. |
| `lists tools of <server> outside its allow-list` | The gateway serves a tool you did not allow. | Narrow the server's `allowed_tools` in the gateway, or allow the tool here if it is meant. |
| `is granted <server> and lists no tool of it` | An answer without tools. What the key reaches is not seen. | Look at the server and at its allow-list in the gateway. |
| `is not granted <server> and lists N tools of it` | A key reaches a server it should not. | Take the grant away in the gateway (a key's or a team's permissions, an access group). |
| `reaches the credential route` | The key could replace the token stored for its user with another account's. | Confine the key to the MCP routes (`allowed_routes`) in the gateway. |
| `could not be judged` | No answer, an error of the gateway's own, an answer that cannot be read, a list of tools that says there is more of it (a next cursor), or a refusal that is not in the gateway's words for lack of access. Nothing is concluded from it. | Mend what failed and run it again. |

### What a refusal proves

A key that does not exist and a request the gateway could not read are turned away too, and prove
nothing about who may use a server. So a refusal of a server counts only when it comes as the
gateway says this one: HTTP 403 or an MCP error, holding one of
`oauth_mcp_readback_access_denied_texts`. On the credential route the status alone counts (401 or
403), because there any refusal means the key cannot store a token.

LiteLLM v1.112.2 says the same words for a server a key may not have and for a server that is not
there. The read-back cannot tell the two apart for a key that is not granted the server. A key
that is granted it lists its tools, which no missing server does, so declare at least one granted
key per server, and run [`oauth_mcp_seed`](../oauth_mcp_seed/README.md) first: it checks that the
gateway serves each declared `server_id`.

### Only a whole list of tools counts

A granted key's tools are "all in its allow-list" only when the whole list was seen. The role asks
for one page. An answer that says there is more (a `nextCursor` that is not empty) is not
followed: the pair fails as `could not be judged`, since a tool outside the allow-list could be on
a later page. A tool outside the allow-list on the first page is reported as that.

## What is not verified against a real gateway

The role was written from LiteLLM v1.112.2's behaviour as its source and a working private
deployment show it, and is tested against a stand-in (`tests/unit/conftest.py`), never a real
gateway. Two things in particular:

- `tools/list` is asked as the rest of this collection asks it: `POST /mcp/<name>` with the key in
  `x-litellm-api-key`. For a server that exists only in the gateway's `config.yaml`, the path that
  was exercised on a real gateway is `<name>/mcp` with `Authorization: Bearer`. If a gateway does
  not serve a config-only server at `/mcp/<name>`, a granted key's line says `could not be judged`
  or `turned away`, and the run fails: it does not pass by mistake.
- The gateway puts a server's name before each tool's (`example_mail-search_threads`). The role
  takes that prefix off, with a hyphen or an underscore, before it compares with `allowed_tools`.

## Values stay out of sight

The one task that is given the keys is `no_log`, and is not let fail there, so nothing it holds is
printed. Two tasks after it print the report and stop the play; they are given no value. The
module returns names and statuses only: never a key, an answer of the gateway, or anything shaped
like the id of a key (the gateway makes a key's id from its value).

## Requirements

- ansible-core 2.19 or newer on the controller, Python 3.11 or newer on the host the role runs on.
- A LiteLLM gateway whose servers are already declared. The requests follow LiteLLM v1.112.2.
