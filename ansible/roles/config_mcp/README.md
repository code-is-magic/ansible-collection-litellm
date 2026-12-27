# config_mcp

Register MCP servers in a [LiteLLM](https://docs.litellm.ai/) gateway, and grant each to named keys.

You declare the servers and, for each, the keys that may use it. The role adds what is missing and
proves that the grant works. It is built for a gateway that other tooling also manages:

- **Declared, not scripted.** The input is a list of servers and their keys. There are no steps to
  order and nothing to clean up between runs.
- **Looks before it changes.** With `--check` it sends no request that writes, and reports what an
  apply would add.
- **Additive only.** An apply can add a server and add an access group. It never changes or deletes
  a server, a group or a key. When something is there and is not what the role would have added, it
  [refuses and says why](#when-it-refuses).
- **Proves the grant.** After an apply, each key that is granted a server must list that server's
  tools, and each control key must be refused them for lack of access.
- **Safe to run again.** A second apply reports no change. If an apply stopped halfway, the next
  one completes it.

## The one thing it changes on an existing record

A new server is not given to any key by itself. The grant is an access group that holds the server
and the keys. When LiteLLM adds that group, it also **adds the new group's id to each named key's
own list of groups** (`access_group_ids`). That is how the grant works: the gateway checks both
sides.

Nothing else on the key changes: not its value, its name, its models, its budget or its other
groups. The role's report says so for each key, before the apply and after it.

## Usage

Run it on the gateway's own host, against a loopback address, so that the master key does not cross
the network. The caller supplies every value; the role reads none from anywhere itself.

```yaml
- name: Register the MCP servers of the gateway
  hosts: gateway
  gather_facts: false
  tasks:
    - name: Register the declared MCP servers and grant them
      ansible.builtin.include_role:
        name: richard_lynch.litellm.config_mcp
      vars:
        config_mcp_api_url: http://127.0.0.1:4000
        config_mcp_master_key: "{{ lookup('ansible.builtin.env', 'GATEWAY_MASTER_KEY') }}"
        config_mcp_servers:
          - name: example_tools
            url: https://tools.example.com/mcp
            transport: http
            description: Example tools for agents.
            auth:
              client_id: example-gateway
              client_secret_ref: example_tools
              token_url: https://tools.example.com/oauth/token
            keys: [agent-one]
            control_keys: [agent-two]
        config_mcp_keys:
          agent-one: "{{ lookup('ansible.builtin.env', 'KEY_OF_AGENT_ONE') }}"
          agent-two: "{{ lookup('ansible.builtin.env', 'KEY_OF_AGENT_TWO') }}"
        config_mcp_client_secrets:
          example_tools: "{{ lookup('ansible.builtin.env', 'EXAMPLE_TOOLS_CLIENT_SECRET') }}"
```

The lookups above read environment variables to keep the example short. Use the lookup of your own
secret store. First look, then apply:

```sh
ansible-playbook gateway_mcp.yml --check   # sends no request that writes
ansible-playbook gateway_mcp.yml           # adds what is missing, then proves each grant
```

## Variables

None of the first five has a default: the caller gives each.

| Variable | Type | What it is |
| --- | --- | --- |
| `config_mcp_api_url` | string | The address of the gateway's admin API, such as `http://127.0.0.1:4000`. No redirect is followed and no proxy is used. |
| `config_mcp_master_key` | string, hidden | The gateway's master key. |
| `config_mcp_servers` | list | The servers; see below. |
| `config_mcp_keys` | mapping, hidden | The value of every key the servers name, by its name. |
| `config_mcp_client_secrets` | mapping, hidden | The value of every client secret the servers name, by its name. `{}` when no server has a credential. |
| `config_mcp_access_denied_texts` | list | What the gateway says to a key that asks for a server it is not granted. Default: LiteLLM v1.112.2's two wordings. |
| `config_mcp_timeout` | integer | Seconds to wait for each answer. Default `30`. |
| `config_mcp_validate_certs` | boolean | Whether an `https://` gateway's certificate is checked. Default `true`. |

Each entry of `config_mcp_servers`:

| Field | Required | What it is |
| --- | --- | --- |
| `name` | yes | The server's name and alias in the gateway: lowercase letters, digits and underscores, a letter first. |
| `url` | yes | The address of the MCP server itself, `http://` or `https://`. |
| `transport` | yes | `http` or `sse`. |
| `description` | no | A line for people. It is sent and not compared afterwards. |
| `access_group` | no | The access group's name. Default `mcp-<name>`. |
| `auth` | no | The client credential the gateway uses towards the server (OAuth 2.0 client credentials): `client_id`, `client_secret_ref`, `token_url`, and optionally `scopes`. Leave it out for a server that needs none. |
| `static_headers` | no | Headers the gateway sends to the server. Not for credentials: the gateway lists them. |
| `allowed_tools` | no | The tools the gateway serves. Empty means all. |
| `keys` | yes | The keys that may use the server. At least one. |
| `control_keys` | yes | Keys that must **not** get the server. At least one. They prove the grant: each must be refused. |

**A key is named by its alias in the gateway.** `keys` and `control_keys` hold names; the values
are in `config_mcp_keys` under the same names. The role looks each value up in the gateway and
refuses when the gateway has no such key, or knows it under another alias. So a value filed under
the wrong name cannot give a server to the wrong key.

**`client_secret_ref` is where the client's secret comes from:** the name of an entry of
`config_mcp_client_secrets`. The declaration itself holds no value, so it can be kept in a
repository and shown in a review.

## What a run reports

The task that calls the gateway shows nothing. The next task prints the report, which holds names
and statuses only. A look at a gateway that lacks the server:

```text
server example_tools: not there; an apply adds it
access group mcp-example_tools: not there; an apply adds it, with the server example_tools and the keys agent-one
key agent-one: an apply adds the access group mcp-example_tools to this key's own list of groups; nothing else on the key changes
Only looked (check mode): no request that writes was sent, and no grant was proved.
```

The apply:

```text
added by this run: server example_tools, access group mcp-example_tools
key agent-one: the access group mcp-example_tools was added to this key's own list of groups; nothing else on the key was changed
server example_tools: there as declared
access group mcp-example_tools: there as declared, with the server example_tools and the keys agent-one
key agent-one: has the access group mcp-example_tools in its own list of groups
key agent-one lists 2 tools of example_tools: example_tools-get_thing, example_tools-list_things
control key agent-two is refused example_tools for lack of access (HTTP 200, MCP error -32600)
```

A second apply prints the last five lines and reports no change. A line that begins `REFUSED:` or
`WRONG:` comes with a failed play.

## When it refuses

Every refusal is decided from what the gateway lists, before any request that writes. One refusal
for one server means that nothing is added for any server.

| It refuses when | Why |
| --- | --- |
| a server of that name exists with other settings | It would have to change it. The report names the settings that differ. |
| `allow_all_keys` is true for the server, or the gateway does not say | Every key would get it, whatever was declared. |
| the access group exists with other members or other contents | It would have to change it. This is also what happens [after a key is rotated](#after-a-key-is-rotated). |
| another access group holds the server | That group's keys would get it too. A name that differs by case alone counts as the same name. |
| the gateway does not give back a setting that decides where the server points or who may reach it | Silence is not taken as "unchanged". For a server: its address, transport, kind of credential and own access groups, `allow_all_keys`, and the token address when a credential is declared. For a group: the servers it holds and the keys and teams it is given to. The report names the setting. |
| a named key does not exist | LiteLLM adds a group that names a missing key and says nothing; the group would then grant nothing. |
| a value belongs to a key of another name | The wrong key would be granted the server. |
| the group names a key, but the key's own list lacks the group | The grant is one-sided; see [another writer](#not-at-the-same-time-as-another-writer). |
| more than one server carries the name | A group that holds the name holds them all. |

Compared are the name, alias, address, transport, kind of credential, token address, static
headers, allowed tools and the server's own access groups. Of these the alias, the static headers
and the allowed tools are compared when the gateway gives them back, and the report says when it
did not; the others must be given back. The gateway does not give credentials back, so **a changed
client id or secret is not detected**; to change one, remove the server by hand and run the role
again.

## The address an agent uses

A server registered by this role is reached at:

```text
<gateway address>/mcp/<server name>
```

with the agent's own key in the header `x-litellm-api-key: Bearer <key>`. For the example above
that is `http://gateway.example.com:4000/mcp/example_tools`. This is the request the role's proof
sends. LiteLLM also documents `/<server name>/mcp`; whether a key may call that form depends on
the routes the key is allowed, so point agents at the form above. The gateway prefixes each tool's
name with the server's name.

## Removing a server by hand

The role removes nothing. To remove what it added, use the gateway's admin API with the master
key, **the group first, then the server**:

```sh
# The ids: the access group's access_group_id, the server's server_id.
curl -sS -H "Authorization: Bearer $MASTER_KEY" "$GATEWAY/v1/access_group"
curl -sS -H "Authorization: Bearer $MASTER_KEY" "$GATEWAY/v1/mcp/server"

curl -sS -X DELETE -H "Authorization: Bearer $MASTER_KEY" "$GATEWAY/v1/access_group/<access_group_id>"
curl -sS -X DELETE -H "Authorization: Bearer $MASTER_KEY" "$GATEWAY/v1/mcp/server/<server_id>"
```

Deleting the group also takes its id out of each key's own list, so from that moment no key reaches
the server. A server that no group holds reaches no key, so nothing is exposed between the two
commands. In the other order the group would for a moment name a server that is gone. Then take the
server out of the declaration, or the next apply adds it again.

## After a key is rotated

A replaced key is a new key to the gateway. The access group still names the old one, so the new
key **silently loses the server**. The next run of the role then refuses:

```text
REFUSED: an access group mcp-example_tools is there with other contents: assigned_key_ids
```

It cannot repair this, because it never changes a group. Delete the group by hand
([above](#removing-a-server-by-hand): the group only, the server stays) and run the role again. It
adds the group with the new key and proves the grant. The same goes for changing which keys a
server is granted to.

## Not at the same time as another writer

Do not run the role while anything else writes the same keys' access groups (another play, a
script, the admin UI). The gateway reads a key's list of groups and writes the whole list back. Two
writers at once can lose one of the two entries. The group then names the key while the key's own
list lacks the group, and the key does not get the server.

The role sees that state and refuses, naming the key. To repair it, delete the group by hand and
run the role again, alone.

## What the proof covers

- Each key in `keys` asked for the server's tools itself and got at least one.
- Each key in `control_keys` asked too and was refused **for lack of access**: an HTTP 403 or an
  MCP error in the gateway's own words for that (`config_mcp_access_denied_texts`). A key that does
  not exist, a server that is not there or a gateway that failed are turned away as well and prove
  nothing, so they fail the run.
- It does not cover keys you did not name. A key with admin rights sees every server, and a key or
  team that is granted the server in its own permissions keeps it. Name as controls the keys that
  matter to you.
- The group holds the server **by its name**. A server added later under the same name or alias
  would be held too. The role refuses two servers of one name when it runs.
- With `--check` nothing is proved, since the proof asks with `POST`. When the server is
  registered, the proof makes the gateway call the server, so an apply is not silent upstream.

## Values stay out of sight

- The one task that is given the master key, the keys and the client secrets has `no_log: true`,
  and the role's arguments mark them hidden.
- What the role prints is made of names and statuses: the name of a server, a group, a key, a
  setting or a tool, an HTTP status, an MCP error's code. It never repeats what the gateway
  answered, and it hides any given value that a gateway returned as the name of something.
- A key's value is never part of an address. The gateway is asked about a key by the key's id.
- The values reach the gateway's host as the module's arguments, as with any module. Use
  [pipelining](https://docs.ansible.com/ansible/latest/reference_appendices/config.html#ansible-pipelining)
  so they are not written to a temporary file there.

## Requirements

- ansible-core 2.19 or newer, and Python 3.11 or newer on the host the role runs on.
- A LiteLLM gateway with a database. The requests and answers follow LiteLLM v1.112.2, and the
  role is tested against a stand-in for that version's admin API, not against a running gateway.
  Look first (`--check`) when the gateway is another version.

The module behind the role is `richard_lynch.litellm.mcp_servers`; `ansible-doc` shows it.
