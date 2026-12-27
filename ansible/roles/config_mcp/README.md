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
- **Looks at who else would reach a server.** Before it adds anything it reads every team and
  every key, and refuses when one that was not declared would reach a declared server. It says in
  every report [what it does not look at](#who-else-reaches-a-server).
- **Proves the grant.** After an apply, each key that is granted a server must list that server's
  tools, and each control key must be refused them for lack of access.
- **Safe to run again.** A second apply reports no change. If an apply stopped halfway, the next
  one completes it.

## Who else reaches a server

The aim is that a server registered by this role is reached only by the keys its declaration
names. **The role cannot promise that, and no report of it says so.** This is what it does, and
where it stops.

Before the first request that writes, it reads every team and every key of the gateway, each with
the permissions it has of its own. It reads with `GET` only and follows every page. It refuses,
and adds nothing, when it finds:

- A team or a key whose own permissions name the server, by its id, its name or its alias: in
  `mcp_servers`, in `mcp_tool_permissions` or through a toolset. An entry left over from an
  earlier server of the same name counts. It starts to work the moment a server of that name is
  back.
- A team that is permitted every server (`all-proxy-mcpservers`), or a key that holds that value.
- A team, or a key the declaration does not grant the server, that has the server's access group
  in its own list of groups.
- Another access group that holds the server.

A refusal names each one. A key is named by its alias, or by the id the gateway lists it under
when it has no alias. Never by its value.

**What it does not look at.** Every report says so, in a line that begins `not looked at`:

- **Keys of an admin, and the master key.** They reach every server. The gateway's list of keys
  does not say which keys are an admin's.
- **Whoever submitted a server that was there before the run.** LiteLLM lets the one who submitted
  a server reach it.
- **Users who sign in without a key of their own** (single sign-on, a token of an identity
  provider), and what their own record permits them. Their teams are looked at.
- **Anything that is granted after the look.** The look and the additions are not one step, and
  the gateway offers no way to make them one. So the role looks again after its additions, and
  fails the run when it finds something then that it did not find before. By then the server and
  its group are added; the failure names what reaches the server, for you to take away.

The look costs one request for each 100 keys and each 100 teams, and one more for each team that
has permissions of its own. An apply that adds something looks twice. If a list changes while it
is read, the role stops and says that the list is not whole; run it again.

## The one thing it changes on an existing record

A new server is not given to any key by itself. The grant is an access group that holds the server
and the keys. When LiteLLM adds that group, it also **adds the new group's id to each named key's
own list of groups** (`access_group_ids`).

**The key's own list is the grant.** It is what LiteLLM v1.112.2 reads when a key asks for a
server. The group's list of keys is the record of the grant, and the gateway keeps the two in step
when either is written through its API. The role checks both sides: it refuses when the group
names a key whose own list lacks the group, and when a key that was not declared has the group in
its own list.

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

When the address is `http://` and not the host's own, or `config_mcp_validate_certs` is false,
the keys can be read on the way. Every report then begins with a line that says so (`CAUTION:`).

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
| `static_headers` | no | Headers the gateway sends to the server. Not for credentials: the gateway gives them back in its list of servers, values included. |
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
looked at: 0 teams and 3 keys; none of them reaches a declared server but as declared
not looked at: the keys of an admin and the master key, which reach every server; whoever submitted a server that was there before this run, who reaches it too; what a user who signs in without a key of their own is permitted by their own record; anything that is granted after this look
Only looked (check mode): no request that writes was sent, and no grant was proved.
```

The apply:

```text
added by this run: server example_tools, access group mcp-example_tools
key agent-one: the access group mcp-example_tools was added to this key's own list of groups; nothing else on the key was changed
server example_tools: there as declared
access group mcp-example_tools: there as declared, with the server example_tools and the keys agent-one
key agent-one: has the access group mcp-example_tools in its own list of groups
looked at: 0 teams and 3 keys; none of them reaches a declared server but as declared
not looked at: the keys of an admin and the master key, which reach every server; whoever submitted a server that was there before this run, who reaches it too; what a user who signs in without a key of their own is permitted by their own record; anything that is granted after this look
key agent-one lists 2 tools of example_tools: example_tools-get_thing, example_tools-list_things
control key agent-two is refused example_tools for lack of access (HTTP 200, MCP error -32600)
```

A second apply prints the last seven lines and reports no change. A line that begins `REFUSED:` or
`WRONG:` comes with a failed play.

### When the gateway does not say what became of an addition

A request that adds can fail after the gateway carried it out: no answer in time, or an error of
the gateway's own (HTTP 5xx). The role does not report that as "nothing was added". It looks for
what it asked for once more:

- **Found:** the addition counts and the run goes on. The report says that the gateway did not
  confirm it.
- **Not found:** the run fails and says `May have been added:` with its name. Look at the gateway
  before running the role again. A gateway that answers a read from another worker than the one
  that wrote may not show at once what it has.

A request the gateway refuses outright (HTTP 4xx) was not carried out, and is reported as that.

## When it refuses

Every refusal is decided from what the gateway lists, before any request that writes. One refusal
for one server means that nothing is added for any server.

| It refuses when | Why |
| --- | --- |
| a server of that name exists with other settings | It would have to change it. The report names the settings that differ. |
| `allow_all_keys` is true for the server, or the gateway does not say | Every key would get it, whatever was declared. |
| the access group exists with other members or other contents | It would have to change it. This is also what happens [after a key is rotated](#after-a-key-is-rotated). |
| another access group holds the server | That group's keys would get it too. A name that differs by case alone counts as the same name. |
| a team, or a key that is not granted the server, would reach it by its own permissions | See [who else reaches a server](#who-else-reaches-a-server). The report names the team or the key, and the setting. |
| a team, or a key that is not granted the server, has the server's access group in its own list | The key's own list is what the gateway reads, whatever the group's list of keys says. |
| the gateway does not show the permissions or the own list of groups of a team or a key | It cannot be seen not to reach the server. Silence is not taken as "nothing". |
| the server is there with a setting this collection never sets | It is not the server that was declared: `command`, `args`, `env`, `spec_path`, `extra_headers`, `oauth_passthrough`, `delegate_auth_to_upstream`, `is_byok`, `token_exchange_endpoint` or `teams` is set. |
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

Not compared: the description, `instructions`, the names and descriptions shown for tools,
`available_on_public_internet`, timeouts and limits. Nor `authorization_url`, `registration_url`
and `issuer`, which a gateway may fill in by itself from what the server publishes; the report
says when one of the three is set.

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

Deleting the group ends every grant that went through the group. It does not end what reaches the
server another way: an admin's key, and whatever else is [not looked at](#who-else-reaches-a-server).
Those reach the server until the second command has removed it. In the other order the group
would for a moment name a server that is gone, and a server added under that name in that moment
would be granted to the group's keys. Then take the server out of the declaration, or the next
apply adds it again.

## After a key is rotated

What happens depends on how the key was rotated. This is what LiteLLM v1.112.2 does, as read from
its source; it was not tried against a running gateway.

**The key was regenerated** (the gateway's own "regenerate"). The key keeps its record and its own
list of groups, and the gateway puts the key's new id in the place of the old one in every access
group. **The key keeps the server.** Give the role the new value under the same name, and the next
run reports no change. With the old value still given, it refuses, because the gateway has no key
with that value.

**The key was deleted and a new one made under the same name.** The new key is a new record with
no groups of its own, and deleting the old one took it out of the access group. **The new key does
not get the server**, and nothing says so until an agent is refused. The next run of the role
refuses:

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
  not exist or a gateway that failed are turned away as well and prove nothing, so they fail the
  run.
- Those words do not tell "not granted" from "no such server": LiteLLM v1.112.2 says the same of
  both. So the proof is asked for only after the role's own look has found the server and its
  group there as declared.
- It does not cover keys you did not name. For those the role goes by its look, with the limits
  said under [who else reaches a server](#who-else-reaches-a-server). Name as controls the keys
  that matter to you.
- A proof that fails takes nothing back. The server and the group stay, and so does every grant;
  the failure says so and points to [removing by hand](#removing-a-server-by-hand).
- The group holds the server **by its name**. A server added later under the same name or alias
  would be held too. The role refuses two servers of one name when it runs.
- With `--check` nothing is proved, since the proof asks with `POST`. When the server is
  registered, the proof makes the gateway call the server, so an apply is not silent upstream.

## Values stay out of sight

- The one task that is given the master key, the keys and the client secrets has `no_log: true`,
  and the role's arguments mark them hidden.
- What the role prints is made of names and statuses: the name of a server, a group, a key, a
  team, a setting or a tool, an HTTP status, an MCP error's code. It never repeats what the gateway
  answered, and it hides any given value that a gateway returned as the name of something.
- A key of someone else's that has no name is called by the id the gateway lists it under. That id
  is not the key's value and cannot be used in its place. The ids of the keys you gave are hidden.
- A key's value is never part of an address. The gateway is asked about a key by the key's id.
- The values reach the gateway's host as the module's arguments, as with any module. Use
  [pipelining](https://docs.ansible.com/ansible/latest/reference_appendices/config.html#ansible-pipelining)
  so they are not written to a temporary file there.

## Requirements

- ansible-core 2.19 or newer, and Python 3.11 or newer on the host the role runs on.
- A LiteLLM gateway with a database. The requests and answers follow LiteLLM v1.112.2, and the
  role is tested against a stand-in for that version's admin API, not against a running gateway.
  Look first (`--check`) when the gateway is another version.
- The requests it sends, all with the master key but the last:
  - reads: `GET /v1/mcp/server`, `/v1/access_group`, `/key/info`, `/key/list`, `/v2/team/list`,
    `/team/info`, and `/v1/mcp/toolset` when a team or a key names a toolset;
  - additions: `POST /v1/mcp/server` and `POST /v1/access_group`;
  - the proof: `POST /mcp/<server name>` (`tools/list`), with each named key's own value.

  A gateway that does not answer one of the reads as that version does stops the run before
  anything is added.

The module behind the role is `richard_lynch.litellm.mcp_servers`; `ansible-doc` shows it.
