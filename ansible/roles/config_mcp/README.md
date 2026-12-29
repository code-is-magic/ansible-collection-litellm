# config_mcp

Register MCP servers in a [LiteLLM](https://docs.litellm.ai/) gateway, and grant each to named keys.

You declare the servers and, for each, the keys that may use it. The role adds what is missing and
proves that the grant works. It is built for a gateway that other tooling also manages:

- **Declared, not scripted.** The input is a list of servers and their keys. There are no steps to
  order and nothing to clean up between runs.
- **Looks before it changes.** With `--check` it sends no request that writes, and reports what an
  apply would add.
- **Additive only.** An apply can add a server and add an access group. It never changes or deletes
  a server or a group. It changes a key in one way only: adding the group makes the gateway
  [add the group's id to each named key's own list of groups](#the-one-thing-it-changes-on-an-existing-record).
  When something is there and is not what the role would have added, it
  [refuses and says why](#when-it-refuses).
- **Looks for who else is given a server.** Before it adds anything it reads the gateway's lists
  of organisations, teams and keys, as its admin API serves them, and refuses when a record that
  was not declared mentions a declared server. **That is a read of lists, page by page, and not a
  snapshot.** It can [miss what changes while it reads](#lists-that-change-while-they-are-read),
  so it must [not run beside another writer](#not-at-the-same-time-as-another-writer). Every
  report ends with [what it does not look at](#every-way-to-a-server).
- **Proves the grant.** After an apply, each key that is granted a server must list that server's
  tools, and each control key must be refused them for lack of access.
- **Safe to run again.** A second apply reports no change. If an apply stopped halfway, the next
  one goes on with the additions, as long as what is there is still what the role would have
  added. Otherwise it refuses and says why.

## Who else reaches a server

The aim is that a server registered by this role is reached only by the keys its declaration
names. **The role cannot promise that, and no report of it says so.** This is what it does, and
where it stops.

### Every way to a server

LiteLLM v1.112.2 lets a caller reach an MCP server in the ways below, as read from its source. For
each of them one of two things holds, and a test fails when a way has neither:

- **read:** the role reads it as the gateway's admin API serves it, before the first request
  that writes and again after the last, and refuses when a record of it mentions a declared
  server for anyone the declaration does not name. The lists of keys and of teams come page by
  page. That is not a snapshot and proves no list whole: what it can miss is itself in the table,
  as not looked at;
- **not looked at:** the role does not read it. Every report the module makes ends with a line
  that begins `not looked at` and names each of these. That goes for a look (`--check`) and for a
  run that failed, also one that failed before it had read anything. When the module gives no
  report at all, because it refused its arguments, the role prints that line itself. A play that
  stops earlier still, on the role's own check of its arguments, prints no report and no such
  line.

| Way to a server | The role | What follows |
| --- | --- | --- |
| a key's own permissions (mcp_servers, mcp_tool_permissions, mcp_toolsets) | read | Refused for a key the declaration does not grant the server. Of a key it does grant, the report says so. |
| the access groups in a key's own list (access_group_ids) | read | Refused when a key that is not granted the server has the server's group. |
| a team's own permissions, which its keys and its people get | read | Refused. A declaration names keys, not teams. |
| the access groups in a team's own list | read | Refused, for the same reason. |
| an organisation's own permissions, which the gateway gives to each of its keys that has none of its own | read | Refused, whoever is in the organisation now. See [below](#what-the-look-reads). |
| the values that stand for every server (all-proxy-mcpservers, all-team-mcpservers), in the permissions of a key, a team or an organisation | read | Refused wherever one is found. The gateway reads the first, in a team's permissions; the role does not rely on the rest being without effect. |
| a toolset that a key, a team or an organisation names, when it holds a tool of the server | read | Refused. So is a toolset that is named and is not in the gateway's list, or does not say what it holds. |
| another access group that holds the server | read | Refused: the group names the server, and it is not the group declared for that server. |
| the server's own tags (mcp_access_groups), by which a permission can name it | read | A server is added with none. One that is there with any is refused. |
| the server's own setting that gives it to every key (allow_all_keys) | read | Refused when it is true, or not given back. |
| the server's own settings that hand it to teams or let a caller through on a credential of the caller's own (teams, oauth_passthrough, delegate_auth_to_upstream, is_byok) | read | Refused when one of them is set. |
| a user's own record, which gives servers to a user who comes without a key (to that user's keys it only narrows) | not looked at | A declaration names keys. A user who signs in without one (single sign-on, a token of an identity provider) is outside it, and reading every user costs a request for each. The teams and organisations of such a user are read. |
| the session keys the gateway makes for a user who is signed in to its admin UI, which its list of keys leaves out | not looked at | The gateway's list of keys does not hold them. Such a key acts for its user. |
| the record of an end user a request names, which only narrows | not looked at | It can take a server away from a request and cannot give one. |
| an agent's record and its access groups, which narrow what a key that is bound to the agent reaches, and an agent the gateway manages itself | not looked at | They narrow. How the gateway decides for an agent it manages itself is not in the source this role was written from. |
| the master key and whoever has an admin role, whom the gateway lets reach every server unless their key is of a team or is narrowed by permissions of its own | not looked at | The gateway's list of keys does not say which keys are an admin's. |
| a server that a user submitted for review, which that user may reach and the list of servers may not show (no server this collection adds has a submitter) | not looked at | The gateway's list of servers does not say who submitted one. |
| whether a server is open to callers from outside the gateway's own network (available_on_public_internet) and whether it is shown on the gateway's public page, neither of which gives anyone a tool | not looked at | Neither is a grant. The role does not send or compare the first, so a server it adds has the gateway's default: open. |
| a grant that was there before the look and that the look missed because the gateway's lists changed while they were read (they are read as the gateway serves them, page by page, which is not a snapshot) | not looked at | Reading by pages cannot rule it out. See [below](#lists-that-change-while-they-are-read), and do not run the role beside another writer. |
| anything that is granted after the last look | not looked at | The look and the additions are not one step. See [below](#after-the-look). |

### What the look reads

Before the first request that writes, the role reads the gateway's lists of organisations, of
teams and of keys, each record with the permissions it has of its own. It reads with `GET` only,
and it reads what the admin API serves to the key it was given. It refuses, and adds nothing, when
it finds:

- An organisation, a team or a key whose own permissions name the server, by its id, its name or
  its alias: in `mcp_servers`, in `mcp_tool_permissions` or through a toolset. A key the
  declaration grants the server is the one exception, and the report says it of that key. An entry
  left over from an earlier server of the same name counts. It starts to work the moment a server
  of that name is back.
- A value that stands for every server, in the permissions of any of them.
- An organisation, a team, or a key the declaration does not grant the server, that has the
  server's access group in its own list of groups.
- Another access group that holds the server.

A refusal names each one. A key is named by its alias. **A key without an alias is called by its
place among the keys without one**, such as `no. 2 of the 5 keys without a name, in the order the
gateway lists its keys`. It is never called by its id, because the gateway makes a key's id from
the key's value. To find such a key, list the gateway's keys in its admin UI or with
`GET /key/list?return_full_object=true`, and count the ones that have no `key_alias`; the refusal
says which setting or which group to look for on it. Give the key an alias, and the next run names
it.

**It refuses more than the gateway grants.** What a refusal establishes is that a record
mentions the server, or holds a value for every server. It does not establish that the gateway
would let that record through:

- The gateway narrows what one record permits by what another does. A key that names servers, in
  a team that names servers, gets what the two share. An organisation's list caps both. The role
  does not work that out: a record that names a declared server is refused, though another record
  may narrow it away.
- Names are compared without regard to case, where the gateway compares them exactly.
- A record that holds the gateway's value for no server at all (`no-mcp-servers`) beside the
  server's name is refused like any other that names it.
- A value for every server is refused wherever it is found. The gateway is seen to read one of
  the two, in a team's list of servers.

Each errs towards a refusal.

**An organisation that names a declared server is always refused.** The gateway gives an
organisation's servers to each of its keys that has no servers of its own, of its team's or
through a group. Which keys those are changes as keys are made, so the role does not count them.
A gateway that lists servers on its organisations cannot use this role for those servers.

**What it reads is read as what it has to be.** A record without its id. Permissions that are
named and not shown, or that are not a permission record. A list of servers, of toolsets or of
groups that is not a list of names. A toolset that is named and not listed. Each is a refusal that
names the record and the field, and none is taken for "no permission". What the gateway leaves
unset (`null`) is nothing set.

**The master key must be the master key, or a proxy admin's key.** To a lesser key the gateway
lists only the keys, teams and organisations that key may see, and it does not say so. The role
refuses when a key it was given is missing from the gateway's list of keys. Beyond that it cannot
tell, and a look made with a lesser key is not whole.

### Lists that change while they are read

The gateway gives its keys and its teams in pages of 100, each cut from the list as it is at that
moment. The role takes what the first page says of the number of records and of pages as what
every later page must say. A look stops when a later page says another
number, when a page is not full, when a record comes twice or without its id, when a number is not
a whole number, and when the pages do not hold exactly as many records as were counted.

In the look before the first addition nothing has been written by then: run it again. A look that
stops after an addition fails the run and **leaves what was added in place**. The failure says
what was added (`Added before that:`) and what may have been (`May have been added:`).

**What reading by pages cannot prove.** When a record is taken away and another is added between
two pages, so that the number stays what it was, a record can move from a page not yet read to one
already read. Every page is then full, no record comes twice, the number is exact, and that one
record was never seen. Nothing a reader of pages can do rules this out. **So the look does not
prove that it read a list whole.** A grant that was there before the look can be missed, and the
additions then make it work. Every report says so in its last line, among what is not looked at.
Two things limit it. The look after the additions reads every list again, and fails the run on
what it finds; by then the additions are made. And the role is
[not for a gateway whose keys are being changed](#not-at-the-same-time-as-another-writer) while it
runs.

The organisations come in one answer. So do the servers, the access groups and the toolsets.

### After the look

The look and the additions are not one step, and the gateway offers no way to make them one. So
the role looks again after its additions, and fails the run when it finds something then that it
did not find before. By then the server and its group are added; the failure names the record
that mentions the server, for you to take away.

A look that does not get to its end says so. The report then holds a line that begins
`LOOK NOT FINISHED` and says which look it was: the one before anything was added, one after an
addition, or the one after the additions. The failure names the request that failed. Such a report
does not say who else reaches a server.

### What a look costs

One look sends one request for each key the declaration names; one for each 100 teams and one for
each 100 keys, and at least one of each; one for the organisations; one for each team and each
organisation that has permissions of its own; one for the toolsets when anyone names a toolset;
and one each for the servers and for the access groups. An apply that adds something looks twice
in full. After each addition it also asks again for the named keys, the servers and the access
groups.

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
| `config_mcp_master_key` | string, hidden | The gateway's master key, or a proxy admin's key. To a lesser key the gateway [lists only a part](#what-the-look-reads). |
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
looked at: 0 organisations, 0 teams and 3 keys; none of them mentions a declared server but as declared
Only looked (check mode): no request that writes was sent, and no grant was proved.
not looked at: a user's own record, which gives servers to a user who comes without a key (to that user's keys it only narrows); the session keys the gateway makes for a user who is signed in to its admin UI, which its list of keys leaves out; the record of an end user a request names, which only narrows; an agent's record and its access groups, which narrow what a key that is bound to the agent reaches, and an agent the gateway manages itself; the master key and whoever has an admin role, whom the gateway lets reach every server unless their key is of a team or is narrowed by permissions of its own; a server that a user submitted for review, which that user may reach and the list of servers may not show (no server this collection adds has a submitter); whether a server is open to callers from outside the gateway's own network (available_on_public_internet) and whether it is shown on the gateway's public page, neither of which gives anyone a tool; a grant that was there before the look and that the look missed because the gateway's lists changed while they were read (they are read as the gateway serves them, page by page, which is not a snapshot); anything that is granted after the last look
```

The apply:

```text
added by this run: server example_tools, access group mcp-example_tools
key agent-one: the access group mcp-example_tools was added to this key's own list of groups; nothing else on the key was changed
server example_tools: there as declared
access group mcp-example_tools: there as declared, with the server example_tools and the keys agent-one
key agent-one: has the access group mcp-example_tools in its own list of groups
looked at: 0 organisations, 0 teams and 3 keys; none of them mentions a declared server but as declared
key agent-one lists 2 tools of example_tools: example_tools-get_thing, example_tools-list_things
control key agent-two is refused example_tools for lack of access (HTTP 200, MCP error -32600)
not looked at: a user's own record, which gives servers to a user who comes without a key (to that user's keys it only narrows); the session keys the gateway makes for a user who is signed in to its admin UI, which its list of keys leaves out; the record of an end user a request names, which only narrows; an agent's record and its access groups, which narrow what a key that is bound to the agent reaches, and an agent the gateway manages itself; the master key and whoever has an admin role, whom the gateway lets reach every server unless their key is of a team or is narrowed by permissions of its own; a server that a user submitted for review, which that user may reach and the list of servers may not show (no server this collection adds has a submitter); whether a server is open to callers from outside the gateway's own network (available_on_public_internet) and whether it is shown on the gateway's public page, neither of which gives anyone a tool; a grant that was there before the look and that the look missed because the gateway's lists changed while they were read (they are read as the gateway serves them, page by page, which is not a snapshot); anything that is granted after the last look
```

A second apply prints the last seven lines and reports no change. A line that begins `REFUSED:` or
`WRONG:` comes with a failed play. The last line is the same in every report: what no run looks
at.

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

A refusal that the look before the first addition finds is decided before any request that
writes, and one such refusal for one server means that nothing is added for any server. That is
the case for every row below as far as the first look can see it: in what the gateway lists before
anything is added.

Some of the rows can first show after an addition, with no other writer at work. What the gateway
gives back for a server the role has just added can differ from what was sent: an `issuer` it
found, a setting it kept otherwise.

A refusal that is found later takes nothing back: after an addition, when the gateway does not
have what was added as it was declared, or by the look after the additions. The failure then says
what this run added (`Added before that:`), and that it is still there.

| It refuses when | Why |
| --- | --- |
| a server of that name exists with other settings | It would have to change it. The report names the settings that differ. |
| `allow_all_keys` is true for the server, or the gateway does not say | That setting gives the server to every key, whatever was declared. |
| the access group exists with other members or other contents | It would have to change it. This is also what happens [after a key is rotated](#after-a-key-is-rotated). |
| another access group names the server | It is not the group declared for that server. A name that differs by case alone counts as the same name, and whether the gateway gives that group's keys the server is not worked out. |
| an organisation, a team, or a key that is not granted the server, mentions it in its own permissions | See [who else reaches a server](#who-else-reaches-a-server). The report names the organisation, the team or the key, and the setting. |
| an organisation, a team, or a key that is not granted the server, has the server's access group in its own list | The key's own list is what the gateway reads, whatever the group's list of keys says. |
| the gateway does not show the permissions or the own list of groups of an organisation, a team or a key | It cannot be seen not to reach the server. Silence is not taken as "nothing". |
| a record, its permissions, a list of names in them or a toolset is not of the kind it has to be | It cannot be read, and is not taken for "no permission". The report names the record and the field. |
| a key the gateway has is not in the gateway's list of keys | The list is not whole, as it is not when the role is given a key that is not an admin's. |
| the server is there with a setting this collection never sets | It is not the server that was declared: `command`, `args`, `env`, `spec_path`, `extra_headers`, `oauth_passthrough`, `delegate_auth_to_upstream`, `is_byok`, `token_exchange_endpoint` or `teams` is set. |
| the server is there with an `issuer` | The gateway's list does not say whether it was set for the server or found by the gateway. One that was set displaces the token address that is compared. See [below](#the-token-address-that-counts). |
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
`available_on_public_internet`, timeouts and limits. Nor `authorization_url` and
`registration_url`, where a server signs in a person: the gateway does not use them for a client's
own credentials, which is all this role sets. The report says when one of the two is set.

### The token address that counts

The token address that counts is the one the gateway really asks for a token. The role compares
the one the gateway was given (`token_url`). The gateway uses that address, **unless an `issuer`
was set for the server.** Then it takes the address from what that issuer publishes, and its list
of servers goes on showing the address it was given.

The gateway can also find an issuer by itself, from what the server publishes. It shows that one
in the same field, goes on using the address it was given, and its list does not say which of the
two an issuer is. So the role cannot establish the address that is used, and **a server that is
there with an `issuer` is refused**, set or found; the report says why.

The role does not configure an issuer; the gateway may discover one. When it does for a server
the role has just added, the run stops after that addition, says what it added, and adds no group.
The role cannot be used for such a server.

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
  team, an organisation, a setting or a tool, an HTTP status, an MCP error's code. It never repeats
  what the gateway answered, and it hides any given value that a gateway returned as the name of
  something.
- **No id of a key is printed, of a key you gave or of any other.** The gateway makes a key's id
  from the key's value, so nothing made from a value leaves the role. A key of someone else's that
  has no name is called by [its place among the keys without one](#what-the-look-reads). Should
  the gateway give the id of a key back as the name of something, it is hidden like a value, and
  so is anything else that is shaped like one.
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
    `/team/info`, `/organization/list`, `/organization/info`, and `/v1/mcp/toolset` when an
    organisation, a team or a key names a toolset;
  - additions: `POST /v1/mcp/server` and `POST /v1/access_group`;
  - the proof: `POST /mcp/<server name>` (`tools/list`), with each named key's own value.

  A gateway that does not answer one of the reads as that version does stops the run. In the
  look before the first addition that is before anything is added. A read that fails after an
  addition leaves what was added in place, and the failure says what was added and what may have
  been.

The module behind the role is `richard_lynch.litellm.mcp_servers`; `ansible-doc` shows it.
