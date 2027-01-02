<!-- Seeded by template-core: yours. A release reads the section of galaxy.yml's version as its notes. -->

# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.7.0] - 2027-01-02

### Added

- `litellm`: `tasks_from: mcp_credential` gives an MCP server that is in the gateway's database its
  own bearer token and checks that one is saved
  ([issue 34](https://github.com/code-is-magic/ansible-collection-litellm/issues/34)).
- `litellm`: `tasks_from: mcp_calls`, and the module `mcp_calls`, show whether MCP servers answer
  through the gateway. They print tool names and numbers only.

### Fixed

- `config_mcp` and `oauth_mcp_readback` name the MCP revision when they list tools:
  2025-11-25. A gateway whose `litellm_mcp_advertised_versions` leaves out 2025-03-26 refused them.

## [1.6.0] - 2027-01-01

### Added

- `litellm`: `litellm_guardrails` turns on LiteLLM guardrails from `config.yaml`, such as
  `mcp_jwt_signer`, which signs the gateway's MCP calls
  ([issue 32](https://github.com/code-is-magic/ansible-collection-litellm/issues/32)).
  Empty by default, and then nothing rendered changes. Before you turn the signer on, read in the
  role's README which servers are sent its token: it breaks some that have no sign-in.

## [1.5.0] - 2027-01-01

### Added

- `litellm`: an alias's `fallback` may be a list of aliases, tried in order, each on another
  provider, and an entry may set the `voice` of a speech backup. A single name works as before.
- `litellm`: `litellm_anthropic_prompt_cache_ttl` caches the prompts of Claude clients that mark none.
  The first converge restarts the stack where an alias has a fallback, because a comment changed.

## [1.4.0] - 2026-12-31

### Added

- Callers can pool Anthropic keys and select router pre-call checks, with retries for capped
  organizations ([issue 21](https://github.com/code-is-magic/ansible-collection-litellm/issues/21)).
  Rendered file comments also changed, so the first converge restarts the stack.

## [1.3.0] - 2026-12-31

### Added

- `litellm`: the role that deploys the gateway and its Compose stack, moved from
  `richard_lynch.services.service_litellm` 2.16.0
  (https://github.com/code-is-magic/ansible-collection-litellm/issues/20). Its `litellm_*` settings
  are unchanged, and it renders the same files.
- The collection now depends on `community.docker` and `richard_lynch.common`, which that role uses.

## [1.2.0] - 2026-12-31

### Added

- `virtual_keys`: a role that declares virtual keys of a gateway with their models and limits
  (https://github.com/code-is-magic/ansible-collection-litellm/issues/16). The caller brings the
  value of each key from its own secret store, and a key is found again by its alias.
  - It adds a key, changes one only in a declared field (models, budget, rate limits, expiry,
    routes), and removes one that is declared absent. Keys it is not told of are never touched.
  - It refuses, with nothing written, an alias that is there with another value, a value that is
    there under another alias, a blocked key, a key that can get models that are not declared from
    an access group, a team or a `config` of its own, and a key without a list of models: a key for
    every model is declared with `all_models`.
  - A new value is a rotation, asked for by alias in `virtual_keys_rotate`. The key is deleted and
    added again, since LiteLLM regenerates a key only with an Enterprise licence.
  - It reads each key back, and proves with the key itself that each declared model is let through,
    and that a model it is not declared and an admin route are refused. No model is called.
  - `--check` sends no request that writes and says what an apply would change.
  - The task that is given the values is `no_log`, and no report, error or result holds a value or
    the id of a key.
- The module utility `gateway` can change a key and ask, with a key, for a count of tokens and for
  a list only an admin may read. The other roles send what they sent before.

## [1.1.0] - 2026-12-30

Roles for MCP servers that act as a person (OAuth authorization code, such as a mail or a calendar
server): consent, seed with a scope check, read-back and an upstream probe
(https://github.com/code-is-magic/ansible-collection-litellm/issues/12). `config_mcp` and
`mcp_servers` are unchanged. The collection's README says how the four fit together.

The roles follow LiteLLM v1.112.2 and are tested against stand-ins for the gateway, the OAuth
server and the upstream, never real ones. Each README lists what was read from source and not
tried, such as that the gateway's list of servers shows a server that exists only in its
`config.yaml`. Where such an assumption does not hold, the role fails closed.

### Added

- `oauth_consent`: a role that gets a refresh token from a person's consent, on the controller. It
  runs the OAuth 2.0 authorization code flow with PKCE (S256) and a random `state` on a loopback
  redirect URI, and hands the refresh token and the granted scopes to the caller in two facts. The
  caller supplies the client, the endpoints, the scopes and the expected account. The role stores
  nothing: keeping the token is the caller's job.
  - It refuses, and sets no fact, unless a refresh token came back, every requested scope was
    granted, and the account is the expected one with a verified address. A token answer that
    names no scope is a refusal, and so is a userinfo answer that does not say the address is
    verified. Every reason is said at once.
  - Given the servers and the scopes each tool needs, it also refuses when the scopes would not
    cover an allowed tool: before anybody is asked, and again on what was granted. A server
    without `allowed_tools` is refused: no server passes with nothing checked.
  - It accepts one redirect, with this run's `state`, on 127.0.0.1 at the redirect URI's port and
    path. The address to give consent at is written to a file of mode `0600` that the caller
    names, and is removed when the step ends.
  - `--check` listens on nothing, opens nothing and sends nothing. It reports what a run would ask
    for, and says that nothing was proved.
  - The task that is given the client's secret is `no_log`. Nothing the role prints holds the
    secret, the code, a token, the consent address or either account's address.
- `oauth_mcp_seed`: a role that stores a person's upstream token in the gateway, for the gateway
  user who owns the agent keys, for servers the gateway already serves. It never registers or
  changes a server.
  - Before it stores, it redeems each refresh token and reads whose it is. It refuses a token of
    another account than the expected one, and an account whose address userinfo does not say is
    verified.
  - The scope check: the caller maps each tool to the scopes it needs. The play fails before the
    gateway is asked anything, naming the server, the tool and the scope, when an allowed tool
    needs a scope the token was not granted. An allowed tool or a server with no entry in the
    mapping fails, and so does a token whose scopes cannot be read. Every server needs a
    non-empty `allowed_tools`: one without is refused before anybody is asked anything.
  - Providers that rotate refresh tokens are not supported
    (https://github.com/code-is-magic/ansible-collection-litellm/issues/13). When the OAuth
    server answers a redeem with another refresh token than the one it was sent, the play stops
    before the gateway is asked anything, with `--check` too, and names the credential. The
    replacement is not kept, and the token the caller holds may no longer work.
  - It refuses a server whose pinned `server_id` the gateway does not list, or lists under another
    name, and an address that is not `https://` or `http://` on a loopback host.
  - It stores through a seeding key of that user, made to last 15 minutes by default and an hour
    at most, and always deletes it, also when the seed failed, when an answer could not be read
    and when the run is told to end (`SIGTERM`, `SIGHUP`): from the request that makes the key on,
    such a signal is only recorded, and the run fails after the key was deleted and looked for. A
    key that is not established gone
    fails the play with `seeding key not deleted` and the key's name. The gateway's list of keys
    counts as showing it gone only when it has no key of that name and none with the key's id.
  - `--check` sends the gateway nothing that writes: it redeems each token (a `POST` to the OAuth
    server by protocol, which stores nothing at a provider that does not rotate refresh tokens),
    reads its account, checks the scopes, reads the
    gateway's list of servers, and says what an apply would seed.
  - An apply stores each credential again and reports `changed` every time: the gateway does not
    show whose token it holds.
  - The task that is given the values is `no_log`. The seeding key's value never leaves the
    module, and the report holds names and statuses only: never a key, a token, a client secret or
    an account.
- `oauth_mcp_readback`: a role that proves, with the keys themselves, what each key reaches of the
  servers that act as a person. Every key given is judged against every server declared.
  - It fails unless a key that is granted a server lists at least one tool and none outside the
    server's `allowed_tools`, every other key is refused the server for lack of access in the
    gateway's own words for that, and no key reaches the credential route of any server.
  - It fails closed: a pair that could not be judged is a failure. It refuses a server without an
    allow-list, and an address that is not `https://` or `http://` on a loopback host. A list of
    tools that says there is more of it (a next cursor) is not taken for whole: the pair fails.
  - It takes no master key and writes nothing, so `--check` sends the same two requests per key
    and server as a run: `tools/list`, and a `POST` with an empty body to the credential route,
    which stores nothing whatever the answer.
  - The task that is given the keys is `no_log`. The report names a key by the name the caller
    gave it, and never holds a key's value or its id.
- `oauth_mcp_probe`: a role that calls named tools on an upstream MCP server itself, past the
  gateway, as the person whose refresh token it is given, and reports the HTTP status and the
  JSON-RPC error's code of each answer. A call that is refused for want of a person's confirmation
  (`-32021`) is so told apart from every other refusal that a gateway shows as the same HTTP 400.
  - The calls are real: it is for proving refusals. With `expect`, the play fails on any other
    answer, and a call that was carried out where a refusal was expected stops every later call.
    An answer that gives no verdict fails the play.
  - It never answers a request for confirmation. What an upstream asks is reported and left
    unanswered.
  - It refuses to send anything upstream when the token belongs to another account than the
    expected one, does not call a tool the upstream does not list, and refuses an address that is
    not `https://` or `http://` on a loopback host, or that holds a login.
  - Providers that rotate refresh tokens are not supported
    (https://github.com/code-is-magic/ansible-collection-litellm/issues/13). When the OAuth
    server answers the redeem with another refresh token than the one it was sent, the play
    stops with nothing sent upstream, with `--check` too.
  - `--check` redeems the token, reads its account and lists each upstream's tools. It sends no
    `tools/call`, and says of each call that nothing about it was proved. The redeem stores
    nothing only at a provider that does not rotate refresh tokens.
  - The task that is given the credential is `no_log`. The access token goes to the addresses of
    the calls only. What an upstream says is repeated as a short cut with every value the module
    holds removed, and what a tool that ran gave back is never repeated.
- `oauth_consent`, `mcp_oauth_seed`, `mcp_oauth_readback` and `mcp_upstream_probe`: the modules the
  roles call.

## [1.0.1] - 2026-12-30

### Changed

- Document installation from a configured Galaxy v3 registry and recovery from a verified
  GitHub release. The roles and their behaviour are unchanged.

## [1.0.0] - 2026-12-29

The first release. It is published on GitHub only, not on Ansible Galaxy.

### Added

- `config_mcp`: a role that registers MCP servers in a LiteLLM gateway and grants each to named
  keys. Its input is a declaration: the servers (name, address, transport, where the client's secret
  comes from) and, for each, the keys that may use it and the control keys that must not. The caller
  supplies the admin API's address, the master key and the values.
  - Additive only: it adds a server and one access group per server, and never changes or deletes a
    server or a group. It refuses, by name, when a server of that name has other settings,
    when the group has other members, when `allow_all_keys` is true for the server, when a named key
    does not exist, and in the other cases its README lists. A setting the gateway does not give
    back is never taken as unchanged when it decides where a server points or who may reach it.
  - Before it adds anything it reads the gateway's lists of organisations, teams and keys, and
    refuses, by name, when a record that was not declared mentions a declared server: in its own
    permissions (also an entry left over from an earlier server of the name), by a value that
    stands for every server, or by having the server's access group in its own list. It looks
    again after its additions. The lists are read as the admin API serves them, page by page, and
    not as a snapshot: the role is not to be run beside another writer.
  - Its README lists every way by which LiteLLM v1.112.2 lets a caller reach a server, and says
    of each whether the role reads it. Every report ends with what is not looked at, also the
    report of a run that failed: users, end users and agents by their own records, the session
    keys of the admin UI, admins, the submitter of a server, a grant the look missed because the
    lists changed while they were read, and anything granted after the look.
  - What the gateway gives is read as what it has to be. A field of another kind, permissions
    that are named and not shown, a toolset that is named and not listed, and a list that changes
    while it is read are refusals, never "no permission".
  - A server that is there with an `issuer` is refused: the gateway's list does not say whether
    it was set or found by the gateway, and one that was set displaces the token address that is
    compared.
  - The one change to an existing record: a key that is granted a server gets the new group's id in
    its own list of groups.
  - `--check` sends no request that writes and reports what an apply would add.
  - After an apply it proves each grant: every granted key lists the server's tools, and every
    control key is refused them for lack of access.
  - A second apply reports no change. After an apply that stopped halfway the next one goes on
    with the additions, as long as what is there is still what the role would have added.
  - An addition whose outcome the gateway did not say (no answer, an error of its own) is looked
    for once more: found, it counts; not found, the run fails and says that it may have been added.
  - A report begins with a caution when the keys cross the network unencrypted, or the gateway's
    certificate is not checked.
  - The task that is given the keys is `no_log`; what the role reports holds names and statuses
    only, and never the id of a key, which the gateway makes from the key's value.
  - Its README, its messages and the comments in its code say what the role establishes and no
    more: a refusal says that a group or a record names a server, not that its keys get it; and a
    read that fails after an addition leaves what was added in place.
- `mcp_servers`: the module the role calls.
