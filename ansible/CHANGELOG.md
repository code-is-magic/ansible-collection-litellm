<!-- Seeded by template-core: yours. A release reads the section of galaxy.yml's version as its notes. -->

# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `config_mcp`: a role that registers MCP servers in a LiteLLM gateway and grants each to named
  keys. Its input is a declaration: the servers (name, address, transport, where the client's secret
  comes from) and, for each, the keys that may use it and the control keys that must not. The caller
  supplies the admin API's address, the master key and the values.
  - Additive only: it adds a server and one access group per server, and never changes or deletes a
    server, a group or a key. It refuses, by name, when a server of that name has other settings,
    when the group has other members, when `allow_all_keys` is true for the server, when a named key
    does not exist, and in the other cases its README lists. A setting the gateway does not give
    back is never taken as unchanged when it decides where a server points or who may reach it.
  - Before it adds anything it reads every organisation, every team and every key, and refuses,
    by name, when one that was not declared would reach a declared server: by its own permissions
    (also an entry left over from an earlier server of the name), by a value that stands for
    every server, or by having the server's access group in its own list. It looks again after
    its additions.
  - Its README lists every way by which LiteLLM v1.112.2 lets a caller reach a server, and says
    of each whether the role reads it. Every report ends with what is not looked at, also the
    report of a run that failed: users, end users and agents by their own records, the session
    keys of the admin UI, admins, the submitter of a server, and anything granted after the look.
  - What the gateway gives is read as what it has to be. A field of another kind, permissions
    that are named and not shown, a toolset that is named and not listed, and a list that changes
    while it is read are refusals, never "no permission".
  - A server that is there with an `issuer` set is refused: the gateway then gets its token
    where the issuer says, and not at the token address that is compared.
  - The one change to an existing record: a key that is granted a server gets the new group's id in
    its own list of groups.
  - `--check` sends no request that writes and reports what an apply would add.
  - After an apply it proves each grant: every granted key lists the server's tools, and every
    control key is refused them for lack of access.
  - A second apply reports no change, and an apply that stopped halfway is completed by the next.
  - An addition whose outcome the gateway did not say (no answer, an error of its own) is looked
    for once more: found, it counts; not found, the run fails and says that it may have been added.
  - A report begins with a caution when the keys cross the network unencrypted, or the gateway's
    certificate is not checked.
  - The task that is given the keys is `no_log`; what the role reports holds names and statuses
    only, and never the id of a key, which the gateway makes from the key's value.
- `mcp_servers`: the module the role calls.

### Removed

- The template's example role `hello` and filter `greeting`.

## [0.1.0]

Not released: the version the collection's scaffold was generated with.
