<!-- Seeded by template-core: yours. -->

# richard_lynch.litellm

Roles for a [LiteLLM](https://docs.litellm.ai/) gateway that other tooling installs and runs: they
declare what the gateway serves, and never change or remove what is already there.

Releases are on [GitHub](https://github.com/code-is-magic/ansible-collection-litellm/releases), not on
Ansible Galaxy. From an empty directory:

```sh
gh release download v1.0.0 --repo code-is-magic/ansible-collection-litellm --pattern '*.tar.gz' --pattern SHA256SUMS
sha256sum --check --strict SHA256SUMS
ansible-galaxy collection install ./richard_lynch-litellm-1.0.0.tar.gz -p ./collections --offline --no-deps
```

## What is in it

| Kind | Name | What it does |
| --- | --- | --- |
| role | [`config_mcp`](roles/config_mcp/README.md) | Registers MCP servers in the gateway and grants each to named keys, through an access group per server. Additive only, with a check mode that writes nothing, a look at which other records mention a server (a read of the gateway's lists, not a snapshot), and a proof of each grant after an apply. It does not promise that nobody else reaches a server: its README lists [every way to a server and whether it is read](roles/config_mcp/README.md#every-way-to-a-server), and every report ends with what is not looked at. |
| module | `mcp_servers` | What the role calls. `ansible-doc richard_lynch.litellm.mcp_servers` |

Installing or configuring LiteLLM itself is not part of this collection.

## Requirements

- ansible-core 2.19 or newer on the controller, Python 3.11 or newer on the host a role runs on.
- No other collection.
- A LiteLLM gateway with a database. The requests follow the admin API of LiteLLM v1.112.2.

## Checked and released

[docs/template/ansible.md](../docs/template/ansible.md) says how the collection is checked and
released. Its unit tests run the module and the role against a stand-in for the gateway's admin API
(`tests/unit/conftest.py`); nothing in them reaches a real gateway.

## Licence

GPL-3.0-or-later. The text is in [LICENSE](LICENSE).
