<!-- Seeded by template-core: this file is yours. -->
# ansible-collection-litellm

LiteLLM gateway roles for Ansible estates

The collection `richard_lynch.litellm` is in [`ansible/`](ansible/README.md). Its roles:

- [`litellm`](ansible/roles/litellm/README.md) deploys the gateway and its Compose stack.
- [`config_mcp`](ansible/roles/config_mcp/README.md) registers MCP servers in a LiteLLM gateway and
  grants each to named keys.
- For MCP servers that act as a person (OAuth authorization code):
  [`oauth_consent`](ansible/roles/oauth_consent/README.md) gets a refresh token from that person's
  consent, [`oauth_mcp_seed`](ansible/roles/oauth_mcp_seed/README.md) checks it and stores it in
  the gateway, [`oauth_mcp_readback`](ansible/roles/oauth_mcp_readback/README.md) proves what each
  key reaches, and [`oauth_mcp_probe`](ansible/roles/oauth_mcp_probe/README.md) tells how an
  upstream refuses a call.

Generated from [template-core](https://github.com/Richard-Lynch/template-core):
`.copier-answers.yml` records the version and answers; Renovate opens a PR for each template release
(or `make update` takes it locally, and `make drift` says whether you are behind). Start with
[REPO.md](REPO.md), the map of this repo.

## Develop

Host needs: docker (with compose), python3 and node (for the devcontainer CLI). Everything else runs
in this checkout's devcontainer, the same one CI uses. Each checkout and git worktree gets its own.

```bash
make bootstrap # once, after `copier copy`: git init, devcontainer, first commit, GitHub repo, CI
make up         # build/start the devcontainer (postCreate: `make setup` = deps + git hooks)
make            # list targets; on the host every target runs in this checkout's container
make check      # the gate: every hook and linter, types, tests
make fix        # format + autofix
make clean      # remove all this checkout made in Docker (`make down` keeps the volumes)
make ansible-check  # the collection's gate: lint, static gates, sanity, unit tests, the Galaxy build
make urls       # host addresses of the dev servers (ports are Docker-assigned per checkout)
```

Every lifecycle (add a stack or a module, take a template release, clean up) is a make target
with a Claude Code skill: [docs/template/lifecycles.md](docs/template/lifecycles.md).

Commit and push as usual from the host or the container: the git hooks run in the devcontainer.
`main` is protected: changes land by squash-merged PR once CI is green. Repository settings
(rulesets, environments, Pages) are code in `.github/`: `make repo-check`, `make repo-apply`.

## Licence

GPL-3.0-or-later. The text is in [LICENSE](LICENSE); the collection carries a copy of its own
in [`ansible/LICENSE`](ansible/LICENSE), so that the released tarball holds it.
