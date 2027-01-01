#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Signer test: with mcp_jwt_signer in litellm_guardrails, which MCP servers are sent its token, and
# what the token says. Renders the role's own config.yaml and app.env with a key made here, then runs
# the gateway on them with Postgres and made-up MCP servers, in one network namespace that reaches
# nothing else. Not on the role's default image: v1.111.1 sends the token in place of a server's own
# bearer token when it lists tools (README.md, "Guardrails").
# `render DIR` and `test DIR` do one half each, as in ../pool/run.sh.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
name="litellm-signer-$$"

render() {
  LITELLM_TEST_SIGNING_KEY=$(openssl genrsa 2048 2>/dev/null | tr -d '\n')
  export LITELLM_TEST_SIGNING_KEY
  ansible-playbook -i localhost, -c local "$here/render.yml" -e "litellm__output=$1"
}

run_tests() {
  docker run --detach --name "$name-postgres" --network none --env-file "$1/postgres.env" \
    --env "POSTGRES_USER=$(cat "$1/postgres-user")" --env "POSTGRES_DB=$(cat "$1/postgres-db")" \
    "$(cat "$1/postgres-image")" >/dev/null
  for attempt in $(seq 60); do
    # Over TCP: the server that initialises the database listens on its socket only.
    if docker exec "$name-postgres" pg_isready --quiet --host 127.0.0.1; then break; fi
    if [ "$attempt" = 60 ]; then echo "Postgres did not start in 60 seconds" >&2; exit 1; fi
    sleep 1
  done
  docker run --rm --name "$name" --network "container:$name-postgres" --env-file "$1/app.env" \
    --env LITELLM_LOCAL_MODEL_COST_MAP=True --env PYTHONPATH=/pool \
    --volume "$1:/render:ro" --volume "$here:/signer:ro" --volume "$here/../pool:/pool:ro" \
    --entrypoint python ghcr.io/berriai/litellm:v1.112.2 /signer/signer.py
  docker rm --force --volumes "$name-postgres" >/dev/null
}

cleanup() {
  docker rm --force --volumes "$name" "$name-postgres" >/dev/null 2>&1 || true
  if [ -n "${work:-}" ]; then rm -rf "$work"; fi
}

case "${1:-all}" in
  render) render "$2" ;;
  test) trap cleanup EXIT; run_tests "$2" ;;
  all)
    trap cleanup EXIT
    work=$(mktemp -d)
    chmod 755 "$work" # the image does not run as root
    render "$work"
    run_tests "$work"
    ;;
  *) echo "usage: $0 [render DIR | test DIR]" >&2; exit 2 ;;
esac
