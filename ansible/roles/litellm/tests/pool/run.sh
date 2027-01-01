#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Pool test: requests are shared between Anthropic keys, and a capped key fails none of them.
# Renders the role's own config.yaml and app.env, then runs the gateway on them with Postgres and a
# stand-in for Anthropic, all in one network namespace that reaches nothing else.
# `render DIR` only renders into DIR and `test DIR` only tests what is there, for a machine that
# has Ansible in one place and Docker in another.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
name="litellm-pool-$$"

render() {
  play() { ansible-playbook -i localhost, -c local "$here/render.yml" -e "litellm__output=$1" "${@:2}"; }
  play "$1" -e '{"litellm__checks":["prompt_caching"]}'
  mv "$1/config.yaml" "$1/cached.yaml"
  play "$1" -e '{"litellm__checks":["prompt_caching","session_affinity"],"litellm__cache_ttl":"1h"}'
  mv "$1/config.yaml" "$1/sessions.yaml"
  play "$1"
}

run_tests() {
  for image in "$(cat "$1/image")" ghcr.io/berriai/litellm:v1.112.2; do
    echo "Testing $image"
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
      --env ANTHROPIC_API_BASE=http://127.0.0.1:9100 \
      --env OPENAI_API_BASE=http://127.0.0.1:9100/openai/v1 --env OPENAI_BASE_URL=http://127.0.0.1:9100/openai/v1 \
      --env OPENROUTER_API_BASE=http://127.0.0.1:9100/openrouter \
      --env ELEVENLABS_API_BASE=http://127.0.0.1:9100/elevenlabs --env TYPESAFE_API_BASE=http://127.0.0.1:9100/typesafe \
      --env LITELLM_LOCAL_MODEL_COST_MAP=True \
      --volume "$1:/render:ro" --volume "$here:/pool:ro" \
      --volume "$here/../../vars/optional_pre_call_checks.yml:/allowed.yml:ro" \
      --entrypoint python "$image" /pool/run.py
    docker rm --force --volumes "$name-postgres" >/dev/null
  done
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
