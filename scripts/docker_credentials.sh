#!/bin/bash
# Sourced by the build and manifest workflows. Keep registry credentials out of
# the agent's permanent Docker configuration and out of the Docker build context.
set +x
: "${DOCKER_USERNAME:?DOCKER_USERNAME is not set}"
: "${DOCKER_API_PASSWORD:?DOCKER_API_PASSWORD is not set}"

original_docker_config="${DOCKER_CONFIG:-${HOME}/.docker}"
export BUILDX_CONFIG="${BUILDX_CONFIG:-${original_docker_config}/buildx}"
original_context="$(docker context show)"
ci_docker_config="$(mktemp -d /tmp/pwbouncer-docker.XXXXXXXX)"
trap 'rm -rf -- "${ci_docker_config}"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Preserve the agent's Docker context and locally installed CLI plugins.
for directory in contexts cli-plugins; do
    if [ -d "${original_docker_config}/${directory}" ]; then
        ln -s "$(realpath "${original_docker_config}/${directory}")" "${ci_docker_config}/${directory}"
    fi
done
if [ "${original_context}" != "default" ]; then
    export DOCKER_CONTEXT="${original_context}"
fi

# The normal Docker config auth entry is sufficient for Docker Hub. Writing it
# directly avoids invoking a persistent OS credential helper via docker login.
(
    umask 077
    auth="$(printf '%s:%s' "${DOCKER_USERNAME}" "${DOCKER_API_PASSWORD}" | base64 | tr -d '\n')"
    printf '{"auths":{"https://index.docker.io/v1/":{"auth":"%s"}}}\n' "${auth}" > "${ci_docker_config}/config.json"
)
export DOCKER_CONFIG="${ci_docker_config}"
unset DOCKER_API_PASSWORD
