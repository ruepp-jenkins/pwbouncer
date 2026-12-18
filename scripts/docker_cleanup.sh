#!/bin/bash
set -e

BUILDER_NAME="${BUILDX_BUILDER_NAME:-mybuilder}"
echo "Cleaning up builder ${BUILDER_NAME}"

if [ "${BUILDX_KEEP_BUILDER:-false}" != "true" ]; then
    docker buildx rm "${BUILDER_NAME}" || true
fi
