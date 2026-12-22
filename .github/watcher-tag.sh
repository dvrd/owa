#!/usr/bin/env bash
# Print the release tag of the protocol watcher built from HEAD. The tag names
# the build inputs, so the publishing and scanning workflows agree on it.
set -euo pipefail
inputs=$(git ls-tree --full-tree HEAD -- tools/protocol_watcher tools/ci/watcher.odin .krs/packages.json ODIN_VERSION)
[[ $(wc -l <<< "$inputs") -eq 4 ]]
printf 'protocol-watch-%s\n' "$(sha256sum <<< "$inputs" | cut -c1-40)"
