#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
# SPDX-License-Identifier: Apache-2.0

# Rebuilds the code of the protobuf definitions in proto/. The in-toto
# definitions they import are read from the module go.mod requires.

set -o errexit
set -o nounset
set -o pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

intoto="$(go list -m -f '{{.Dir}}' github.com/in-toto/attestation)/protos"

protoc \
  --proto_path=proto \
  --proto_path="${intoto}" \
  --go_out=. \
  --go_opt=module=github.com/policylabs/compliance \
  $(find proto -name '*.proto' | sort)
