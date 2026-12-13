#!/bin/sh
#
# Copyright © 2026 James Carman
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

# Sets up the dev server from compose.yaml. Safe to run again. For each application, intake and
# reader:
#  - a KV v2 secret, secret/pq-intake/<app>, holding the keys GenerateKeys.java made for it;
#  - a policy, pq-intake-<app>, that can read that one secret and nothing else;
#  - a token with only that policy (and OpenBao's default policy), with a fixed DEV ONLY id.
# The intake's token can't read the reader's secret, so the intake can never get the ML-KEM
# private key; the reader's token can't read the intake's, so the reader can never sign.
set -eu

for app in intake reader; do
  if bao kv get -mount=secret "pq-intake/$app" > /dev/null 2>&1; then
    echo "KV secret/pq-intake/$app already exists; keeping it"
  else
    bao kv put -mount=secret "pq-intake/$app" "@/keys/$app.json" > /dev/null
    echo "KV secret/pq-intake/$app is ready"
  fi

  printf 'path "secret/data/pq-intake/%s" {\n  capabilities = ["read"]\n}\n' "$app" \
    | bao policy write "pq-intake-$app" - > /dev/null
  echo "Policy pq-intake-$app is ready"

  if bao token lookup "pq-$app-dev-token" > /dev/null 2>&1; then
    echo "Token for $app already exists; keeping it"
  else
    # A custom id makes OpenBao print a warning about how it hashes the id; a fixed id is what
    # lets the README name the token, so show the output only if the command fails.
    if ! out=$(bao token create -id="pq-$app-dev-token" -policy="pq-intake-$app" -orphan 2>&1); then
      echo "$out" >&2
      exit 1
    fi
    echo "Token for $app is ready"
  fi
done
