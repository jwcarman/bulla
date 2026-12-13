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

# Sets up the dev server from compose.yaml. Safe to run again.
#  - openbao profile: the Transit engine and the key that application-openbao.yml names.
#  - vault profile: the keys GenerateVaultSecrets.java generated, stored in KV v2 at
#    secret/bulla-example, where application-vault.yml imports them from.
set -eu

bao secrets list | grep -q '^transit/' || bao secrets enable transit
bao write -f transit/keys/bulla-example type=aes256-gcm96 > /dev/null
echo "Transit key bulla-example is ready"

if bao kv get -mount=secret bulla-example > /dev/null 2>&1; then
  echo "KV secret/bulla-example already exists; keeping it"
else
  bao kv put -mount=secret bulla-example @/keys/secrets.json > /dev/null
  echo "KV secret/bulla-example is ready"
fi
