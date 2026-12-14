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

# Makes the SoftHSM token and its HMAC key on first start, then runs the application with the
# token's library and slot. The token lives on a volume, so later starts find it and keep the key.
set -eu

LABEL=agility
export BULLA_PKCS11_LIBRARY=/usr/lib/softhsm/libsofthsm2.so

# The slot id SoftHSM assigned the token labelled agility, if there is one.
find_slot() {
  softhsm2-util --show-slots | awk -v label="$LABEL" '
    $1 == "Slot" && $2 ~ /^[0-9]+$/ { slot = $2 }
    $1 == "Label:" && $2 == label { print slot; exit }'
}

BULLA_PKCS11_SLOT=$(find_slot)
if [ -z "$BULLA_PKCS11_SLOT" ]; then
  softhsm2-util --init-token --free --label "$LABEL" \
    --pin "$BULLA_PKCS11_PIN" --so-pin "$SOFTHSM_SO_PIN" > /dev/null
  BULLA_PKCS11_SLOT=$(find_slot)
  # Generated on the token, sensitive and never extractable: the key never leaves it. The tool's
  # output (with warnings for the attributes it may not read) is shown only if it fails.
  if ! output=$(pkcs11-tool --module "$BULLA_PKCS11_LIBRARY" --slot "$BULLA_PKCS11_SLOT" \
      --login --pin "$BULLA_PKCS11_PIN" \
      --keygen --key-type GENERIC:32 --label agility-kek --sensitive 2>&1); then
    echo "$output" >&2
    exit 1
  fi
  echo "Made SoftHSM token $LABEL in slot $BULLA_PKCS11_SLOT, with HMAC key agility-kek"
fi
export BULLA_PKCS11_SLOT

exec java -jar /app/agility.jar "$@"
