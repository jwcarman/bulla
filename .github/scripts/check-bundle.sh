#!/usr/bin/env bash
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

# Checks a staged Maven Central bundle before anything leaves the runner. The CI workflow runs
# it on every push and pull request, and the publish workflow runs it before uploading, so both
# apply the identical check. Run it locally after staging a bundle at a release version:
#
#   ./mvnw -B versions:set -DnewVersion=0.1.0 -DgenerateBackupPoms=false
#   ./mvnw -B -P release deploy -DskipUpload=true -DskipTests -Dgpg.skip
#   .github/scripts/check-bundle.sh target/central-publishing/central-bundle.zip 0.1.0
#
# The bundle may hold only the published artifacts below, and must hold every one of them. Any
# entry outside org/jwcarman/bulla/<artifact>/<version>/ for an allowed artifact fails the check
# and is named, so a new reactor module (an example someone forgot to add to excludeArtifacts in
# the root pom, or a new library module) cannot reach Central unnoticed. A new published module
# must be added here on purpose. The BOM in the bundle, which is the pom consumers get, must be
# fully resolved and manage every library module at the release version.

set -euo pipefail

# The one list of what may be published. bulla-parent is published because every module's pom
# names it as its parent.
ALLOWED=(
  bulla-parent
  bulla-bom
  bulla-core
  bulla-aws-kms
  bulla-openbao
  bulla-autoconfigure
  bulla-spring-boot-starter
)

# The modules the BOM must manage: every allowed artifact except the parent and the BOM itself.
MANAGED=(
  bulla-core
  bulla-aws-kms
  bulla-openbao
  bulla-autoconfigure
  bulla-spring-boot-starter
)

GROUP_PATH=org/jwcarman/bulla

fail() {
  # GitHub Actions turns ::error:: lines into annotations; locally they are just readable.
  echo "::error::$*" >&2
  exit 1
}

if [[ "$#" -ne 2 ]]; then
  echo "usage: $0 <central-bundle.zip> <release-version>" >&2
  exit 2
fi
bundle=$1
version=$2

if ! grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' <<< "$version"; then
  fail "not a release version: '$version'"
fi
if [[ ! -f "$bundle" ]]; then
  fail "no bundle at $bundle"
fi
if ! entries=$(unzip -Z1 "$bundle" | LC_ALL=C sort); then
  fail "could not read the bundle at $bundle"
fi
if [[ -z "$entries" ]]; then
  fail "the bundle at $bundle is empty"
fi
echo "$entries"

# Allowlist: every entry must be a directory on the way to the group, or sit under
# org/jwcarman/bulla/<allowed>/<version>/.
version_re=${version//./\\.}
allowed_re=$(IFS='|'; echo "${ALLOWED[*]}")
allowed_entry="^${GROUP_PATH}/(${allowed_re})/${version_re}/[^/]+$"
directory_entry="^(org/|org/jwcarman/|${GROUP_PATH}/|${GROUP_PATH}/(${allowed_re})/|${GROUP_PATH}/(${allowed_re})/${version_re}/)$"
unexpected=$(grep -Ev -e "$allowed_entry" -e "$directory_entry" <<< "$entries" || true)
if [[ -n "$unexpected" ]]; then
  while IFS= read -r entry; do
    echo "::error::the bundle contains $entry, which is not a published artifact" >&2
  done <<< "$unexpected"
  fail "the bundle may contain only ${ALLOWED[*]} at $version; add any new example to excludeArtifacts in the root pom's release profile, or any new published module to ALLOWED in $0"
fi

# Every allowed artifact must be there, so that an empty or partial bundle cannot pass.
for artifact in "${ALLOWED[@]}"; do
  pom="${GROUP_PATH}/${artifact}/${version}/${artifact}-${version}.pom"
  if ! grep -qxF "$pom" <<< "$entries"; then
    fail "the bundle does not contain $artifact ($pom)"
  fi
done
if ! grep -qxF "${GROUP_PATH}/bulla-core/${version}/bulla-core-${version}.jar" <<< "$entries"; then
  fail "the bundle does not contain the bulla-core jar"
fi

# The pom that is installed and deployed is the one in the bundle, not flatten's intermediate
# output, so check the BOM there: it must be fully resolved (no ${ placeholder, no <parent>) and
# manage every module at the release version. Fail closed: an unreadable or empty BOM fails.
bom_entry="${GROUP_PATH}/bulla-bom/${version}/bulla-bom-${version}.pom"
if ! bom=$(unzip -p "$bundle" "$bom_entry"); then
  fail "could not read $bom_entry from the bundle"
fi
if [[ -z "$bom" ]]; then
  fail "$bom_entry in the bundle is empty"
fi
dollar='$'
if grep -qF "${dollar}{" <<< "$bom"; then
  fail "the bundled BOM contains an unresolved \${ placeholder"
fi
if grep -qF '<parent>' <<< "$bom"; then
  fail "the bundled BOM still has a <parent>; it must be flattened"
fi
compact=$(tr -d '[:space:]' <<< "$bom")
if ! grep -qF '<dependencyManagement>' <<< "$compact"; then
  fail "the bundled BOM has no dependencyManagement"
fi
for module in "${MANAGED[@]}"; do
  managed="<groupId>org.jwcarman.bulla</groupId><artifactId>$module</artifactId><version>$version</version>"
  if ! grep -qF "$managed" <<< "$compact"; then
    fail "the bundled BOM does not manage $module at $version"
  fi
done

echo "bundle OK: only ${ALLOWED[*]} at $version, and a resolved BOM"
