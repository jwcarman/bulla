#!/bin/bash -eu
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

# Builds bulla-core and installs its Jazzer fuzz targets the OSS-Fuzz JVM way: the classes on a
# classpath in $OUT, plus one driver script per target class with a static fuzzerTestOneInput.
# The targets (bulla-core/src/test/java/**/*Fuzzer.java) delegate to the same checks as the JUnit
# @FuzzTest classes, so both stay one implementation.

# The base image's JDK is 17; build and run with the JDK 25 the Dockerfile installs. The runner
# image has no JDK 25, so a copy ships in $OUT and every driver script points JAVA_HOME at it.
export JAVA_HOME="$JAVA_25_HOME"
export PATH="$JAVA_HOME/bin:$PATH"
rm -rf "$OUT/jdk"
cp -r "$JAVA_HOME" "$OUT/jdk"

# The wrapper's one-shot download of Maven from Central sometimes fails in this container; retry it.
for attempt in 1 2 3; do
  ./mvnw -B -ntp -pl bulla-core test-compile -Dspotless.check.skip=true -Dlicense.skip=true && break
  [ "$attempt" = 3 ] && exit 1
  sleep 10
done

# Main and test classes (the targets read the committed vectors from the test resources). Jazzer's
# own API comes from the agent at run time, so it is not on this classpath.
jar cf "$OUT/bulla-core.jar" -C bulla-core/target/classes .
jar cf "$OUT/bulla-core-tests.jar" -C bulla-core/target/test-classes .
RUNTIME_CLASSPATH="\$this_dir/bulla-core.jar:\$this_dir/bulla-core-tests.jar:\$this_dir"

for fuzzer in $(find bulla-core/src/test/java -name '*Fuzzer.java'); do
  fuzzer_basename=$(basename -s .java "$fuzzer")
  target_class=$(echo "${fuzzer#bulla-core/src/test/java/}" | sed -e 's|\.java$||' -e 's|/|.|g')

  # Seed corpus: the inputs committed for the matching JUnit @FuzzTest.
  inputs=$(find bulla-core/src/test/resources -type d -name "${fuzzer_basename%er}TestInputs")
  if [[ -n "$inputs" ]]; then
    (cd "$inputs" && zip -q -r -j "$OUT/${fuzzer_basename}_seed_corpus.zip" .)
  fi

  echo "#!/bin/bash
# LLVMFuzzerTestOneInput for fuzzer detection.
this_dir=\$(dirname \"\$0\")
if [[ \"\$@\" =~ (^| )-runs=[0-9]+($| ) ]]; then
  mem_settings='-Xmx1900m:-Xss900k'
else
  mem_settings='-Xmx2048m:-Xss1024k'
fi
JAVA_HOME=\"\$this_dir/jdk\" \
LD_LIBRARY_PATH=\"\$this_dir/jdk/lib/server\":\$this_dir \
\$this_dir/jazzer_driver --agent_path=\$this_dir/jazzer_agent_deploy.jar \
--cp=$RUNTIME_CLASSPATH \
--target_class=$target_class \
--jvm_args=\"\$mem_settings\" \
\$@" > "$OUT/$fuzzer_basename"
  chmod u+x "$OUT/$fuzzer_basename"
done
