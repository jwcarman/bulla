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

# Bulla needs Java 25 and the OSS-Fuzz JVM builder ships JDK 17, so the JDK is copied from the
# Temurin image. Temurin's JDK is built against an old glibc, so the same JDK also runs in the
# older runner image once build.sh copies it into $OUT. Both images are pinned by digest, which
# Dependabot (the docker entry for /.clusterfuzzlite) keeps current.
FROM eclipse-temurin:25-jdk@sha256:a3004be8af9de358fb952d3535a3c3475d16d32430b9dff29f91a6fb8f9c8677 AS jdk

# The OSS-Fuzz JVM builder (clang, libFuzzer, Jazzer).
FROM gcr.io/oss-fuzz-base/base-builder-jvm:latest@sha256:545d121c0e795e5e2b86871104efe87eed9c2edbf99d615e06292b7b692e19b9

COPY --from=jdk /opt/java/openjdk /opt/jdk-25
ENV JAVA_25_HOME=/opt/jdk-25

COPY . $SRC/bulla
WORKDIR $SRC/bulla
COPY .clusterfuzzlite/build.sh $SRC/
