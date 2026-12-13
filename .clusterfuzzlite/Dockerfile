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

# The OSS-Fuzz JVM builder (clang, libFuzzer, Jazzer). Pinned by digest; it ships JDK 17.
FROM gcr.io/oss-fuzz-base/base-builder-jvm@sha256:116354cde87292709f294b38d43e3de3218852884a209d112155c61b846005e4

# Bulla needs Java 25. Eclipse Temurin is built against an old glibc, so the same JDK also runs in
# the older runner image once build.sh copies it into $OUT. Verified against Adoptium's checksum.
ARG JDK_URL=https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz
ARG JDK_SHA256=760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0
RUN curl -fsSL -o /tmp/jdk.tar.gz "$JDK_URL" \
    && echo "$JDK_SHA256  /tmp/jdk.tar.gz" | sha256sum -c - \
    && mkdir -p /opt/jdk-25 \
    && tar -xzf /tmp/jdk.tar.gz -C /opt/jdk-25 --strip-components=1 \
    && rm /tmp/jdk.tar.gz
ENV JAVA_25_HOME=/opt/jdk-25

COPY . $SRC/bulla
WORKDIR $SRC/bulla
COPY .clusterfuzzlite/build.sh $SRC/
