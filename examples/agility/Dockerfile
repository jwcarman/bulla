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

# The agility example with a SoftHSM token inside. Built from the repository root, because the
# example is built against the reactor's own Bulla modules:
#   docker build -f examples/agility/Dockerfile .
# compose.yaml does this for you.

# Stage 1: build the example and the Bulla modules it uses.
FROM eclipse-temurin:25-jdk@sha256:a3004be8af9de358fb952d3535a3c3475d16d32430b9dff29f91a6fb8f9c8677 AS build
# unzip: without it the Maven wrapper fetches the .tar.gz, which fails its checksum of the .zip.
RUN apt-get update \
    && apt-get install -y --no-install-recommends unzip \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/root/.m2 \
    ./mvnw -B -q -pl examples/agility -am package -DskipTests \
    && cp examples/agility/target/bulla-example-agility-*.jar /agility.jar

# Stage 2: a Java runtime, SoftHSM 2, OpenSC's pkcs11-tool (it makes the token's key) and curl
# (for the health check). The softhsm group reads SoftHSM's configuration and writes its tokens.
FROM eclipse-temurin:25-jre@sha256:daac5882d913911e9e6a8636545b89fa774963a97a2f18f57825d288246ff15a
RUN apt-get update \
    && apt-get install -y --no-install-recommends softhsm2 opensc curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --groups softhsm agility \
    && mkdir -p /app/data \
    && chown agility:agility /app/data
COPY --chmod=755 examples/agility/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY --from=build /agility.jar /app/agility.jar
USER agility
WORKDIR /app
EXPOSE 8080
ENTRYPOINT ["docker-entrypoint.sh"]
