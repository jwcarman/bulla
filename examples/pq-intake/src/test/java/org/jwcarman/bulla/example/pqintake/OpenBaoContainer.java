/*
 * Copyright © 2026 James Carman
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.jwcarman.bulla.example.pqintake;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

/**
 * An OpenBao dev server: the image compose.yaml runs, pinned to the same digest (ReadmeTest.Compose
 * checks that the two agree), set up by this module's own openbao-init.sh.
 */
final class OpenBaoContainer extends GenericContainer<OpenBaoContainer> {

  static final String IMAGE =
      "openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9";
  static final String ROOT_TOKEN = "pq-intake-test-root";

  /** The tokens openbao-init.sh creates, as README.md names them. */
  static final String INTAKE_TOKEN = "pq-intake-dev-token";

  static final String READER_TOKEN = "pq-reader-dev-token";

  private static final int PORT = 8200;

  OpenBaoContainer() {
    super(DockerImageName.parse(IMAGE));
    withCommand("server", "-dev", "-dev-listen-address=0.0.0.0:" + PORT);
    withEnv("BAO_DEV_ROOT_TOKEN_ID", ROOT_TOKEN);
    // For the bao commands run inside the container.
    withEnv("BAO_ADDR", "http://127.0.0.1:" + PORT);
    withEnv("BAO_TOKEN", ROOT_TOKEN);
    withExposedPorts(PORT);
    waitingFor(Wait.forHttp("/v1/sys/health").forPort(PORT));
  }

  /** The address the applications call. */
  String address() {
    return "http://" + getHost() + ":" + getMappedPort(PORT);
  }

  /**
   * What compose.yaml's openbao-init service does: copies the generated key files and the real
   * openbao-init.sh into the container, and runs it with the root token.
   */
  ExecResult init(Path keys) throws IOException, InterruptedException {
    for (String app : List.of("intake", "reader")) {
      copyFileToContainer(
          MountableFile.forHostPath(keys.resolve(app + ".json")), "/keys/" + app + ".json");
    }
    copyFileToContainer(MountableFile.forHostPath("openbao-init.sh"), "/openbao-init.sh");
    return execInContainer("/bin/sh", "/openbao-init.sh");
  }

  /** Reads a KV v2 secret on the dev server's mount with the given token. */
  ExecResult kvGet(String token, String path, String... options)
      throws IOException, InterruptedException {
    List<String> args = new ArrayList<>(List.of("kv", "get", "-mount=secret"));
    args.addAll(List.of(options));
    args.add(path);
    return bao(token, args.toArray(String[]::new));
  }

  /** Runs {@code bao} inside the container with the given token. */
  private ExecResult bao(String token, String... args) throws IOException, InterruptedException {
    List<String> command = new ArrayList<>(List.of("env", "BAO_TOKEN=" + token, "bao"));
    command.addAll(List.of(args));
    return execInContainer(command.toArray(String[]::new));
  }
}
