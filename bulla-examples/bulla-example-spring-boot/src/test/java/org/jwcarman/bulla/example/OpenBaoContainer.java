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
package org.jwcarman.bulla.example;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.DockerImageName;

/**
 * An OpenBao dev server: the image compose.yaml runs, pinned to the same digest (OpenBaoProfileTest
 * checks that the two agree, so a Dependabot bump can't drift).
 */
final class OpenBaoContainer extends GenericContainer<OpenBaoContainer> {

  static final String IMAGE =
      "openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9";
  static final String ROOT_TOKEN = "bulla-example-test-root";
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

  /** The address the application calls. */
  String address() {
    return "http://" + getHost() + ":" + getMappedPort(PORT);
  }

  /** What openbao-init.sh does for the openbao profile: Transit and its key. */
  void createTransitKey(String name) {
    bao("secrets", "enable", "transit");
    bao("write", "-f", "transit/keys/" + name, "type=aes256-gcm96");
  }

  /** What openbao-init.sh does for the vault profile: a KV v2 secret on the dev server's mount. */
  void putKvSecret(String path, Map<String, String> values) {
    List<String> command = new ArrayList<>(List.of("kv", "put", "-mount=secret", path));
    values.forEach((name, value) -> command.add(name + "=" + value));
    bao(command.toArray(String[]::new));
  }

  private void bao(String... args) {
    List<String> command = new ArrayList<>(List.of("bao"));
    command.addAll(List.of(args));
    try {
      var result = execInContainer(command.toArray(String[]::new));
      if (result.getExitCode() != 0) {
        throw new IllegalStateException("bao " + args[0] + " failed: " + result.getStderr());
      }
    } catch (IOException e) {
      throw new IllegalStateException(e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }
}
