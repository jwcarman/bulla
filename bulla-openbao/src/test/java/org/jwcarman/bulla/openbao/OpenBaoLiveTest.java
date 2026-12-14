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
package org.jwcarman.bulla.openbao;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assumptions.assumeThat;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyState;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;

/**
 * Tests against a real OpenBao, through the default JDK transport. By default they start an OpenBao
 * dev server in a container, so they need Docker; they never skip without it.
 *
 * <p>Set {@code BULLA_OPENBAO_ADDR} to run them against another server instead. The variables are
 * Bulla's own, so an ambient {@code BAO_ADDR} never redirects a build:
 *
 * <ul>
 *   <li>{@code BULLA_OPENBAO_ADDR}: the server, such as {@code http://127.0.0.1:8200}.
 *   <li>{@code BULLA_OPENBAO_TOKEN}: a token with {@code read} on the Transit key's {@code keys}
 *       path and {@code update} on its {@code datakey/plaintext} and {@code decrypt} paths
 *       (required with {@code BULLA_OPENBAO_ADDR}).
 *   <li>{@code BULLA_OPENBAO_KEY}: the Transit key on the {@code transit} mount (default {@code
 *       bulla}); an {@code aes256-gcm96} key.
 *   <li>{@code BULLA_OPENBAO_ROLE_ID} and {@code BULLA_OPENBAO_SECRET_ID}: an AppRole whose tokens
 *       have that policy (optional; the AppRole test is skipped without them).
 * </ul>
 *
 * <p>Setup for a server of your own is in {@code docs/backends/openbao.md}, "Testing"; the
 * container gets the same setup, plus keys of other types for the key-type tests, which run only
 * against the container.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OpenBaoLiveTest {

  /**
   * The image the example's compose.yaml runs, pinned to the same digest. A Dependabot bump of
   * compose.yaml fails {@link #uses_the_image_the_example_compose_file_runs} until this follows.
   */
  private static final String IMAGE =
      "openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9";

  private static final String POLICY =
      """
      path "transit/keys/bulla"              { capabilities = ["read"] }
      path "transit/datakey/plaintext/bulla" { capabilities = ["update"] }
      path "transit/decrypt/bulla"           { capabilities = ["update"] }
      """;

  private static final String ALG = "OPENBAO-AES-256-GCM-SHA256";
  private static final Context CTX = Context.of("table", "live-test", "id", "1");
  private static final byte[] PLAINTEXT = "bulla live test".getBytes(UTF_8);
  private static final String ROOT_TOKEN = "bulla-live-test-root";
  private static final int PORT = 8200;

  private static GenericContainer<?> container;
  private static Server server;

  /** The server under test and what the tests need from it. */
  private record Server(String address, String token, String key, String roleId, String secretId) {}

  @BeforeAll
  static void startServer() throws IOException, InterruptedException {
    var address = System.getenv("BULLA_OPENBAO_ADDR");
    if (address != null && !address.isBlank()) {
      server =
          new Server(
              address,
              env("BULLA_OPENBAO_TOKEN"),
              Optional.ofNullable(System.getenv("BULLA_OPENBAO_KEY")).orElse("bulla"),
              System.getenv("BULLA_OPENBAO_ROLE_ID"),
              System.getenv("BULLA_OPENBAO_SECRET_ID"));
      return;
    }
    container =
        new GenericContainer<>(DockerImageName.parse(IMAGE))
            .withCommand("server", "-dev", "-dev-listen-address=0.0.0.0:" + PORT)
            .withEnv("BAO_DEV_ROOT_TOKEN_ID", ROOT_TOKEN)
            .withEnv("BAO_ADDR", "http://127.0.0.1:" + PORT)
            .withEnv("BAO_TOKEN", ROOT_TOKEN)
            .withExposedPorts(PORT)
            .waitingFor(Wait.forHttp("/v1/sys/health").forPort(PORT));
    container.start();
    container.copyFileToContainer(Transferable.of(POLICY), "/tmp/bulla.hcl");
    bao("secrets", "enable", "transit");
    bao("write", "-f", "transit/keys/bulla", "type=aes256-gcm96");
    bao("write", "-f", "transit/keys/chacha", "type=chacha20-poly1305");
    bao("write", "-f", "transit/keys/aes128", "type=aes128-gcm96");
    bao("write", "-f", "transit/keys/xchacha", "type=xchacha20-poly1305");
    bao("write", "-f", "transit/keys/derived", "type=aes256-gcm96", "derived=true");
    bao("policy", "write", "bulla", "/tmp/bulla.hcl");
    bao("auth", "enable", "approle");
    bao("write", "auth/approle/role/bulla", "token_policies=bulla", "token_ttl=20m");
    server =
        new Server(
            "http://" + container.getHost() + ":" + container.getMappedPort(PORT),
            ROOT_TOKEN,
            "bulla",
            bao("read", "-field=role_id", "auth/approle/role/bulla/role-id"),
            bao("write", "-f", "-field=secret_id", "auth/approle/role/bulla/secret-id"));
  }

  @AfterAll
  static void stopServer() {
    if (container != null) {
      container.stop();
    }
  }

  private static String bao(String... args) throws IOException, InterruptedException {
    List<String> command = new ArrayList<>(List.of("bao"));
    command.addAll(List.of(args));
    var result = container.execInContainer(command.toArray(String[]::new));
    assertThat(result.getExitCode()).as("bao %s: %s", args[0], result.getStderr()).isZero();
    return result.getStdout().strip();
  }

  private static String env(String name) {
    var value = System.getenv(name);
    assertThat(value).as(name + " must be set with BULLA_OPENBAO_ADDR").isNotBlank();
    return value;
  }

  private static Map<String, String> tokenSettings(String key) {
    return Map.of(
        "address", server.address(), "key", key, "auth", "token", "token", server.token());
  }

  private static KeyConfig config(String name, Map<String, String> settings) {
    return config(name, ALG, settings);
  }

  private static KeyConfig config(String name, String alg, Map<String, String> settings) {
    return new KeyConfig(
        name,
        alg,
        name + "-kid",
        KeyState.ACTIVE,
        Optional.empty(),
        List.of(),
        KeySettings.of(settings));
  }

  private static BindHash bind(int fill) {
    var bytes = new byte[32];
    Arrays.fill(bytes, (byte) fill);
    return BindHash.of(bytes);
  }

  @Test
  void uses_the_image_the_example_compose_file_runs() throws IOException {
    var compose = Files.readString(Path.of("../examples/spring-boot/compose.yaml"), UTF_8);

    assertThat(compose).contains("image: " + IMAGE);
  }

  @ParameterizedTest
  @ValueSource(strings = {ALG, "OPENBAO-AES-256-GCM-SHA384"})
  void round_trip_against_dev_server(String alg) {
    var bulla = Bulla.builder().key(config("live", alg, tokenSettings(server.key()))).build();
    var envelope = bulla.seal(PLAINTEXT, CTX);
    var opened = bulla.open(envelope, CTX);

    assertThat(opened.bytes()).isEqualTo(PLAINTEXT);
    assertThat(opened.keyVersion()).hasValueSatisfying(v -> assertThat(v).matches("[1-9][0-9]*"));
  }

  @Test
  void approle_login_against_dev_server() {
    var roleId = server.roleId();
    var secretId = server.secretId();
    assumeThat(roleId).as("BULLA_OPENBAO_ROLE_ID").isNotBlank();
    assumeThat(secretId).as("BULLA_OPENBAO_SECRET_ID").isNotBlank();
    var settings =
        Map.of(
            "address",
            server.address(),
            "key",
            server.key(),
            "auth",
            "approle",
            "role-id",
            roleId,
            "secret-id",
            secretId);
    var bulla = Bulla.builder().key(config("live-approle", settings)).build();
    var envelope = bulla.seal(PLAINTEXT, CTX);

    assertThat(bulla.open(envelope, CTX).bytes()).isEqualTo(PLAINTEXT);
  }

  @Test
  void transit_refuses_a_slot_moved_to_another_envelope() {
    var wrapper = new OpenBaoTransitKeyWrapper.Aes256GcmSha256();
    var ref = new KeyRef("live", ALG, "live-kid", KeySettings.of(tokenSettings(server.key())));
    var fields = wrapper.newKwk(ref, bind(1)).fields();
    var otherBind = bind(2);

    assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, otherBind))
        .isExactlyInstanceOf(EnvelopeOpenException.class);
  }

  @Test
  void a_missing_transit_key_is_key_unusable() {
    var wrapper = new OpenBaoTransitKeyWrapper.Aes256GcmSha256();
    var settings = new HashMap<>(tokenSettings("bulla-live-test-no-such-key"));
    var ref = new KeyRef("live", ALG, "live-kid", KeySettings.of(settings));
    var bind = bind(1);

    assertThatThrownBy(() -> wrapper.newKwk(ref, bind)).isInstanceOf(KeyUnusableException.class);
  }

  @Test
  void the_chacha20_id_round_trips_over_a_chacha20_poly1305_key() {
    assumeThat(container).as("the container's chacha key").isNotNull();
    var bulla =
        Bulla.builder()
            .key(config("live", "OPENBAO-CHACHA20-POLY1305-SHA256", tokenSettings("chacha")))
            .build();
    var envelope = bulla.seal(PLAINTEXT, CTX);

    assertThat(bulla.open(envelope, CTX).bytes()).isEqualTo(PLAINTEXT);
  }

  @ParameterizedTest
  @CsvSource({
    "OPENBAO-AES-256-GCM-SHA256, aes128, the Transit key is aes128-gcm96",
    "OPENBAO-AES-256-GCM-SHA256, xchacha, the Transit key is xchacha20-poly1305",
    "OPENBAO-AES-256-GCM-SHA256, chacha, the Transit key is chacha20-poly1305",
    "OPENBAO-AES-256-GCM-SHA384, derived, the Transit key is derived",
    "OPENBAO-CHACHA20-POLY1305-SHA256, bulla, the Transit key is aes256-gcm96"
  })
  void startup_refuses_a_transit_key_the_id_cannot_use(String alg, String key, String reason) {
    assumeThat(container).as("the container's keys of other types").isNotNull();
    var builder = Bulla.builder().key(config("live", alg, tokenSettings(key)));

    assertThatThrownBy(builder::build)
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessageStartingWith("key 'live': " + reason);
  }

  /**
   * OpenBao's key read lists every version the key can still decrypt with, so a key rotated
   * thousands of times (hourly for about five months) has metadata over 64 KiB.
   */
  @Test
  void a_key_rotated_thousands_of_times_is_accepted() throws IOException, InterruptedException {
    assumeThat(container).as("the container, to rotate a key of its own").isNotNull();
    bao("write", "-f", "transit/keys/rotated", "type=aes256-gcm96");
    try (var http = HttpClient.newHttpClient()) {
      var rotate =
          HttpRequest.newBuilder(URI.create(server.address() + "/v1/transit/keys/rotated/rotate"))
              .header("X-Vault-Token", ROOT_TOKEN)
              .POST(HttpRequest.BodyPublishers.noBody())
              .build();
      for (int i = 0; i < 4_000; i++) {
        assertThat(http.send(rotate, HttpResponse.BodyHandlers.discarding()).statusCode())
            .isEqualTo(200);
      }
      var read =
          HttpRequest.newBuilder(URI.create(server.address() + "/v1/transit/keys/rotated"))
              .header("X-Vault-Token", ROOT_TOKEN)
              .build();
      assertThat(http.send(read, HttpResponse.BodyHandlers.ofByteArray()).body().length)
          .isGreaterThan(Json.MAX_DOCUMENT_BYTES);
    }
    var bulla = Bulla.builder().key(config("live", tokenSettings("rotated"))).build();
    var envelope = bulla.seal(PLAINTEXT, CTX);

    assertThat(bulla.open(envelope, CTX).bytes()).isEqualTo(PLAINTEXT);
  }
}
