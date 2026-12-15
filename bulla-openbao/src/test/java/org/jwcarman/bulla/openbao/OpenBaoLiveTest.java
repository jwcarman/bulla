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
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaBuilder;
import org.jwcarman.bulla.ConfigurationException;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Identity;
import org.jwcarman.bulla.IdentityKey;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyState;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.RefusedException;
import org.jwcarman.bulla.SignaturePolicy;
import org.jwcarman.bulla.Writer;
import org.jwcarman.bulla.openbao.client.Auth;
import org.jwcarman.bulla.openbao.client.OpenBaoClient;
import org.jwcarman.bulla.openbao.client.TestClients;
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

  /** What a held signing key needs, as docs/backends/openbao.md documents it. */
  private static final String SIGN_POLICY =
      """
      path "transit/keys/mldsa-*" { capabilities = ["read"] }
      path "transit/sign/mldsa-*" { capabilities = ["update"] }
      """;

  private static final String ALG = "OPENBAO-AES-256-GCM-SHA256";
  private static final Context CTX = Context.of("table", "live-test", "id", "1");
  private static final byte[] PLAINTEXT = "bulla live test".getBytes(UTF_8);
  private static final String ROOT_TOKEN = "bulla-live-test-root";
  private static final int PORT = 8200;

  private static GenericContainer<?> container;
  private static Server server;
  private static String signToken;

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
    for (var set : List.of("44", "65", "87")) {
      bao("write", "-f", "transit/keys/mldsa-" + set, "type=mldsa-" + set);
    }
    container.copyFileToContainer(Transferable.of(SIGN_POLICY), "/tmp/bulla-sign.hcl");
    bao("policy", "write", "bulla-sign", "/tmp/bulla-sign.hcl");
    signToken = bao("token", "create", "-policy=bulla-sign", "-field=token");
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
    return Map.of("key", "transit/keys/" + key);
  }

  private static OpenBaoClient client(Auth auth) {
    return OpenBaoClient.builder().address(server.address()).auth(auth).build();
  }

  private static OpenBaoClient rootClient() {
    return client(Auth.token(server.token()));
  }

  /** A builder with the three OpenBao wrappers over {@code client}. */
  private static BullaBuilder builder(OpenBaoClient client) {
    return Bulla.builder()
        .keyWrapper(new OpenBaoKeyWrapper.Aes256GcmSha256(client))
        .keyWrapper(new OpenBaoKeyWrapper.Aes256GcmSha384(client))
        .keyWrapper(new OpenBaoKeyWrapper.ChaCha20Poly1305Sha256(client));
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
    var bulla = builder(rootClient()).key(config("live", alg, tokenSettings(server.key()))).build();
    var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
    var opened = bulla.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(envelope));

    assertThat(opened.value()).isEqualTo(PLAINTEXT);
    assertThat(opened.openedBy().keyVersion())
        .hasValueSatisfying(v -> assertThat(v).matches("[1-9][0-9]*"));
  }

  @Test
  void approle_login_against_dev_server() {
    var roleId = server.roleId();
    var secretId = server.secretId();
    assumeThat(roleId).as("BULLA_OPENBAO_ROLE_ID").isNotBlank();
    assumeThat(secretId).as("BULLA_OPENBAO_SECRET_ID").isNotBlank();
    var client = client(Auth.appRole(Auth.APPROLE_MOUNT, roleId, secretId));
    var bulla = builder(client).key(config("live-approle", tokenSettings(server.key()))).build();
    var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();

    assertThat(bulla.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(envelope)).value())
        .isEqualTo(PLAINTEXT);
  }

  @Test
  void transit_refuses_a_slot_moved_to_another_envelope() {
    var wrapper = new OpenBaoKeyWrapper.Aes256GcmSha256(rootClient());
    var ref = new KeyRef("live", ALG, "live-kid", KeySettings.of(tokenSettings(server.key())));
    var fields = wrapper.newKwk(ref, bind(1)).fields();
    var otherBind = bind(2);

    assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, otherBind))
        .isExactlyInstanceOf(RefusedException.class);
  }

  @Test
  void a_missing_transit_key_is_key_unusable() {
    var wrapper = new OpenBaoKeyWrapper.Aes256GcmSha256(rootClient());
    var settings = tokenSettings("bulla-live-test-no-such-key");
    var ref = new KeyRef("live", ALG, "live-kid", KeySettings.of(settings));
    var bind = bind(1);

    assertThatThrownBy(() -> wrapper.newKwk(ref, bind)).isInstanceOf(KeyUnusableException.class);
  }

  @Test
  void the_chacha20_id_round_trips_over_a_chacha20_poly1305_key() {
    assumeThat(container).as("the container's chacha key").isNotNull();
    var bulla =
        builder(rootClient())
            .key(config("live", "OPENBAO-CHACHA20-POLY1305-SHA256", tokenSettings("chacha")))
            .build();
    var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();

    assertThat(bulla.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(envelope)).value())
        .isEqualTo(PLAINTEXT);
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
    var builder = builder(rootClient()).key(config("live", alg, tokenSettings(key)));

    assertThatThrownBy(builder::build)
        .isInstanceOf(ConfigurationException.class)
        .hasMessageStartingWith("key 'live': " + reason);
  }

  /**
   * OpenBao's key read lists every version the key can still decrypt with. A rotated key proves the
   * real response, {@code keys} map included, parses; the size limit is tested on the fake.
   */
  @Test
  void a_rotated_key_is_accepted() throws IOException, InterruptedException {
    assumeThat(container).as("the container, to rotate a key of its own").isNotNull();
    bao("write", "-f", "transit/keys/rotated", "type=aes256-gcm96");
    for (int i = 0; i < 5; i++) {
      bao("write", "-f", "transit/keys/rotated/rotate");
    }
    var bulla = builder(rootClient()).key(config("live", tokenSettings("rotated"))).build();
    var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();

    assertThat(bulla.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(envelope)).value())
        .isEqualTo(PLAINTEXT);
    assertThat(
            bulla
                .opener(Kind.raw())
                .openDetailed(CTX, Envelope.fromBytes(envelope))
                .openedBy()
                .keyVersion())
        .contains("6");
  }

  private static OpenBaoKeyHolder signingHolder() {
    return new OpenBaoKeyHolder(client(Auth.token(signToken)));
  }

  private static String signingRef(String key) {
    return "openbao:transit/keys/" + key + "/versions/1";
  }

  /** Version 1's entry of the key read's {@code keys} map: flat strings, public_key among them. */
  private static final Pattern VERSION_1_PUBLIC_KEY =
      Pattern.compile("\"1\":\\s*\\{[^}]*\"public_key\":\\s*\"([^\"]+)\"");

  /** The raw FIPS 204 public key of a Transit key's version 1, as the key read reports it. */
  private static byte[] publicKey(String key) throws IOException, InterruptedException {
    var json = bao("read", "-format=json", "transit/keys/" + key);
    var version1 = VERSION_1_PUBLIC_KEY.matcher(json);
    assertThat(version1.find()).as("version 1's public key").isTrue();
    return Base64.getDecoder().decode(version1.group(1));
  }

  /** The JDK's X.509 encoding of a raw ML-DSA key: the parameter set's fixed prefix, then it. */
  private static PublicKey jdkKey(String alg, byte[] raw) throws GeneralSecurityException {
    var sample = KeyPairGenerator.getInstance(alg).generateKeyPair().getPublic().getEncoded();
    var spki = Arrays.copyOf(sample, sample.length);
    System.arraycopy(raw, 0, spki, sample.length - raw.length, raw.length);
    return KeyFactory.getInstance(alg).generatePublic(new X509EncodedKeySpec(spki));
  }

  @ParameterizedTest
  @ValueSource(strings = {"44", "65", "87"})
  void ml_dsa_held_in_transit_signs_what_the_jdk_verifies(String set)
      throws IOException, InterruptedException, GeneralSecurityException {
    assumeThat(container).as("the container's ML-DSA keys").isNotNull();
    var alg = "ML-DSA-" + set;
    var raw = publicKey("mldsa-" + set);
    var message = new byte[70_000];
    new SecureRandom().nextBytes(message);

    var signature =
        signingHolder().signer("live", signingRef("mldsa-" + set), alg, raw).sign(message);

    var verifier = Signature.getInstance(alg);
    verifier.initVerify(jdkKey(alg, raw));
    verifier.update(message);
    assertThat(verifier.verify(signature)).isTrue();
  }

  /** The reference pins version 1, so a rotated key still signs with it, not with the latest. */
  @Test
  void ml_dsa_held_in_transit_signs_with_the_pinned_version_after_a_rotation()
      throws IOException, InterruptedException, GeneralSecurityException {
    assumeThat(container).as("the container, to rotate a key of its own").isNotNull();
    bao("write", "-f", "transit/keys/mldsa-pinned", "type=mldsa-65");
    bao("write", "-f", "transit/keys/mldsa-pinned/rotate");
    var raw = publicKey("mldsa-pinned");
    var message = "pinned".getBytes(UTF_8);

    var signature =
        signingHolder().signer("live", signingRef("mldsa-pinned"), "ML-DSA-65", raw).sign(message);

    var verifier = Signature.getInstance("ML-DSA-65");
    verifier.initVerify(jdkKey("ML-DSA-65", raw));
    verifier.update(message);
    assertThat(verifier.verify(signature)).isTrue();
  }

  @Test
  void ml_dsa_held_in_transit_signs_envelopes_a_public_key_verifies()
      throws IOException, InterruptedException {
    assumeThat(container).as("the container's ML-DSA keys").isNotNull();
    var raw = publicKey("mldsa-65");
    var key = config("local", tokenSettings(server.key()));
    var writer =
        builder(rootClient())
            .deployment("live")
            .key(key)
            .privateKeyHolder(signingHolder())
            .signer(
                Identity.of(
                    "bao",
                    new IdentityKey(
                        "bao-sid",
                        "ML-DSA-65",
                        raw,
                        Optional.empty(),
                        Optional.of(signingRef("mldsa-65")))))
            .sealSigner("bao")
            .build();
    var envelope = writer.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
    var reader =
        builder(rootClient())
            .deployment("live")
            .openOnly()
            .key(key.withSignatures(SignaturePolicy.REQUIRED))
            .verifier(
                Identity.of(
                    "bao",
                    new IdentityKey(
                        "bao-sid", "ML-DSA-65", raw, Optional.empty(), Optional.empty())))
            .build();

    assertThat(reader.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(envelope)).value())
        .isEqualTo(PLAINTEXT);
  }

  @Test
  void startup_refuses_a_transit_key_of_another_parameter_set()
      throws IOException, InterruptedException {
    assumeThat(container).as("the container's ML-DSA keys").isNotNull();
    var builder =
        builder(rootClient())
            .deployment("live")
            .key(config("local", tokenSettings(server.key())))
            .privateKeyHolder(signingHolder())
            .signer(
                Identity.of(
                    "bao",
                    new IdentityKey(
                        "bao-sid",
                        "ML-DSA-65",
                        publicKey("mldsa-65"),
                        Optional.empty(),
                        Optional.of(signingRef("mldsa-44")))));

    assertThatThrownBy(builder::build)
        .isInstanceOf(ConfigurationException.class)
        .hasMessage("signer 'bao': key 'bao-sid': private-key-ref cannot sign with ML-DSA-65")
        .cause()
        .hasMessage("the Transit key is mldsa-44; ML-DSA-65 needs mldsa-65");
  }

  /** One client from the environment alone serves a key wrapper and the held signing key. */
  @Test
  void a_wrapper_and_a_held_signer_need_nothing_but_the_environment()
      throws IOException, InterruptedException {
    assumeThat(container).as("the container's ML-DSA keys").isNotNull();
    var client =
        TestClients.fromEnvironment(Map.of("BAO_ADDR", server.address(), "BAO_TOKEN", ROOT_TOKEN));
    var raw = publicKey("mldsa-65");
    var bulla =
        Bulla.builder()
            .deployment("live")
            .keyWrapper(new OpenBaoKeyWrapper.Aes256GcmSha256(client))
            .privateKeyHolder(new OpenBaoKeyHolder(client))
            .key(config("bao", tokenSettings(server.key())))
            .signer(
                Identity.of(
                    "bao",
                    new IdentityKey(
                        "bao-sid",
                        "ML-DSA-65",
                        raw,
                        Optional.empty(),
                        Optional.of(signingRef("mldsa-65")))))
            .sealSigner("bao")
            .build();
    var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
    var opened = bulla.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(envelope));

    assertThat(opened.value()).isEqualTo(PLAINTEXT);
    assertThat(opened.writer()).isEqualTo(new Writer.Signed("bao", "bao-sid", "ML-DSA-65"));
  }
}
