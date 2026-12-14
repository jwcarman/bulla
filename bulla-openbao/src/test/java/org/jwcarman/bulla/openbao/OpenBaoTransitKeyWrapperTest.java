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
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.ConnectException;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.StringJoiner;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyState;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.SuiteHash;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OpenBaoTransitKeyWrapperTest {

  private static final String ALG = "OPENBAO-AES-256-GCM-SHA256";
  private static final String NAME = "bao-main";
  private static final String KID = "bao-main-2026";
  private static final String DATA_KEY = "/v1/transit/datakey/plaintext/bulla";
  private static final String DECRYPT = "/v1/transit/decrypt/bulla";
  private static final String ROLE_ID = "role-id-value";
  private static final String SECRET_ID = "secret-id-value";
  private static final BindHash BIND = bind(1);
  private static final BindHash OTHER_BIND = bind(2);
  private static final Context CTX = Context.of("table", "patients", "id", "42");
  private static final byte[] PLAINTEXT = "the record".getBytes(UTF_8);

  private final MutableClock clock = new MutableClock(Instant.parse("2026-12-13T00:00:00Z"));
  private final FakeTransit bao =
      new FakeTransit(clock).key("bulla").key("other").appRole(ROLE_ID, SECRET_ID);
  private final OpenBaoTransitKeyWrapper wrapper =
      new OpenBaoTransitKeyWrapper.Aes256GcmSha256(fast(bao), clock);

  /** A wrapper whose OpenBao never answers, so startup checks the settings alone. */
  private final OpenBaoTransitKeyWrapper offline =
      new OpenBaoTransitKeyWrapper.Aes256GcmSha256(
          fast((method, uri, headers, body) -> {
            throw new ConnectException("offline");
          }),
          clock);

  /** The transport, retried as the wrapper retries it but without the pause. */
  private static HttpTransport fast(HttpTransport transport) {
    return new RetryingTransport(transport, Duration.ZERO);
  }

  private static BindHash bind(int fill) {
    var bytes = new byte[32];
    Arrays.fill(bytes, (byte) fill);
    return BindHash.of(bytes);
  }

  private static Map<String, String> tokenSettings(String key) {
    return Map.of(
        "address", FakeTransit.ADDRESS, "key", key, "auth", "token", "token", "root-token");
  }

  private static KeyRef key(Map<String, String> settings) {
    return new KeyRef(NAME, ALG, KID, KeySettings.of(settings));
  }

  private static KeyRef key() {
    return key(tokenSettings("bulla"));
  }

  private static KeyRef with(String name, String value) {
    var settings = new HashMap<>(tokenSettings("bulla"));
    settings.put(name, value);
    return key(settings);
  }

  private static KeyRef without(String name) {
    var settings = new HashMap<>(tokenSettings("bulla"));
    settings.remove(name);
    return key(settings);
  }

  private static Fields ciphertext(String value) {
    return Fields.of(Map.of("ciphertext", value.getBytes(UTF_8)));
  }

  private static String b64(byte[] bytes) {
    return Base64.getEncoder().encodeToString(bytes);
  }

  private static String dataKeyBody(String plaintext, String ciphertext, Object version) {
    return "{\"data\":{\"ciphertext\":\""
        + ciphertext
        + "\",\"key_version\":"
        + version
        + ",\"plaintext\":\""
        + plaintext
        + "\"}}";
  }

  /** Every message in the cause chain, joined. */
  private static String messages(Throwable e) {
    var text = new StringBuilder();
    for (var t = e; t != null; t = t.getCause()) {
      text.append(t).append('\n');
    }
    return text.toString();
  }

  private static KeyConfig config(String name, Map<String, String> settings) {
    return new KeyConfig(
        name,
        ALG,
        name + "-kid",
        KeyState.ACTIVE,
        Optional.empty(),
        List.of(),
        KeySettings.of(settings));
  }

  @Nested
  class Identity {

    @Test
    void alg_is_openbao_transit() {
      assertThat(wrapper.alg()).isEqualTo(ALG);
    }

    @Test
    void alg_id_satisfies_the_registry_rules() {
      assertThat(wrapper.alg()).matches("[A-Za-z0-9._+-]{1,64}");
    }

    @Test
    void alg_id_ends_in_the_sha256_it_declares() {
      assertThat(wrapper.hash()).isEqualTo(SuiteHash.SHA_256);
      assertThat(wrapper.alg()).endsWith("-SHA256");
    }

    @Test
    void discovered_through_service_loader() {
      var discovered =
          ServiceLoader.load(KeyWrapper.class).stream().map(ServiceLoader.Provider::type).toList();

      assertThat(discovered)
          .contains(
              OpenBaoTransitKeyWrapper.Aes256GcmSha256.class,
              OpenBaoTransitKeyWrapper.Aes256GcmSha384.class,
              OpenBaoTransitKeyWrapper.ChaCha20Poly1305Sha256.class);
    }

    @Test
    void enabled_by_configuration_naming_openbao_transit_without_registration() {
      var builder = Bulla.builder().key(config(NAME, tokenSettings("bulla")));

      assertThat(builder.build()).isNotNull();
    }

    @Test
    void the_no_arg_constructor_needs_no_server() {
      var lazy = new OpenBaoTransitKeyWrapper.Aes256GcmSha256();
      var ref = key();

      assertThatCode(() -> lazy.validate(ref)).doesNotThrowAnyException();
    }
  }

  @Nested
  class Key_check {

    private static final String KEYS = "/v1/transit/keys/bulla";

    private final OpenBaoTransitKeyWrapper chacha =
        new OpenBaoTransitKeyWrapper.ChaCha20Poly1305Sha256(fast(bao), clock);

    private KeyRef keyOfType(String type) {
      bao.key("transit", type, type);
      return key(tokenSettings(type));
    }

    @ParameterizedTest
    @ValueSource(strings = {"aes128-gcm96", "xchacha20-poly1305", "chacha20-poly1305", "ed25519"})
    void the_aes_ids_refuse_a_key_of_another_type_at_startup(String type) {
      var ref = keyOfType(type);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "the Transit key is " + type + ", but OPENBAO-AES-256-GCM-SHA256 needs aes256-gcm96");
    }

    @Test
    void the_chacha20_id_accepts_only_a_chacha20_poly1305_key() {
      var good = keyOfType("chacha20-poly1305");
      var aes = key();

      assertThatCode(() -> chacha.validate(good)).doesNotThrowAnyException();
      assertThatThrownBy(() -> chacha.validate(aes))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "the Transit key is aes256-gcm96, but OPENBAO-CHACHA20-POLY1305-SHA256 needs"
                  + " chacha20-poly1305");
    }

    @ParameterizedTest
    @ValueSource(strings = {"derived", "convergent"})
    void a_derived_or_convergent_key_is_refused_at_startup(String kind) {
      bao.flag("bulla", kind.equals("derived") ? "derived" : "convergent_encryption");
      var ref = key();

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "the Transit key is "
                  + kind
                  + "; OPENBAO-AES-256-GCM-SHA256 needs a key that is not");
    }

    @Test
    void a_type_it_cannot_read_is_refused_without_echoing_it() {
      bao.script(KEYS, 200, "{\"data\":{\"type\":\"Not A Type!\"}}");
      var ref = key();

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "the Transit key is of no known type, but OPENBAO-AES-256-GCM-SHA256 needs"
                  + " aes256-gcm96");
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "not json", "{\"data\":\"aes256-gcm96\"}"})
    void metadata_it_cannot_read_is_a_startup_error(String body) {
      bao.script(KEYS, 200, body);
      var ref = key();

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("OpenBao returned Transit key metadata Bulla cannot read");
    }

    /** OpenBao lists every key version it can still decrypt with, about 18 bytes each. */
    @Test
    void a_key_rotated_tens_of_thousands_of_times_is_accepted() {
      var body = keyInfoWithVersions(50_000);
      assertThat(body.length()).isGreaterThan(Json.MAX_DOCUMENT_BYTES * 10);
      bao.script(KEYS, 200, body);
      var ref = key();

      assertThatCode(() -> wrapper.validate(ref)).doesNotThrowAnyException();
    }

    @Test
    void metadata_over_the_key_info_limit_is_unreadable() {
      var body = keyInfoWithVersions(60_000);
      assertThat(body.length()).isGreaterThan(Json.MAX_KEY_INFO_BYTES);
      bao.script(KEYS, 200, body);
      var ref = key();

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("OpenBao returned Transit key metadata Bulla cannot read");
    }

    private static String keyInfoWithVersions(int count) {
      var keys = new StringJoiner(",");
      for (int version = 1; version <= count; version++) {
        keys.add("\"" + version + "\":1797230416");
      }
      return "{\"data\":{\"type\":\"aes256-gcm96\",\"derived\":false,"
          + "\"convergent_encryption\":false,\"keys\":{"
          + keys
          + "},\"latest_version\":"
          + count
          + "}}";
    }

    @Test
    void a_refused_read_is_a_startup_error_naming_the_capability() {
      bao.script(KEYS, 403, "{\"errors\":[\"permission denied\"]}");
      var ref = key();

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("read on <mount>/keys/<key>")
          .hasRootCauseMessage("OpenBao returned HTTP 403: [permission denied]");
    }

    @Test
    void a_refused_login_is_a_startup_error() {
      var approle = new HashMap<>(tokenSettings("bulla"));
      approle.remove("token");
      approle.putAll(Map.of("auth", "approle", "role-id", ROLE_ID, "secret-id", "wrong"));
      var refused = key(approle);

      assertThatThrownBy(() -> wrapper.validate(refused))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("OpenBao returned HTTP 400: [invalid role or secret ID]");
    }

    @Test
    void an_unreachable_or_sealed_openbao_lets_startup_go_on_and_the_first_call_checks() {
      var ref = key();
      bao.fail(KEYS, new ConnectException("refused"));
      wrapper.validate(ref);
      bao.heal(KEYS).flag("bulla", "derived");

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .cause()
          .hasMessage(
              "the Transit key is derived; OPENBAO-AES-256-GCM-SHA256 needs a key that is not");
    }

    @Test
    void a_sealed_openbao_at_startup_then_a_good_key_is_checked_once_on_first_use() {
      var ref = key();
      bao.script(KEYS, 503, "{\"errors\":[\"Vault is sealed\"]}");
      wrapper.validate(ref);
      bao.heal(KEYS);

      var created = wrapper.newKwk(ref, BIND);
      wrapper.recoverKwk(ref, created.fields(), BIND);

      assertThat(bao.requests())
          .extracting(r -> r.method() + " " + r.uri().getPath())
          .containsExactly(
              "GET " + KEYS, "GET " + KEYS, "GET " + KEYS, "POST " + DATA_KEY, "POST " + DECRYPT);
    }

    @Test
    void an_unreachable_openbao_on_first_use_is_service_unavailable() {
      var ref = key();
      bao.fail(KEYS, new ConnectException("refused"));

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
    }
  }

  @Nested
  class Sha384 {

    @Test
    void names_its_alg_and_hash() {
      var sha384 = new OpenBaoTransitKeyWrapper.Aes256GcmSha384();

      assertThat(sha384.alg()).isEqualTo("OPENBAO-AES-256-GCM-SHA384");
      assertThat(sha384.hash()).isEqualTo(SuiteHash.SHA_384);
    }

    @Test
    void the_chacha20_id_is_sha256_only() {
      var chacha = new OpenBaoTransitKeyWrapper.ChaCha20Poly1305Sha256();

      assertThat(chacha.alg()).isEqualTo("OPENBAO-CHACHA20-POLY1305-SHA256");
      assertThat(chacha.hash()).isEqualTo(SuiteHash.SHA_256);
    }

    @Test
    void seal_open_round_trip_binds_the_sha384_hash() {
      var bulla =
          Bulla.builder()
              .keyWrapper(new OpenBaoTransitKeyWrapper.Aes256GcmSha384(fast(bao), clock))
              .key(
                  new KeyConfig(
                      NAME,
                      "OPENBAO-AES-256-GCM-SHA384",
                      KID,
                      KeyState.ACTIVE,
                      Optional.empty(),
                      List.of(),
                      KeySettings.of(tokenSettings("bulla"))))
              .build();
      var envelope = bulla.seal(PLAINTEXT, CTX);

      assertThat(bulla.open(envelope, CTX).bytes()).isEqualTo(PLAINTEXT);
      // A 48-byte SHA-384 bind hash is 64 base64 characters.
      assertThat(bao.requests().get(1).body())
          .matches("\\{\"bits\":256,\"associated_data\":\"[A-Za-z0-9+/]{64}\"}");
    }
  }

  @Nested
  class Validate {

    @Test
    void reads_the_transit_key_metadata_once() {
      wrapper.validate(key());
      wrapper.newKwk(key(), BIND);

      assertThat(bao.requests())
          .extracting(r -> r.method() + " " + r.uri().getPath())
          .containsExactly("GET /v1/transit/keys/bulla", "POST " + DATA_KEY);
    }

    static Stream<Arguments> accepted() {
      return Stream.of(
          Arguments.of("token file", Map.of("auth", "token", "token-file", "/run/bao/token")),
          Arguments.of(
              "approle", Map.of("auth", "approle", "role-id", ROLE_ID, "secret-id", SECRET_ID)),
          Arguments.of(
              "approle with a secret-id file and mount",
              Map.of(
                  "auth", "approle",
                  "role-id", ROLE_ID,
                  "secret-id-file", "/run/bao/secret-id",
                  "auth-mount", "team/approle")),
          Arguments.of("kubernetes", Map.of("auth", "kubernetes", "role", "app")),
          Arguments.of(
              "kubernetes with a token file and mount",
              Map.of(
                  "auth", "kubernetes",
                  "role", "app",
                  "service-account-token-file", "/var/run/sa",
                  "auth-mount", "k8s-east")),
          Arguments.of(
              "mount and namespace",
              Map.of(
                  "auth", "token",
                  "token", "t",
                  "mount", "team/transit",
                  "namespace", "ns1/ns2/")),
          Arguments.of(
              "namespace without a slash",
              Map.of("auth", "token", "token", "t", "namespace", "ns1")),
          Arguments.of(
              "dots, dashes and underscores inside segments",
              Map.of(
                  "auth", "token",
                  "token", "t",
                  "mount", "_a.b/-c..d/e.",
                  "namespace", "n.s/_x-")),
          Arguments.of(
              "very long mount and namespace paths",
              Map.of(
                  "auth",
                  "token",
                  "token",
                  "t",
                  "mount",
                  "a" + "/a".repeat(100_000),
                  "namespace",
                  "n" + "/n".repeat(100_000) + "/")));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("accepted")
    void complete_settings_are_accepted(String name, Map<String, String> auth) {
      var settings = new HashMap<>(auth);
      settings.put("address", FakeTransit.ADDRESS);
      settings.put("key", "bulla");
      var ref = key(settings);

      assertThatCode(() -> offline.validate(ref)).as(name).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "https://bao.internal:8200",
          "https://bao.internal",
          "https://bao.internal:8200/",
          "HTTPS://bao.internal:8200",
          "https://10.0.0.5:8200",
          "http://127.0.0.1:8200",
          "http://127.8.9.10:8200",
          "http://localhost:8200",
          "http://LOCALHOST:8200",
          "http://[::1]:8200"
        })
    void https_or_loopback_http_addresses_are_accepted(String address) {
      var ref = with("address", address);

      assertThatCode(() -> wrapper.validate(ref)).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "http://bao.internal:8200",
          "http://10.0.0.5:8200",
          "http://[::2]:8200",
          "http://localhost.evil.test:8200",
          "http://127.0.0.1.nip.io:8200",
          "ftp://bao.internal",
          "bao.internal:8200",
          "//bao.internal:8200",
          "https://user:pw@bao.internal:8200",
          "https://bao.internal:8200/prefix",
          "https://bao.internal:8200?x=1",
          "https://bao.internal:8200#f",
          "https:///v1",
          "https://bao internal",
          "https://[::1"
        })
    void http_address_refused_unless_loopback(String address) {
      var ref = with("address", address);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("address")
          .hasMessageNotContaining(address);
    }

    @ParameterizedTest
    @ValueSource(strings = {"address", "key", "auth"})
    void required_settings_are_named_when_missing(String setting) {
      var ref = without(setting);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining(setting);
    }

    @Test
    void an_unknown_auth_kind_is_refused() {
      var ref = with("auth", "userpass");

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("auth must be token, approle or kubernetes");
    }

    @Test
    void an_unknown_setting_is_refused_by_name_only() {
      var ref = with("region", "us-east-2");

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("unknown setting")
          .hasMessageContaining("region")
          .hasMessageNotContaining("us-east-2");
    }

    @Test
    void a_setting_of_another_auth_kind_is_refused() {
      var ref = with("secret-id", SECRET_ID);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("secret-id")
          .hasMessageNotContaining(SECRET_ID);
    }

    static Stream<Arguments> incompleteAuth() {
      return Stream.of(
          Arguments.of(Map.of("auth", "token"), "exactly one of token or token-file"),
          Arguments.of(
              Map.of("auth", "token", "token", "t", "token-file", "/f"),
              "exactly one of token or token-file"),
          Arguments.of(Map.of("auth", "approle", "secret-id", SECRET_ID), "role-id"),
          Arguments.of(
              Map.of("auth", "approle", "role-id", ROLE_ID),
              "exactly one of secret-id or secret-id-file"),
          Arguments.of(
              Map.of(
                  "auth",
                  "approle",
                  "role-id",
                  ROLE_ID,
                  "secret-id",
                  SECRET_ID,
                  "secret-id-file",
                  "/f"),
              "exactly one of secret-id or secret-id-file"),
          Arguments.of(Map.of("auth", "kubernetes"), "role"),
          Arguments.of(Map.of("auth", "token", "token", "has space"), "token"),
          Arguments.of(Map.of("auth", "token", "token", ""), "token"),
          Arguments.of(Map.of("auth", "token", "token-file", ""), "token-file"),
          Arguments.of(
              Map.of("auth", "approle", "role-id", ROLE_ID, "secret-id-file", ""),
              "secret-id-file"),
          Arguments.of(
              Map.of("auth", "kubernetes", "role", "app", "service-account-token-file", ""),
              "service-account-token-file"),
          Arguments.of(
              Map.of("auth", "kubernetes", "role", "app", "service-account-token-file", "a\u0000b"),
              "service-account-token-file"));
    }

    @ParameterizedTest
    @MethodSource("incompleteAuth")
    void incomplete_or_ambiguous_auth_settings_are_refused(
        Map<String, String> auth, String message) {
      var settings = new HashMap<>(auth);
      settings.put("address", FakeTransit.ADDRESS);
      settings.put("key", "bulla");
      var ref = key(settings);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining(message)
          .hasMessageNotContaining(SECRET_ID)
          .hasMessageNotContaining("has space");
    }

    static Stream<Arguments> badNames() {
      return Stream.of(
          Arguments.of("key", "a/b"),
          Arguments.of("key", ".."),
          Arguments.of("key", ""),
          Arguments.of("key", "a b"),
          Arguments.of("key", "k%2F"),
          Arguments.of("mount", "../sys"),
          Arguments.of("mount", "a//b"),
          Arguments.of("mount", "/transit"),
          Arguments.of("mount", "transit/"),
          Arguments.of("mount", ""),
          Arguments.of("mount", "a/./b"),
          Arguments.of("namespace", "ns1//"),
          Arguments.of("namespace", "../x"),
          Arguments.of("namespace", "/"),
          Arguments.of("namespace", "ns\n1"),
          Arguments.of("namespace", ""),
          Arguments.of("mount", "a/.b"),
          Arguments.of("namespace", "ns1/.."));
    }

    @ParameterizedTest(name = "{0} = {1}")
    @MethodSource("badNames")
    void path_settings_must_be_plain_names(String setting, String value) {
      var ref = with(setting, value);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining(setting);
    }

    @Test
    void a_very_long_mount_with_a_trailing_slash_is_refused() {
      var ref = with("mount", "a" + "/a".repeat(100_000) + "/");

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("mount");
    }

    @Test
    void a_very_long_namespace_with_a_doubled_trailing_slash_is_refused() {
      var ref = with("namespace", "n" + "/n".repeat(100_000) + "//");

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("namespace");
    }

    @Test
    void a_bad_auth_mount_is_refused() {
      var settings = new HashMap<>(tokenSettings("bulla"));
      settings.remove("token");
      settings.putAll(Map.of("auth", "kubernetes", "role", "app", "auth-mount", "../token/create"));
      var ref = key(settings);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("auth-mount");
    }
  }

  @Nested
  class NewKwk {

    @Test
    void request_paths_and_bodies_are_exact() {
      bao.key("team/transit", "orders", "aes256-gcm96").namespace("ns1/");
      var settings = new HashMap<>(tokenSettings("orders"));
      settings.put("mount", "team/transit");
      settings.put("namespace", "ns1/");
      var ref = key(settings);
      var created = wrapper.newKwk(ref, BIND);
      var recovered = wrapper.recoverKwk(ref, created.fields(), BIND);

      assertThat(recovered.kwk().bytes()).isEqualTo(created.kwk().bytes());
      assertThat(bao.requests())
          .extracting(FakeTransit.Request::method)
          .containsExactly("GET", "POST", "POST");
      assertThat(bao.requests())
          .allSatisfy(r -> {
            assertThat(r.headers())
                .containsOnly(
                    Map.entry("X-Vault-Token", "root-token"),
                    Map.entry("X-Vault-Namespace", "ns1/"),
                    Map.entry("Content-Type", "application/json"));
          });
      var keyRead = bao.requests().get(0);
      var dataKey = bao.requests().get(1);
      var decrypt = bao.requests().get(2);
      assertThat(keyRead.uri()).hasToString(FakeTransit.ADDRESS + "/v1/team/transit/keys/orders");
      assertThat(keyRead.body()).isEmpty();
      var stored = new String(created.fields().require("ciphertext"), UTF_8);
      assertThat(dataKey.uri())
          .hasToString(FakeTransit.ADDRESS + "/v1/team/transit/datakey/plaintext/orders");
      assertThat(dataKey.body())
          .isEqualTo("{\"bits\":256,\"associated_data\":\"" + b64(BIND.bytes()) + "\"}");
      assertThat(decrypt.uri())
          .hasToString(FakeTransit.ADDRESS + "/v1/team/transit/decrypt/orders");
      assertThat(decrypt.body())
          .isEqualTo(
              "{\"ciphertext\":\""
                  + stored
                  + "\",\"associated_data\":\""
                  + b64(BIND.bytes())
                  + "\"}");
    }

    @Test
    void without_a_namespace_no_namespace_header_is_sent() {
      wrapper.newKwk(key(), BIND);

      assertThat(bao.requests())
          .isNotEmpty()
          .allSatisfy(r -> assertThat(r.headers()).doesNotContainKey("X-Vault-Namespace"));
    }

    @Test
    void a_trailing_slash_on_the_address_is_dropped() {
      wrapper.newKwk(with("address", FakeTransit.ADDRESS + "/"), BIND);

      assertThat(bao.requests())
          .extracting(r -> r.uri().toString())
          .containsExactly(
              FakeTransit.ADDRESS + "/v1/transit/keys/bulla", FakeTransit.ADDRESS + DATA_KEY);
    }

    @Test
    void stores_the_ciphertext_and_reports_its_version() {
      var created = wrapper.newKwk(key(), BIND);

      assertThat(created.fields().names()).containsExactly("ciphertext");
      assertThat(new String(created.fields().require("ciphertext"), UTF_8)).startsWith("vault:v1:");
      assertThat(created.keyVersion()).contains("1");
      assertThat(created.kwk().bytes()).hasSize(32);
    }

    @Test
    void key_version_parsed_from_ciphertext_prefix() {
      bao.rotate("transit", "bulla").rotate("transit", "bulla");

      assertThat(wrapper.newKwk(key(), BIND).keyVersion()).contains("3");
    }

    @Test
    void a_response_without_key_version_is_accepted() {
      bao.script(
          DATA_KEY,
          200,
          "{\"data\":{\"ciphertext\":\"vault:v42:AAAA\",\"plaintext\":\""
              + b64(new byte[32])
              + "\"}}");

      assertThat(wrapper.newKwk(key(), BIND).keyVersion()).contains("42");
    }

    @Test
    void the_kwk_is_a_copy_of_the_returned_plaintext() {
      var plaintext = new byte[32];
      Arrays.fill(plaintext, (byte) 7);
      bao.script(DATA_KEY, 200, dataKeyBody(b64(plaintext), "vault:v1:AAAA", 1));

      assertThat(wrapper.newKwk(key(), BIND).kwk().bytes()).isEqualTo(plaintext);
    }

    static Stream<Arguments> badResponses() {
      var key32 = b64(new byte[32]);
      return Stream.of(
          Arguments.of("not JSON", "<html>"),
          Arguments.of("empty", ""),
          Arguments.of("no data", "{\"errors\":[]}"),
          Arguments.of("plaintext of 31 bytes", dataKeyBody(b64(new byte[31]), "vault:v1:AA", 1)),
          Arguments.of("plaintext of 33 bytes", dataKeyBody(b64(new byte[33]), "vault:v1:AA", 1)),
          Arguments.of("plaintext not base64", dataKeyBody("!!!!", "vault:v1:AA", 1)),
          Arguments.of(
              "plaintext in non-canonical base64",
              dataKeyBody(key32.replace("=", ""), "vault:v1:AA", 1)),
          Arguments.of("no plaintext", "{\"data\":{\"ciphertext\":\"vault:v1:AA\"}}"),
          Arguments.of("no ciphertext", "{\"data\":{\"plaintext\":\"" + key32 + "\"}}"),
          Arguments.of("ciphertext without prefix", dataKeyBody(key32, "AAAA", 1)),
          Arguments.of("ciphertext of another backend", dataKeyBody(key32, "kms:v1:AAAA", 1)),
          Arguments.of(
              "ciphertext over 6144 bytes", dataKeyBody(key32, "vault:v1:" + "A".repeat(6136), 1)),
          Arguments.of(
              "key_version disagreeing with the prefix", dataKeyBody(key32, "vault:v1:AA", 2)),
          Arguments.of("key_version not a number", dataKeyBody(key32, "vault:v1:AA", "\"1\"")));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("badResponses")
    void a_response_bulla_could_never_use_is_key_unusable(String name, String body) {
      bao.script(DATA_KEY, 200, body);
      var ref = key();

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND))
          .as(name)
          .isInstanceOf(KeyUnusableException.class)
          .hasMessageContaining(NAME);
    }

    @Test
    void a_204_without_a_body_is_key_unusable() {
      bao.script(DATA_KEY, 204, "");
      var ref = key();

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND)).isInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_missing_key_is_key_unusable() {
      var ref = key(tokenSettings("gone"));

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND))
          .isInstanceOf(KeyUnusableException.class)
          .cause()
          .hasMessageStartingWith("OpenBao refused to read the Transit key: it may be missing")
          .hasRootCauseMessage("OpenBao returned HTTP 404");
    }

    @Test
    void a_signing_key_is_key_unusable() {
      bao.key("transit", "signing", "ed25519");
      var ref = key(tokenSettings("signing"));

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND)).isInstanceOf(KeyUnusableException.class);
    }

    @Test
    void permission_denied_is_key_unusable() {
      var ref = with("token", "s.not-a-token");

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND)).isInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_sealed_server_is_service_unavailable() {
      bao.seal();
      var ref = key();

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND))
          .isInstanceOf(KeyServiceUnavailableException.class)
          .hasMessageContaining(NAME);
    }

    @Test
    void a_timeout_is_service_unavailable() {
      bao.fail(DATA_KEY, new HttpTimeoutException("timed out"));
      var ref = key();

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND))
          .isInstanceOf(KeyServiceUnavailableException.class)
          .hasCauseInstanceOf(HttpTimeoutException.class);
    }

    @Test
    void settings_that_never_passed_validate_are_key_unusable_without_a_request() {
      var ref = with("address", "http://bao.internal:8200");

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND)).isInstanceOf(KeyUnusableException.class);
      assertThat(bao.requests()).isEmpty();
    }

    @Test
    void a_login_failure_is_reported_before_any_transit_request() {
      var settings = new HashMap<>(tokenSettings("bulla"));
      settings.remove("token");
      settings.putAll(Map.of("auth", "approle", "role-id", ROLE_ID, "secret-id", "wrong"));
      var ref = key(settings);

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND)).isInstanceOf(KeyUnusableException.class);
      assertThat(bao.requests())
          .singleElement()
          .satisfies(r -> assertThat(r.uri().getPath()).isEqualTo("/v1/auth/approle/login"));
    }

    @Test
    void a_login_to_a_sealed_openbao_is_retried_once() {
      var settings = new HashMap<>(tokenSettings("bulla"));
      settings.remove("token");
      settings.putAll(Map.of("auth", "approle", "role-id", ROLE_ID, "secret-id", SECRET_ID));
      var ref = key(settings);
      bao.script("/v1/auth/approle/login", 503, "{\"errors\":[\"Vault is sealed\"]}");

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND))
          .isInstanceOf(KeyServiceUnavailableException.class);
      assertThat(bao.requests())
          .extracting(r -> r.uri().getPath())
          .containsExactly("/v1/auth/approle/login", "/v1/auth/approle/login");
    }
  }

  @Nested
  class RecoverKwk {

    @Test
    void recovers_the_kwk_and_reports_the_configured_kid_and_version() {
      var ref = key();
      var created = wrapper.newKwk(ref, BIND);
      var recovered = wrapper.recoverKwk(ref, created.fields(), BIND);

      assertThat(recovered.kwk().bytes()).isEqualTo(created.kwk().bytes());
      assertThat(recovered.keyVersion()).contains("1");
    }

    @Test
    void an_older_version_still_opens_and_reports_its_own_version() {
      var ref = key();
      var created = wrapper.newKwk(ref, BIND);
      bao.rotate("transit", "bulla");

      assertThat(wrapper.recoverKwk(ref, created.fields(), BIND).keyVersion()).contains("1");
      assertThat(wrapper.newKwk(ref, BIND).keyVersion()).contains("2");
    }

    @Test
    void a_slot_moved_to_another_envelope_is_refused_by_transit() {
      var ref = key();
      var fields = wrapper.newKwk(ref, BIND).fields();

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, OTHER_BIND))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasNoCause();
    }

    @Test
    void a_ciphertext_of_another_key_is_refused_by_transit() {
      var fields = wrapper.newKwk(key(tokenSettings("other")), BIND).fields();
      var ref = key();

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void a_version_the_key_does_not_have_fails_generically() {
      var ref = key();
      var fields = ciphertext("vault:v9:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void plaintext_of_31_bytes_fails_generically() {
      bao.script(DECRYPT, 200, "{\"data\":{\"plaintext\":\"" + b64(new byte[31]) + "\"}}");
      var ref = key();
      var fields = ciphertext("vault:v1:AAAA");

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasNoCause();
    }

    static Stream<Arguments> badResponses() {
      return Stream.of(
          Arguments.of("not JSON", "<html>"),
          Arguments.of("empty", ""),
          Arguments.of("no data", "{}"),
          Arguments.of("no plaintext", "{\"data\":{}}"),
          Arguments.of(
              "plaintext of 33 bytes", "{\"data\":{\"plaintext\":\"" + b64(new byte[33]) + "\"}}"),
          Arguments.of("plaintext not base64", "{\"data\":{\"plaintext\":\"@@@@\"}}"),
          Arguments.of("plaintext a number", "{\"data\":{\"plaintext\":32}}"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("badResponses")
    void a_malformed_response_fails_generically(String name, String body) {
      bao.script(DECRYPT, 200, body);
      var ref = key();
      var fields = ciphertext("vault:v1:AAAA");

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .as(name)
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void the_returned_plaintext_is_the_kwk() {
      var plaintext = new byte[32];
      Arrays.fill(plaintext, (byte) 9);
      bao.script(DECRYPT, 200, "{\"data\":{\"plaintext\":\"" + b64(plaintext) + "\"}}");

      assertThat(wrapper.recoverKwk(key(), ciphertext("vault:v1:AAAA"), BIND).kwk().bytes())
          .isEqualTo(plaintext);
    }

    @Test
    void a_missing_key_is_key_unusable() {
      var fields = wrapper.newKwk(key(), BIND).fields();
      var ref = key(tokenSettings("gone"));

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_missing_mount_is_key_unusable() {
      var fields = wrapper.newKwk(key(), BIND).fields();
      var ref = with("mount", "elsewhere");

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isInstanceOf(KeyUnusableException.class);
    }

    @Test
    void permission_denied_fails_generically() {
      var fields = wrapper.newKwk(key(), BIND).fields();
      bao.script(DECRYPT, 403, "{\"errors\":[\"permission denied\"]}");
      var ref = key();

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void permission_denied_drops_the_login_token_so_the_next_call_logs_in_again() {
      var settings = new HashMap<>(tokenSettings("bulla"));
      settings.remove("token");
      settings.putAll(Map.of("auth", "approle", "role-id", ROLE_ID, "secret-id", SECRET_ID));
      var ref = key(settings);
      var fields = wrapper.newKwk(ref, BIND).fields();
      bao.revoke(bao.issuedTokens().getFirst());
      clock.advance(Duration.ofSeconds(30));

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
      assertThat(wrapper.recoverKwk(ref, fields, BIND).kwk().bytes()).hasSize(32);
      assertThat(bao.logins()).isEqualTo(2);
    }

    @Test
    void repeated_permission_denials_within_30_seconds_cost_no_new_logins() {
      var settings = new HashMap<>(tokenSettings("bulla"));
      settings.remove("token");
      settings.putAll(Map.of("auth", "approle", "role-id", ROLE_ID, "secret-id", SECRET_ID));
      var ref = key(settings);
      var fields = wrapper.newKwk(ref, BIND).fields();
      bao.script(DECRYPT, 403, "{\"errors\":[\"permission denied\"]}");
      for (int i = 0; i < 5; i++) {
        clock.advance(Duration.ofSeconds(5));
        assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
            .isExactlyInstanceOf(EnvelopeOpenException.class);
      }

      assertThat(bao.logins()).isEqualTo(1);
    }

    @Test
    void a_sealed_server_is_service_unavailable() {
      var ref = key();
      var fields = wrapper.newKwk(ref, BIND).fields();
      bao.seal();

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void a_connection_error_is_service_unavailable() {
      var ref = key();
      var fields = wrapper.newKwk(ref, BIND).fields();
      bao.fail(DECRYPT, new ConnectException("refused"));

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void malformed_ciphertext_field_refused_before_calling_openbao() {
      var ref = key();
      var fields = ciphertext("vault:v1:");

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
      assertThat(bao.requests()).isEmpty();
    }

    @Test
    void settings_that_never_passed_validate_are_key_unusable() {
      var ref = without("key");
      var fields = ciphertext("vault:v1:AAAA");

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isInstanceOf(KeyUnusableException.class);
    }
  }

  @Nested
  class ValidateFields {

    @ParameterizedTest
    @ValueSource(
        strings = {
          "vault:v1:A",
          "vault:v1:AAAA",
          "vault:v1:AA==",
          "vault:v12:abc+/def=",
          "vault:v999999999:AAAA"
        })
    void transit_ciphertexts_are_accepted(String value) {
      var fields = ciphertext(value);

      assertThatCode(() -> wrapper.validateFields(fields)).doesNotThrowAnyException();
    }

    @Test
    void a_ciphertext_of_exactly_6144_bytes_is_accepted() {
      var fields = ciphertext("vault:v1:" + "A".repeat(6144 - 9));

      assertThatCode(() -> wrapper.validateFields(fields)).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "",
          "vault:v1:",
          "vault:v0:AAAA",
          "vault:v01:AAAA",
          "vault:v1000000000:AAAA",
          "vault:v:AAAA",
          "vault:1:AAAA",
          "Vault:v1:AAAA",
          "vault:v1:AA AA",
          "vault:v1:AA\nAA",
          "vault:v1:@@@@",
          "vault:v1:AAAA:extra",
          "kms:v1:AAAA",
          " vault:v1:AAAA"
        })
    void malformed_ciphertext_field_refused(String value) {
      var fields = ciphertext(value);

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void a_ciphertext_over_6144_bytes_is_refused() {
      var fields = ciphertext("vault:v1:" + "A".repeat(6144 - 8));

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void invalid_utf8_is_refused() {
      var bytes = "vault:v1:AAAA".getBytes(UTF_8);
      bytes[10] = (byte) 0xC3;
      var fields = Fields.of(Map.of("ciphertext", bytes));

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void an_extra_field_is_refused() {
      var fields =
          Fields.of(Map.of("ciphertext", "vault:v1:AAAA".getBytes(UTF_8), "blob", new byte[1]));

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void a_missing_ciphertext_is_refused() {
      var fields = Fields.of(Map.of("blob", new byte[10]));

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }
  }

  @Nested
  class ThroughBulla {

    private static final String LOCAL_ALG = "LOCAL-HKDF-SHA256";

    private Bulla bulla(KeyConfig... keys) {
      var builder = Bulla.builder().keyWrapper(wrapper);
      var names = new ArrayList<String>();
      for (KeyConfig key : keys) {
        builder.key(key);
        names.add(key.name());
      }
      return builder.sealKeys(names.toArray(String[]::new)).build();
    }

    private static KeyConfig local() {
      var secret = new byte[32];
      Arrays.fill(secret, (byte) 5);
      return new KeyConfig(
          "local",
          LOCAL_ALG,
          "local-1",
          KeyState.ACTIVE,
          Optional.empty(),
          List.of(),
          KeySettings.of(Map.of("secret", b64(secret))));
    }

    @Test
    void seal_open_round_trip_with_fake_transit() {
      var bulla = bulla(config(NAME, tokenSettings("bulla")));
      var envelope = bulla.seal(PLAINTEXT, CTX);
      var opened = bulla.open(envelope, CTX);

      assertThat(opened.bytes()).isEqualTo(PLAINTEXT);
      assertThat(opened.keyName()).isEqualTo(NAME);
      assertThat(opened.keyVersion()).contains("1");
    }

    @Test
    void sealed_server_503_is_service_unavailable_and_falls_through_to_next_slot() {
      var bulla = bulla(config(NAME, tokenSettings("bulla")), local());
      var envelope = bulla.seal(PLAINTEXT, CTX);
      bao.seal();
      var opened = bulla.open(envelope, CTX);

      assertThat(opened.bytes()).isEqualTo(PLAINTEXT);
      assertThat(opened.keyName()).isEqualTo("local");
    }

    @Test
    void every_slot_sealed_is_service_unavailable() {
      var bulla =
          bulla(config(NAME, tokenSettings("bulla")), config("second", tokenSettings("other")));
      var envelope = bulla.seal(PLAINTEXT, CTX);
      bao.seal();

      assertThatThrownBy(() -> bulla.open(envelope, CTX))
          .isInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void a_bad_address_fails_the_build() {
      var builder =
          Bulla.builder()
              .keyWrapper(wrapper)
              .key(
                  config(
                      NAME,
                      Map.of(
                          "address",
                          "http://bao.internal",
                          "key",
                          "bulla",
                          "auth",
                          "token",
                          "token",
                          "root-token")));

      assertThatThrownBy(builder::build)
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("address");
    }
  }

  @Nested
  class Describe {

    private static final String TOKEN = "s.token-value-0123456789";
    private static final String SA_ROLE = "reader-role";
    private static final String TOKEN_FILE = "/run/bao/token-file-path";
    private static final String SECRET_ID_FILE = "/run/bao/secret-id-file-path";
    private static final String SA_TOKEN_FILE = "/var/run/sa-token-file-path";

    private static Map<String, String> settings(String... pairs) {
      var settings = new HashMap<String, String>();
      settings.put("address", FakeTransit.ADDRESS);
      settings.put("key", "bulla");
      for (int i = 0; i < pairs.length; i += 2) {
        settings.put(pairs[i], pairs[i + 1]);
      }
      return settings;
    }

    private String described(Map<String, String> settings) {
      var key = key(settings);
      offline.validate(key);
      return offline.describe(key);
    }

    @Test
    void token_auth_shows_the_address_mount_key_and_auth_kind() {
      assertThat(described(settings("auth", "token", "token", TOKEN)))
          .isEqualTo(
              "kid bao-main-2026, address https://bao.test:8200, mount transit, key bulla,"
                  + " auth token");
    }

    @Test
    void approle_auth_shows_the_mount_and_namespace_but_no_role_id_or_secret_id() {
      var description =
          described(
              settings(
                  "auth", "approle",
                  "role-id", ROLE_ID,
                  "secret-id", SECRET_ID,
                  "mount", "team/transit",
                  "namespace", "ns1/"));

      assertThat(description)
          .isEqualTo(
              "kid bao-main-2026, address https://bao.test:8200, mount team/transit, key bulla,"
                  + " namespace ns1/, auth approle")
          .doesNotContain(ROLE_ID, SECRET_ID);
    }

    @Test
    void kubernetes_auth_shows_no_role() {
      assertThat(described(settings("auth", "kubernetes", "role", SA_ROLE)))
          .isEqualTo(
              "kid bao-main-2026, address https://bao.test:8200, mount transit, key bulla,"
                  + " auth kubernetes")
          .doesNotContain(SA_ROLE);
    }

    @Test
    void a_key_never_validated_shows_only_its_kid() {
      assertThat(wrapper.describe(key(settings("auth", "token", "token", TOKEN))))
          .isEqualTo("kid bao-main-2026");
    }

    /** Every form of a credential that must never appear: as is, base64 and hex. */
    private static List<String> forms(String credential) {
      var bytes = credential.getBytes(UTF_8);
      var hex = HexFormat.of().formatHex(bytes);
      return List.of(
          credential,
          Base64.getEncoder().encodeToString(bytes),
          Base64.getUrlEncoder().withoutPadding().encodeToString(bytes),
          hex,
          hex.toUpperCase(Locale.ROOT));
    }

    private static void assertNoCredential(String text) {
      for (String credential : List.of(TOKEN, ROLE_ID, SECRET_ID, SA_ROLE)) {
        assertThat(text).doesNotContain(forms(credential));
      }
      assertThat(text).doesNotContain(TOKEN_FILE, SECRET_ID_FILE, SA_TOKEN_FILE);
    }

    private static String line(String name, String role, String auth) {
      return "  key '"
          + name
          + "': role "
          + role
          + ", alg OPENBAO-AES-256-GCM-SHA256, signatures optional, description 'kid "
          + name
          + "-kid, address https://bao.test:8200, mount transit, key bulla, auth "
          + auth
          + "'";
    }

    @Test
    void the_startup_summary_shows_the_backend_and_no_credential_for_any_auth() {
      try (var capture = SummaryCapture.start()) {
        var bulla =
            Bulla.builder()
                .keyWrapper(offline)
                .key(config(NAME, settings("auth", "token", "token", TOKEN)))
                .key(config("token-file", settings("auth", "token", "token-file", TOKEN_FILE)))
                .key(
                    config(
                        "approle",
                        settings("auth", "approle", "role-id", ROLE_ID, "secret-id", SECRET_ID)))
                .key(
                    config(
                        "approle-file",
                        settings(
                            "auth",
                            "approle",
                            "role-id",
                            ROLE_ID,
                            "secret-id-file",
                            SECRET_ID_FILE)))
                .key(
                    config(
                        "k8s",
                        settings(
                            "auth",
                            "kubernetes",
                            "role",
                            SA_ROLE,
                            "service-account-token-file",
                            SA_TOKEN_FILE)))
                .sealKeys(NAME)
                .build();

        var text = capture.messages().getFirst();
        assertThat(capture.messages()).hasSize(1);
        assertThat(text)
            .isEqualTo(
                String.join(
                    "\n",
                    "Bulla configuration: deployment (none), mode sealing, cipher AES-256-GCM-SHA256,"
                        + " frame-size 65536",
                    line(NAME, "seal", "token"),
                    line("token-file", "open", "token"),
                    line("approle", "open", "approle"),
                    line("approle-file", "open", "approle"),
                    line("k8s", "open", "kubernetes")));
        assertNoCredential(text);
        assertNoCredential(bulla.configurationSummary().toString());
      }
    }
  }

  @Nested
  class Wiping {

    /** Records every response the fake returns, so a test can see whether it was wiped. */
    private final List<HttpTransport.Response> returned = new ArrayList<>();

    private final OpenBaoTransitKeyWrapper recording =
        new OpenBaoTransitKeyWrapper.Aes256GcmSha256(
            fast((method, uri, headers, body) -> {
              var response = bao.send(method, uri, headers, body);
              returned.add(response);
              return response;
            }),
            clock);

    private static boolean wiped(HttpTransport.Response response) {
      for (byte b : response.body()) {
        if (b != 0) {
          return false;
        }
      }
      return true;
    }

    @Test
    void response_bodies_holding_keys_or_tokens_are_wiped() {
      var settings = new HashMap<>(tokenSettings("bulla"));
      settings.remove("token");
      settings.putAll(Map.of("auth", "approle", "role-id", ROLE_ID, "secret-id", SECRET_ID));
      var ref = key(settings);
      var created = recording.newKwk(ref, BIND);
      recording.recoverKwk(ref, created.fields(), BIND);

      assertThat(returned).hasSize(4).allMatch(Wiping::wiped);
    }

    @Test
    void a_refused_response_body_is_wiped_too() {
      bao.script(DATA_KEY, 200, dataKeyBody(b64(new byte[31]), "vault:v1:AA", 1));
      var ref = key();

      assertThatThrownBy(() -> recording.newKwk(ref, BIND))
          .isInstanceOf(KeyUnusableException.class);
      assertThat(returned).hasSize(2).allMatch(Wiping::wiped);
    }
  }

  @Nested
  class Secrets {

    private static final String TOKEN = "s.super-secret-token";

    @Test
    void secrets_never_in_exception_messages_or_toString() {
      bao.appRole("r2", "s3cr3t-value");
      var approle =
          key(
              Map.of(
                  "address",
                  FakeTransit.ADDRESS,
                  "key",
                  "bulla",
                  "auth",
                  "approle",
                  "role-id",
                  "r2",
                  "secret-id",
                  "s3cr3t-value"));
      var plaintext = new byte[32];
      Arrays.fill(plaintext, (byte) 3);
      var plaintextB64 = b64(plaintext);
      var created = wrapper.newKwk(approle, BIND);
      var stored = new String(created.fields().require("ciphertext"), UTF_8);
      var failures = new ArrayList<Throwable>();
      for (var status : List.of(400, 403, 404, 429, 503)) {
        bao.script(DECRYPT, status, "{\"errors\":[\"denied\"]}");
        failures.add(catchFailure(approle, created.fields()));
        bao.script(DATA_KEY, status, "{\"errors\":[\"denied\"]}");
        failures.add(catchNewKwk(approle));
      }
      bao.script(DECRYPT, 200, "{\"data\":{\"plaintext\":\"" + b64(new byte[31]) + "\"}}");
      failures.add(catchFailure(approle, created.fields()));
      bao.script(DATA_KEY, 200, dataKeyBody(plaintextB64, "bad", 1));
      failures.add(catchNewKwk(approle));
      failures.add(catchValidate(with("token", TOKEN + " x")));
      failures.add(catchValidate(with("namespace", TOKEN + "/..")));
      var issued = bao.issuedTokens();
      bao.script(DATA_KEY, 403, "{\"errors\":[\"token " + String.join(" ", issued) + "\"]}");
      failures.add(catchNewKwk(approle));
      bao.script(DATA_KEY, 404, "{\"errors\":[\"" + TOKEN + "\"]}");
      failures.add(catchNewKwk(with("token", TOKEN)));
      bao.script("/v1/auth/approle/login", 400, "{\"errors\":[\"no r2 s3cr3t-value\"]}");
      clock.advance(Duration.ofHours(2));
      failures.add(catchNewKwk(approle));

      assertThat(failures)
          .hasSize(17)
          .doesNotContainNull()
          .allSatisfy(failure ->
              assertThat(messages(failure))
                  .doesNotContain("s3cr3t-value", TOKEN, plaintextB64, stored)
                  .doesNotContain(issued.toArray(String[]::new)));
      var parsed = Json.parse(dataKeyBody(plaintextB64, stored, 1).getBytes(UTF_8)).orElseThrow();
      assertThat(
              Stream.of(
                  parsed,
                  parsed.object("data").orElseThrow(),
                  wrapper,
                  approle,
                  created,
                  created.fields(),
                  created.kwk(),
                  new HttpTransport.Response(200, plaintextB64.getBytes(UTF_8))))
          .map(Object::toString)
          .allSatisfy(text ->
              assertThat(text)
                  .doesNotContain("s3cr3t-value", plaintextB64, stored)
                  .doesNotContain(issued.toArray(String[]::new)));
    }

    private Throwable catchFailure(KeyRef ref, Fields fields) {
      try {
        wrapper.recoverKwk(ref, fields, BIND);
        return null;
      } catch (RuntimeException e) {
        return e;
      }
    }

    private Throwable catchNewKwk(KeyRef ref) {
      try {
        wrapper.newKwk(ref, BIND);
        return null;
      } catch (RuntimeException e) {
        return e;
      }
    }

    private Throwable catchValidate(KeyRef ref) {
      try {
        wrapper.validate(ref);
        return null;
      } catch (RuntimeException e) {
        return e;
      }
    }
  }
}
