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
package org.jwcarman.bulla.openbao.client;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OpenBaoClientTest {

  private static final String DATA_KEY = "/v1/transit/datakey/plaintext/bulla";
  private static final String DECRYPT = "/v1/transit/decrypt/bulla";
  private static final String SIGN = "/v1/transit/sign/bulla";
  private static final Path CA = Path.of("src/test/resources/test-ca.pem");

  @TempDir Path dir;

  private final MutableClock clock = new MutableClock(Instant.parse("2026-12-14T00:00:00Z"));
  private final FakeTransit bao = new FakeTransit(clock).key("bulla");
  private final Transit transit =
      TestClients.builder(bao, clock)
          .auth(Auth.token(FakeTransit.ROOT_TOKEN))
          .build()
          .transit("transit");

  /** What the first call of a client from {@code builder} fails with; it sends nothing. */
  private static OpenBaoException firstCall(OpenBaoClient.Builder builder) {
    var client = builder.build().transit("transit");
    var thrown = catchThrowable(() -> client.readKey("bulla"));
    assertThat(thrown).isInstanceOf(OpenBaoException.class);
    return (OpenBaoException) thrown;
  }

  private static OpenBaoClient fromEnvironment(Map<String, String> environment) {
    return OpenBaoClient.builder().fromEnvironment(environment).build();
  }

  private static String b64(byte[] bytes) {
    return Base64.getEncoder().encodeToString(bytes);
  }

  @Nested
  class Environment {

    @Test
    void with_nothing_set_the_go_clients_defaults_apply() {
      var client = fromEnvironment(Map.of());

      assertThat(client.address()).hasToString("https://127.0.0.1:8200");
      assertThat(client.namespace()).isEmpty();
      assertThat(client.authMethod()).isEqualTo("token");
    }

    @Test
    void bao_variables_set_the_address_namespace_and_token() {
      var client =
          fromEnvironment(
              Map.of(
                  "BAO_ADDR", "https://bao.example.com:8200",
                  "BAO_NAMESPACE", "team-a/",
                  "BAO_TOKEN", "s.env-token"));

      assertThat(client.address()).hasToString("https://bao.example.com:8200");
      assertThat(client.namespace()).isEqualTo("team-a/");
      assertThat(client.authMethod()).isEqualTo("token");
    }

    @Test
    void vault_variables_are_read_when_the_bao_ones_are_not_set() {
      var client =
          fromEnvironment(
              Map.of(
                  "VAULT_ADDR", "https://vault.example.com",
                  "VAULT_NAMESPACE", "legacy",
                  "VAULT_TOKEN", "s.vault-token"));

      assertThat(client.address()).hasToString("https://vault.example.com");
      assertThat(client.namespace()).isEqualTo("legacy");
    }

    @Test
    void a_bao_variable_wins_over_its_vault_name() {
      var client =
          fromEnvironment(
              Map.of("BAO_ADDR", "https://bao.example.com", "VAULT_ADDR", "https://vault.test"));

      assertThat(client.address()).hasToString("https://bao.example.com");
    }

    /** As the Go client's ReadBaoVariable: a BAO_ name set to empty hides its VAULT_ name. */
    @Test
    void an_empty_bao_variable_hides_its_vault_name_and_counts_as_unset() {
      var client =
          fromEnvironment(Map.of("BAO_ADDR", "", "VAULT_ADDR", "https://vault.example.com"));

      assertThat(client.address()).hasToString(OpenBaoClient.DEFAULT_ADDRESS);
    }

    @Test
    void an_empty_vault_variable_counts_as_unset() {
      var client = fromEnvironment(Map.of("VAULT_NAMESPACE", ""));

      assertThat(client.namespace()).isEmpty();
    }

    @Test
    void explicit_values_win_over_the_environment() {
      var client =
          OpenBaoClient.builder()
              .address("https://explicit.example.com")
              .namespace("explicit")
              .auth(Auth.appRole(Auth.APPROLE_MOUNT, "role", "secret"))
              .fromEnvironment(
                  Map.of(
                      "BAO_ADDR", "https://env.example.com",
                      "BAO_NAMESPACE", "env",
                      "BAO_TOKEN", "s.env-token"))
              .build();

      assertThat(client.address()).hasToString("https://explicit.example.com");
      assertThat(client.namespace()).isEqualTo("explicit");
      assertThat(client.authMethod()).isEqualTo("approle");
    }

    @Test
    void the_environment_token_is_sent() {
      var client =
          OpenBaoClient.builder()
              .transport(bao)
              .fromEnvironment(
                  Map.of("BAO_ADDR", FakeTransit.ADDRESS, "BAO_TOKEN", FakeTransit.ROOT_TOKEN))
              .build();

      assertThat(client.transit("transit").readKey("bulla").type()).isEqualTo("aes256-gcm96");
      assertThat(bao.requests().getFirst().headers())
          .containsEntry("X-Vault-Token", FakeTransit.ROOT_TOKEN);
    }

    @Test
    void an_unusable_bao_cacert_fails_each_call_naming_the_variable_not_the_build() {
      var missing = dir.resolve("missing.pem");
      var builder =
          OpenBaoClient.builder().fromEnvironment(Map.of("BAO_CACERT", missing.toString()));

      var failure = firstCall(builder);

      assertThat(failure.retryable()).isFalse();
      assertThat(failure)
          .hasMessage(
              "OpenBao at https://127.0.0.1:8200 (the default; set the builder's address or"
                  + " BAO_ADDR): caCertificate from BAO_CACERT must be a readable PEM file of"
                  + " certificates: "
                  + missing);
    }

    @Test
    void a_cacert_variable_that_is_no_path_is_named() {
      var builder = OpenBaoClient.builder().fromEnvironment(Map.of("VAULT_CACERT", "bad\0path"));

      assertThat(firstCall(builder))
          .hasMessageEndingWith("caCertificate from VAULT_CACERT is not a file path");
    }

    @Test
    void an_explicit_ca_certificate_wins_over_bao_cacert() {
      var environment = Map.of("BAO_CACERT", dir.resolve("missing.pem").toString());
      var builder = OpenBaoClient.builder().caCertificate(CA).fromEnvironment(environment);

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void vault_cacert_is_read_too() {
      var environment = Map.of("VAULT_CACERT", CA.toString());

      assertThatCode(() -> fromEnvironment(environment)).doesNotThrowAnyException();
    }

    @Test
    void a_token_variable_the_client_cannot_send_fails_each_call_without_its_value() {
      var builder =
          OpenBaoClient.builder()
              .transport(bao)
              .fromEnvironment(Map.of("BAO_TOKEN", "s.has space", "BAO_ADDR", FakeTransit.ADDRESS));

      assertThat(firstCall(builder))
          .hasMessage(
              "OpenBao at "
                  + FakeTransit.ADDRESS
                  + " (from BAO_ADDR): BAO_TOKEN: token must be printable ASCII with no spaces")
          .hasMessageNotContaining("has space");
      assertThat(bao.requests()).isEmpty();
    }

    /** Whatever the process environment holds, building never fails and sends nothing. */
    @Test
    void the_no_argument_forms_read_the_process_environment() {
      assertThatCode(OpenBaoClient::fromEnvironment).doesNotThrowAnyException();
    }
  }

  /** Every failure names the server and where its address came from, never a credential. */
  @Nested
  class Origins {

    private String failure(OpenBaoClient.Builder builder) {
      var client = builder.transport(bao).retryDelay(Duration.ZERO).build().transit("transit");
      return catchThrowable(() -> client.readKey("bulla")).getMessage();
    }

    @Test
    void the_default_address_says_how_to_set_one() {
      assertThat(failure(OpenBaoClient.builder().fromEnvironment(Map.of())))
          .isEqualTo(
              "OpenBao at https://127.0.0.1:8200 (the default; set the builder's address or"
                  + " BAO_ADDR): no OpenBao token: set BAO_TOKEN (or VAULT_TOKEN), or configure"
                  + " an auth method");
    }

    @ParameterizedTest
    @ValueSource(strings = {"BAO_ADDR", "VAULT_ADDR"})
    void an_address_from_the_environment_names_its_variable(String variable) {
      var builder = OpenBaoClient.builder().fromEnvironment(Map.of(variable, FakeTransit.ADDRESS));

      assertThat(failure(builder))
          .startsWith("OpenBao at " + FakeTransit.ADDRESS + " (from " + variable + "): ");
    }

    @Test
    void a_named_setting_is_used_in_place_of_the_builders_address() {
      var named = OpenBaoClient.builder().settingPrefix("bulla.openbao.");
      var set =
          OpenBaoClient.builder()
              .settingPrefix("bulla.openbao.")
              .fromEnvironment(Map.of("BAO_ADDR", "https://env.example.com"))
              .address(FakeTransit.ADDRESS);

      assertThat(failure(named))
          .startsWith(
              "OpenBao at https://127.0.0.1:8200 (the default; set bulla.openbao.address or"
                  + " BAO_ADDR): ");
      assertThat(failure(set))
          .startsWith("OpenBao at " + FakeTransit.ADDRESS + " (from bulla.openbao.address): ");
    }

    @Test
    void no_answer_is_named_too() {
      var unreachable =
          TestClients.builder(
                  (m, u, h, b) -> {
                    throw new IOException("Connection refused");
                  },
                  clock)
              .auth(Auth.token(FakeTransit.ROOT_TOKEN))
              .build()
              .transit("transit");

      assertThatThrownBy(() -> unreachable.readKey("bulla"))
          .isInstanceOfSatisfying(OpenBaoException.class, e -> assertThat(e.retryable()).isTrue())
          .hasMessage(FakeTransit.AT + "no response")
          .hasMessageNotContaining(FakeTransit.ROOT_TOKEN)
          .hasCauseInstanceOf(IOException.class);
    }
  }

  @Nested
  class Tokens {

    @Test
    void with_no_token_at_all_the_first_request_fails_not_the_build() {
      var client = TestClients.builder(bao, clock).build();
      var noToken = client.transit("transit");

      assertThatThrownBy(() -> noToken.readKey("bulla"))
          .isInstanceOfSatisfying(
              OpenBaoAuthException.class, e -> assertThat(e.retryable()).isFalse())
          .hasMessage(
              FakeTransit.AT
                  + "no OpenBao token: set BAO_TOKEN (or VAULT_TOKEN), or configure an auth method");
      assertThat(bao.requests()).isEmpty();
    }

    @Test
    void a_403_drops_a_login_token_at_least_30_seconds_old() {
      bao.appRole("role", "secret");
      var client =
          TestClients.builder(bao, clock)
              .auth(Auth.appRole(Auth.APPROLE_MOUNT, "role", "secret"))
              .build()
              .transit("transit");
      client.readKey("bulla");
      bao.revoke(bao.issuedTokens().getFirst());
      clock.advance(Duration.ofSeconds(30));

      assertThatThrownBy(() -> client.readKey("bulla")).isInstanceOf(OpenBaoException.class);
      assertThat(client.readKey("bulla").type()).isEqualTo("aes256-gcm96");
      assertThat(bao.logins()).isEqualTo(2);
    }
  }

  @Nested
  class Validation {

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
      var builder = OpenBaoClient.builder().address(address);

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @Test
    void the_address_is_normalized_to_scheme_host_and_port() {
      var client = OpenBaoClient.builder().address("HTTPS://bao.internal:8200/").build();

      assertThat(client.address()).isEqualTo(URI.create("https://bao.internal:8200"));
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
    void other_addresses_fail_each_call_without_their_value(String address) {
      var builder = OpenBaoClient.builder().address(address);

      assertThat(firstCall(builder))
          .hasMessage(
              "OpenBao at an unusable address (from the builder's address): the builder's address"
                  + " must be an https URL with no credentials, path, query or fragment (plain"
                  + " http only for a loopback host)");
      assertThat(builder.build()).hasToString("OpenBaoClient[unusable address, auth token]");
    }

    @Test
    void an_address_from_the_environment_is_named_by_its_variable_and_setting() {
      var builder =
          OpenBaoClient.builder()
              .settingPrefix("bulla.openbao.")
              .fromEnvironment(Map.of("VAULT_ADDR", "http://vault:8200"));

      assertThat(firstCall(builder))
          .hasMessage(
              "OpenBao at an unusable address (from VAULT_ADDR): address from VAULT_ADDR must be"
                  + " an https URL with no credentials, path, query or fragment (plain http only"
                  + " for a loopback host)")
          .hasMessageNotContaining("vault:8200");
    }

    @ParameterizedTest
    @ValueSource(strings = {"ns1", "ns1/ns2/", "n.s/_x-"})
    void plain_namespaces_are_accepted(String namespace) {
      assertThat(OpenBaoClient.builder().namespace(namespace).build().namespace())
          .isEqualTo(namespace);
    }

    @Test
    void an_empty_namespace_is_none() {
      assertThat(OpenBaoClient.builder().namespace("").build().namespace()).isEmpty();
    }

    @Test
    void a_very_long_namespace_is_accepted() {
      var namespace = "n" + "/n".repeat(100_000) + "/";

      assertThat(OpenBaoClient.builder().namespace(namespace).build().namespace())
          .isEqualTo(namespace);
    }

    @ParameterizedTest
    @ValueSource(
        strings = {"ns1//", "../x", "/", "ns\n1", "ns1/..", "a/.b", "ns%2f", "ns?x", "ns#x"})
    void other_namespaces_fail_each_call(String namespace) {
      var builder = OpenBaoClient.builder().address(FakeTransit.ADDRESS).namespace(namespace);

      assertThat(firstCall(builder))
          .hasMessage(
              FakeTransit.AT
                  + "the builder's namespace must be a plain OpenBao path ([A-Za-z0-9._-]"
                  + " segments, none starting with a dot)");
    }

    @Test
    void a_namespace_variable_is_named() {
      var builder =
          OpenBaoClient.builder()
              .address(FakeTransit.ADDRESS)
              .fromEnvironment(Map.of("BAO_NAMESPACE", "n" + "/n".repeat(100_000) + "//"));

      assertThat(firstCall(builder)).hasMessageContaining("namespace from BAO_NAMESPACE must be");
    }

    @ParameterizedTest
    @ValueSource(strings = {"../sys", "a//b", "/transit", "transit/", "", "a/./b", "a/.b"})
    void a_transit_mount_must_be_a_plain_path(String mount) {
      var client = OpenBaoClient.builder().build();

      assertThatThrownBy(() -> client.transit(mount))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageStartingWith("mount must be a plain OpenBao path");
    }

    @ParameterizedTest
    @ValueSource(strings = {"a/b", "..", "", "a b", "k%2F", ".k"})
    void a_transit_key_name_must_be_one_plain_segment(String key) {
      assertThatThrownBy(() -> transit.readKey(key))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageStartingWith("key must be a plain OpenBao path");
      assertThat(bao.requests()).isEmpty();
    }

    @Test
    void a_pem_file_of_ca_certificates_is_accepted() {
      var builder = OpenBaoClient.builder().caCertificate(CA);

      assertThatCode(builder::build).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "not a certificate"})
    void a_file_with_no_certificate_fails_each_call(String content) throws IOException {
      var file = Files.writeString(dir.resolve("ca.pem"), content, UTF_8);
      var builder =
          OpenBaoClient.builder()
              .settingPrefix("bulla.openbao.")
              .address(FakeTransit.ADDRESS)
              .caCertificate(file);

      assertThat(firstCall(builder))
          .hasMessage(
              "OpenBao at "
                  + FakeTransit.ADDRESS
                  + " (from bulla.openbao.address): bulla.openbao.ca-cert must be a readable PEM"
                  + " file of certificates: "
                  + file);
    }

    @Test
    void every_problem_is_named() {
      var builder =
          OpenBaoClient.builder()
              .address("ftp://bao")
              .namespace("..")
              .auth(Auth.token("s s"))
              .caCertificate(dir.resolve("missing.pem"));

      assertThat(firstCall(builder).getMessage())
          .contains("address must", "namespace must", "token must", "caCertificate must")
          .doesNotContain("s s");
    }

    @Test
    void the_ca_certificate_is_not_read_when_a_transport_is_given() {
      var builder =
          OpenBaoClient.builder().caCertificate(dir.resolve("missing.pem")).transport(bao);

      assertThatCode(builder::build).doesNotThrowAnyException();
    }
  }

  @Nested
  class Transits {

    @Test
    void reads_a_keys_metadata() {
      bao.flag("bulla", "derived");

      assertThat(transit.readKey("bulla"))
          .isEqualTo(new Transit.KeyInfo("aes256-gcm96", true, false));
      assertThat(transit).hasToString("Transit[transit]");
    }

    @Test
    void metadata_without_a_type_has_an_empty_one() {
      bao.script("/v1/transit/keys/bulla", 200, "{\"data\":{\"convergent_encryption\":true}}");

      assertThat(transit.readKey("bulla")).isEqualTo(new Transit.KeyInfo("", false, true));
    }

    @Test
    void makes_and_decrypts_a_data_key_with_associated_data() {
      var aad = new byte[] {1, 2, 3};
      var dataKey = transit.generateDataKey("bulla", 256, aad);

      assertThat(dataKey.plaintext()).hasSize(32);
      assertThat(dataKey.keyVersion()).isEqualTo(1);
      assertThat(dataKey).hasToString("DataKey[32 bytes, version 1]");
      assertThat(transit.decrypt("bulla", dataKey.ciphertext(), aad))
          .isEqualTo(dataKey.plaintext());
    }

    static Stream<Arguments> badDataKeys() {
      var key = b64(new byte[32]);
      return Stream.of(
          Arguments.of("no plaintext", "{\"data\":{\"ciphertext\":\"vault:v1:AA\"}}"),
          Arguments.of("empty plaintext", body("", "vault:v1:AA", "1")),
          Arguments.of("plaintext not canonical", body(key.replace("=", ""), "vault:v1:AA", "1")),
          Arguments.of("ciphertext without prefix", body(key, "AAAA", "1")),
          Arguments.of("version disagreeing", body(key, "vault:v1:AA", "2")),
          Arguments.of("version not a number", body(key, "vault:v1:AA", "\"1\"")));
    }

    private static String body(String plaintext, String ciphertext, String version) {
      return "{\"data\":{\"plaintext\":\""
          + plaintext
          + "\",\"ciphertext\":\""
          + ciphertext
          + "\",\"key_version\":"
          + version
          + "}}";
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("badDataKeys")
    void a_data_key_response_it_cannot_read_is_refused(String name, String body) {
      bao.script(DATA_KEY, 200, body);
      var aad = new byte[1];

      assertThatThrownBy(() -> transit.generateDataKey("bulla", 256, aad))
          .as(name)
          .isInstanceOfSatisfying(OpenBaoException.class, e -> assertThat(e.retryable()).isFalse())
          .hasMessage(FakeTransit.AT + "OpenBao returned a data key this client cannot read");
    }

    @ParameterizedTest
    @ValueSource(strings = {"{\"data\":{}}", "{\"data\":{\"plaintext\":\"\"}}"})
    void a_decrypt_response_without_a_plaintext_is_refused(String body) {
      bao.script(DECRYPT, 200, body);
      var aad = new byte[1];

      assertThatThrownBy(() -> transit.decrypt("bulla", "vault:v1:AAAA", aad))
          .isInstanceOf(OpenBaoException.class)
          .hasMessage(FakeTransit.AT + "OpenBao returned a plaintext this client cannot read");
    }

    @Test
    void signs_with_the_pinned_version() {
      bao.script(SIGN, 200, "{\"data\":{\"signature\":\"vault:v2:AQID\"}}");

      assertThat(transit.sign("bulla", 2, new byte[] {9})).containsExactly(1, 2, 3);
      assertThat(bao.requests().getLast().body())
          .isEqualTo("{\"input\":\"CQ==\",\"key_version\":2}");
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "vault:v1:AQID",
          "vault:v2:",
          "vault:v2:AQI",
          "AQID",
        })
    void a_signature_it_cannot_read_is_refused(String signature) {
      bao.script(SIGN, 200, "{\"data\":{\"signature\":\"" + signature + "\"}}");
      var input = new byte[1];

      assertThatThrownBy(() -> transit.sign("bulla", 2, input))
          .isInstanceOf(OpenBaoException.class)
          .hasMessage(FakeTransit.AT + "OpenBao returned a signature this client cannot read");
    }

    @Test
    void a_signature_reporting_another_version_is_refused() {
      bao.script(SIGN, 200, "{\"data\":{\"signature\":\"vault:v2:AQID\",\"key_version\":3}}");
      var input = new byte[1];

      assertThatThrownBy(() -> transit.sign("bulla", 2, input))
          .isInstanceOf(OpenBaoException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"vault:v1:A", "vault:v999999999:AA==", "vault:v12:abc+/def="})
    void a_ciphertext_version_is_read(String ciphertext) {
      assertThat(Transit.ciphertextVersion(ciphertext)).isPresent();
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "",
          "vault:v1:",
          "vault:v0:AA",
          "vault:v01:AA",
          "vault:v1000000000:AA",
          "kms:v1:AA",
          "vault:v1:A A"
        })
    void anything_else_has_no_version(String ciphertext) {
      assertThat(Transit.ciphertextVersion(ciphertext)).isEmpty();
    }
  }

  @Nested
  class Failures {

    @Test
    void an_error_status_carries_the_status_and_redacted_messages() {
      bao.script(DATA_KEY, 400, "{\"errors\":[\"bad token " + FakeTransit.ROOT_TOKEN + "\"]}");
      var aad = new byte[1];

      assertThatThrownBy(() -> transit.generateDataKey("bulla", 256, aad))
          .isInstanceOfSatisfying(
              OpenBaoException.class,
              e -> {
                assertThat(e.status()).isEqualTo(400);
                assertThat(e.retryable()).isFalse();
                assertThat(e.errors()).containsExactly("bad token [redacted]");
              })
          .hasMessage(FakeTransit.AT + "OpenBao returned HTTP 400: [bad token [redacted]]");
    }

    @ParameterizedTest
    @ValueSource(ints = {100, 307, 429, 500, 503})
    void statuses_that_may_pass_later_are_retryable(int status) {
      assertThat(OpenBaoException.status(status, List.of()).retryable()).isTrue();
    }

    @ParameterizedTest
    @ValueSource(ints = {400, 403, 404, 412})
    void other_4xx_statuses_are_not(int status) {
      assertThat(OpenBaoException.status(status, List.of()).retryable()).isFalse();
    }

    @Test
    void no_answer_is_retryable_with_no_status() {
      var failure = OpenBaoException.noResponse(new IOException("refused"));

      assertThat(failure.status()).isEqualTo(OpenBaoException.NO_RESPONSE);
      assertThat(failure.retryable()).isTrue();
      assertThat(failure.errors()).isEmpty();
    }

    @Test
    void openbao_messages_are_cleaned_and_bounded() {
      var noisy = "1 error occurred:\n\t* permission denied\n\n" + "x".repeat(500);
      var many = List.of(noisy, "two", "three", "four", "five", "sixth", "seventh");
      var failure = OpenBaoException.status(403, many);

      assertThat(failure.getMessage())
          .doesNotContain("\n", "\t", "x".repeat(201), "sixth", "seventh")
          .contains("five")
          .contains("1 error occurred:  * permission denied");
      assertThat(failure.errors()).hasSize(5);
    }

    @Test
    void every_occurrence_of_each_secret_is_redacted_and_empty_secrets_are_ignored() {
      var errors = List.of("token s.abc refused for s.abc", "secret xyz", "plain");

      assertThat(OpenBaoException.redact(errors, List.of("s.abc", "", "xyz")))
          .containsExactly("token [redacted] refused for [redacted]", "secret [redacted]", "plain");
    }
  }

  @Nested
  class Auths {

    @Test
    void each_names_its_method() {
      assertThat(
              Stream.of(
                  Auth.token("t"),
                  Auth.tokenFile(Path.of("/t")),
                  Auth.appRole("approle", "r", "s"),
                  Auth.appRoleSecretIdFile("approle", "r", Path.of("/s")),
                  Auth.kubernetes("kubernetes", "r", Path.of("/j"))))
          .extracting(Auth::method)
          .containsExactly("token", "token", "approle", "approle", "kubernetes");
    }

    static Stream<Arguments> refused() {
      return Stream.of(
          Arguments.of("token", Auth.token("s.has space")),
          Arguments.of("token", Auth.token("")),
          Arguments.of("secretId", Auth.appRole("approle", "r", "s s")),
          Arguments.of("roleId", Auth.appRole("approle", "", "s")),
          Arguments.of("roleId", Auth.appRoleSecretIdFile("approle", "", Path.of("/s"))),
          Arguments.of("role", Auth.kubernetes("kubernetes", "", Path.of("/j"))),
          Arguments.of("mount", Auth.appRole("../token", "r", "s")),
          Arguments.of("mount", Auth.appRoleSecretIdFile("a//b", "r", Path.of("/s"))),
          Arguments.of("mount", Auth.kubernetes("a//b", "r", Auth.KUBERNETES_JWT_FILE)));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("refused")
    void unusable_values_fail_each_call_by_name_only(String name, Auth auth) {
      var builder = OpenBaoClient.builder().address(FakeTransit.ADDRESS).transport(bao).auth(auth);

      assertThat(firstCall(builder))
          .hasMessageStartingWith(FakeTransit.AT + name + " must")
          .hasMessageNotContaining("has space")
          .hasMessageNotContaining("s s");
      assertThat(bao.requests()).isEmpty();
    }

    @Test
    void to_string_shows_the_method_and_mount_only() {
      var secretFile = Path.of("/run/secret-id-file");

      assertThat(Auth.token("s.secret-token")).hasToString("Auth[token]");
      assertThat(Auth.appRoleSecretIdFile("team/approle", "role-id-value", secretFile))
          .hasToString("Auth[approle, mount team/approle]");
      assertThat(Auth.kubernetes("k8s", "reader", Auth.KUBERNETES_JWT_FILE))
          .hasToString("Auth[kubernetes, mount k8s]");
    }

    @Test
    void the_client_shows_its_address_namespace_and_method_never_a_credential() {
      var plain = OpenBaoClient.builder().auth(Auth.token("s.secret-token")).build();
      var namespaced =
          OpenBaoClient.builder()
              .namespace("team-a/")
              .auth(Auth.appRole(Auth.APPROLE_MOUNT, "role-id-value", "secret-id-value"))
              .build();

      assertThat(plain).hasToString("OpenBaoClient[https://127.0.0.1:8200, auth token]");
      assertThat(namespaced)
          .hasToString("OpenBaoClient[https://127.0.0.1:8200, namespace team-a/, auth approle]");
    }

    @Test
    void a_missing_token_source_says_so() {
      var settings = new HashMap<String, String>();

      assertThat(Auth.none().source(URI.create(FakeTransit.ADDRESS), settings))
          .hasToString("TokenAuth[none]");
    }
  }
}
