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
package org.jwcarman.bulla.autoconfigure;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.ConfigurationException;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Writer;
import org.jwcarman.bulla.openbao.OpenBaoKeyHolder;
import org.jwcarman.bulla.openbao.OpenBaoKeyWrapper;
import org.jwcarman.bulla.openbao.client.Auth;
import org.jwcarman.bulla.openbao.client.OpenBaoClient;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OpenBaoAutoConfigurationTest {

  private static final Context CTX = Context.of("table", "orders", "id", "7");
  private static final byte[] RECORD = "an order".getBytes(UTF_8);
  private static final String PROPERTY_TOKEN = "s.property-token";

  private static BullaProperties.OpenBao openbao(
      String address, String namespace, String token, BullaProperties.Login login) {
    return new BullaProperties.OpenBao(address, namespace, null, token, null, login);
  }

  private static BullaProperties.Login login(String method) {
    return new BullaProperties.Login(method, null, null, null, null, null, null);
  }

  /** What the first call of {@code client} fails with; none is sent. */
  private static String firstCall(OpenBaoClient client) {
    var transit = client.transit("transit");
    return catchThrowable(() -> transit.readKey("orders")).getMessage();
  }

  private static final BullaProperties.OpenBao UNSET = openbao(null, null, null, login(null));

  private static final Map<String, String> ENVIRONMENT =
      Map.of(
          "BAO_ADDR", "https://env.example.com:8200",
          "BAO_NAMESPACE", "env-ns",
          "BAO_TOKEN", "s.env-token");

  /** {@link OpenBaoAutoConfiguration#client} over an injected environment, never the real one. */
  @Nested
  class The_client {

    /** Whatever the process environment holds, the client builds and sends nothing. */
    @Test
    void spring_boots_instance_reads_the_process_environment_and_never_fails() {
      var properties =
          new BullaProperties(
              null, false, null, Map.of(), Map.of(), Map.of(), null, null, UNSET, null);

      assertThat(new OpenBaoAutoConfiguration().openBaoClient(properties)).isNotNull();
    }

    @Test
    void with_no_properties_set_the_environment_configures_it() {
      var client = OpenBaoAutoConfiguration.client(UNSET, ENVIRONMENT);

      assertThat(client.address()).hasToString("https://env.example.com:8200");
      assertThat(client.namespace()).isEqualTo("env-ns");
      assertThat(client.authMethod()).isEqualTo("token");
    }

    @Test
    void an_unset_property_leaves_the_environments_value_in_place() {
      var properties = openbao(null, "property-ns", null, login(null));

      var client = OpenBaoAutoConfiguration.client(properties, ENVIRONMENT);

      assertThat(client.address()).hasToString("https://env.example.com:8200");
      assertThat(client.namespace()).isEqualTo("property-ns");
    }

    @Test
    void set_properties_win_over_the_environment() {
      var properties =
          openbao("https://property.example.com", "property-ns", PROPERTY_TOKEN, login(null));

      var client = OpenBaoAutoConfiguration.client(properties, ENVIRONMENT);

      assertThat(client.address()).hasToString("https://property.example.com");
      assertThat(client.namespace()).isEqualTo("property-ns");
    }

    @Test
    void with_neither_the_clients_defaults_apply() {
      var client = OpenBaoAutoConfiguration.client(UNSET, Map.of());

      assertThat(client.address()).hasToString(OpenBaoClient.DEFAULT_ADDRESS);
      assertThat(client.namespace()).isEmpty();
    }

    @Test
    void an_auth_method_replaces_the_environments_token() {
      var approle = new BullaProperties.Login("approle", null, "role", "secret", null, null, null);

      var client = OpenBaoAutoConfiguration.client(openbao(null, null, null, approle), ENVIRONMENT);

      assertThat(client.authMethod()).isEqualTo("approle");
    }

    @Test
    void every_login_the_properties_name_is_built() {
      var cases =
          List.of(
              new BullaProperties.OpenBao(null, null, null, null, "/run/token", login("token")),
              new BullaProperties.OpenBao(null, null, null, PROPERTY_TOKEN, null, login(null)),
              openbao(
                  null,
                  null,
                  null,
                  new BullaProperties.Login(
                      "approle", "team/approle", "r", null, "/s", null, null)),
              openbao(
                  null,
                  null,
                  null,
                  new BullaProperties.Login("kubernetes", null, null, null, null, "reader", null)),
              openbao(
                  null,
                  null,
                  null,
                  new BullaProperties.Login(
                      "kubernetes", "k8s", null, null, null, "reader", "/jwt")));

      assertThat(cases)
          .extracting(properties -> OpenBaoAutoConfiguration.client(properties, Map.of()))
          .extracting(OpenBaoClient::authMethod)
          .containsExactly("token", "token", "approle", "kubernetes", "kubernetes");
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(
        delimiter = '|',
        textBlock =
            """
            unknown method        | vault |   |   |   |   | bulla.openbao.auth.method must be token, approle or kubernetes
            setting of another    |       | r |   |   |   | bulla.openbao.auth.role-id does not apply to auth.method token
            token method, nothing | token |   |   |   |   | bulla.openbao.token or bulla.openbao.token-file is required
            approle, no role id   | approle |   | s |   |   | bulla.openbao.auth.role-id is required
            approle, no secret    | approle | r |   |   |   | bulla.openbao.auth.secret-id or bulla.openbao.auth.secret-id-file is required
            approle, both secrets | approle | r | s | /s |  | set bulla.openbao.auth.secret-id-file or bulla.openbao.auth.secret-id, not both
            kubernetes, no role   | kubernetes |   |   |   |   | bulla.openbao.auth.role is required
            approle with a role   | approle | r | s |   | x | bulla.openbao.auth.role does not apply to auth.method approle
            """)
    void an_unusable_login_is_refused_by_setting(
        String name,
        String method,
        String roleId,
        String secretId,
        String secretIdFile,
        String role,
        String message) {
      var login =
          new BullaProperties.Login(method, null, roleId, secretId, secretIdFile, role, null);
      var properties = openbao(null, null, null, login);

      assertThatThrownBy(() -> OpenBaoAutoConfiguration.client(properties, ENVIRONMENT))
          .as(name)
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(message);
    }

    @Test
    void a_token_and_a_token_file_are_refused_together() {
      var properties =
          new BullaProperties.OpenBao(null, null, null, PROPERTY_TOKEN, "/run/token", login(null));

      assertThatThrownBy(() -> OpenBaoAutoConfiguration.client(properties, Map.of()))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("set bulla.openbao.token-file or bulla.openbao.token, not both");
    }

    @Test
    void a_token_with_another_method_is_refused() {
      var approle = new BullaProperties.Login("approle", null, "r", "s", null, null, null);
      var properties = openbao(null, null, PROPERTY_TOKEN, approle);

      assertThatThrownBy(() -> OpenBaoAutoConfiguration.client(properties, Map.of()))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("bulla.openbao.token does not apply to auth.method approle");
    }

    @Test
    void an_unresolved_placeholder_is_refused_by_name() {
      var properties = openbao(null, null, "${BAO_TOKEN_UNSET}", login(null));

      assertThatThrownBy(() -> OpenBaoAutoConfiguration.client(properties, Map.of()))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageStartingWith("bulla.openbao.token still contains an unresolved ${...}");
    }

    @Test
    void a_value_the_client_refuses_fails_its_first_call_naming_the_property() {
      var properties = openbao("http://bao.internal:8200", null, null, login(null));
      var client = OpenBaoAutoConfiguration.client(properties, ENVIRONMENT);

      assertThat(firstCall(client))
          .isEqualTo(
              "OpenBao at an unusable address (from bulla.openbao.address): bulla.openbao.address"
                  + " must be an https URL with no credentials, path, query or fragment (plain"
                  + " http only for a loopback host)");
    }

    @Test
    void a_value_from_the_environment_is_named_by_its_variable() {
      var client =
          OpenBaoAutoConfiguration.client(UNSET, Map.of("VAULT_ADDR", "http://vault:8200"));

      assertThat(firstCall(client))
          .startsWith("OpenBao at an unusable address (from VAULT_ADDR): address from VAULT_ADDR")
          .doesNotContain("vault:8200");
    }

    @Test
    void a_ca_certificate_property_is_read_and_named() {
      var properties =
          new BullaProperties.OpenBao(null, null, "/no/such/ca.pem", null, null, login(null));
      var client = OpenBaoAutoConfiguration.client(properties, Map.of());

      assertThat(firstCall(client))
          .isEqualTo(
              "OpenBao at https://127.0.0.1:8200 (the default; set bulla.openbao.address or"
                  + " BAO_ADDR): bulla.openbao.ca-cert must be a readable PEM file of"
                  + " certificates: /no/such/ca.pem");
    }

    @Test
    void an_empty_property_counts_as_unset() {
      var properties = openbao("", "", "", login(""));

      var client = OpenBaoAutoConfiguration.client(properties, ENVIRONMENT);

      assertThat(client.address()).hasToString("https://env.example.com:8200");
      assertThat(client.namespace()).isEqualTo("env-ns");
    }

    @ParameterizedTest
    @CsvSource({"ca-cert", "token-file", "auth.secret-id-file", "auth.service-account-token-file"})
    void a_path_that_is_no_path_is_refused_by_name(String setting) {
      var bad = "bad\0path";
      var properties =
          switch (setting) {
            case "ca-cert" -> new BullaProperties.OpenBao(null, null, bad, null, null, login(null));
            case "token-file" ->
                new BullaProperties.OpenBao(null, null, null, null, bad, login(null));
            case "auth.secret-id-file" ->
                openbao(
                    null,
                    null,
                    null,
                    new BullaProperties.Login("approle", null, "r", null, bad, null, null));
            default ->
                openbao(
                    null,
                    null,
                    null,
                    new BullaProperties.Login("kubernetes", null, null, null, null, "r", bad));
          };

      assertThatThrownBy(() -> OpenBaoAutoConfiguration.client(properties, Map.of()))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("bulla.openbao." + setting + " is not a file path");
    }

    @Test
    void to_string_names_the_settings_present_never_their_values() {
      var approle =
          new BullaProperties.Login("approle", "m", "role-value", "secret-value", null, null, null);
      var properties = openbao("https://bao.internal", null, "token-value", approle);

      assertThat(properties.toString())
          .isEqualTo(
              "OpenBao[settings=[address, token], auth=Login[method=approle, settings=[mount,"
                  + " role-id, secret-id]]]")
          .doesNotContain("role-value", "secret-value", "token-value");
    }
  }

  /** The whole auto-configuration, against a Transit server on loopback. */
  @Nested
  class In_a_context {

    private static final String SIGNING_REF = "openbao:transit/keys/sig/versions/1";
    private static final Pattern INPUT = Pattern.compile("\"input\":\"([^\"]*)\"");
    private static final String DATA_KEY = Base64.getEncoder().encodeToString(new byte[32]);

    private final List<String> tokens = new CopyOnWriteArrayList<>();
    private HttpServer server;
    private String address;

    /** The auto-configuration over an empty environment: no test reads the real one. */
    private final ApplicationContextRunner runner =
        new ApplicationContextRunner()
            .withBean(OpenBaoAutoConfiguration.class, () -> new OpenBaoAutoConfiguration(Map.of()))
            .withConfiguration(AutoConfigurations.of(BullaAutoConfiguration.class));

    @BeforeEach
    void start() throws IOException {
      server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
      server.createContext("/v1/transit/", this::transit);
      server.start();
      address = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stop() {
      server.stop(0);
    }

    private void transit(HttpExchange exchange) throws IOException {
      try (exchange) {
        tokens.add(exchange.getRequestHeaders().getFirst("X-Vault-Token"));
        var body = new String(exchange.getRequestBody().readAllBytes(), UTF_8);
        var json =
            switch (exchange.getRequestURI().getPath()) {
              case "/v1/transit/keys/orders" -> "{\"data\":{\"type\":\"aes256-gcm96\"}}";
              case "/v1/transit/keys/sig" -> "{\"data\":{\"type\":\"mldsa-65\"}}";
              case "/v1/transit/datakey/plaintext/orders" ->
                  "{\"data\":{\"plaintext\":\""
                      + DATA_KEY
                      + "\",\"ciphertext\":\"vault:v1:AAAA\",\"key_version\":1}}";
              case "/v1/transit/decrypt/orders" ->
                  "{\"data\":{\"plaintext\":\"" + DATA_KEY + "\"}}";
              case "/v1/transit/sign/sig" -> signed(body);
              default -> "{\"errors\":[]}";
            };
        var bytes = json.getBytes(UTF_8);
        exchange.sendResponseHeaders(json.startsWith("{\"errors") ? 404 : 200, bytes.length);
        exchange.getResponseBody().write(bytes);
      }
    }

    private static String signed(String body) {
      var input = INPUT.matcher(body);
      if (!input.find()) {
        return "{\"errors\":[]}";
      }
      try {
        var signer = Signature.getInstance("ML-DSA-65");
        signer.initSign(TestKeys.ML_DSA_65.getPrivate());
        signer.update(Base64.getDecoder().decode(input.group(1)));
        var signature = Base64.getEncoder().encodeToString(signer.sign());
        return "{\"data\":{\"signature\":\"vault:v1:" + signature + "\",\"key_version\":1}}";
      } catch (GeneralSecurityException e) {
        throw new IllegalStateException(e);
      }
    }

    private String[] properties(String... more) {
      var values =
          new ArrayList<>(
              List.of(
                  "bulla.deployment=prod",
                  "bulla.keys.bao.alg=OPENBAO-AES-256-GCM-SHA256",
                  "bulla.keys.bao.kid=bao-2026",
                  "bulla.keys.bao.key=transit/keys/orders",
                  "bulla.signers.api.keys[0].sid=api-2026",
                  "bulla.signers.api.keys[0].alg=ML-DSA-65",
                  "bulla.signers.api.keys[0].public-key=" + TestKeys.rawPublic(TestKeys.ML_DSA_65),
                  "bulla.signers.api.keys[0].private-key-ref=" + SIGNING_REF,
                  "bulla.seal.signer=api"));
      values.addAll(List.of(more));
      return values.toArray(String[]::new);
    }

    /** Nothing gates the auto-configuration but the jar: no settings, no variables, no calls. */
    @Test
    void with_nothing_configured_it_starts_and_calls_nothing() {
      new ApplicationContextRunner()
          .withBean(OpenBaoAutoConfiguration.class, () -> new OpenBaoAutoConfiguration(Map.of()))
          .run(context -> {
            assertThat(context).hasNotFailed();
            var client = context.getBean(OpenBaoClient.class);
            assertThat(client.address()).hasToString(OpenBaoClient.DEFAULT_ADDRESS);
            assertThat(context.getBean(OpenBaoKeyHolder.class).holds(SIGNING_REF)).isTrue();
            assertThat(context).hasSingleBean(OpenBaoKeyWrapper.Aes256GcmSha256.class);
            assertThat(tokens).isEmpty();
          });
    }

    /**
     * An ambient variable another tool owns never stops an application that uses no OpenBao key.
     */
    @Test
    void an_unusable_environment_does_not_stop_an_app_without_openbao_keys() {
      new ApplicationContextRunner()
          .withBean(
              OpenBaoAutoConfiguration.class,
              () -> new OpenBaoAutoConfiguration(Map.of("VAULT_ADDR", "http://vault:8200")))
          .withConfiguration(AutoConfigurations.of(BullaAutoConfiguration.class))
          .withPropertyValues(
              "bulla.keys.main.alg=LOCAL-HKDF-SHA256",
              "bulla.keys.main.kid=main-2026",
              "bulla.keys.main.secret=" + TestKeys.localSecret())
          .run(context -> {
            assertThat(context).hasNotFailed();
            var bulla = context.getBean(Bulla.class);
            assertThat(
                    bulla
                        .opener(Kind.raw())
                        .openDetailed(CTX, bulla.sealer(Kind.raw()).seal(CTX, RECORD))
                        .value())
                .isEqualTo(RECORD);
          });
    }

    @Test
    void the_same_environment_stops_an_app_with_an_openbao_key_naming_the_variable() {
      new ApplicationContextRunner()
          .withBean(
              OpenBaoAutoConfiguration.class,
              () -> new OpenBaoAutoConfiguration(Map.of("VAULT_ADDR", "http://vault:8200")))
          .withConfiguration(AutoConfigurations.of(BullaAutoConfiguration.class))
          .withPropertyValues(
              "bulla.keys.bao.alg=OPENBAO-AES-256-GCM-SHA256",
              "bulla.keys.bao.kid=bao-2026",
              "bulla.keys.bao.key=transit/keys/orders")
          .run(context ->
              assertThat(Analyzers.analyze(context.getStartupFailure()).analysis().getDescription())
                  .isEqualTo(
                      "Bulla's configuration is invalid: key 'bao': OpenBao at an unusable address (from"
                          + " VAULT_ADDR): address from VAULT_ADDR"
                          + " must be an https URL with no credentials, path, query or fragment"
                          + " (plain http only for a loopback host)"));
    }

    @Test
    void a_refused_key_read_at_startup_names_the_server() {
      runner
          .withPropertyValues(
              "bulla.openbao.address=" + address,
              "bulla.openbao.token=" + PROPERTY_TOKEN,
              "bulla.keys.bao.alg=OPENBAO-AES-256-GCM-SHA256",
              "bulla.keys.bao.kid=bao-2026",
              "bulla.keys.bao.key=transit/keys/missing")
          .run(context ->
              assertThat(Analyzers.analyze(context.getStartupFailure()).analysis().getDescription())
                  .isEqualTo(
                      "Bulla's configuration is invalid: key 'bao': OpenBao at "
                          + address
                          + " (from bulla.openbao.address): OpenBao returned HTTP 404; the Transit"
                          + " key may be missing, or the token may lack read on"
                          + " <mount>/keys/<name>"));
    }

    @Test
    void with_no_beans_of_its_own_an_app_seals_and_signs_through_one_client() {
      runner
          .withPropertyValues(
              properties(
                  "bulla.openbao.address=" + address, "bulla.openbao.token=" + PROPERTY_TOKEN))
          .run(context -> {
            assertThat(context).hasSingleBean(OpenBaoClient.class);
            assertThat(context).hasSingleBean(OpenBaoKeyHolder.class);
            var bulla = context.getBean(Bulla.class);
            var opened =
                bulla
                    .opener(Kind.raw())
                    .openDetailed(CTX, bulla.sealer(Kind.raw()).seal(CTX, RECORD));

            assertThat(opened.value()).isEqualTo(RECORD);
            assertThat(opened.writer())
                .isEqualTo(new Writer.Signed("api", "api-2026", "ML-DSA-65"));
            assertThat(tokens).isNotEmpty().containsOnly(PROPERTY_TOKEN);
          });
    }

    @Test
    void a_user_client_bean_wins_and_every_wrapper_and_the_holder_use_it() {
      var user =
          OpenBaoClient.builder().address(address).auth(Auth.token("s.user-bean-token")).build();
      runner
          .withBean(OpenBaoClient.class, () -> user)
          .withPropertyValues(properties("bulla.openbao.token=" + PROPERTY_TOKEN))
          .run(context -> {
            assertThat(context.getBean(OpenBaoClient.class)).isSameAs(user);
            assertThat(context).hasSingleBean(OpenBaoKeyWrapper.Aes256GcmSha384.class);
            assertThat(context).hasSingleBean(OpenBaoKeyWrapper.ChaCha20Poly1305Sha256.class);
            var bulla = context.getBean(Bulla.class);

            assertThat(
                    bulla
                        .opener(Kind.raw())
                        .openDetailed(CTX, bulla.sealer(Kind.raw()).seal(CTX, RECORD))
                        .value())
                .isEqualTo(RECORD);
            assertThat(tokens).isNotEmpty().containsOnly("s.user-bean-token");
          });
    }

    @Test
    void an_unusable_setting_fails_startup_by_name() {
      runner
          .withPropertyValues(properties("bulla.openbao.auth.method=vault"))
          .run(context ->
              assertThat(context.getStartupFailure())
                  .rootCause()
                  .isExactlyInstanceOf(ConfigurationException.class)
                  .hasMessage("bulla.openbao.auth.method must be token, approle or kubernetes"));
    }

    @Test
    void a_removed_per_key_openbao_setting_fails_startup() {
      runner
          .withPropertyValues(
              properties(
                  "bulla.openbao.address=" + address,
                  "bulla.openbao.token=" + PROPERTY_TOKEN,
                  "bulla.keys.bao.address=" + address))
          .run(context -> assertThat(context).hasFailed());
    }
  }
}
