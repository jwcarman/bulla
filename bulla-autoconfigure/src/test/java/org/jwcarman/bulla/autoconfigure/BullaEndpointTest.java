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
import static org.assertj.core.api.Assertions.tuple;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.reflect.Method;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.config.ConfigurationSummary;
import org.jwcarman.bulla.config.ConfigurationSummary.Header;
import org.jwcarman.bulla.config.ConfigurationSummary.Key;
import org.jwcarman.bulla.config.ConfigurationSummary.Restrictions;
import org.jwcarman.bulla.config.ConfigurationSummary.Signer;
import org.springframework.boot.actuate.autoconfigure.endpoint.EndpointAutoConfiguration;
import org.springframework.boot.actuate.autoconfigure.endpoint.jackson.JacksonEndpointAutoConfiguration;
import org.springframework.boot.actuate.endpoint.Access;
import org.springframework.boot.actuate.endpoint.OperationResponseBody;
import org.springframework.boot.actuate.endpoint.annotation.DeleteOperation;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.annotation.WriteOperation;
import org.springframework.boot.actuate.endpoint.jackson.EndpointJsonMapper;
import org.springframework.boot.actuate.endpoint.web.annotation.EndpointWebExtension;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.convert.ApplicationConversionService;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.assertj.AssertableApplicationContext;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.util.MimeType;
import tools.jackson.databind.json.JsonMapper;

/**
 * The read-only {@code bulla} actuator endpoint: off unless both opt-ins are set, and showing the
 * same redacted model as the startup summary, never a secret.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class BullaEndpointTest {

  private static final String ACCESS = "management.endpoint.bulla.access=read-only";
  private static final String EXPOSE = "management.endpoints.web.exposure.include=bulla";
  private static final String LOCAL = "LOCAL-HKDF-SHA256";
  private static final String SECRET = TestKeys.localSecret();

  /**
   * Converts {@code read-only} to {@code Access.READ_ONLY} as a Spring Boot application does; the
   * bare runner has no relaxed enum conversion.
   */
  private static final ApplicationContextInitializer<ConfigurableApplicationContext> CONVERSION =
      context -> context.getEnvironment().setConversionService(new ApplicationConversionService());

  private final ApplicationContextRunner runner =
      new ApplicationContextRunner()
          .withInitializer(CONVERSION)
          .withConfiguration(
              AutoConfigurations.of(
                  BullaAutoConfiguration.class,
                  AwsKmsAutoConfiguration.class,
                  BullaEndpointAutoConfiguration.class,
                  EndpointAutoConfiguration.class,
                  JacksonEndpointAutoConfiguration.class))
          // Never the real environment: the OpenBao client reads an empty one.
          .withBean(OpenBaoAutoConfiguration.class, () -> new OpenBaoAutoConfiguration(Map.of()));

  private static final String[] LOCAL_KEY = {
    "bulla.deployment=prod",
    "bulla.keys.main.alg=" + LOCAL,
    "bulla.keys.main.kid=main-2026",
    "bulla.keys.main.secret=" + SECRET
  };

  private static String[] with(String[] base, String... more) {
    var values = new ArrayList<>(List.of(base));
    values.addAll(List.of(more));
    return values.toArray(String[]::new);
  }

  /** An application's own instance, built without properties. */
  private static Bulla ownBulla() {
    return Bulla.builder().key(TestConfigs.local("own", SECRET)).build();
  }

  private static String json(AssertableApplicationContext context) {
    var response = context.getBean(BullaEndpoint.class).configuration();
    return context.getBean(EndpointJsonMapper.class).get().writeValueAsString(response);
  }

  @Nested
  class Availability {

    @Test
    void is_absent_by_default() {
      runner
          .withPropertyValues(LOCAL_KEY)
          .run(context -> {
            assertThat(context).hasSingleBean(Bulla.class);
            assertThat(context).doesNotHaveBean(BullaEndpoint.class);
          });
    }

    @ParameterizedTest
    @ValueSource(strings = {EXPOSE, ACCESS})
    void is_absent_with_only_one_of_the_opt_ins(String optIn) {
      runner
          .withPropertyValues(with(LOCAL_KEY, optIn))
          .run(context -> assertThat(context).doesNotHaveBean(BullaEndpoint.class));
    }

    @Test
    void is_absent_when_every_endpoint_is_exposed_but_none_granted_access() {
      runner
          .withPropertyValues(with(LOCAL_KEY, "management.endpoints.web.exposure.include=*"))
          .run(context -> assertThat(context).doesNotHaveBean(BullaEndpoint.class));
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "management.endpoints.access.default=read-only",
          "management.endpoint.bulla.enabled=true",
          "management.endpoints.enabled-by-default=true"
        })
    void is_present_with_a_documented_access_route_and_exposure(String access) {
      runner
          .withPropertyValues(with(LOCAL_KEY, access, EXPOSE))
          .run(context -> assertThat(context).hasSingleBean(BullaEndpoint.class));
    }

    @Test
    void backs_off_when_there_are_two_bulla_beans() {
      runner
          .withPropertyValues(with(LOCAL_KEY, ACCESS, EXPOSE))
          .withBean("first", Bulla.class, BullaEndpointTest::ownBulla)
          .withBean("second", Bulla.class, BullaEndpointTest::ownBulla)
          .run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).doesNotHaveBean(BullaEndpoint.class);
          });
    }

    @Test
    void describes_the_primary_one_of_two_bulla_beans() {
      runner
          .withPropertyValues(with(LOCAL_KEY, ACCESS, EXPOSE))
          .withBean(
              "first", Bulla.class, BullaEndpointTest::ownBulla, bean -> bean.setPrimary(true))
          .withBean("second", Bulla.class, BullaEndpointTest::ownBulla)
          .run(context -> assertThat(context).hasSingleBean(BullaEndpoint.class));
    }

    @Test
    void is_present_once_both_opt_ins_are_set() {
      runner
          .withPropertyValues(with(LOCAL_KEY, ACCESS, EXPOSE))
          .run(context -> assertThat(context).hasSingleBean(BullaEndpoint.class));
    }

    @Test
    void is_absent_without_a_bulla_bean() {
      new ApplicationContextRunner()
          .withInitializer(CONVERSION)
          .withConfiguration(
              AutoConfigurations.of(
                  BullaEndpointAutoConfiguration.class,
                  EndpointAutoConfiguration.class,
                  JacksonEndpointAutoConfiguration.class))
          .withPropertyValues(ACCESS, EXPOSE)
          .run(context -> assertThat(context).doesNotHaveBean(BullaEndpoint.class));
    }

    @Test
    void is_not_loaded_when_actuator_is_not_on_the_classpath() {
      new ApplicationContextRunner()
          .withInitializer(CONVERSION)
          .withConfiguration(
              AutoConfigurations.of(
                  BullaAutoConfiguration.class, BullaEndpointAutoConfiguration.class))
          .withClassLoader(new FilteredClassLoader("org.springframework.boot.actuate"))
          .withPropertyValues(with(LOCAL_KEY, ACCESS, EXPOSE))
          .run(context -> {
            assertThat(context).hasNotFailed().hasSingleBean(Bulla.class);
            assertThat(context).doesNotHaveBean(BullaEndpoint.class);
          });
    }

    @Test
    void a_user_endpoint_bean_wins() {
      runner
          .withPropertyValues(with(LOCAL_KEY, ACCESS, EXPOSE))
          .withBean(
              "myBullaEndpoint",
              BullaEndpoint.class,
              () -> new BullaEndpoint(Bulla.builder().key(TestConfigs.local("x", SECRET)).build()))
          .run(context -> {
            assertThat(context).hasSingleBean(BullaEndpoint.class);
            assertThat(context.getBean(BullaEndpoint.class).configuration().keys())
                .extracting(Key::name)
                .containsExactly("x");
          });
    }
  }

  @Nested
  class The_cbom {

    private static final String KID = "main-2026";

    private String served(AssertableApplicationContext context) {
      var response = context.getBean(BullaEndpointWebExtension.class).cbom("cbom");
      try {
        return response.getBody().getContentAsString(UTF_8);
      } catch (IOException e) {
        throw new UncheckedIOException(e);
      }
    }

    @Test
    void cbom_is_served_as_cyclonedx_json() {
      runner
          .withPropertyValues(with(LOCAL_KEY, ACCESS, EXPOSE))
          .run(context -> {
            var response = context.getBean(BullaEndpointWebExtension.class).cbom("cbom");

            assertThat(response.getStatus()).isEqualTo(200);
            assertThat(response.getContentType())
                .isEqualTo(MimeType.valueOf("application/vnd.cyclonedx+json"));
            var document = new JsonMapper().readTree(served(context));
            assertThat(document.get("bomFormat").asString()).isEqualTo("CycloneDX");
            assertThat(document.get("specVersion").asString()).isEqualTo("1.6");
          });
    }

    @Test
    void cbom_leaves_key_refs_out_by_default() {
      runner
          .withPropertyValues(with(LOCAL_KEY, ACCESS, EXPOSE))
          .run(context -> assertThat(served(context)).doesNotContain(KID));
    }

    @Test
    void cbom_includes_key_refs_when_configured() {
      runner
          .withPropertyValues(with(LOCAL_KEY, ACCESS, EXPOSE, "bulla.cbom.include-key-refs=true"))
          .run(context -> assertThat(served(context)).contains(KID));
    }

    @Test
    void an_unknown_selector_is_not_found() {
      runner
          .withPropertyValues(with(LOCAL_KEY, ACCESS, EXPOSE))
          .run(context -> {
            var response = context.getBean(BullaEndpointWebExtension.class).cbom("other");

            assertThat(response.getStatus()).isEqualTo(404);
            assertThat(response.getBody()).isNull();
          });
    }

    @Test
    void is_absent_when_the_endpoint_is_not_exposed_on_the_web() {
      runner
          .withPropertyValues(with(LOCAL_KEY, ACCESS))
          .run(context -> assertThat(context).doesNotHaveBean(BullaEndpointWebExtension.class));
    }

    @Test
    void is_the_bulla_endpoints_web_extension() {
      var extension = BullaEndpointWebExtension.class.getAnnotation(EndpointWebExtension.class);

      assertThat(extension.endpoint()).isEqualTo(BullaEndpoint.class);
    }

    /**
     * Actuator binds the selector by its parameter name, read from the bytecode: without the
     * compiler's -parameters, every web application that exposes the endpoint fails to start.
     */
    @Test
    void keeps_the_selector_parameter_name_for_actuator() throws NoSuchMethodException {
      var selector =
          BullaEndpointWebExtension.class.getMethod("cbom", String.class).getParameters()[0];

      assertThat(selector.isNamePresent()).isTrue();
      assertThat(selector.getName()).isEqualTo("name");
    }
  }

  @Nested
  class The_endpoint {

    @Test
    void is_named_bulla_with_no_access_by_default() {
      var endpoint = BullaEndpoint.class.getAnnotation(Endpoint.class);

      assertThat(endpoint.id()).isEqualTo("bulla");
      assertThat(endpoint.defaultAccess()).isEqualTo(Access.NONE);
    }

    @Test
    void has_one_read_operation_and_nothing_that_writes() {
      var reads = new ArrayList<String>();
      for (Method method : BullaEndpoint.class.getDeclaredMethods()) {
        assertThat(method.isAnnotationPresent(WriteOperation.class)).isFalse();
        assertThat(method.isAnnotationPresent(DeleteOperation.class)).isFalse();
        if (method.isAnnotationPresent(ReadOperation.class)) {
          reads.add(method.getName());
        }
      }

      assertThat(reads).containsExactly("configuration");
    }

    @Test
    void answers_with_a_body_that_actuator_serializes_on_its_own() {
      assertThat(OperationResponseBody.class)
          .isAssignableFrom(BullaEndpoint.ConfigurationDescriptor.class);
    }
  }

  @Nested
  class The_response {

    @Test
    void shows_a_sealing_configuration() {
      runner
          .withPropertyValues(with(LOCAL_KEY, ACCESS, EXPOSE, "bulla.forbid.keys=old-2024"))
          .run(context -> {
            var response = context.getBean(BullaEndpoint.class).configuration();
            assertThat(response.header())
                .isEqualTo(new Header("prod", "sealing", "AES-256-GCM-SHA256", 65536, "logged"));
            assertThat(response.keys())
                .containsExactly(new Key("main", "seal", LOCAL, "optional", "kid main-2026"));
            assertThat(json(context))
                .isEqualTo(
                    "{\"header\":{\"deployment\":\"prod\",\"mode\":\"sealing\","
                        + "\"cipher\":\"AES-256-GCM-SHA256\",\"frameSize\":65536,"
                        + "\"staleReads\":\"logged\"},"
                        + "\"keys\":[{\"name\":\"main\",\"role\":\"seal\","
                        + "\"alg\":\"LOCAL-HKDF-SHA256\",\"signatures\":\"optional\","
                        + "\"description\":\"kid main-2026\"}],"
                        + "\"signers\":[],"
                        + "\"restrictions\":{\"allowCiphers\":[],\"forbiddenKeys\":1,"
                        + "\"forbidAlgs\":[]}}");
          });
    }

    @Test
    void shows_an_open_only_configuration_without_seal_settings() {
      runner
          .withPropertyValues(
              ACCESS,
              EXPOSE,
              "bulla.deployment=prod",
              "bulla.open-only=true",
              "bulla.keys.intake.alg=ML-KEM-768-SHA256",
              "bulla.keys.intake.kid=intake-2026",
              "bulla.keys.intake.public-key=" + TestKeys.rawPublic(TestKeys.ML_KEM_768),
              "bulla.keys.intake.private-key=" + TestKeys.pkcs8(TestKeys.ML_KEM_768),
              "bulla.verifiers.writer.keys[0].sid=writer-2026",
              "bulla.verifiers.writer.keys[0].alg=ML-DSA-65",
              "bulla.verifiers.writer.keys[0].public-key=" + TestKeys.rawPublic(TestKeys.ML_DSA_65))
          .run(context -> {
            var response = context.getBean(BullaEndpoint.class).configuration();
            assertThat(response.header())
                .isEqualTo(new Header("prod", "open-only", null, null, "not measured (open-only)"));
            assertThat(response.keys())
                .singleElement()
                .satisfies(key -> {
                  assertThat(key.role()).isEqualTo("open");
                  assertThat(key.description()).startsWith("kid intake-2026, public-key sha256:");
                });
            assertThat(response.signers())
                .extracting(Signer::sid, Signer::role)
                .containsExactly(tuple("writer-2026", "verify"));
            assertThat(json(context))
                .startsWith(
                    "{\"header\":{\"deployment\":\"prod\",\"mode\":\"open-only\","
                        + "\"staleReads\":\"not measured (open-only)\"},\"keys\":[");
          });
    }

    @Test
    void is_the_same_model_as_the_startup_summary() {
      runner
          .withPropertyValues(with(LOCAL_KEY, ACCESS, EXPOSE))
          .run(context -> {
            var model = context.getBean(Bulla.class).summary();
            var response = context.getBean(BullaEndpoint.class).configuration();
            assertThat(
                    new ConfigurationSummary(
                        response.header(),
                        response.keys(),
                        response.signers(),
                        response.restrictions()))
                .isEqualTo(model);
          });
    }

    @Test
    void lists_the_restrictions_sorted() {
      runner
          .withPropertyValues(
              with(
                  LOCAL_KEY,
                  ACCESS,
                  EXPOSE,
                  "bulla.allow.ciphers=ChaCha20-Poly1305-SHA256,AES-256-GCM-SHA256",
                  "bulla.forbid.algs=ML-KEM-1024-SHA256,ML-DSA-44"))
          .run(context ->
              assertThat(context.getBean(BullaEndpoint.class).configuration().restrictions())
                  .isEqualTo(
                      new Restrictions(
                          List.of("AES-256-GCM-SHA256", "ChaCha20-Poly1305-SHA256"),
                          0,
                          List.of("ML-DSA-44", "ML-KEM-1024-SHA256"))));
    }
  }

  @Nested
  class Secrets {

    private static final String ACCOUNT = "111122223333";
    private static final String OTHER_ACCOUNT = "444455556666";
    private static final String KMS_KEY = "mrk-1234abcd12ab34cd56ef1234567890ab";
    private static final String ROLE_ID = "endpoint-role-id-value";
    private static final String SECRET_ID = "endpoint-secret-id-value";
    private static final String BAO = "OPENBAO-AES-256-GCM-SHA256";

    private final String kemPrivate = TestKeys.pkcs8(TestKeys.ML_KEM_768);
    private final String dsaSeed = TestKeys.seed(TestKeys.ML_DSA_65);
    private final String dsaPrivate =
        Base64.getEncoder().encodeToString(TestKeys.ML_DSA_65.getPrivate().getEncoded());

    private static String arn(String region, String account) {
      return "arn:aws:kms:" + region + ":" + account + ":key/" + KMS_KEY;
    }

    /** An OpenBao Transit key named {@code name}. */
    private static List<String> bao(String name) {
      var prefix = "bulla.keys." + name + ".";
      return List.of(
          prefix + "alg=" + BAO,
          prefix + "kid=" + name + "-2026",
          prefix + "key=transit/keys/orders");
    }

    /** One key of every backend, one signer and a forbidden foreign ARN, all with secrets. */
    private String[] everything() {
      var values =
          new ArrayList<>(
              List.of(
                  ACCESS,
                  EXPOSE,
                  "bulla.deployment=prod",
                  "bulla.seal.keys=main",
                  "bulla.seal.signer=app",
                  "bulla.keys.main.alg=" + LOCAL,
                  "bulla.keys.main.kid=main-2026",
                  "bulla.keys.main.secret=" + SECRET,
                  "bulla.keys.kem.alg=ML-KEM-768-SHA256",
                  "bulla.keys.kem.kid=kem-2026",
                  "bulla.keys.kem.public-key=" + TestKeys.rawPublic(TestKeys.ML_KEM_768),
                  "bulla.keys.kem.private-key=" + kemPrivate,
                  "bulla.keys.aws.alg=AWS-KMS-AES-256-GCM-SHA256",
                  "bulla.keys.aws.kid=" + arn("us-east-2", ACCOUNT),
                  "bulla.keys.aws.call-as=" + arn("us-west-2", ACCOUNT),
                  "bulla.keys.aws.equivalents=" + arn("eu-west-1", ACCOUNT),
                  "bulla.signers.app.keys[0].sid=app-2026",
                  "bulla.signers.app.keys[0].alg=ML-DSA-65",
                  "bulla.signers.app.keys[0].public-key=" + TestKeys.rawPublic(TestKeys.ML_DSA_65),
                  "bulla.signers.app.keys[0].private-key=" + dsaSeed,
                  "bulla.forbid.keys=" + arn("us-east-1", OTHER_ACCOUNT)));
      values.addAll(bao("bao-a"));
      values.addAll(bao("bao-b"));
      values.addAll(
          List.of(
              "bulla.openbao.address=https://bao.internal:8200",
              "bulla.openbao.auth.method=approle",
              "bulla.openbao.auth.role-id=" + ROLE_ID,
              "bulla.openbao.auth.secret-id=" + SECRET_ID));
      return values.toArray(String[]::new);
    }

    private static byte[] sha256(byte[] bytes) {
      try {
        return MessageDigest.getInstance("SHA-256").digest(bytes);
      } catch (NoSuchAlgorithmException e) {
        throw new IllegalStateException(e);
      }
    }

    /** Every form of secret bytes: base64 (standard, prefix, url-safe), hex and hash ends. */
    private static List<String> forms(byte[] secret) {
      var hex = HexFormat.of().formatHex(secret);
      var hash = HexFormat.of().formatHex(sha256(secret));
      return List.of(
          Base64.getEncoder().encodeToString(secret),
          Base64.getEncoder().encodeToString(secret).substring(0, 16),
          Base64.getUrlEncoder().withoutPadding().encodeToString(secret),
          hex,
          hex.toUpperCase(Locale.ROOT),
          hash.substring(0, 8),
          "\u2026" + hash.substring(60));
    }

    /** The raw bytes of every secret the configuration holds. */
    private List<byte[]> secretBytes() {
      var decoder = Base64.getDecoder();
      var all = new ArrayList<byte[]>();
      all.add(decoder.decode(SECRET));
      all.add(decoder.decode(kemPrivate));
      all.add(decoder.decode(dsaSeed));
      all.add(decoder.decode(dsaPrivate));
      for (String text : List.of(ROLE_ID, SECRET_ID)) {
        all.add(text.getBytes(UTF_8));
      }
      return all;
    }

    private void assertNoSecret(String text) {
      for (byte[] secret : secretBytes()) {
        assertThat(text).doesNotContain(forms(secret));
      }
      assertThat(text)
          .doesNotContain(ROLE_ID, SECRET_ID)
          .doesNotContain(ACCOUNT, OTHER_ACCOUNT, "arn:");
    }

    @Test
    void the_json_holds_no_form_of_any_secret_for_any_backend() {
      runner
          .withPropertyValues(everything())
          .run(context -> {
            var json = json(context);
            assertThat(json)
                .contains(
                    "\"name\":\"main\"",
                    "\"name\":\"kem\"",
                    "\"name\":\"aws\"",
                    "\"description\":\"region us-east-2, key " + KMS_KEY,
                    "\"name\":\"bao-a\"",
                    "\"name\":\"bao-b\"",
                    "auth approle",
                    "\"sid\":\"app-2026\"",
                    "\"forbiddenKeys\":1");
            assertNoSecret(json);
          });
    }

    @Test
    void neither_does_the_response_text() {
      runner
          .withPropertyValues(everything())
          .run(context ->
              assertNoSecret(context.getBean(BullaEndpoint.class).configuration().toString()));
    }
  }
}
