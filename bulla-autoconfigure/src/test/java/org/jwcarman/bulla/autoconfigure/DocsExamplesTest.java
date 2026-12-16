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
import static org.assertj.core.api.Assertions.catchThrowable;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.LogManager;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.ConfigurationSummary;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignatureSchemes;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.openbao.client.OpenBaoClient;
import org.jwcarman.bulla.spi.DataCipher;
import org.jwcarman.bulla.spi.KeySettings;
import org.slf4j.LoggerFactory;
import org.springframework.boot.Banner;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;
import org.springframework.boot.micrometer.metrics.autoconfigure.CompositeMeterRegistryAutoConfiguration;
import org.springframework.boot.micrometer.metrics.autoconfigure.MetricsAutoConfiguration;
import org.springframework.boot.micrometer.metrics.autoconfigure.export.simple.SimpleMetricsExportAutoConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.support.GenericApplicationContext;

/**
 * Runs each YAML example the documentation shows through a real Spring Boot application: the files
 * under {@code src/test/resources/examples} are what the docs include verbatim, so neither can
 * drift from the other.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class DocsExamplesTest {

  private static final Path EXAMPLES = Path.of("src/test/resources/examples");
  private static final Path DOCS = Path.of("../docs");
  private static final String ROLE_ID = "59d6d1ca-47bb-4e7e-a40b-8be3bc5a0ba8";
  private static final Path SOURCE =
      Path.of("src/test/java/org/jwcarman/bulla/autoconfigure/DocsExamplesTest.java");
  private static final String AUDIT = "org.jwcarman.bulla.audit";
  private static final String INCLUDE = "--8<-- \"bulla-autoconfigure/src/test/resources/examples/";
  private static final Context CTX = Context.of("table", "patients", "id", "42");
  private static final byte[] RECORD = "a record".getBytes(UTF_8);

  /**
   * An application with nothing but auto-configuration, found through the imports file. Micrometer
   * is on this module's test classpath for the stale-read counter's tests; the examples run without
   * it, as the drop-in application does, so stale reads are logged. JDBC and Hibernate are on it
   * for the sealed-entity tests; the examples have no database.
   */
  @Configuration(proxyBeanMethods = false)
  @EnableAutoConfiguration(
      exclude = {
        MetricsAutoConfiguration.class,
        SimpleMetricsExportAutoConfiguration.class,
        CompositeMeterRegistryAutoConfiguration.class,
        DataSourceAutoConfiguration.class,
        HibernateJpaAutoConfiguration.class
      })
  static class App {}

  /** Stands in for the add-on key wrapper the extra example names. */
  @Configuration(proxyBeanMethods = false)
  static class AddOnWrapper {
    @Bean
    RecordingWrapper exampleKms() {
      return new RecordingWrapper("EXAMPLE-KMS");
    }
  }

  /** Stands in for an add-on cipher module that provides {@code EXAMPLE-AEAD-SHA256}. */
  @Configuration(proxyBeanMethods = false)
  static class AddOnCipher {
    @Bean
    DataCipher gcmSiv() {
      return new StandInCipher("EXAMPLE-AEAD-SHA256");
    }
  }

  /** Your secrets manager's client, as the plain-Java example on docs/secrets.md uses it. */
  @FunctionalInterface
  interface Secrets {
    /** The stored value, in base64. */
    String fetch(String name);
  }

  /**
   * The plain-Java example on docs/secrets.md: the lines between the marker comments. The built
   * instance goes to {@code app}, standing in for whatever the application does with it.
   */
  static void withoutSpring(
      Secrets secrets, String kemPublicKey, String signerPublicKey, Consumer<Bulla> app) {
    // secrets.md without Spring: begin
    Base64.Decoder base64 = Base64.getDecoder();
    Bulla bulla =
        Bulla.builder()
            .deployment("prod") // bound into every signature
            .key(KeyConfig.local("main", "main-2026", secrets.fetch("bulla/main-secret")))
            .key(
                KeyConfig.mlKem(
                    "kem",
                    KeyAlgs.ML_KEM_768,
                    "kem-2026",
                    kemPublicKey, // not secret: configuration is fine
                    secrets.fetch("bulla/kem-private-key")))
            .signer(
                Identity.of(
                    "app",
                    IdentityKey.signing(
                        "app-2026",
                        SignatureSchemes.ML_DSA_65,
                        base64.decode(signerPublicKey), // not secret
                        base64.decode(secrets.fetch("bulla/app-seed")))))
            .sealKeys("main", "kem")
            .sealSigner("app")
            .build();
    // secrets.md without Spring: end
    app.accept(bulla);
  }

  /** The marked lines of {@link #withoutSpring}, without the method's indentation. */
  private static String withoutSpringSnippet() throws IOException {
    List<String> lines = Files.readAllLines(SOURCE, UTF_8);
    int begin = lines.indexOf("    // secrets.md without Spring: begin");
    int end = lines.indexOf("    // secrets.md without Spring: end");
    assertThat(begin).isNotNegative().isLessThan(end);
    return lines.subList(begin + 1, end).stream()
        .map(line -> line.startsWith("    ") ? line.substring(4) : line)
        .collect(Collectors.joining("\n", "", "\n"));
  }

  /**
   * An application of {@code sources} whose OpenBao client reads an empty environment, never the
   * real one: the auto-configuration is excluded and registered again over an empty map.
   */
  private static SpringApplicationBuilder application(Class<?>... sources) {
    return new SpringApplicationBuilder(sources)
        .properties(
            Map.of("spring.autoconfigure.exclude", OpenBaoAutoConfiguration.class.getName()))
        .initializers(context ->
            ((GenericApplicationContext) context)
                .registerBean(
                    OpenBaoAutoConfiguration.class, () -> new OpenBaoAutoConfiguration(Map.of())));
  }

  private static ConfigurableApplicationContext start(
      String example, Map<String, Object> environment, Class<?>... sources) {
    return application(sources)
        .web(WebApplicationType.NONE)
        .bannerMode(Banner.Mode.OFF)
        .logStartupInfo(false)
        .properties(environment)
        .run(
            "--spring.config.location="
                + Stream.of(example.split(","))
                    .map(name -> "classpath:examples/" + name)
                    .collect(Collectors.joining(",")));
  }

  private static ConfigurableApplicationContext startFile(Path config, Class<?>... sources) {
    return application(sources)
        .web(WebApplicationType.NONE)
        .bannerMode(Banner.Mode.OFF)
        .logStartupInfo(false)
        .run("--spring.config.location=file:" + config);
  }

  /** Starts an application that is expected to fail, closing it should it start after all. */
  private static void startAndClose(
      String example, Map<String, Object> environment, Class<?>... sources) {
    try (var context = start(example, environment, sources)) {
      context.getBean(Bulla.class);
    }
  }

  @Nested
  class Examples {

    @Test
    void the_drop_in_example_seals_and_opens() {
      try (var context =
          start("drop-in.yml", Map.of("BULLA_LOCAL_KEY", TestKeys.localSecret()), App.class)) {
        var bulla = context.getBean(Bulla.class);
        byte[] env = bulla.sealer(Kind.raw()).seal(CTX, RECORD).bytes();
        assertThat(bulla.opener(Kind.raw()).open(CTX, Envelope.fromBytes(env)).value())
            .isEqualTo(RECORD);
      }
    }

    @Test
    void the_configtree_example_binds_the_mounted_secret_and_seals_and_opens(@TempDir Path dir)
        throws IOException {
      var secret = TestKeys.localSecret();
      // As `echo "$SECRET" > file` or a Kubernetes secret volume writes it: with a newline.
      Files.writeString(dir.resolve("bulla.keys.main.secret"), secret + "\n", UTF_8);
      var example = Files.readString(EXAMPLES.resolve("configtree.yml"), UTF_8);
      var config = dir.resolve("application.yml");
      Files.writeString(config, example.replace("/run/secrets/", dir + "/"), UTF_8);

      try (var context = startFile(config, App.class)) {
        var bulla = context.getBean(Bulla.class);
        var opened = bulla.opener(Kind.raw()).open(CTX, bulla.sealer(Kind.raw()).seal(CTX, RECORD));
        var key = KeyConfig.local("main", "main-2026", secret);
        var elsewhere = Bulla.builder().key(key).build();
        assertThat(opened.value()).isEqualTo(RECORD);
        assertThat(
                elsewhere
                    .opener(Kind.raw())
                    .open(CTX, bulla.sealer(Kind.raw()).seal(CTX, RECORD))
                    .value())
            .isEqualTo(RECORD);
      }
    }

    @Test
    void the_configtree_example_holds_no_secret() throws IOException {
      var example = Files.readString(EXAMPLES.resolve("configtree.yml"), UTF_8);

      assertThat(example).contains("configtree:/run/secrets/").doesNotContain("secret: ");
    }

    @Test
    void the_aws_example_binds_every_key_and_starts() {
      try (var context = start("aws-kms.yml", Map.of(), App.class)) {
        var keys = context.getBean(BullaProperties.class).keys();
        assertThat(keys.keySet()).containsExactly("orders", "orders-dr", "orders-2025");
        assertThat(keys.get("orders").toConfig("orders"))
            .isEqualTo(
                new KeyConfig(
                    "orders",
                    "AWS-KMS-AES-256-GCM-SHA256",
                    "arn:aws:kms:us-east-2:111122223333:key/mrk-1234abcd12ab34cd56ef1234567890ab",
                    KeyState.ACTIVE,
                    Optional.empty(),
                    List.of(
                        "arn:aws:kms:eu-west-1:111122223333:key/mrk-1234abcd12ab34cd56ef1234567890ab"),
                    KeySettings.of(
                        Map.of(
                            "call-as",
                            "arn:aws:kms:us-west-2:111122223333:key/"
                                + "mrk-1234abcd12ab34cd56ef1234567890ab"))));
        assertThat(keys.get("orders-2025").state()).isEqualTo(KeyState.DECRYPT_ONLY);
        assertThat(context.getBean(Bulla.class)).isNotNull();
      }
    }

    @Test
    void the_openbao_example_binds_its_dashed_settings_and_starts() {
      var environment = Map.<String, Object>of("BULLA_ROLE_ID", ROLE_ID);
      try (var context = start("openbao-approle.yml", environment, App.class)) {
        var properties = context.getBean(BullaProperties.class);
        assertThat(properties.keys().get("bao-main").toConfig("bao-main").settings())
            .isEqualTo(KeySettings.of(Map.of("key", "transit/keys/orders")));
        assertThat(properties.openbao().auth().roleId()).isEqualTo(ROLE_ID);
        var client = context.getBean(OpenBaoClient.class);
        assertThat(client.address()).hasToString("https://bao.internal:8200");
        assertThat(client.authMethod()).isEqualTo("approle");
        assertThat(context.getBean(Bulla.class)).isNotNull();
      }
    }

    @Test
    void the_signing_example_seals_signed_envelopes() {
      var environment =
          Map.<String, Object>of(
              "BULLA_KEM_PUBLIC_KEY", TestKeys.rawPublic(TestKeys.ML_KEM_768),
              "BULLA_KEM_PRIVATE_KEY", TestKeys.pkcs8(TestKeys.ML_KEM_768),
              "BULLA_SIGNER_PUBLIC_KEY", TestKeys.rawPublic(TestKeys.ML_DSA_65),
              "BULLA_SIGNER_PRIVATE_KEY", TestKeys.seed(TestKeys.ML_DSA_65));
      try (var context = start("signing.yml", environment, App.class)) {
        var bulla = context.getBean(Bulla.class);
        var opened = bulla.opener(Kind.raw()).open(CTX, bulla.sealer(Kind.raw()).seal(CTX, RECORD));
        assertThat(opened.value()).isEqualTo(RECORD);
        assertThat(opened.provenance())
            .isEqualTo(new Provenance.Signed("orders-api", "orders-api-2026", "ML-DSA-65"));
      }
    }

    @Test
    void the_ml_kem_reader_example_opens_what_the_writer_signed_and_seals_nothing() {
      var base64 = Base64.getDecoder();
      var writer =
          Bulla.builder()
              .deployment("prod")
              .key(
                  KeyConfig.mlKemWriterOnly(
                      "intake",
                      KeyAlgs.ML_KEM_768,
                      "intake-2026",
                      TestKeys.rawPublic(TestKeys.ML_KEM_768)))
              .signer(
                  Identity.of(
                      "orders-api",
                      IdentityKey.signing(
                          "orders-api-2026",
                          SignatureSchemes.ML_DSA_65,
                          base64.decode(TestKeys.rawPublic(TestKeys.ML_DSA_65)),
                          base64.decode(TestKeys.seed(TestKeys.ML_DSA_65)))))
              .sealSigner("orders-api")
              .build();
      byte[] env = writer.sealer(Kind.raw()).seal(CTX, RECORD).bytes();
      var environment =
          Map.<String, Object>of(
              "BULLA_KEM_PUBLIC_KEY", TestKeys.rawPublic(TestKeys.ML_KEM_768),
              "BULLA_KEM_PRIVATE_KEY", TestKeys.pkcs8(TestKeys.ML_KEM_768),
              "BULLA_SIGNER_PUBLIC_KEY", TestKeys.rawPublic(TestKeys.ML_DSA_65));
      try (var context = start("ml-kem-reader.yml", environment, App.class)) {
        var bulla = context.getBean(Bulla.class);
        var opened = bulla.opener(Kind.raw()).open(CTX, Envelope.fromBytes(env));
        var raw = Kind.raw();
        var refusal = catchThrowable(() -> bulla.sealer(raw));
        assertThat(opened.value()).isEqualTo(RECORD);
        assertThat(opened.provenance())
            .isEqualTo(new Provenance.Signed("orders-api", "orders-api-2026", "ML-DSA-65"));
        assertThat(refusal)
            .isExactlyInstanceOf(ConfigurationException.class)
            .hasMessage("kind 'raw': a sealer cannot be created on an open-only Bulla");
      }
    }

    @Test
    void the_ml_kem_reader_example_holds_no_key_material_and_no_signing_key() throws IOException {
      var example = Files.readString(EXAMPLES.resolve("ml-kem-reader.yml"), UTF_8);

      assertThat(example)
          .contains("open-only: true", "${BULLA_KEM_PRIVATE_KEY}", "${BULLA_SIGNER_PUBLIC_KEY}")
          .doesNotContain("SIGNER_PRIVATE_KEY", "seal:");
    }

    @Test
    void the_one_ml_kem_key_example_seals_signed_envelopes() {
      var environment =
          Map.<String, Object>of(
              "BULLA_KEM_PUBLIC_KEY", TestKeys.rawPublic(TestKeys.ML_KEM_768),
              "BULLA_KEM_PRIVATE_KEY", TestKeys.pkcs8(TestKeys.ML_KEM_768),
              "BULLA_SIGNER_PUBLIC_KEY", TestKeys.rawPublic(TestKeys.ML_DSA_65),
              "BULLA_SIGNER_PRIVATE_KEY", TestKeys.seed(TestKeys.ML_DSA_65));
      try (var context = start("ml-kem-one-key.yml", environment, App.class)) {
        var bulla = context.getBean(Bulla.class);
        var opened = bulla.opener(Kind.raw()).open(CTX, bulla.sealer(Kind.raw()).seal(CTX, RECORD));
        assertThat(opened.value()).isEqualTo(RECORD);
        assertThat(opened.openedBy().keyName()).isEqualTo("main");
        assertThat(opened.provenance())
            .isEqualTo(new Provenance.Signed("app", "app-2026", "ML-DSA-65"));
      }
    }

    @Test
    void the_policy_example_starts_with_its_add_on_cipher() {
      var environment =
          Map.<String, Object>of(
              "BULLA_LOCAL_KEY", TestKeys.localSecret(),
              "BULLA_LOCAL_KEY_2025", TestKeys.localSecret());
      try (var context = start("policy.yml", environment, App.class, AddOnCipher.class)) {
        var env = context.getBean(Bulla.class).sealer(Kind.raw()).seal(CTX, RECORD).bytes();
        assertThat(Envelope.fromBytes(env).header().cipher()).isEqualTo(Ciphers.CHACHA20_POLY1305);
      }
    }

    @Test
    void the_policy_example_refuses_to_start_without_its_add_on_cipher() {
      var environment =
          Map.<String, Object>of(
              "BULLA_LOCAL_KEY", TestKeys.localSecret(),
              "BULLA_LOCAL_KEY_2025", TestKeys.localSecret());
      var failure = catchThrowable(() -> startAndClose("policy.yml", environment, App.class));
      assertThat(failure)
          .rootCause()
          .isInstanceOf(ConfigurationException.class)
          .hasMessage("allow.ciphers: cipher EXAMPLE-AEAD-SHA256 is unknown");
    }
  }

  @Nested
  class Inline_examples {

    @Test
    void the_extra_example_passes_dotted_names_and_lists_through_from_real_yaml() {
      try (var context = start("extra.yml", Map.of(), App.class, AddOnWrapper.class)) {
        assertThat(context.getBean(RecordingWrapper.class).validated())
            .containsExactly(
                KeySettings.of(
                    Map.of(
                        "region-name", "north",
                        "endpoint.url", "https://kms.internal",
                        "regions", "us-north,us-south")));
      }
    }

    @Test
    void the_audit_logging_example_routes_audit_records_to_logback_however_quiet_the_root() {
      var environment = Map.<String, Object>of("BULLA_LOCAL_KEY", TestKeys.localSecret());
      try (var context = start("drop-in.yml,audit-logging.yml", environment, App.class)) {
        assertThat(context.getBean(Bulla.class)).isNotNull();
        var appender = new ListAppender<ILoggingEvent>();
        appender.start();
        var audit = (Logger) LoggerFactory.getLogger(AUDIT);
        audit.addAppender(appender);
        try {
          var platform = System.getLogger(AUDIT);
          assertThat(platform.isLoggable(System.Logger.Level.INFO)).isTrue();
          assertThat(
                  System.getLogger("org.jwcarman.bulla.other").isLoggable(System.Logger.Level.INFO))
              .isFalse();
          String line =
              "endorse kind=\"api-token\" sid=api-2026 previous=unsigned header=00 out=11"
                  + " reason=\"checked by hand\"";
          platform.log(System.Logger.Level.INFO, line);
          assertThat(appender.list)
              .extracting(ILoggingEvent::getFormattedMessage)
              .containsExactly(line);
        } finally {
          audit.detachAppender(appender);
        }
      }
    }
  }

  @Nested
  class Misspellings {

    @Test
    void a_misspelled_property_in_yaml_is_named_with_its_origin_and_without_its_value() {
      var environment = Map.<String, Object>of("BULLA_LOCAL_KEY", TestKeys.localSecret());
      var failure = catchThrowable(() -> startAndClose("misspelled.yml", environment, App.class));

      var reported = Analyzers.analyze(failure);

      assertThat(reported.analyzer()).isInstanceOf(BullaConfigurationFailureAnalyzer.class);
      assertThat(reported.analysis().getDescription())
          .isEqualTo(
              "Bulla does not know these properties: bulla.keys.main.signature"
                  + " (class path resource [examples/misspelled.yml] - 7:18)");
      assertThat(reported.text()).doesNotContain("required");
    }
  }

  @Nested
  class The_readme {

    @Test
    void quick_start_shows_the_drop_in_example_verbatim() throws IOException {
      var readme = Files.readString(Path.of("../README.md"), UTF_8);
      assertThat(readme).contains(Files.readString(EXAMPLES.resolve("drop-in.yml"), UTF_8));
    }
  }

  @Nested
  class Without_spring {

    @Test
    void the_secrets_page_example_seals_signed_to_both_keys_and_either_opens() {
      Map<String, String> stored =
          Map.of(
              "bulla/main-secret", TestKeys.localSecret(),
              "bulla/kem-private-key", TestKeys.pkcs8(TestKeys.ML_KEM_768),
              "bulla/app-seed", TestKeys.seed(TestKeys.ML_DSA_65));
      AtomicReference<Bulla> built = new AtomicReference<>();
      withoutSpring(
          stored::get,
          TestKeys.rawPublic(TestKeys.ML_KEM_768),
          TestKeys.rawPublic(TestKeys.ML_DSA_65),
          built::set);
      var bulla = built.get();

      var envelope = bulla.sealer(Kind.raw()).seal(CTX, RECORD).bytes();
      var opened = bulla.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope));

      assertThat(Envelope.fromBytes(envelope).header().slots()).hasSize(2);
      assertThat(opened.value()).isEqualTo(RECORD);
      assertThat(opened.provenance())
          .isEqualTo(new Provenance.Signed("app", "app-2026", "ML-DSA-65"));
    }

    @Test
    void the_secrets_page_shows_it_verbatim() throws IOException {
      var page = Files.readString(DOCS.resolve("secrets.md"), UTF_8);

      assertThat(page).contains(withoutSpringSnippet());
    }
  }

  @Nested
  @ExtendWith(OutputCaptureExtension.class)
  class Startup_summary {

    /**
     * Logback passes levels set through Spring Boot on to JUL, and a later application in the same
     * JVM does not reset them: clear what this and earlier examples (a quiet root) set.
     */
    @BeforeEach
    @AfterEach
    void clear_the_jul_levels() {
      LogManager.getLogManager().getLogger("").setLevel(Level.INFO);
      var summary = LogManager.getLogManager().getLogger("org.jwcarman.bulla.config");
      if (summary != null) {
        summary.setLevel(null);
      }
    }

    @Test
    void the_drop_in_example_logs_the_summary_in_the_boot_log(CapturedOutput output) {
      var secret = TestKeys.localSecret();
      var environment = Map.<String, Object>of("BULLA_LOCAL_KEY", secret);
      try (var context = start("drop-in.yml", environment, App.class)) {
        assertThat(context.getBean(Bulla.class)).isNotNull();
        assertThat(output.getOut())
            .contains(
                """
                Bulla configuration: deployment (none), mode sealing, cipher AES-256-GCM-SHA256, frame-size 65536
                  stale reads: logged
                  default signer: none (kinds without writtenBy seal unsigned)
                  key 'main': role seal, alg LOCAL-HKDF-SHA256, signatures optional, description 'kid main-2026'\
                """)
            .contains("org.jwcarman.bulla.config")
            .doesNotContain(secret);
      }
    }

    @Test
    void the_quiet_summary_example_silences_it(CapturedOutput output) {
      var environment = Map.<String, Object>of("BULLA_LOCAL_KEY", TestKeys.localSecret());
      try (var context = start("drop-in.yml,quiet-summary.yml", environment, App.class)) {
        assertThat(context.getBean(Bulla.class)).isNotNull();
        assertThat(output.getOut()).doesNotContain("Bulla configuration");
      }
    }
  }

  @Nested
  class Actuator_endpoint {

    private final Map<String, Object> environment =
        Map.of("BULLA_LOCAL_KEY", TestKeys.localSecret());

    @Test
    void the_actuator_example_makes_the_endpoint_available() {
      try (var context = start("drop-in.yml,actuator.yml", environment, App.class)) {
        var response = context.getBean(BullaEndpoint.class).configuration();

        assertThat(response.keys())
            .containsExactly(
                new ConfigurationSummary.Key(
                    "main", "seal", KeyAlgs.LOCAL_HKDF_SHA256, "optional", "kid main-2026"));
      }
    }

    @Test
    void without_it_there_is_no_endpoint() {
      try (var context = start("drop-in.yml", environment, App.class)) {
        assertThat(context.getBeansOfType(BullaEndpoint.class)).isEmpty();
      }
    }
  }

  @Nested
  class The_docs {

    @ParameterizedTest
    @ValueSource(
        strings = {
          "drop-in.yml",
          "configtree.yml",
          "aws-kms.yml",
          "openbao-approle.yml",
          "signing.yml",
          "ml-kem-one-key.yml",
          "policy.yml",
          "extra.yml",
          "audit-logging.yml",
          "quiet-summary.yml",
          "actuator.yml"
        })
    void include_each_example_verbatim(String example) throws IOException {
      assertThat(Files.exists(EXAMPLES.resolve(example))).isTrue();
      assertThat(includes()).contains(example);
    }

    @Test
    void include_only_examples_that_are_tested() throws IOException {
      try (Stream<Path> files = Files.list(EXAMPLES)) {
        var tested = files.map(path -> path.getFileName().toString()).collect(Collectors.toSet());
        assertThat(tested).containsAll(includes());
      }
    }

    /** The example files that some documentation page includes. */
    private static List<String> includes() throws IOException {
      try (Stream<Path> pages = Files.walk(DOCS)) {
        return pages
            .filter(path -> path.toString().endsWith(".md"))
            .flatMap(DocsExamplesTest::lines)
            .map(String::strip)
            .filter(line -> line.startsWith(INCLUDE))
            .map(line -> line.substring(INCLUDE.length(), line.length() - 1))
            .toList();
      }
    }
  }

  private static Stream<String> lines(Path page) {
    try {
      return Files.readAllLines(page, UTF_8).stream();
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }
}
