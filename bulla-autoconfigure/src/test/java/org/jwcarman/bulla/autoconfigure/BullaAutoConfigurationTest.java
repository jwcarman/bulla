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
import static org.assertj.core.api.Assertions.tuple;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.IntStream;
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
import org.jwcarman.bulla.Ciphers;
import org.jwcarman.bulla.ConfigurationException;
import org.jwcarman.bulla.ConfigurationSummary.Signer;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.HeaderView;
import org.jwcarman.bulla.Identity;
import org.jwcarman.bulla.IdentityKey;
import org.jwcarman.bulla.KeyAlgs;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyState;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.SignaturePolicy;
import org.jwcarman.bulla.Writer;
import org.jwcarman.bulla.aws.AwsKmsKeyHolder;
import org.jwcarman.bulla.aws.AwsKmsKeyWrapper;
import org.jwcarman.bulla.azure.AzureKeyVaultKeyWrapper;
import org.jwcarman.bulla.gcp.GcpKmsKeyHolder;
import org.jwcarman.bulla.gcp.GcpKmsKeyWrapper;
import org.jwcarman.bulla.openbao.OpenBaoKeyWrapper;
import org.jwcarman.bulla.spi.DataCipher;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.assertj.AssertableApplicationContext;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class BullaAutoConfigurationTest {

  private static final String SECRET = TestKeys.localSecret();
  private static final String LOCAL = "LOCAL-HKDF-SHA256";
  private static final Context CTX = Context.of("table", "patients", "id", "42");
  private static final byte[] RECORD = "a record".getBytes(UTF_8);

  private final ApplicationContextRunner runner =
      new ApplicationContextRunner()
          .withConfiguration(
              AutoConfigurations.of(
                  BullaAutoConfiguration.class,
                  AwsKmsAutoConfiguration.class,
                  GcpKmsAutoConfiguration.class,
                  AzureKeyVaultAutoConfiguration.class))
          // Never the real environment: the OpenBao client reads an empty one.
          .withBean(OpenBaoAutoConfiguration.class, () -> new OpenBaoAutoConfiguration(Map.of()));

  /** An environment variable no test sets. */
  private static final String UNSET = "BULLA_TEST_UNSET_VARIABLE";

  /** A single LOCAL key named {@code main}: the drop-in shape. */
  private static String[] localKey(String... more) {
    var values =
        new ArrayList<>(
            List.of(
                "bulla.keys.main.alg=" + LOCAL,
                "bulla.keys.main.kid=main-2026",
                "bulla.keys.main.secret=" + SECRET));
    values.addAll(List.of(more));
    return values.toArray(String[]::new);
  }

  private static String[] concat(String[] first, String... more) {
    return Stream.concat(Stream.of(first), Stream.of(more)).toArray(String[]::new);
  }

  private static Throwable rootCause(AssertableApplicationContext context) {
    Throwable cause = context.getStartupFailure();
    while (cause.getCause() != null) {
      cause = cause.getCause();
    }
    return cause;
  }

  @Nested
  class Drop_in {

    @Test
    void drop_in_single_local_key_seals_and_opens() {
      runner
          .withPropertyValues(localKey())
          .run(context -> {
            var bulla = context.getBean(Bulla.class);
            byte[] env = bulla.sealer(Kind.raw()).seal(CTX, RECORD).bytes();
            assertThat(bulla.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(env)).value())
                .isEqualTo(RECORD);
            assertThat(Envelope.fromBytes(env).header().cipher()).isEqualTo(Ciphers.AES_256_GCM);
          });
    }

    @Test
    void the_seal_settings_reach_new_envelopes() {
      runner
          .withPropertyValues(
              localKey(
                  "bulla.seal.cipher=ChaCha20-Poly1305-SHA256",
                  "bulla.seal.keys=main,backup",
                  "bulla.keys.backup.alg=" + LOCAL,
                  "bulla.keys.backup.kid=backup-2026",
                  "bulla.keys.backup.secret=" + TestKeys.localSecret()))
          .run(context -> {
            var header = context.getBean(Bulla.class).sealer(Kind.raw()).seal(CTX, RECORD).header();
            assertThat(header.cipher()).isEqualTo(Ciphers.CHACHA20_POLY1305);
            assertThat(header.slots())
                .extracting(HeaderView.SlotView::kid)
                .containsExactly("main-2026", "backup-2026");
          });
    }

    @Test
    void user_bulla_bean_wins() {
      var mine = Bulla.builder().key(TestConfigs.local("mine", SECRET)).build();
      runner
          .withBean(Bulla.class, () -> mine)
          .run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBean(Bulla.class)).isSameAs(mine);
          });
    }

    @Test
    void keys_added_only_by_a_customizer_are_enough() {
      var key = TestConfigs.local("main", SECRET);
      runner
          .withBean(BullaBuilderCustomizer.class, () -> builder -> builder.key(key))
          .run(context -> {
            assertThat(context).hasNotFailed();
            var env = context.getBean(Bulla.class).sealer(Kind.raw()).seal(CTX, RECORD).bytes();
            assertThat(
                    context
                        .getBean(Bulla.class)
                        .opener(Kind.raw())
                        .openDetailed(CTX, Envelope.fromBytes(env))
                        .value())
                .isEqualTo(RECORD);
          });
    }

    @Test
    void customizers_run_after_the_properties() {
      runner
          .withPropertyValues(localKey("bulla.seal.cipher=AES-256-GCM-SHA256"))
          .withBean(
              BullaBuilderCustomizer.class,
              () -> builder -> builder.sealCipher(Ciphers.CHACHA20_POLY1305))
          .run(context -> {
            var env = context.getBean(Bulla.class).sealer(Kind.raw()).seal(CTX, RECORD).bytes();
            assertThat(Envelope.fromBytes(env).header().cipher())
                .isEqualTo(Ciphers.CHACHA20_POLY1305);
          });
    }
  }

  @Nested
  class Identities {

    private static final String[] SIGNER_WITH_AN_EARLIER_KEY = {
      "bulla.deployment=prod",
      "bulla.seal.signer=vault",
      "bulla.signers.vault.keys[0].sid=vault-2026",
      "bulla.signers.vault.keys[0].alg=ML-DSA-65",
      "bulla.signers.vault.keys[0].public-key=" + TestKeys.rawPublic(TestKeys.ML_DSA_65),
      "bulla.signers.vault.keys[0].private-key=" + TestKeys.seed(TestKeys.ML_DSA_65),
      "bulla.signers.vault.keys[1].sid=vault-2025",
      "bulla.signers.vault.keys[1].alg=ML-DSA-65",
      "bulla.signers.vault.keys[1].public-key=" + TestKeys.rawPublic(TestKeys.ML_DSA_65_EARLIER),
      "bulla.verifiers.pricing.keys[0].sid=pricing-2026",
      "bulla.verifiers.pricing.keys[0].alg=ML-DSA-65",
      "bulla.verifiers.pricing.keys[0].public-key=" + TestKeys.rawPublic(TestKeys.ML_DSA_65_EARLIER)
    };

    @Test
    void signers_and_verifiers_bind_as_identities_with_key_lists() {
      runner
          .withPropertyValues(localKey(SIGNER_WITH_AN_EARLIER_KEY))
          .run(context -> {
            var properties = context.getBean(BullaProperties.class);
            var vault = properties.signers().get("vault").toIdentity("vault");
            assertThat(vault.keys())
                .extracting(IdentityKey::sid)
                .containsExactly("vault-2026", "vault-2025");
            assertThat(vault.keys().get(1).hasPrivateMaterial()).isFalse();
            var pricing = properties.verifiers().get("pricing").toIdentity("pricing");
            assertThat(pricing.keys()).extracting(IdentityKey::sid).containsExactly("pricing-2026");
            var summary = context.getBean(Bulla.class).summary();
            assertThat(summary.signers())
                .extracting(Signer::identity, Signer::sid, Signer::role)
                .containsExactly(
                    tuple("vault", "vault-2026", "seal"),
                    tuple("vault", "vault-2025", "earlier"),
                    tuple("pricing", "pricing-2026", "verify"));
          });
    }

    @Test
    void a_signed_value_reports_the_identity_that_wrote_it() {
      runner
          .withPropertyValues(localKey(SIGNER_WITH_AN_EARLIER_KEY))
          .run(context -> {
            var bulla = context.getBean(Bulla.class);
            var opened =
                bulla
                    .opener(Kind.raw())
                    .openDetailed(CTX, bulla.sealer(Kind.raw()).seal(CTX, RECORD));
            assertThat(opened.writer())
                .isEqualTo(new Writer.Signed("vault", "vault-2026", "ML-DSA-65"));
          });
    }

    static Stream<Arguments> sources() {
      return Stream.of(
          Arguments.of("bulla.signers.vault.source.type=x509", "signer 'vault'"),
          Arguments.of("bulla.verifiers.pricing.source.type=x509", "verifier 'pricing'"),
          Arguments.of("bulla.signers.vault.source=x509", "signer 'vault'"),
          Arguments.of("bulla.verifiers.pricing.source=x509", "verifier 'pricing'"),
          Arguments.of("bulla.signers.vault.source=", "signer 'vault'"),
          Arguments.of("bulla.verifiers.pricing.source=", "verifier 'pricing'"));
    }

    @ParameterizedTest
    @MethodSource("sources")
    void a_source_is_refused_as_not_supported_yet(String source, String label) {
      runner
          .withPropertyValues(localKey(concat(SIGNER_WITH_AN_EARLIER_KEY, source)))
          .run(context -> {
            assertThat(context).hasFailed();
            assertThat(rootCause(context))
                .isInstanceOf(ConfigurationException.class)
                .hasMessage(
                    label
                        + ": source: key sources are not supported yet; list the keys under keys");
          });
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "sid=api-2026",
          "alg=ML-DSA-65",
          "public-key=AAAA",
          "private-key=AAAA",
          "private-key-ref=arn:aws:kms:us-east-1:111122223333:key/x"
        })
    void a_0_2_flat_signer_setting_is_refused_with_the_migration_message(String setting) {
      runner
          .withPropertyValues(localKey("bulla.deployment=prod", "bulla.signers.api." + setting))
          .run(context -> {
            assertThat(context).hasFailed();
            assertThat(rootCause(context))
                .isInstanceOf(ConfigurationException.class)
                .hasMessage(
                    "signer 'api': bulla.signers.api.sid, alg, public-key, private-key and"
                        + " private-key-ref were replaced in 0.3 by a list of keys under"
                        + " bulla.signers.api.keys: if `api` is another service whose values this"
                        + " service accepts, move it to `bulla.verifiers.api.keys`; if it is an"
                        + " earlier key of one of this service's signers, add it to that signer's"
                        + " `keys`.");
          });
    }

    @Test
    void an_identity_without_keys_is_refused() {
      var empty = new BullaProperties.Verifier(List.of(), null);

      assertThatThrownBy(() -> empty.toIdentity("pricing"))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("verifier 'pricing': keys must list at least one key");
    }

    @Test
    void a_verifier_key_with_a_private_key_is_refused_by_the_builder() {
      runner
          .withPropertyValues(
              localKey(
                  concat(
                      SIGNER_WITH_AN_EARLIER_KEY,
                      "bulla.verifiers.pricing.keys[0].private-key="
                          + TestKeys.seed(TestKeys.ML_DSA_65_EARLIER))))
          .run(context -> {
            assertThat(context).hasFailed();
            assertThat(rootCause(context))
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("verifier 'pricing': key 'pricing-2026' has private-key");
          });
    }

    @Test
    void neither_identity_shows_a_key_in_to_string() {
      var seed = TestKeys.seed(TestKeys.ML_DSA_65);
      var key = new BullaProperties.IdentityKeyEntry("s", "ML-DSA-65", "AAAA", seed, "ref");
      var signer = new BullaProperties.Signer(List.of(key), null, null, null, null, seed, null);

      assertThat(signer.toString()).doesNotContain(seed, "AAAA", "ref");
      assertThat(new BullaProperties.Verifier(List.of(key), null).toString())
          .doesNotContain(seed, "AAAA", "ref");
    }
  }

  @Nested
  class Startup_failures {

    static Stream<Arguments> bad_configurations() {
      var dsaPublic = TestKeys.rawPublic(TestKeys.ML_DSA_65);
      var dsaSeed = TestKeys.seed(TestKeys.ML_DSA_65);
      String[] signer = {
        "bulla.signers.api.keys[0].sid=api-2026",
        "bulla.signers.api.keys[0].alg=ML-DSA-65",
        "bulla.signers.api.keys[0].public-key=" + dsaPublic,
        "bulla.signers.api.keys[0].private-key=" + dsaSeed
      };
      return Stream.of(
          Arguments.of(
              new String[] {"bulla.deployment=prod"},
              "Spring Boot starter, as bulla.keys.<name> with alg, kid"),
          Arguments.of(
              new String[] {"bulla.keys.main.kid=k", "bulla.keys.main.secret=" + SECRET},
              "key 'main': alg is required"),
          Arguments.of(
              new String[] {"bulla.keys.main.alg=" + LOCAL, "bulla.keys.main.secret=" + SECRET},
              "key 'main': kid is required"),
          Arguments.of(localKey("bulla.keys.main.call-as=x"), "unknown setting"),
          Arguments.of(localKey("bulla.keys.main.state=decrypt-only"), "ACTIVE key"),
          Arguments.of(
              localKey("bulla.keys.main.signatures=required"),
              "key 'main' requires signatures, but no signer identity is configured to sign"),
          Arguments.of(
              localKey("bulla.keys.main.equivalents=other"),
              "equivalents are not allowed for alg LOCAL-HKDF-SHA256"),
          Arguments.of(
              localKey("bulla.keys.main.extra.secret=" + SECRET),
              "key 'main': setting secret is set both directly and under extra"),
          Arguments.of(localKey("bulla.seal.cipher=Nope-1"), "seal.cipher: cipher Nope-1"),
          Arguments.of(localKey("bulla.seal.keys=nope"), "seal.keys: key 'nope'"),
          Arguments.of(localKey("bulla.allow.ciphers=Nope-2"), "allow.ciphers: cipher Nope-2"),
          Arguments.of(
              localKey("bulla.allow.ciphers=AES-256-GCM-SHA384"),
              "seal.cipher AES-256-GCM-SHA256 is not in allow.ciphers"),
          Arguments.of(
              localKey("bulla.forbid.keys=main-2026"), "seal.keys: key 'main' is forbidden"),
          Arguments.of(
              localKey("bulla.forbid.algs=" + LOCAL), "seal.keys: key 'main' is forbidden"),
          Arguments.of(
              localKey("bulla.forbid.algs=ChaCha20-Poly1305-SHA256"),
              "forbid.algs: ChaCha20-Poly1305-SHA256 is a data cipher id"),
          Arguments.of(
              localKey("bulla.allow.ciphers=aes-256-gcm-sha256"),
              "allow.ciphers: cipher aes-256-gcm-sha256 is unknown"),
          Arguments.of(localKey(signer), "deployment must be set"),
          Arguments.of(
              localKey(concat(signer, "bulla.deployment=" + "d".repeat(256))),
              "deployment is longer than"),
          Arguments.of(
              localKey(concat(signer, "bulla.deployment=prod", "bulla.seal.signer=nope")),
              "seal.signer: 'nope' is not a configured signer"),
          Arguments.of(
              localKey(
                  concat(
                      signer,
                      "bulla.deployment=prod",
                      "bulla.seal.signer=api",
                      "bulla.forbid.algs=ML-DSA-65")),
              "signer 'api': signing key 'api-2026' uses alg ML-DSA-65, which is forbidden"),
          Arguments.of(
              localKey(
                  "bulla.deployment=prod",
                  "bulla.signers.api.keys[0].alg=ML-DSA-65",
                  "bulla.signers.api.keys[0].public-key=" + dsaPublic),
              "signer 'api': keys[0].sid is required"),
          Arguments.of(
              localKey(
                  "bulla.deployment=prod",
                  "bulla.signers.api.keys[0].sid=api-2026",
                  "bulla.signers.api.keys[0].public-key=" + dsaPublic),
              "signer 'api': keys[0].alg is required"),
          Arguments.of(
              localKey(
                  "bulla.deployment=prod",
                  "bulla.signers.api.keys[0].sid=api-2026",
                  "bulla.signers.api.keys[0].alg=ML-DSA-65"),
              "signer 'api': keys[0].public-key is required"),
          Arguments.of(
              localKey(
                  "bulla.deployment=prod",
                  "bulla.signers.api.keys[0].sid=api-2026",
                  "bulla.signers.api.keys[0].alg=ML-DSA-65",
                  "bulla.signers.api.keys[0].public-key=not*base64"),
              "signer 'api': keys[0].public-key is not valid base64"),
          Arguments.of(
              localKey(
                  "bulla.deployment=prod",
                  "bulla.signers.api.keys[0].sid=api-2026",
                  "bulla.signers.api.keys[0].alg=ML-DSA-65",
                  "bulla.signers.api.keys[0].public-key=" + dsaPublic,
                  "bulla.signers.api.keys[0].private-key=not*base64"),
              "signer 'api': keys[0].private-key is not valid base64"));
    }

    @ParameterizedTest
    @MethodSource("bad_configurations")
    void bad_config_fails_startup_naming_setting(String[] properties, String message) {
      runner
          .withPropertyValues(properties)
          .run(context -> {
            assertThat(context).hasFailed();
            assertThat(rootCause(context))
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining(message);
          });
    }

    static Stream<Arguments> unresolvedPlaceholders() {
      var dsaPublic = TestKeys.rawPublic(TestKeys.ML_DSA_65);
      return Stream.of(
          Arguments.of(
              new String[] {
                "bulla.keys.main.alg=" + LOCAL,
                "bulla.keys.main.kid=main-2026",
                "bulla.keys.main.secret=${" + UNSET + "}"
              },
              "key 'main': secret"),
          Arguments.of(
              new String[] {
                "bulla.keys.main.alg=" + LOCAL,
                "bulla.keys.main.kid=${" + UNSET + "}",
                "bulla.keys.main.secret=" + SECRET
              },
              "key 'main': kid"),
          Arguments.of(
              localKey("bulla.keys.main.extra.region=${" + UNSET + "}"), "key 'main': region"),
          Arguments.of(
              localKey(
                  "bulla.deployment=prod",
                  "bulla.signers.api.keys[0].sid=api-2026",
                  "bulla.signers.api.keys[0].alg=ML-DSA-65",
                  "bulla.signers.api.keys[0].public-key=" + dsaPublic,
                  "bulla.signers.api.keys[0].private-key=${" + UNSET + "}"),
              "signer 'api': keys[0].private-key"),
          Arguments.of(
              localKey(
                  "bulla.deployment=prod",
                  "bulla.signers.api.keys[0].sid=api-2026",
                  "bulla.signers.api.keys[0].alg=ML-DSA-65",
                  "bulla.signers.api.keys[0].public-key=" + dsaPublic,
                  "bulla.signers.api.keys[0].private-key-ref=${" + UNSET + "}"),
              "signer 'api': keys[0].private-key-ref"),
          Arguments.of(
              localKey(
                  "bulla.deployment=prod",
                  "bulla.signers.api.keys[0].sid=api-2026",
                  "bulla.signers.api.keys[0].alg=ML-DSA-65",
                  "bulla.signers.api.keys[0].public-key=${" + UNSET + "}"),
              "signer 'api': keys[0].public-key"));
    }

    @ParameterizedTest
    @MethodSource("unresolvedPlaceholders")
    void an_unresolved_placeholder_is_reported_naming_the_setting_not_the_value(
        String[] properties, String setting) {
      runner
          .withPropertyValues(properties)
          .run(context -> {
            assertThat(context).hasFailed();
            assertThat(rootCause(context))
                .isInstanceOf(ConfigurationException.class)
                .hasMessageStartingWith(
                    setting + " still contains an unresolved ${...} placeholder")
                .hasMessageContaining("environment variable")
                .hasMessageNotContaining(UNSET);
          });
    }

    @Test
    void a_misplaced_forbid_entry_is_reported_by_the_failure_analyzer_naming_the_setting() {
      runner
          .withPropertyValues(localKey("bulla.forbid.algs=ChaCha20-Poly1305-SHA256"))
          .run(context -> {
            assertThat(context).hasFailed();
            var analysis =
                new BullaConfigurationFailureAnalyzer().analyze(context.getStartupFailure());
            assertThat(analysis.getDescription())
                .contains("forbid.algs", "ChaCha20-Poly1305-SHA256", "allow.ciphers");
          });
    }

    @Test
    void failures_never_print_a_secret() {
      var secret = Base64.getEncoder().encodeToString(new byte[31]);
      var seed = "c2VjcmV0LXNlZWQ=";
      runner
          .withPropertyValues(
              "bulla.keys.main.alg=" + LOCAL,
              "bulla.keys.main.kid=main-2026",
              "bulla.keys.main.secret=" + secret,
              "bulla.deployment=prod",
              "bulla.signers.api.keys[0].sid=api-2026",
              "bulla.signers.api.keys[0].alg=ML-DSA-65",
              "bulla.signers.api.keys[0].public-key=" + TestKeys.rawPublic(TestKeys.ML_DSA_65),
              "bulla.signers.api.keys[0].private-key=" + seed)
          .run(context -> {
            assertThat(context).hasFailed();
            for (Throwable t = context.getStartupFailure(); t != null; t = t.getCause()) {
              assertThat(String.valueOf(t.getMessage())).doesNotContain(secret, seed);
            }
          });
    }
  }

  @Nested
  class Open_only {

    /** An ML-KEM reader: the private key, and only the writer's public key. */
    private static String[] reader(String... more) {
      var values =
          new ArrayList<>(
              List.of(
                  "bulla.deployment=prod",
                  "bulla.open-only=true",
                  "bulla.keys.intake.alg=ML-KEM-768-SHA256",
                  "bulla.keys.intake.kid=intake-2026",
                  "bulla.keys.intake.public-key=" + TestKeys.rawPublic(TestKeys.ML_KEM_768),
                  "bulla.keys.intake.private-key=" + TestKeys.pkcs8(TestKeys.ML_KEM_768),
                  "bulla.verifiers.intake.keys[0].sid=intake-app-2026",
                  "bulla.verifiers.intake.keys[0].alg=ML-DSA-65",
                  "bulla.verifiers.intake.keys[0].public-key="
                      + TestKeys.rawPublic(TestKeys.ML_DSA_65)));
      values.addAll(List.of(more));
      return values.toArray(String[]::new);
    }

    /** The writer: the ML-KEM public key, and its own signing key. */
    private static Bulla writer() {
      var base64 = Base64.getDecoder();
      return Bulla.builder()
          .deployment("prod")
          .key(
              KeyConfig.mlKemWriterOnly(
                  "intake",
                  "ML-KEM-768-SHA256",
                  "intake-2026",
                  TestKeys.rawPublic(TestKeys.ML_KEM_768)))
          .signer(
              Identity.of(
                  "intake",
                  IdentityKey.signing(
                      "intake-app-2026",
                      "ML-DSA-65",
                      base64.decode(TestKeys.rawPublic(TestKeys.ML_DSA_65)),
                      base64.decode(TestKeys.seed(TestKeys.ML_DSA_65)))))
          .sealSigner("intake")
          .build();
    }

    @Test
    void a_reader_opens_what_a_separate_writer_signed_and_seals_nothing() {
      byte[] env = writer().sealer(Kind.raw()).seal(CTX, RECORD).bytes();
      runner
          .withPropertyValues(reader())
          .run(context -> {
            var bulla = context.getBean(Bulla.class);
            var opened = bulla.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(env));
            assertThat(opened.value()).isEqualTo(RECORD);
            assertThat(opened.writer())
                .isEqualTo(new Writer.Signed("intake", "intake-app-2026", "ML-DSA-65"));
            var raw = Kind.raw();
            assertThatThrownBy(() -> bulla.sealer(raw))
                .isExactlyInstanceOf(ConfigurationException.class)
                .hasMessage("kind 'raw': a sealer cannot be created on an open-only Bulla");
          });
    }

    @Test
    void open_only_is_off_unless_set() {
      runner
          .withPropertyValues(localKey())
          .run(context -> {
            assertThat(context.getBean(BullaProperties.class).openOnly()).isFalse();
            var bulla = context.getBean(Bulla.class);
            assertThat(
                    bulla
                        .opener(Kind.raw())
                        .openDetailed(CTX, bulla.sealer(Kind.raw()).seal(CTX, RECORD))
                        .value())
                .isEqualTo(RECORD);
          });
    }

    @ParameterizedTest
    @ValueSource(
        strings = {"seal.keys=intake", "seal.signer=intake", "seal.cipher=AES-256-GCM-SHA256"})
    void a_seal_setting_fails_startup_and_the_failure_analyzer_names_it(String setting) {
      var name = setting.substring(0, setting.indexOf('='));
      runner
          .withPropertyValues(reader("bulla." + setting))
          .run(context -> {
            assertThat(context).hasFailed();
            var reported = Analyzers.analyze(context.getStartupFailure());
            assertThat(reported.analyzer()).isInstanceOf(BullaConfigurationFailureAnalyzer.class);
            assertThat(reported.analysis().getDescription())
                .isEqualTo(
                    "Bulla's configuration is invalid: open-only: " + name + " must not be set");
          });
    }

    @Test
    void a_writer_only_key_fails_startup_naming_it() {
      runner
          .withPropertyValues(
              "bulla.open-only=true",
              "bulla.keys.intake.alg=ML-KEM-768-SHA256",
              "bulla.keys.intake.kid=intake-2026",
              "bulla.keys.intake.public-key=" + TestKeys.rawPublic(TestKeys.ML_KEM_768))
          .run(context -> {
            assertThat(context).hasFailed();
            assertThat(
                    new BullaConfigurationFailureAnalyzer()
                        .analyze(context.getStartupFailure())
                        .getDescription())
                .isEqualTo(
                    "Bulla's configuration is invalid: key 'intake': a writer-only key can"
                        + " neither seal nor open in an open-only configuration");
          });
    }
  }

  @Nested
  class Backend_modules {

    @Test
    void aws_wrapper_bean_present_only_when_module_on_classpath() {
      var configured = runner.withPropertyValues(localKey());
      configured.run(context -> {
        assertThat(context).hasSingleBean(AwsKmsKeyWrapper.Sha256.class);
        assertThat(context).hasSingleBean(AwsKmsKeyWrapper.Sha384.class);
        assertThat(context).hasSingleBean(AwsKmsKeyHolder.class);
      });
      configured
          .withClassLoader(new FilteredClassLoader(AwsKmsKeyWrapper.class))
          .run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).doesNotHaveBean(AwsKmsKeyWrapper.class);
            assertThat(context).doesNotHaveBean(AwsKmsKeyHolder.class);
          });
      configured
          .withClassLoader(new FilteredClassLoader("software.amazon.awssdk.services.kms"))
          .run(context -> assertThat(context).doesNotHaveBean(AwsKmsKeyWrapper.class));
    }

    @Test
    void gcp_beans_present_only_when_module_on_classpath() {
      var configured = runner.withPropertyValues(localKey());
      configured.run(context -> {
        assertThat(context).hasSingleBean(GcpKmsKeyWrapper.Sha256.class);
        assertThat(context).hasSingleBean(GcpKmsKeyWrapper.Sha384.class);
        assertThat(context).hasSingleBean(GcpKmsKeyHolder.class);
      });
      configured
          .withClassLoader(new FilteredClassLoader(GcpKmsKeyWrapper.class))
          .run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).doesNotHaveBean(GcpKmsKeyWrapper.class);
            assertThat(context).doesNotHaveBean(GcpKmsKeyHolder.class);
          });
      configured
          .withClassLoader(new FilteredClassLoader("com.google.cloud.kms.v1"))
          .run(context -> assertThat(context).doesNotHaveBean(GcpKmsKeyWrapper.class));
    }

    @Test
    void a_gcp_key_binds_from_properties_and_uses_the_wrapper_bean() {
      var kid = "projects/acme/locations/us-east1/keyRings/bulla/cryptoKeys/kwk";
      runner
          .withPropertyValues(
              "bulla.keys.gcp.alg=GCP-KMS-AES-256-GCM-SHA256", "bulla.keys.gcp.kid=" + kid)
          .run(context -> {
            assertThat(context).hasNotFailed();
            var summary = context.getBean(Bulla.class).summary();
            assertThat(summary.keys())
                .singleElement()
                .satisfies(key ->
                    assertThat(key.description())
                        .isEqualTo("location us-east1, key ring bulla, key kwk"));
          });
    }

    @Test
    void azure_bean_present_only_when_module_on_classpath() {
      var configured = runner.withPropertyValues(localKey());
      configured.run(context -> {
        assertThat(context).hasSingleBean(AzureKeyVaultKeyWrapper.Sha256.class);
        assertThat(context).hasSingleBean(AzureKeyVaultKeyWrapper.Sha384.class);
      });
      configured
          .withClassLoader(new FilteredClassLoader(AzureKeyVaultKeyWrapper.class))
          .run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).doesNotHaveBean(AzureKeyVaultKeyWrapper.class);
          });
      configured
          .withClassLoader(new FilteredClassLoader("com.azure.security.keyvault.keys"))
          .run(context -> assertThat(context).doesNotHaveBean(AzureKeyVaultKeyWrapper.class));
    }

    /**
     * The key reaches the wrapper bean, which checks its URL before calling Key Vault: a kid that
     * is not a key URL refuses startup with the wrapper's own message, and nothing calls Azure.
     */
    @Test
    void an_azure_key_binds_from_properties_and_reaches_the_wrapper_bean() {
      runner
          .withPropertyValues(
              "bulla.keys.azure.alg=AZURE-KV-AES-256-GCM-SHA256",
              "bulla.keys.azure.kid=https://acme-kv.vault.azure.net/secrets/kwk")
          .run(context ->
              assertThat(rootCause(context))
                  .isInstanceOf(ConfigurationException.class)
                  .hasMessageStartingWith(
                      "key 'azure': kid must be a Key Vault or Managed HSM key URL"));
    }

    @Test
    void held_keys_bind_from_properties_and_use_the_private_key_holder_beans() {
      runner
          .withPropertyValues(
              "bulla.deployment=prod",
              "bulla.keys.kem.alg=" + KeyAlgs.ML_KEM_768,
              "bulla.keys.kem.kid=kem-2026",
              "bulla.keys.kem.public-key=" + TestKeys.rawPublic(TestKeys.ML_KEM_768),
              "bulla.keys.kem.private-key-ref=" + TestKeyHolder.KEM_REF,
              "bulla.signers.api.keys[0].sid=api-2026",
              "bulla.signers.api.keys[0].alg=ML-DSA-65",
              "bulla.signers.api.keys[0].public-key=" + TestKeys.rawPublic(TestKeys.ML_DSA_65),
              "bulla.signers.api.keys[0].private-key-ref=" + TestKeyHolder.DSA_REF,
              "bulla.seal.signer=api")
          .withBean(TestKeyHolder.class, TestKeyHolder::new)
          .run(context -> {
            var signer = context.getBean(BullaProperties.class).signers().get("api");
            assertThat(signer.toIdentity("api").keys().getFirst().privateKeyRef())
                .contains(TestKeyHolder.DSA_REF);
            var bulla = context.getBean(Bulla.class);
            byte[] env = bulla.sealer(Kind.raw()).seal(CTX, RECORD).bytes();
            assertThat(bulla.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(env)).value())
                .isEqualTo(RECORD);
          });
    }

    @Test
    void openbao_wrapper_bean_present_only_when_module_on_classpath() {
      var configured = runner.withPropertyValues(localKey());
      configured.run(context -> {
        assertThat(context).hasSingleBean(OpenBaoKeyWrapper.Aes256GcmSha256.class);
        assertThat(context).hasSingleBean(OpenBaoKeyWrapper.Aes256GcmSha384.class);
        assertThat(context).hasSingleBean(OpenBaoKeyWrapper.ChaCha20Poly1305Sha256.class);
      });
      new ApplicationContextRunner()
          .withConfiguration(
              AutoConfigurations.of(BullaAutoConfiguration.class, OpenBaoAutoConfiguration.class))
          .withPropertyValues(localKey())
          .withClassLoader(new FilteredClassLoader(OpenBaoKeyWrapper.class))
          .run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).doesNotHaveBean(OpenBaoKeyWrapper.class);
          });
    }
  }

  @Nested
  class Add_ons {

    @Test
    void a_data_cipher_bean_is_registered_and_usable_once_allowed() {
      runner
          .withBean(DataCipher.class, () -> new StandInCipher("AES-256-GCM-SIV"))
          .withPropertyValues(
              localKey("bulla.allow.ciphers=AES-256-GCM-SIV", "bulla.seal.cipher=AES-256-GCM-SIV"))
          .run(context -> {
            var bulla = context.getBean(Bulla.class);
            byte[] env = bulla.sealer(Kind.raw()).seal(CTX, RECORD).bytes();
            assertThat(Envelope.fromBytes(env).header().cipher()).isEqualTo("AES-256-GCM-SIV");
            assertThat(bulla.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(env)).value())
                .isEqualTo(RECORD);
          });
    }

    @Test
    void a_key_wrapper_bean_gets_its_extra_settings() {
      var wrapper = new RecordingWrapper("Test-Wrap");
      runner
          .withBean(KeyWrapper.class, () -> wrapper)
          .withPropertyValues(
              addOnKey(
                  "bulla.keys.addon.extra.region-name=north",
                  "bulla.keys.addon.extra[dotted.name]=x",
                  "bulla.keys.addon.extra.Any_Name-at.all=y"))
          .run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(wrapper.validated())
                .containsExactly(
                    KeySettings.of(
                        Map.of(
                            "region-name", "north", "dotted.name", "x", "Any_Name-at.all", "y")));
          });
    }

    @Test
    void an_extra_list_is_folded_into_one_setting_in_index_order() {
      var wrapper = new RecordingWrapper("Test-Wrap");
      var elements = IntStream.rangeClosed(0, 10).mapToObj(i -> "r" + i).toList();
      var properties =
          IntStream.rangeClosed(0, 10)
              .map(i -> 10 - i)
              .mapToObj(i -> "bulla.keys.addon.extra.regions[" + i + "]=r" + i)
              .toArray(String[]::new);
      runner
          .withBean(KeyWrapper.class, () -> wrapper)
          .withPropertyValues(addOnKey(properties))
          .run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(wrapper.validated())
                .containsExactly(KeySettings.of(Map.of("regions", String.join(",", elements))));
            assertThat(wrapper.validated().getFirst().list("regions"))
                .containsExactlyElementsOf(elements);
          });
    }

    static Stream<Arguments> bad_extra_lists() {
      return Stream.of(
          Arguments.of(
              addOnKey(
                  "bulla.keys.addon.extra.regions[0]=a",
                  "bulla.keys.addon.extra.regions[1]=planted,value"),
              "key 'addon': extra setting regions has a list element that contains a comma"),
          Arguments.of(
              addOnKey(
                  "bulla.keys.addon.extra.regions=planted", "bulla.keys.addon.extra.regions[0]=a"),
              "key 'addon': extra setting regions is set both as a value and as a list"),
          Arguments.of(
              addOnKey("bulla.keys.addon.extra[api.v.2]=planted"),
              "key 'addon': extra setting api.v has names ending in .<digits> that are not a list"
                  + " numbered from 0 without gaps"),
          Arguments.of(
              addOnKey(
                  "bulla.keys.addon.extra.regions[0]=a",
                  "bulla.keys.addon.extra.regions[2]=planted"),
              "key 'addon': extra setting regions has names ending in .<digits> that are not a list"
                  + " numbered from 0 without gaps"),
          Arguments.of(
              addOnKey(
                  "bulla.keys.addon.extra.regions[0]=a",
                  "bulla.keys.addon.extra.regions[1]=b",
                  "bulla.keys.addon.extra[regions.01]=planted"),
              "key 'addon': extra setting regions has two entries for one list index"));
    }

    @ParameterizedTest
    @MethodSource("bad_extra_lists")
    void a_bad_extra_list_fails_startup_without_its_values(String[] properties, String message) {
      runner
          .withBean(KeyWrapper.class, () -> new RecordingWrapper("Test-Wrap"))
          .withPropertyValues(properties)
          .run(context -> {
            assertThat(context).hasFailed();
            assertThat(rootCause(context)).hasMessage(message);
          });
    }
  }

  /** An add-on key, decrypt-only beside the drop-in local key, with the given extra settings. */
  private static String[] addOnKey(String... extra) {
    var values =
        new ArrayList<>(
            List.of(
                "bulla.keys.addon.alg=Test-Wrap",
                "bulla.keys.addon.kid=addon-2026",
                "bulla.keys.addon.state=decrypt-only"));
    values.addAll(List.of(extra));
    return localKey(values.toArray(String[]::new));
  }

  @Nested
  class Misspellings {

    private static final String PLANTED = "planted-secret-value";

    @ParameterizedTest
    @ValueSource(
        strings = {
          "bulla.keys.main.signature",
          "bulla.keys.main.stat",
          "bulla.forbid.kids",
          "bulla.seal.key",
          "bulla.keys.main.secrt"
        })
    void a_misspelled_property_fails_startup_naming_it_without_its_value(String property) {
      runner
          .withPropertyValues(localKey(property + "=" + PLANTED))
          .run(context -> {
            assertThat(context).hasFailed();
            var analysis = Analyzers.analyze(context.getStartupFailure());
            assertThat(analysis.analyzer()).isInstanceOf(BullaConfigurationFailureAnalyzer.class);
            assertThat(analysis.text()).contains(property).doesNotContain(PLANTED);
          });
    }

    private static final String REMOVED =
        "forbid.ciphers was removed in 0.2.0; list the ciphers to keep in allow.ciphers instead";

    @Test
    void the_removed_forbid_ciphers_setting_fails_startup() {
      assertRemovedSettingRefused(
          runner.withPropertyValues(localKey("bulla.forbid.ciphers=" + Ciphers.CHACHA20_POLY1305)));
    }

    @Test
    void the_removed_forbid_ciphers_setting_fails_startup_from_a_system_property() {
      assertRemovedSettingRefused(
          runner
              .withPropertyValues(localKey())
              .withSystemProperties("bulla.forbid.ciphers=" + Ciphers.CHACHA20_POLY1305));
    }

    @Test
    void the_removed_forbid_ciphers_setting_fails_startup_from_an_environment_variable() {
      assertRemovedSettingRefused(
          runner
              .withPropertyValues(localKey())
              .withInitializer(context ->
                  context
                      .getEnvironment()
                      .getPropertySources()
                      .addFirst(
                          new SystemEnvironmentPropertySource(
                              StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
                              Map.of("BULLA_FORBID_CIPHERS", Ciphers.CHACHA20_POLY1305)))));
    }

    private static void assertRemovedSettingRefused(ApplicationContextRunner configured) {
      configured.run(context -> {
        assertThat(context).hasFailed();
        assertThat(context.getStartupFailure())
            .rootCause()
            .isInstanceOf(ConfigurationException.class)
            .hasMessage(REMOVED);
      });
    }
  }

  @Nested
  class Properties {

    @Test
    void secrets_not_in_properties_toString() {
      var seed = TestKeys.seed(TestKeys.ML_DSA_65);
      var publicKey = TestKeys.rawPublic(TestKeys.ML_DSA_65);
      runner
          .withPropertyValues(
              localKey(
                  "bulla.keys.main.extra.api-key=extra-secret",
                  "bulla.keys.bao.alg=OPENBAO-AES-256-GCM-SHA256",
                  "bulla.keys.bao.kid=bao",
                  "bulla.openbao.token=token-secret",
                  "bulla.keys.hsm.alg=PKCS11-SP800-108-HMAC-SHA256",
                  "bulla.keys.hsm.kid=hsm",
                  "bulla.keys.hsm.pin=pin-secret",
                  "bulla.keys.kem.alg=ML-KEM-768-SHA256",
                  "bulla.keys.kem.kid=kem",
                  "bulla.keys.kem.private-key=kem-private-secret",
                  "bulla.signers.api.keys[0].sid=api-2026",
                  "bulla.signers.api.keys[0].alg=ML-DSA-65",
                  "bulla.signers.api.keys[0].public-key=" + publicKey,
                  "bulla.signers.api.keys[0].private-key=" + seed))
          .withBean(Bulla.class, () -> Bulla.builder().key(TestConfigs.local("x", SECRET)).build())
          .run(context -> {
            var text = context.getBean(BullaProperties.class).toString();
            assertThat(text)
                .doesNotContain(
                    SECRET,
                    "extra-secret",
                    "token-secret",
                    "pin-secret",
                    "kem-private-secret",
                    seed)
                .contains("main", "api-2026", "secret", "api-key", "token", "private-key", "pin");
          });
    }

    @Test
    void every_key_setting_binds_under_its_dashed_name() {
      runner
          .withPropertyValues(
              "bulla.keys.k.alg=X",
              "bulla.keys.k.kid=k",
              "bulla.keys.k.secret=1",
              "bulla.keys.k.public-key=2",
              "bulla.keys.k.private-key=3",
              "bulla.keys.k.call-as=4",
              "bulla.keys.k.key=7",
              "bulla.keys.k.private-key-ref=18",
              "bulla.keys.k.library=19",
              "bulla.keys.k.slot=20",
              "bulla.keys.k.key-label=21",
              "bulla.keys.k.pin=22")
          .withBean(Bulla.class, () -> Bulla.builder().key(TestConfigs.local("x", SECRET)).build())
          .run(context -> {
            var key = context.getBean(BullaProperties.class).keys().get("k").toConfig("k");
            assertThat(key.settings())
                .isEqualTo(
                    KeySettings.of(
                        Map.ofEntries(
                            Map.entry("secret", "1"),
                            Map.entry("public-key", "2"),
                            Map.entry("private-key", "3"),
                            Map.entry("call-as", "4"),
                            Map.entry("key", "7"),
                            Map.entry("private-key-ref", "18"),
                            Map.entry("library", "19"),
                            Map.entry("slot", "20"),
                            Map.entry("key-label", "21"),
                            Map.entry("pin", "22"))));
          });
    }

    @Test
    void relaxed_names_bind_the_same_setting() {
      runner
          .withPropertyValues(
              "bulla.keys.k.alg=X",
              "bulla.keys.k.kid=k",
              "bulla.keys.k.privateKeyRef=/a",
              "bulla.keys.k.key_label=/b",
              "bulla.keys.k.state=DECRYPT_ONLY",
              "bulla.keys.k.signatures=Required")
          .withBean(Bulla.class, () -> Bulla.builder().key(TestConfigs.local("x", SECRET)).build())
          .run(context -> {
            var key = context.getBean(BullaProperties.class).keys().get("k").toConfig("k");
            assertThat(key)
                .isEqualTo(
                    new KeyConfig(
                        "k",
                        "X",
                        "k",
                        KeyState.DECRYPT_ONLY,
                        Optional.of(SignaturePolicy.REQUIRED),
                        List.of(),
                        KeySettings.of(Map.of("private-key-ref", "/a", "key-label", "/b"))));
          });
    }

    @Test
    void a_key_copies_its_collections_and_treats_absent_ones_as_empty() {
      var equivalents = new ArrayList<>(List.of("a"));
      var extra = new HashMap<>(Map.of("x", "1"));
      var copied = key(equivalents, extra);
      equivalents.add("b");
      extra.put("y", "2");
      assertThat(copied.equivalents()).containsExactly("a");
      assertThat(copied.extra()).containsExactly(Map.entry("x", "1"));
      var empty = key(null, null);
      assertThat(empty.equivalents()).isEmpty();
      assertThat(empty.extra()).isEmpty();
    }

    private static BullaProperties.Key key(List<String> equivalents, Map<String, String> extra) {
      return new BullaProperties.Key(
          "X",
          "k",
          KeyState.ACTIVE,
          null,
          equivalents,
          null,
          null,
          null,
          null,
          null,
          null,
          null,
          null,
          null,
          null,
          extra);
    }

    @Test
    void the_configuration_metadata_describes_the_properties() throws IOException {
      try (var in =
          getClass()
              .getClassLoader()
              .getResourceAsStream("META-INF/spring-configuration-metadata.json")) {
        assertThat(in).isNotNull();
        var json = new String(in.readAllBytes(), UTF_8);
        assertThat(json)
            .contains(
                "\"bulla.seal.cipher\"",
                "\"bulla.allow.ciphers\"",
                "\"bulla.forbid.algs\"",
                "\"bulla.keys\"",
                "\"bulla.signers\"",
                "\"bulla.deployment\"",
                "\"bulla.open-only\"",
                "\"bulla.openbao.address\"",
                "\"bulla.openbao.auth.method\"",
                "Falls back to BAO_ADDR (or VAULT_ADDR)",
                "\"management.endpoint.bulla.access\"",
                "The data cipher for new envelopes");
      }
    }
  }
}
