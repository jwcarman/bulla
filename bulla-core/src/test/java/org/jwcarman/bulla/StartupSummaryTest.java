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
package org.jwcarman.bulla;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.ConfigurationSummary;
import org.jwcarman.bulla.config.ConfigurationSummary.Header;
import org.jwcarman.bulla.config.ConfigurationSummary.Key;
import org.jwcarman.bulla.config.ConfigurationSummary.Restrictions;
import org.jwcarman.bulla.config.ConfigurationSummary.Signer;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.config.SignatureSchemes;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.spi.KeyRef;

/**
 * The startup summary: one INFO record on {@code org.jwcarman.bulla.config} for every successful
 * build, showing what the instance uses and never a secret, rendered from the same redacted model
 * that {@link Bulla#summary()} returns.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class StartupSummaryTest {

  private static final String LOGGER = "org.jwcarman.bulla.config";
  private static final String STUB_ALG = "STUB-WRAP";
  private static final String TOY = "TOY-CIPHER";
  private static final String LOCAL_ALG = KeyAlgs.LOCAL_HKDF_SHA256;
  private static final String ELLIPSIS = "\u2026";

  private static final KeyPair KEM_768 = ConfigFixtures.pair("ML-KEM-768");
  private static final KeyPair KEM_1024 = ConfigFixtures.pair("ML-KEM-1024");
  private static final KeyPair DSA_65 = ConfigFixtures.pair(SignatureSchemes.ML_DSA_65);
  private static final KeyPair DSA_65_OLD = ConfigFixtures.pair(SignatureSchemes.ML_DSA_65);
  private static final KeyPair DSA_87 = ConfigFixtures.pair(SignatureSchemes.ML_DSA_87);
  private static final KeyPair DSA_44 = ConfigFixtures.pair(SignatureSchemes.ML_DSA_44);

  private final Logger julLogger = Logger.getLogger(LOGGER);
  private final List<LogRecord> records = new CopyOnWriteArrayList<>();
  private final Handler handler =
      new Handler() {
        @Override
        public void publish(LogRecord logRecord) {
          records.add(logRecord);
        }

        @Override
        public void flush() {
          // Nothing is buffered.
        }

        @Override
        public void close() {
          // Nothing to release.
        }
      };
  private Level savedLevel;

  @BeforeEach
  void capture() {
    savedLevel = julLogger.getLevel();
    julLogger.setLevel(Level.INFO);
    julLogger.addHandler(handler);
  }

  @AfterEach
  void release() {
    julLogger.removeHandler(handler);
    julLogger.setLevel(savedLevel);
  }

  /** The one summary record's message. */
  private String summary() {
    assertThat(records).hasSize(1);
    return records.getFirst().getMessage();
  }

  private static String lines(String... lines) {
    return String.join("\n", lines);
  }

  /** {@code sha256:} and the first 8 and last 4 hex characters of SHA-256 over the bytes. */
  private static String fingerprint(byte[] publicKey) {
    var hex = HexFormat.of().formatHex(sha256(publicKey));
    return "sha256:" + hex.substring(0, 8) + ELLIPSIS + hex.substring(60);
  }

  private static byte[] sha256(byte[] bytes) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(bytes);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static String b64(byte[] bytes) {
    return Base64.getEncoder().encodeToString(bytes);
  }

  private static KeyConfig local(String name, String kid, byte[] secret) {
    return KeyConfig.local(name, kid, b64(secret));
  }

  private static byte[] secretBytes(int seed) {
    var bytes = new byte[32];
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = (byte) (seed + 7 * i);
    }
    return bytes;
  }

  private static KeyConfig kemPair(String name, String alg, String kid, KeyPair pair) {
    return KeyConfig.mlKem(
        name, alg, kid, b64(ConfigFixtures.rawPublic(pair)), b64(pair.getPrivate().getEncoded()));
  }

  private static KeyConfig kemWriterOnly(String name, String alg, String kid, KeyPair pair) {
    return KeyConfig.mlKemWriterOnly(name, alg, kid, b64(ConfigFixtures.rawPublic(pair)));
  }

  private static KeyConfig stubKey(String name) {
    return ConfigFixtures.key(name, STUB_ALG, name + "-kid", KeyState.ACTIVE, Optional.empty());
  }

  private String describedAs(Function<KeyRef, String> describer) {
    Bulla.builder()
        .keyWrapper(StubKeyWrapper.describing(STUB_ALG, describer))
        .key(stubKey("x"))
        .build();
    return summary();
  }

  /** The description the model holds for a stub key described as {@code describer} says. */
  private static String modelDescription(Function<KeyRef, String> describer) {
    var bulla =
        Bulla.builder()
            .keyWrapper(StubKeyWrapper.describing(STUB_ALG, describer))
            .key(stubKey("x"))
            .build();
    return bulla.summary().keys().getFirst().description();
  }

  /** The full sealing configuration: every key role, signer role and policy list. */
  private static BullaBuilder everything() {
    var api =
        Identity.of(
            "api",
            ConfigFixtures.signingKey("api-2026", SignatureSchemes.ML_DSA_65, DSA_65),
            ConfigFixtures.verifyingKey("api-2025", SignatureSchemes.ML_DSA_65, DSA_65_OLD));
    var partner =
        ConfigFixtures.verifyOnly("partner", "partner-2026", SignatureSchemes.ML_DSA_44, DSA_44);
    var revoked =
        ConfigFixtures.verifyOnly("revoked", "revoked-2025", SignatureSchemes.ML_DSA_87, DSA_87);
    return Bulla.builder()
        .deployment("prod")
        .sealCipher(Ciphers.CHACHA20_POLY1305)
        .dataCipher(ToyCipher.wide(TOY))
        .allowCipher(TOY)
        .allowCipher(Ciphers.CHACHA20_POLY1305)
        .key(local("main", "main-2026", secretBytes(1)))
        .key(kemWriterOnly("dr", KeyAlgs.ML_KEM_1024, "dr-2026", KEM_1024))
        .key(kemPair("intake", KeyAlgs.ML_KEM_768, "intake-2026", KEM_768))
        .key(local("old", "old-2025", secretBytes(2)).withState(KeyState.DECRYPT_ONLY))
        .key(local("gone", "gone-2024", secretBytes(3)))
        .signer(api)
        .verifier(partner)
        .verifier(revoked)
        .sealKeys("main", "dr")
        .sealSigner("api")
        .forbidKid("gone-2024")
        .forbidAlg(SignatureSchemes.ML_DSA_87);
  }

  @Nested
  class The_record {

    @Test
    void is_one_info_record_on_the_config_logger() {
      Bulla.builder().key(ConfigFixtures.local("a")).build();

      assertThat(records)
          .singleElement()
          .satisfies(entry -> {
            assertThat(entry.getLevel()).isEqualTo(Level.INFO);
            assertThat(entry.getLoggerName()).isEqualTo(LOGGER);
          });
    }

    @Test
    void is_not_logged_by_a_build_that_fails() {
      var builder = Bulla.builder().key(ConfigFixtures.local("a")).sealKeys("missing");

      assertThat(catchThrowable(builder::build)).isInstanceOf(ConfigurationException.class);
      assertThat(records).isEmpty();
    }

    @Test
    void is_silenced_by_the_logger_level_without_asking_any_wrapper() {
      julLogger.setLevel(Level.WARNING);
      var calls = new AtomicInteger();
      var builder =
          Bulla.builder()
              .keyWrapper(
                  StubKeyWrapper.describing(
                      STUB_ALG,
                      key -> {
                        calls.incrementAndGet();
                        return "kid " + key.kid();
                      }))
              .key(stubKey("x"));

      assertThat(builder.build()).isNotNull();
      assertThat(records).isEmpty();
      assertThat(calls).hasValue(0);
    }

    @Test
    void is_logged_again_by_every_build() {
      var builder = Bulla.builder().key(ConfigFixtures.local("a"));
      builder.build();
      builder.build();

      assertThat(records).hasSize(2);
    }
  }

  @Nested
  class A_sealing_configuration {

    @Test
    void with_one_local_key_shows_the_defaults() {
      Bulla.builder().key(ConfigFixtures.local("a")).build();

      assertThat(summary())
          .isEqualTo(
              lines(
                  "Bulla configuration: deployment (none), mode sealing, cipher AES-256-GCM-SHA256,"
                      + " frame-size 65536",
                  "  stale reads: logged",
                  "  default signer: none (kinds without writtenBy seal unsigned)",
                  "  key 'a': role seal, alg LOCAL-HKDF-SHA256, signatures optional,"
                      + " description 'kid a-kid'"));
    }

    @Test
    void shows_every_key_role_signer_and_policy_list() {
      everything().build();

      assertThat(summary())
          .isEqualTo(
              lines(
                  "Bulla configuration: deployment 'prod', mode sealing, cipher"
                      + " ChaCha20-Poly1305-SHA256, frame-size 65536",
                  "  stale reads: logged",
                  "  default signer: 'api'",
                  "  key 'main': role seal, alg LOCAL-HKDF-SHA256, signatures optional,"
                      + " description 'kid main-2026'",
                  "  key 'dr': role seal, alg ML-KEM-1024-SHA256, signatures required,"
                      + " description 'kid dr-2026, public-key "
                      + fingerprint(ConfigFixtures.rawPublic(KEM_1024))
                      + ", writer-only'",
                  "  key 'intake': role open, alg ML-KEM-768-SHA256, signatures required,"
                      + " description 'kid intake-2026, public-key "
                      + fingerprint(ConfigFixtures.rawPublic(KEM_768))
                      + "'",
                  "  key 'old': role decrypt-only, alg LOCAL-HKDF-SHA256, signatures optional,"
                      + " description 'kid old-2025'",
                  "  key 'gone': role forbidden, alg LOCAL-HKDF-SHA256, signatures optional,"
                      + " description 'kid gone-2024'",
                  "  signer 'api': sids 'api-2026', 'api-2025'; signs with 'api-2026'; re-signs"
                      + " values from 'api-2025'",
                  "  sid 'api-2026' of 'api': role seal, alg ML-DSA-65, public-key "
                      + fingerprint(ConfigFixtures.rawPublic(DSA_65)),
                  "  sid 'api-2025' of 'api': role earlier, alg ML-DSA-65, public-key "
                      + fingerprint(ConfigFixtures.rawPublic(DSA_65_OLD)),
                  "  verifier 'partner': sids 'partner-2026'",
                  "  sid 'partner-2026' of 'partner': role verify, alg ML-DSA-44, public-key "
                      + fingerprint(ConfigFixtures.rawPublic(DSA_44)),
                  "  verifier 'revoked': sids 'revoked-2025'",
                  "  sid 'revoked-2025' of 'revoked': role forbidden, alg ML-DSA-87, public-key "
                      + fingerprint(ConfigFixtures.rawPublic(DSA_87)),
                  "  allow.ciphers: ChaCha20-Poly1305-SHA256, TOY-CIPHER",
                  "  forbid.keys: 1 (kids not shown)",
                  "  forbid.algs: ML-DSA-87"));
    }

    @Test
    void lists_each_policy_list_sorted() {
      Bulla.builder()
          .key(ConfigFixtures.local("a"))
          .forbidKid("z-kid")
          .forbidKid("b-kid")
          .forbidAlg("ML-KEM-512")
          .forbidAlg("FRODO-KEM")
          .build();

      assertThat(summary())
          .endsWith(
              lines("  forbid.keys: 2 (kids not shown)", "  forbid.algs: FRODO-KEM, ML-KEM-512"));
    }

    @Test
    void shows_an_active_key_left_out_of_seal_keys_as_open() {
      Bulla.builder()
          .key(ConfigFixtures.local("a"))
          .key(ConfigFixtures.local("b"))
          .sealKeys("b")
          .build();

      assertThat(summary())
          .contains(
              "  key 'a': role open, alg LOCAL-HKDF-SHA256",
              "  key 'b': role seal, alg LOCAL-HKDF-SHA256");
    }
  }

  @Nested
  class The_default_signer {

    /** A deployment with one signer identity, {@code api}, and no seal signer yet. */
    private BullaBuilder signed() {
      var api =
          Identity.of(
              "api", ConfigFixtures.signingKey("api-2026", SignatureSchemes.ML_DSA_65, DSA_65));
      return Bulla.builder().deployment("prod").signer(api);
    }

    @Test
    void names_the_seal_signer() {
      signed().key(ConfigFixtures.local("a")).sealSigner("api").build();

      assertThat(summary()).contains("\n  default signer: 'api'\n");
    }

    @Test
    void without_one_says_kinds_without_written_by_seal_unsigned() {
      signed().key(ConfigFixtures.local("a")).build();

      assertThat(summary())
          .contains("\n  default signer: none (kinds without writtenBy seal unsigned)\n");
    }

    @Test
    void without_one_names_the_sealing_key_that_requires_signatures() {
      var required = ConfigFixtures.local("a").withSignatures(SignaturePolicy.REQUIRED);
      signed().key(required).build();

      assertThat(summary())
          .contains(
              """

                default signer: none (kinds without writtenBy cannot seal: key 'a' requires signatures)
              """);
    }

    @Test
    void is_not_shown_for_an_open_only_configuration() {
      Bulla.builder().openOnly().key(ConfigFixtures.local("a")).build();

      assertThat(summary()).doesNotContain("default signer");
    }
  }

  @Nested
  class An_open_only_configuration {

    @Test
    void shows_the_mode_and_no_seal_settings() {
      var writer =
          ConfigFixtures.verifyOnly("writer", "writer-2026", SignatureSchemes.ML_DSA_65, DSA_65);
      Bulla.builder()
          .deployment("prod")
          .openOnly()
          .key(kemPair("intake", KeyAlgs.ML_KEM_768, "intake-2026", KEM_768))
          .key(local("old", "old-2025", secretBytes(4)).withState(KeyState.DECRYPT_ONLY))
          .verifier(writer)
          .build();

      assertThat(summary())
          .isEqualTo(
              lines(
                  "Bulla configuration: deployment 'prod', mode open-only",
                  "  stale reads: not measured (open-only)",
                  "  key 'intake': role open, alg ML-KEM-768-SHA256, signatures required,"
                      + " description 'kid intake-2026, public-key "
                      + fingerprint(ConfigFixtures.rawPublic(KEM_768))
                      + "'",
                  "  key 'old': role decrypt-only, alg LOCAL-HKDF-SHA256, signatures optional,"
                      + " description 'kid old-2025'",
                  "  verifier 'writer': sids 'writer-2026'",
                  "  sid 'writer-2026' of 'writer': role verify, alg ML-DSA-65, public-key "
                      + fingerprint(ConfigFixtures.rawPublic(DSA_65))));
    }

    @Test
    void shows_a_forbidden_key_as_forbidden() {
      Bulla.builder()
          .openOnly()
          .key(ConfigFixtures.local("a"))
          .key(ConfigFixtures.local("b"))
          .forbidKid("b-kid")
          .build();

      assertThat(summary())
          .contains(
              "  key 'a': role open, alg LOCAL-HKDF-SHA256",
              "  key 'b': role forbidden, alg LOCAL-HKDF-SHA256");
    }
  }

  @Nested
  class A_wrapper_description {

    private static final String KEY_LINE =
        "  key 'x': role seal, alg STUB-WRAP, signatures optional";

    @Test
    void follows_the_key_line_in_quotes() {
      assertThat(describedAs(key -> "region here, key " + key.name()))
          .endsWith(KEY_LINE + ", description 'region here, key x'");
    }

    @ParameterizedTest
    @NullAndEmptySource
    void that_is_null_or_empty_adds_nothing(String text) {
      assertThat(describedAs(_ -> text)).endsWith(KEY_LINE);
      assertThat(modelDescription(_ -> text)).isEmpty();
    }

    static Stream<Exception> failures() {
      return Stream.of(new IllegalStateException("secret-value"), new Exception("secret-value"));
    }

    @ParameterizedTest
    @MethodSource("failures")
    void that_throws_is_reported_as_unavailable_and_the_build_still_succeeds(Exception failure) {
      Function<KeyRef, String> failing = _ -> Sneaky.raise(failure);

      assertThat(describedAs(failing))
          .endsWith(KEY_LINE + ", description unavailable")
          .doesNotContain("secret-value");
      assertThat(modelDescription(failing)).isNull();
    }

    @Test
    void that_throws_is_warned_about_once_naming_the_key_without_its_message() {
      var warnings = new CopyOnWriteArrayList<LogRecord>();
      var bullaLogger = Logger.getLogger(Bulla.class.getName());
      var warningHandler =
          new Handler() {
            @Override
            public void publish(LogRecord logRecord) {
              warnings.add(logRecord);
            }

            @Override
            public void flush() {
              // Nothing is buffered.
            }

            @Override
            public void close() {
              // Nothing to release.
            }
          };
      bullaLogger.addHandler(warningHandler);
      try {
        var bulla =
            Bulla.builder()
                .keyWrapper(
                    StubKeyWrapper.describing(
                        STUB_ALG, _ -> Sneaky.raise(new Exception("secret-value"))))
                .key(stubKey("x"))
                .build();
        bulla.summary();
        bulla.summary();
      } finally {
        bullaLogger.removeHandler(warningHandler);
      }

      assertThat(warnings)
          .singleElement()
          .satisfies(warning -> {
            assertThat(warning.getLevel()).isEqualTo(Level.WARNING);
            assertThat(warning.getMessage())
                .isEqualTo(
                    "key 'x': its key wrapper failed to describe it; the configuration summary"
                        + " leaves its description out")
                .doesNotContain("secret-value");
            assertThat(warning.getThrown()).isNull();
          });
    }

    @Test
    void cannot_start_a_new_line_or_hide_text() {
      assertThat(describedAs(_ -> "kid x\nforged line\u202Ehidden"))
          .endsWith(KEY_LINE + ", description 'kid x\\u000Aforged line\\u202Ehidden'");
    }

    @Test
    void cannot_close_its_quotes_to_forge_a_field() {
      assertThat(describedAs(_ -> "kid x', role forbidden, path C:\\keys"))
          .endsWith(KEY_LINE + ", description 'kid x\\', role forbidden, path C:\\\\keys'")
          .hasLineCount(4);
    }

    @Test
    void is_held_raw_in_the_model_and_escaped_only_in_the_log() {
      var raw = "kid x\nforged', C:\\keys\u202E";

      assertThat(modelDescription(_ -> raw)).isEqualTo(raw);
    }

    @Test
    void is_cut_to_the_documented_length() {
      var longText = "kid " + "k".repeat(400);
      var kept = longText.substring(0, ConfigurationSummary.MAX_DESCRIPTION_LENGTH);

      var bulla =
          Bulla.builder()
              .keyWrapper(StubKeyWrapper.describing(STUB_ALG, _ -> longText))
              .key(stubKey("x"))
              .build();

      assertThat(bulla.summary().keys().getFirst().description()).isEqualTo(kept);
      assertThat(summary()).endsWith(", description '" + kept + "'");
    }

    @Test
    void is_cut_by_code_point_not_inside_a_surrogate_pair() {
      var emoji = new String(Character.toChars(0x1F511));
      var longText = emoji.repeat(300);

      assertThat(modelDescription(_ -> longText))
          .isEqualTo(emoji.repeat(ConfigurationSummary.MAX_DESCRIPTION_LENGTH));
    }

    @Test
    void of_exactly_the_documented_length_is_kept_whole() {
      var text = "k".repeat(ConfigurationSummary.MAX_DESCRIPTION_LENGTH);

      assertThat(modelDescription(_ -> text)).isEqualTo(text);
    }
  }

  @Nested
  class The_deployment {

    @Test
    void is_escaped_so_it_cannot_start_a_new_line() {
      Bulla.builder().deployment("prod\n  key 'fake'").key(ConfigFixtures.local("a")).build();

      assertThat(summary())
          .startsWith("Bulla configuration: deployment 'prod\\u000A  key \\'fake\\'', mode sealing")
          .hasLineCount(4);
    }

    @Test
    void cannot_close_its_quotes_to_forge_a_field() {
      var bulla =
          Bulla.builder()
              .deployment("x', mode open-only, cipher \\")
              .key(ConfigFixtures.local("a"))
              .build();

      assertThat(summary())
          .startsWith(
              "Bulla configuration: deployment 'x\\', mode open-only, cipher \\\\', mode"
                  + " sealing");
      assertThat(bulla.summary().header().deployment()).isEqualTo("x', mode open-only, cipher \\");
    }
  }

  @Nested
  class Names_and_sids {

    @Test
    void are_quoted_so_a_quote_or_comma_cannot_forge_a_field() {
      var signer =
          ConfigFixtures.verifyOnly("s',role", "sid',alg:x\\", SignatureSchemes.ML_DSA_65, DSA_65);
      Bulla.builder()
          .deployment("prod")
          .key(ConfigFixtures.local("k',role"))
          .verifier(signer)
          .build();

      assertThat(summary())
          .contains(
              "  key 'k\\',role': role seal,",
              "  verifier 's\\',role': sids 'sid\\',alg:x\\\\'",
              "  sid 'sid\\',alg:x\\\\' of 's\\',role': role verify, alg ML-DSA-65");
    }
  }

  @Nested
  class The_model {

    @Test
    void holds_every_key_role_signer_and_policy_list() {
      var model = everything().build().summary();

      assertThat(model.header())
          .isEqualTo(new Header("prod", "sealing", Ciphers.CHACHA20_POLY1305, 65_536, "logged"));
      assertThat(model.keys())
          .containsExactly(
              new Key("main", "seal", LOCAL_ALG, "optional", "kid main-2026"),
              new Key(
                  "dr",
                  "seal",
                  KeyAlgs.ML_KEM_1024,
                  "required",
                  "kid dr-2026, public-key "
                      + fingerprint(ConfigFixtures.rawPublic(KEM_1024))
                      + ", writer-only"),
              new Key(
                  "intake",
                  "open",
                  KeyAlgs.ML_KEM_768,
                  "required",
                  "kid intake-2026, public-key " + fingerprint(ConfigFixtures.rawPublic(KEM_768))),
              new Key("old", "decrypt-only", LOCAL_ALG, "optional", "kid old-2025"),
              new Key("gone", "forbidden", LOCAL_ALG, "optional", "kid gone-2024"));
      assertThat(model.signers())
          .containsExactly(
              new Signer(
                  "api",
                  "signers",
                  "seal",
                  "api-2026",
                  SignatureSchemes.ML_DSA_65,
                  fingerprint(ConfigFixtures.rawPublic(DSA_65))),
              new Signer(
                  "api",
                  "signers",
                  "earlier",
                  "api-2025",
                  SignatureSchemes.ML_DSA_65,
                  fingerprint(ConfigFixtures.rawPublic(DSA_65_OLD))),
              new Signer(
                  "partner",
                  "verifiers",
                  "verify",
                  "partner-2026",
                  SignatureSchemes.ML_DSA_44,
                  fingerprint(ConfigFixtures.rawPublic(DSA_44))),
              new Signer(
                  "revoked",
                  "verifiers",
                  "forbidden",
                  "revoked-2025",
                  SignatureSchemes.ML_DSA_87,
                  fingerprint(ConfigFixtures.rawPublic(DSA_87))));
      assertThat(model.restrictions())
          .isEqualTo(
              new Restrictions(
                  List.of(Ciphers.CHACHA20_POLY1305, TOY), 1, List.of(SignatureSchemes.ML_DSA_87)));
    }

    @Test
    void of_an_open_only_configuration_has_no_seal_settings() {
      var model = Bulla.builder().openOnly().key(ConfigFixtures.local("a")).build().summary();

      assertThat(model.header())
          .isEqualTo(new Header("", "open-only", null, null, "not measured (open-only)"));
      assertThat(model.signers()).isEmpty();
      assertThat(model.restrictions()).isEqualTo(new Restrictions(List.of(), 0, List.of()));
    }

    @Test
    void is_what_the_log_renders() {
      var bulla = everything().build();

      assertThat(StartupSummary.text(bulla.summary())).isEqualTo(summary());
    }

    @Test
    void is_available_even_when_the_log_is_silenced() {
      julLogger.setLevel(Level.WARNING);

      var model = Bulla.builder().key(ConfigFixtures.local("a")).build().summary();

      assertThat(records).isEmpty();
      assertThat(model.keys()).extracting(Key::name).containsExactly("a");
    }

    @Test
    void does_not_change_when_the_builder_does() {
      var builder = Bulla.builder().key(ConfigFixtures.local("a"));
      var bulla = builder.build();
      builder.key(ConfigFixtures.local("b")).allowCipher(TOY).forbidKid("x");

      var model = bulla.summary();

      assertThat(model.keys()).extracting(Key::name).containsExactly("a");
      assertThat(model.restrictions().allowCiphers()).isEmpty();
      assertThat(model.restrictions().forbiddenKeys()).isZero();
    }

    private Bulla counted(AtomicInteger calls) {
      return Bulla.builder()
          .keyWrapper(StubKeyWrapper.describing(STUB_ALG, _ -> "call " + calls.incrementAndGet()))
          .key(stubKey("x"))
          .build();
    }

    @Test
    void is_computed_once_and_shared_by_the_log_and_every_call() {
      var calls = new AtomicInteger();
      var bulla = counted(calls);

      var first = bulla.summary();

      assertThat(bulla.summary()).isSameAs(first);
      assertThat(calls).hasValue(1);
      assertThat(first.keys().getFirst().description()).isEqualTo("call 1");
      assertThat(summary()).endsWith("description 'call 1'");
    }

    @Test
    void is_computed_on_first_use_when_the_log_is_silenced() {
      julLogger.setLevel(Level.WARNING);
      var calls = new AtomicInteger();
      var bulla = counted(calls);

      assertThat(calls).hasValue(0);
      assertThat(bulla.summary()).isSameAs(bulla.summary());
      assertThat(calls).hasValue(1);
    }

    @Test
    void is_computed_once_under_concurrent_first_use() throws InterruptedException {
      julLogger.setLevel(Level.WARNING);
      var calls = new AtomicInteger();
      var bulla = counted(calls);
      var seen = new CopyOnWriteArrayList<ConfigurationSummary>();
      var threads = new ArrayList<Thread>();
      for (int i = 0; i < 16; i++) {
        threads.add(Thread.ofPlatform().start(() -> seen.add(bulla.summary())));
      }
      for (Thread thread : threads) {
        thread.join();
      }

      assertThat(calls).hasValue(1);
      assertThat(seen).hasSize(16);
      seen.forEach(summary -> assertThat(summary).isSameAs(seen.getFirst()));
    }

    @Test
    void refuses_null_parts() {
      var header = new Header("", "open-only", null, null, "not measured (open-only)");
      var none = List.<String>of();
      var restrictions = new Restrictions(none, 0, none);
      List<Key> keys = List.of();
      List<Signer> signers = List.of();

      assertThatThrownBy(() -> new ConfigurationSummary(null, keys, signers, restrictions))
          .isInstanceOf(NullPointerException.class)
          .hasMessage("header");
      assertThatThrownBy(() -> new ConfigurationSummary(header, null, signers, restrictions))
          .isInstanceOf(NullPointerException.class)
          .hasMessage("keys");
      assertThatThrownBy(() -> new ConfigurationSummary(header, keys, null, restrictions))
          .isInstanceOf(NullPointerException.class)
          .hasMessage("signers");
      assertThatThrownBy(() -> new ConfigurationSummary(header, keys, signers, null))
          .isInstanceOf(NullPointerException.class)
          .hasMessage("restrictions");
    }

    @Test
    void restrictions_refuse_null_lists() {
      var none = List.<String>of();

      assertThatThrownBy(() -> new Restrictions(null, 0, none))
          .isInstanceOf(NullPointerException.class)
          .hasMessage("allowCiphers");
      assertThatThrownBy(() -> new Restrictions(none, 0, null))
          .isInstanceOf(NullPointerException.class)
          .hasMessage("forbidAlgs");
    }

    @Test
    void lists_cannot_be_changed() {
      var model = Bulla.builder().key(ConfigFixtures.local("a")).build().summary();
      var keys = model.keys();
      var signers = model.signers();
      var allowCiphers = model.restrictions().allowCiphers();
      var forbidAlgs = model.restrictions().forbidAlgs();

      assertThatThrownBy(keys::clear).isInstanceOf(UnsupportedOperationException.class);
      assertThatThrownBy(signers::clear).isInstanceOf(UnsupportedOperationException.class);
      assertThatThrownBy(allowCiphers::clear).isInstanceOf(UnsupportedOperationException.class);
      assertThatThrownBy(forbidAlgs::clear).isInstanceOf(UnsupportedOperationException.class);
    }
  }

  @Nested
  class Secrets {

    private final byte[] localSecret = secretBytes(90);
    private final byte[] otherSecret = secretBytes(150);

    /** Every secret the configurations below hold, as raw bytes. */
    private List<byte[]> secrets() {
      var all = new ArrayList<byte[]>();
      all.add(localSecret);
      all.add(otherSecret);
      all.add(KEM_768.getPrivate().getEncoded());
      all.add(KEM_1024.getPrivate().getEncoded());
      all.add(ConfigFixtures.seed(DSA_65));
      all.add(ConfigFixtures.seed(DSA_44));
      all.add(DSA_65.getPrivate().getEncoded());
      return all;
    }

    /** Every form of a secret that must never appear: base64, hex in either case, and hashes. */
    private static List<String> forms(byte[] secret) {
      var hex = HexFormat.of().formatHex(secret);
      var hash = HexFormat.of().formatHex(sha256(secret));
      return List.of(
          b64(secret),
          b64(secret).substring(0, 16),
          Base64.getUrlEncoder().withoutPadding().encodeToString(secret),
          hex,
          hex.toUpperCase(Locale.ROOT),
          hash.substring(0, 8),
          hash.substring(56),
          ELLIPSIS + hash.substring(60),
          hash.toUpperCase(Locale.ROOT).substring(0, 8));
    }

    private void assertNoSecret(String text) {
      for (byte[] secret : secrets()) {
        assertThat(text).doesNotContain(forms(secret));
      }
    }

    @Test
    void a_sealing_configuration_logs_no_form_of_any_secret() {
      var bulla =
          Bulla.builder()
              .deployment("prod")
              .key(local("main", "main-2026", localSecret))
              .key(local("old", "old-2025", otherSecret).withState(KeyState.DECRYPT_ONLY))
              .key(kemPair("intake", KeyAlgs.ML_KEM_768, "intake-2026", KEM_768))
              .key(kemPair("dr", KeyAlgs.ML_KEM_1024, "dr-2026", KEM_1024))
              .signer(ConfigFixtures.signer("api", "api-2026", SignatureSchemes.ML_DSA_65, DSA_65))
              .signer(
                  ConfigFixtures.signer(
                      "partner", "partner-2026", SignatureSchemes.ML_DSA_44, DSA_44))
              .sealKeys("main", "dr")
              .sealSigner("api")
              .build();

      var text = summary();
      assertThat(text).contains("key 'main'", "key 'dr'", "signer 'partner'");
      assertNoSecret(text);
      assertNoSecret(bulla.summary().toString());
    }

    @Test
    void an_open_only_configuration_logs_no_form_of_any_secret() {
      var bulla =
          Bulla.builder()
              .deployment("prod")
              .openOnly()
              .key(local("old", "old-2025", otherSecret).withState(KeyState.DECRYPT_ONLY))
              .key(kemPair("intake", KeyAlgs.ML_KEM_768, "intake-2026", KEM_768))
              .verifier(
                  ConfigFixtures.verifyOnly("api", "api-2026", SignatureSchemes.ML_DSA_65, DSA_65))
              .build();

      var text = summary();
      assertThat(text).contains("mode open-only", "key 'intake'", "verifier 'api'");
      assertNoSecret(text);
      assertNoSecret(bulla.summary().toString());
    }

    @Test
    void the_record_has_no_parameters_or_thrown_cause() {
      Bulla.builder().key(local("main", "main-2026", localSecret)).build();

      var entry = records.getFirst();
      assertThat(entry.getParameters()).isNull();
      assertThat(entry.getThrown()).isNull();
    }
  }
}
