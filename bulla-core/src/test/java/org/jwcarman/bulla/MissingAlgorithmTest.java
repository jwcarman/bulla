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
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.KEM_768;
import static org.jwcarman.bulla.EngineFixtures.assertOpenFails;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.kem;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.withSignatures;
import static org.jwcarman.bulla.EngineFixtures.writer;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.internal.wrappers.LocalHkdfKeyWrapper;
import org.jwcarman.bulla.spi.AuthenticationException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.DataCipher;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SignatureScheme;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * An algorithm the provider lacks is a configuration error naming it, at startup and on open, and
 * never the generic open failure that reports tampering (spec section 8, startup validation;
 * section 10, exceptions). Found by the BC-FIPS spike: approved mode has no ChaCha20-Poly1305, no
 * HKDF {@code KDF}, no ML-KEM and no ML-DSA.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
@Isolated("HiddenAlgorithm changes the JVM-wide security provider list")
class MissingAlgorithmTest {

  private static final KeyConfig LOCAL = ConfigFixtures.local("a");
  private static final String ML_KEM_768 = "ML-KEM-768";
  private static final KeyConfig KEM =
      withSignatures(kem("k", KeyAlgs.ML_KEM_768, KEM_768), SignaturePolicy.OPTIONAL);
  private static final String MISSING = " is not available from any installed security provider";
  private static final String CHACHA = "ChaCha20-Poly1305";
  private static final String CIPHER = "Cipher";
  private static final String SIGNATURE = "Signature";
  private static final String ML_DSA_65 = "ML-DSA-65";
  private static final String VANISHING = "VANISHING";
  private static final String VANISHING_SIG = "VANISHING-SIG";
  private static final String VANISHING_KEY = "VANISHING-KEY";
  private static final String PRIMITIVE_MISSING = "VANISH-PRIMITIVE is missing";
  private static final String MISSING_ON_USE = "VANISH-PRIMITIVE is missing on use";
  private static final String LEAVE_IT_OUT = "; leave it out of allow.ciphers to run without it";
  private static final String REMOVE_KEYS = "; remove the keys that use it";
  private static final String REMOVE_IDENTITY_KEYS = "; remove the identity keys that use it";

  private static void assertRefused(BullaBuilder builder, String message) {
    assertThatThrownBy(builder::build)
        .isExactlyInstanceOf(ConfigurationException.class)
        .hasMessage(message);
  }

  private static void assertConfigurationError(ThrowingCallable call, String message) {
    assertThatThrownBy(call).isExactlyInstanceOf(ConfigurationException.class).hasMessage(message);
  }

  /**
   * An add-on whose primitive can disappear, as a provider lacking it would make it. With {@code
   * failsOnUse} it throws a configuration error on use while its check still passes, as an add-on
   * that wrongly reports an input-dependent failure would.
   */
  private static class Vanishing {

    volatile boolean available = true;
    volatile boolean failsOnUse;
    final AtomicInteger checks = new AtomicInteger();

    void require() {
      if (!available || failsOnUse) {
        throw new ConfigurationException(MISSING_ON_USE);
      }
    }

    void check() {
      checks.incrementAndGet();
      if (!available) {
        throw new ConfigurationException(PRIMITIVE_MISSING);
      }
    }
  }

  private static class VanishingCipher extends Vanishing implements DataCipher {

    private final ToyCipher toy = ToyCipher.wide(VANISHING);

    @Override
    public String id() {
      return VANISHING;
    }

    @Override
    public SuiteHash hash() {

      return SuiteHash.SHA_256;
    }

    @Override
    public int keyLength() {
      return toy.keyLength();
    }

    @Override
    public int nonceLength() {
      return toy.nonceLength();
    }

    @Override
    public int tagLength() {
      return toy.tagLength();
    }

    @Override
    public void checkAvailable() {
      check();
    }

    @Override
    public byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
      require();
      return toy.seal(key, nonce, plaintext, aad);
    }

    @Override
    public byte[] open(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad)
        throws AuthenticationException {
      require();
      return toy.open(key, nonce, ciphertext, aad);
    }
  }

  private static final class VanishingScheme extends Vanishing implements SignatureScheme {

    private final ToyScheme toy = new ToyScheme(VANISHING_SIG, 64);

    @Override
    public String alg() {
      return VANISHING_SIG;
    }

    @Override
    public int maxSignatureLength() {
      return toy.maxSignatureLength();
    }

    @Override
    public void checkAvailable() {
      check();
    }

    @Override
    public Signer signer(byte[] encodedPrivateKey) {
      return toy.signer(encodedPrivateKey);
    }

    @Override
    public Verifier verifier(byte[] encodedPublicKey) {
      var verifier = toy.verifier(encodedPublicKey);
      return (message, signature) -> {
        require();
        return verifier.verify(message, signature);
      };
    }
  }

  /** Wraps like a local key, under its own alg id. */
  private static final class VanishingWrapper extends Vanishing implements KeyWrapper {

    private final LocalHkdfKeyWrapper local = new LocalHkdfKeyWrapper();

    @Override
    public String alg() {
      return VANISHING_KEY;
    }

    @Override
    public SuiteHash hash() {
      return SuiteHash.SHA_256;
    }

    @Override
    public void checkAvailable() {
      check();
    }

    @Override
    public NewKwk newKwk(KeyRef key, BindHash bind) {
      return local.newKwk(key, bind);
    }

    @Override
    public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
      require();
      return local.recoverKwk(key, fields, bind);
    }
  }

  private static Identity toySigner() {
    byte[] key = new byte[32];
    key[0] = 1;
    return Identity.of(
        "toy", new IdentityKey("toy-sid", VANISHING_SIG, key, Optional.of(key), Optional.empty()));
  }

  private static KeyConfig vanishingKey(String name) {
    return ConfigFixtures.key(
        name, VANISHING_KEY, name + "-kid", KeyState.ACTIVE, Optional.empty());
  }

  @Nested
  class Startup {

    @ParameterizedTest(name = "{0} {1}")
    @CsvSource({"Mac, HmacSHA256", "MessageDigest, SHA-256", "Cipher, AES/GCM/NoPadding"})
    void refuses_when_a_suite_hash_or_the_wrap_aead_is_missing(String type, String algorithm) {
      try (var _ = HiddenAlgorithm.hide(type, algorithm)) {
        assertRefused(builder().key(LOCAL), type + " " + algorithm + MISSING);
      }
    }

    @Test
    void refuses_when_the_local_wrappers_hkdf_is_missing() {
      try (var _ = HiddenAlgorithm.hide("KDF", "HKDF-SHA256")) {
        assertRefused(
            builder().key(LOCAL),
            "key wrapper LOCAL-HKDF-SHA256 is unavailable: KDF HKDF-SHA256"
                + MISSING
                + REMOVE_KEYS);
      }
    }

    @Test
    void refuses_when_an_enabled_built_in_cipher_is_missing() {
      try (var _ = HiddenAlgorithm.hide(CIPHER, CHACHA)) {
        assertRefused(
            builder().key(LOCAL),
            "data cipher "
                + Ciphers.CHACHA20_POLY1305
                + " is unavailable: "
                + CIPHER
                + " "
                + CHACHA
                + MISSING
                + LEAVE_IT_OUT);
      }
    }

    @Test
    void a_cipher_left_out_of_allow_ciphers_is_not_checked() {
      try (var _ = HiddenAlgorithm.hide(CIPHER, CHACHA)) {
        var bulla =
            builder()
                .key(LOCAL)
                .allowCipher(Ciphers.AES_256_GCM)
                .allowCipher(Ciphers.AES_256_GCM_SHA384)
                .build();

        assertThat(
                Ops.open(
                        bulla, Envelope.fromBytes(Ops.seal(bulla, plaintext(10), CTX).bytes()), CTX)
                    .value())
            .isEqualTo(plaintext(10));
      }
    }

    @Test
    void refuses_when_a_configured_key_alg_is_missing() {
      try (var _ = HiddenAlgorithm.hide("KEM", ML_KEM_768)) {
        assertRefused(
            builder().key(KEM),
            "key wrapper "
                + KeyAlgs.ML_KEM_768
                + " is unavailable: KEM "
                + ML_KEM_768
                + MISSING
                + REMOVE_KEYS);
      }
    }

    @Test
    void refuses_when_a_configured_signer_scheme_is_missing() {
      try (var _ = HiddenAlgorithm.hide(SIGNATURE, ML_DSA_65)) {
        assertRefused(
            builder().key(LOCAL).signer(writer()).sealSigner("writer"),
            "signature scheme "
                + ML_DSA_65
                + " is unavailable: Signature "
                + ML_DSA_65
                + MISSING
                + REMOVE_IDENTITY_KEYS);
      }
    }

    @Test
    void refuses_an_add_on_cipher_that_reports_its_algorithm_missing() {
      var cipher = new VanishingCipher();
      cipher.available = false;

      assertRefused(
          builder().key(LOCAL).dataCipher(cipher).allowCipher(VANISHING),
          "data cipher VANISHING is unavailable: " + PRIMITIVE_MISSING + LEAVE_IT_OUT);
    }

    @Test
    void a_registered_add_on_cipher_that_is_not_allowed_is_not_checked() {
      var cipher = new VanishingCipher();
      cipher.available = false;

      builder().key(LOCAL).dataCipher(cipher).build();

      assertThat(cipher.checks).hasValue(0);
    }

    @Test
    void refuses_an_add_on_scheme_that_reports_its_algorithm_missing() {
      var scheme = new VanishingScheme();
      scheme.available = false;

      assertRefused(
          builder().key(LOCAL).signatureScheme(scheme).signer(toySigner()),
          "signature scheme VANISHING-SIG is unavailable: "
              + PRIMITIVE_MISSING
              + REMOVE_IDENTITY_KEYS);
    }

    @Test
    void refuses_an_add_on_key_wrapper_that_reports_its_algorithm_missing() {
      var wrapper = new VanishingWrapper();
      wrapper.available = false;

      assertRefused(
          builder().key(LOCAL).keyWrapper(wrapper).key(vanishingKey("v")).sealKeys("a"),
          "key wrapper VANISHING-KEY is unavailable: " + PRIMITIVE_MISSING + REMOVE_KEYS);
    }

    @Test
    void an_add_on_check_that_fails_otherwise_is_refused_without_its_message() {
      var cipher =
          new VanishingCipher() {
            @Override
            public void checkAvailable() {
              throw new IllegalStateException("secret detail");
            }
          };

      assertRefused(
          builder().key(LOCAL).dataCipher(cipher).allowCipher(VANISHING),
          "data cipher VANISHING failed its availability check" + LEAVE_IT_OUT);
    }

    @Test
    void an_add_on_check_that_reports_no_message_is_refused_without_printing_null() {
      var cipher =
          new VanishingCipher() {
            @Override
            public void checkAvailable() {
              throw new ConfigurationException(null);
            }
          };

      assertRefused(
          builder().key(LOCAL).dataCipher(cipher).allowCipher(VANISHING),
          "data cipher VANISHING is unavailable" + LEAVE_IT_OUT);
    }

    @Test
    void an_add_on_whose_native_library_will_not_link_is_reported_unavailable() {
      var cipher =
          new VanishingCipher() {
            @Override
            public void checkAvailable() {
              throw new UnsatisfiedLinkError("no libaegis in java.library.path");
            }
          };

      assertRefused(
          builder().key(LOCAL).dataCipher(cipher).allowCipher(VANISHING),
          "data cipher VANISHING is unavailable" + LEAVE_IT_OUT);
    }

    // Ruling (Task 26f follow-up, M8): forbidding a key or signer does not skip its check. Like
    // validate, which still decodes a forbidden entry's settings and keys at startup, the check
    // covers every configured entry. A cipher is checked only when it is allowed.
    @Test
    void a_forbidden_key_is_still_checked_like_validate_checks_it() {
      try (var _ = HiddenAlgorithm.hide("KEM", ML_KEM_768)) {
        assertRefused(
            builder().key(LOCAL).key(KEM).sealKeys("a").forbidKid(KEM.kid()),
            "key wrapper "
                + KeyAlgs.ML_KEM_768
                + " is unavailable: KEM "
                + ML_KEM_768
                + MISSING
                + REMOVE_KEYS);
      }
    }

    @Test
    void a_forbidden_verifier_key_is_still_checked_like_its_keys_are_decoded() {
      try (var _ = HiddenAlgorithm.hide(SIGNATURE, ML_DSA_65)) {
        assertRefused(
            builder()
                .key(LOCAL)
                .verifier(
                    ConfigFixtures.verifyOnly(
                        "writer", "writer-sid", ML_DSA_65, EngineFixtures.DSA_65))
                .forbidAlg(ML_DSA_65),
            "signature scheme "
                + ML_DSA_65
                + " is unavailable: Signature "
                + ML_DSA_65
                + MISSING
                + REMOVE_IDENTITY_KEYS);
      }
    }

    @Test
    void checks_each_add_on_once_however_many_entries_use_it() {
      var cipher = new VanishingCipher();
      var scheme = new VanishingScheme();
      var wrapper = new VanishingWrapper();
      byte[] otherKey = new byte[32];
      otherKey[0] = 2;

      builder()
          .key(LOCAL)
          .keyWrapper(wrapper)
          .key(vanishingKey("v1"))
          .key(vanishingKey("v2"))
          .sealKeys("a")
          .dataCipher(cipher)
          .allowCipher(VANISHING)
          .sealCipher(VANISHING)
          .signatureScheme(scheme)
          .signer(toySigner())
          .verifier(Identity.of("toy2", IdentityKey.verifying("toy2-sid", VANISHING_SIG, otherKey)))
          .build();

      assertThat(cipher.checks).hasValue(1);
      assertThat(scheme.checks).hasValue(1);
      assertThat(wrapper.checks).hasValue(1);
    }
  }

  @Nested
  class Open {

    @Test
    void a_built_in_cipher_gone_after_startup_is_a_configuration_error_not_tampering() {
      var bulla = builder().key(LOCAL).sealCipher(Ciphers.CHACHA20_POLY1305).build();
      byte[] envelope = Ops.seal(bulla, plaintext(100), CTX).bytes();

      try (var _ = HiddenAlgorithm.hide(CIPHER, CHACHA)) {
        Envelope envelopeEnv = Envelope.fromBytes(envelope);
        assertConfigurationError(
            () -> Ops.open(bulla, envelopeEnv, CTX), CIPHER + " " + CHACHA + MISSING);
        byte[] more = plaintext(1);
        assertConfigurationError(
            () -> Ops.seal(bulla, more, CTX).bytes(), CIPHER + " " + CHACHA + MISSING);
      }
      assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), CTX).value())
          .isEqualTo(plaintext(100));
    }

    private static Bulla opener(String setup) {
      return switch (setup) {
        case "LOCAL" -> builder().key(LOCAL).build();
        case "LOCAL-signed" -> builder().key(LOCAL).signer(writer()).sealSigner("writer").build();
        default -> builder().key(KEM).build();
      };
    }

    // Every algorithm a built-in wrapper and core use on open, hidden after startup: each is the
    // configuration error naming it, never the generic failure. (Hiding HmacSHA256 alone makes
    // the JDK's HKDF fail inside deriveData, before any lookup, so it is not in the matrix.)
    @ParameterizedTest(name = "{0} without {1} {2}")
    @CsvSource({
      "LOCAL, KDF, HKDF-SHA256",
      "LOCAL, MessageDigest, SHA-256",
      "LOCAL, Cipher, AES/GCM/NoPadding",
      "LOCAL-signed, MessageDigest, SHA-256",
      "LOCAL-signed, Signature, ML-DSA-65",
      "ML-KEM, KDF, HKDF-SHA256",
      "ML-KEM, MessageDigest, SHA-256",
      "ML-KEM, Cipher, AES/GCM/NoPadding",
      "ML-KEM, KEM, ML-KEM-768",
      "ML-KEM, KeyFactory, ML-KEM-768"
    })
    void an_algorithm_gone_after_startup_is_a_configuration_error_on_open(
        String setup, String type, String algorithm) {
      var bulla = opener(setup);
      byte[] envelope = Ops.seal(bulla, plaintext(10), CTX).bytes();

      try (var _ = HiddenAlgorithm.hide(type, algorithm)) {
        Envelope envelopeEnv = Envelope.fromBytes(envelope);
        assertConfigurationError(
            () -> Ops.open(bulla, envelopeEnv, CTX), type + " " + algorithm + MISSING);
      }
    }

    @Test
    void a_real_tag_mismatch_is_still_the_generic_failure() {
      var bulla = builder().key(LOCAL).sealCipher(Ciphers.CHACHA20_POLY1305).build();
      byte[] envelope = Ops.seal(bulla, plaintext(100), CTX).bytes();
      envelope[envelope.length - 1] ^= 1;

      assertOpenFails(bulla, envelope, CTX);
    }

    @Test
    void an_add_on_cipher_gone_after_startup_is_a_configuration_error() {
      var cipher = new VanishingCipher();
      var bulla =
          builder()
              .key(LOCAL)
              .dataCipher(cipher)
              .allowCipher(VANISHING)
              .sealCipher(VANISHING)
              .build();
      byte[] envelope = Ops.seal(bulla, plaintext(100), CTX).bytes();

      cipher.available = false;

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertConfigurationError(() -> Ops.open(bulla, envelopeEnv, CTX), PRIMITIVE_MISSING);
    }

    @Test
    void a_key_alg_gone_after_startup_is_a_configuration_error() {
      var bulla = builder().key(KEM).build();
      byte[] envelope = Ops.seal(bulla, plaintext(10), CTX).bytes();

      try (var _ = HiddenAlgorithm.hide("KEM", ML_KEM_768)) {
        Envelope envelopeEnv = Envelope.fromBytes(envelope);
        assertConfigurationError(
            () -> Ops.open(bulla, envelopeEnv, CTX), "KEM " + ML_KEM_768 + MISSING);
      }
    }

    @Test
    void an_add_on_cipher_error_its_check_does_not_confirm_is_the_generic_failure() {
      var cipher = new VanishingCipher();
      var bulla =
          builder()
              .key(LOCAL)
              .dataCipher(cipher)
              .allowCipher(VANISHING)
              .sealCipher(VANISHING)
              .build();
      byte[] envelope = Ops.seal(bulla, plaintext(100), CTX).bytes();

      cipher.failsOnUse = true;

      assertOpenFails(bulla, envelope, CTX);
    }

    @Test
    void an_add_on_key_alg_gone_after_startup_is_a_configuration_error() {
      var wrapper = new VanishingWrapper();
      var bulla = builder().keyWrapper(wrapper).key(vanishingKey("v")).build();
      byte[] envelope = Ops.seal(bulla, plaintext(10), CTX).bytes();

      wrapper.available = false;

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertConfigurationError(() -> Ops.open(bulla, envelopeEnv, CTX), PRIMITIVE_MISSING);
    }

    @Test
    void an_add_on_key_wrapper_error_its_check_does_not_confirm_is_the_generic_failure() {
      var wrapper = new VanishingWrapper();
      var bulla = builder().keyWrapper(wrapper).key(vanishingKey("v")).build();
      byte[] envelope = Ops.seal(bulla, plaintext(10), CTX).bytes();

      wrapper.failsOnUse = true;

      assertOpenFails(bulla, envelope, CTX);
    }

    @Test
    void a_generic_slot_failure_wins_over_a_missing_key_alg() {
      var bulla = builder().key(KEM).key(LOCAL).sealKeys("k", "a").build();
      byte[] sealed = Ops.seal(bulla, plaintext(10), CTX).bytes();
      byte[] envelope =
          Envelopes.withSlots(
              sealed,
              slots -> {
                var local = slots.get(1);
                return Envelopes.replace(
                    slots, 1, Envelopes.withEk(local, Envelopes.flip(local.ek(), 0)));
              });

      try (var _ = HiddenAlgorithm.hide("KEM", ML_KEM_768)) {
        assertOpenFails(bulla, envelope, CTX);
      }
    }

    @Test
    void a_cipher_gone_mid_stream_poisons_the_stream_with_the_configuration_error()
        throws IOException {
      var bulla = builder().key(LOCAL).sealCipher(Ciphers.CHACHA20_POLY1305).build();
      byte[] envelope = Ops.seal(bulla, plaintext(10_000), CTX).bytes();
      byte[] buffer = new byte[100];
      var opener = bulla.opener(Kind.raw());
      var source = new ByteArrayInputStream(envelope);
      List<Throwable> reads = new ArrayList<>();
      BodyReader<Integer> twice =
          body -> {
            reads.add(catchThrowable(() -> body.read(buffer)));
            reads.add(catchThrowable(() -> body.read(buffer)));
            return reads.size();
          };

      try (var _ = HiddenAlgorithm.hide(CIPHER, CHACHA)) {
        var thrown = catchThrowable(() -> opener.open(CTX, source, twice));

        assertThat(reads.getFirst())
            .isExactlyInstanceOf(ConfigurationException.class)
            .hasMessage(CIPHER + " " + CHACHA + MISSING);
        assertThat(reads.getLast()).isSameAs(reads.getFirst());
        assertThat(thrown).isSameAs(reads.getFirst());
      }
    }

    @Test
    void another_slot_still_opens_when_one_key_alg_is_gone() {
      var bulla = builder().key(KEM).key(LOCAL).sealKeys("k", "a").build();
      byte[] envelope = Ops.seal(bulla, plaintext(10), CTX).bytes();

      try (var _ = HiddenAlgorithm.hide("KEM", ML_KEM_768)) {
        assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), CTX).value())
            .isEqualTo(plaintext(10));
      }
    }

    @Test
    void a_signature_scheme_gone_after_startup_is_a_configuration_error() {
      var bulla = builder().key(LOCAL).signer(writer()).sealSigner("writer").build();
      byte[] envelope = Ops.seal(bulla, plaintext(10), CTX).bytes();

      try (var _ = HiddenAlgorithm.hide(SIGNATURE, ML_DSA_65)) {
        Envelope envelopeEnv = Envelope.fromBytes(envelope);
        assertConfigurationError(
            () -> Ops.open(bulla, envelopeEnv, CTX), "Signature " + ML_DSA_65 + MISSING);
      }
    }

    @Test
    void an_add_on_verifier_error_its_check_does_not_confirm_is_the_generic_failure() {
      var scheme = new VanishingScheme();
      var bulla =
          builder()
              .key(LOCAL)
              .signatureScheme(scheme)
              .signer(toySigner())
              .sealSigner("toy")
              .build();
      byte[] envelope = Ops.seal(bulla, plaintext(10), CTX).bytes();

      scheme.failsOnUse = true;

      assertOpenFails(bulla, envelope, CTX);
    }

    @Test
    void endorsing_for_a_trusted_signers_envelope_whose_scheme_is_gone_is_a_configuration_error() {
      var scheme = new VanishingScheme();
      var bulla =
          builder()
              .key(LOCAL)
              .signatureScheme(scheme)
              .signer(toySigner())
              .sealSigner("toy")
              .build();
      byte[] envelope = Ops.seal(bulla, plaintext(10), CTX).bytes();

      ByteSealer<Context> sealer = bulla.sealer(Kind.raw());
      scheme.available = false;

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertConfigurationError(
          () -> sealer.endorse(CTX, envelopeEnv, "restored from backup"), PRIMITIVE_MISSING);
    }

    @Test
    void an_add_on_verifier_gone_after_startup_is_a_configuration_error() {
      var scheme = new VanishingScheme();
      var bulla =
          builder()
              .key(LOCAL)
              .signatureScheme(scheme)
              .signer(toySigner())
              .sealSigner("toy")
              .build();
      byte[] envelope = Ops.seal(bulla, plaintext(10), CTX).bytes();

      scheme.available = false;

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertConfigurationError(() -> Ops.open(bulla, envelopeEnv, CTX), PRIMITIVE_MISSING);
    }
  }
}
