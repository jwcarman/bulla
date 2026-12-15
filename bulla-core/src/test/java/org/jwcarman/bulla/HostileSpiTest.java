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
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.assertOpenFails;
import static org.jwcarman.bulla.EngineFixtures.builder;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.internal.header.Header;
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

/** Add-ons that misbehave after startup: core must contain every failure. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HostileSpiTest {

  private static final KeyConfig LOCAL = ConfigFixtures.local("a");
  private static final String CIPHER = "HOSTILE";
  private static final String SCHEME = "HOSTILE-SIG";
  private static final String WRAPPER = "HOSTILE-KW";
  private static final byte[] KEY = new byte[32];

  /** How a hostile call misbehaves. */
  enum Misbehaviour {
    THROWS,
    SNEAKY,
    WRONG_LENGTH,
    NULL
  }

  /** A correct toy cipher until told to misbehave. */
  private static final class HostileCipher implements DataCipher {

    private final ToyCipher toy = ToyCipher.wide(CIPHER);
    private volatile Misbehaviour onSeal;
    private volatile Misbehaviour onOpen;

    @Override
    public String id() {
      return CIPHER;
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
    public byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
      return misbehave(onSeal, toy.seal(key, nonce, plaintext, aad));
    }

    @Override
    public byte[] open(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad)
        throws AuthenticationException {
      return misbehave(onOpen, toy.open(key, nonce, ciphertext, aad));
    }
  }

  /** A correct toy scheme until told to misbehave. */
  private static final class HostileScheme implements SignatureScheme {

    private final ToyScheme toy = new ToyScheme(SCHEME, 64);
    private final AtomicInteger verifies = new AtomicInteger();
    private volatile Misbehaviour onSign;
    private volatile Misbehaviour onVerify;
    private volatile Misbehaviour onSignerFactory;
    private volatile Misbehaviour onVerifierFactory;
    private volatile boolean refuseVerify;

    @Override
    public String alg() {
      return SCHEME;
    }

    @Override
    public int maxSignatureLength() {
      return 64;
    }

    @Override
    public Signer signer(byte[] encodedPrivateKey) {
      var signer = toy.signer(encodedPrivateKey);
      return factory(onSignerFactory, message -> misbehave(onSign, signer.sign(message)));
    }

    @Override
    public Verifier verifier(byte[] encodedPublicKey) {
      var verifier = toy.verifier(encodedPublicKey);
      return factory(
          onVerifierFactory,
          (message, signature) -> {
            verifies.incrementAndGet();
            throwIf(onVerify);
            return !refuseVerify && verifier.verify(message, signature);
          });
    }
  }

  /** Misbehaves in place of returning a freshly made signer or verifier. */
  private static <T> T factory(Misbehaviour misbehaviour, T made) {
    throwIf(misbehaviour);
    return misbehaviour == Misbehaviour.NULL ? null : made;
  }

  /** Throws for THROWS (unchecked) and SNEAKY (an undeclared checked exception). */
  private static void throwIf(Misbehaviour misbehaviour) {
    if (misbehaviour == Misbehaviour.THROWS) {
      throw new IllegalStateException("hostile secret");
    }
    if (misbehaviour == Misbehaviour.SNEAKY) {
      Sneaky.raise(new GeneralSecurityException("hostile secret"));
    }
  }

  private static byte[] misbehave(Misbehaviour misbehaviour, byte[] result) {
    if (misbehaviour == null) {
      return result;
    }
    throwIf(misbehaviour);
    return misbehaviour == Misbehaviour.WRONG_LENGTH
        ? Arrays.copyOf(result, result.length + 1)
        : null;
  }

  private static Identity signer() {
    return Identity.of(
        "w", new IdentityKey("w-sid", SCHEME, KEY, Optional.of(KEY), Optional.empty()));
  }

  /** A LOCAL wrapper under an add-on id, correct until told to misbehave. */
  private static final class HostileWrapper implements KeyWrapper {

    private final KeyWrapper local = new LocalHkdfKeyWrapper();
    private volatile Misbehaviour onNew;
    private volatile Misbehaviour onRecover;
    private volatile Misbehaviour onValidateFields;

    @Override
    public String alg() {
      return WRAPPER;
    }

    @Override
    public SuiteHash hash() {
      return SuiteHash.SHA_256;
    }

    @Override
    public NewKwk newKwk(KeyRef key, BindHash bind) {
      throwIf(onNew);
      return local.newKwk(key, bind);
    }

    @Override
    public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
      throwIf(onRecover);
      return local.recoverKwk(key, fields, bind);
    }

    @Override
    public void validate(KeyRef key) {
      local.validate(key);
    }

    @Override
    public void validateFields(Fields fields) {
      throwIf(onValidateFields);
      local.validateFields(fields);
    }
  }

  private static Bulla wrapped(HostileWrapper wrapper) {
    return builder()
        .keyWrapper(wrapper)
        .key(ConfigFixtures.key("h", WRAPPER, "h-kid", KeyState.ACTIVE, Optional.empty()))
        .build();
  }

  private static BullaBuilder hostile(HostileCipher cipher, HostileScheme scheme) {
    return builder()
        .key(LOCAL)
        .dataCipher(cipher)
        .allowCipher(CIPHER)
        .sealCipher(CIPHER)
        .signatureScheme(scheme)
        .signer(signer())
        .sealSigner("w");
  }

  private static void assertRefused(BullaBuilder builder, String message) {
    assertThatThrownBy(builder::build)
        .isExactlyInstanceOf(ConfigurationException.class)
        .hasMessage(message)
        .hasNoCause();
  }

  @Nested
  class Data_ciphers {

    @ParameterizedTest
    @EnumSource(Misbehaviour.class)
    void hostile_cipher_exceptions_and_lengths_fail_generically(Misbehaviour misbehaviour) {
      var cipher = new HostileCipher();
      var bulla = hostile(cipher, new HostileScheme()).build();
      byte[] envelope = Ops.seal(bulla, new byte[] {1, 2, 3}, CTX).bytes();
      cipher.onOpen = misbehaviour;

      assertOpenFails(bulla, envelope, CTX);
    }

    @ParameterizedTest
    @EnumSource(Misbehaviour.class)
    void a_cipher_misbehaving_at_startup_fails_its_self_test(Misbehaviour misbehaviour) {
      var cipher = new HostileCipher();
      cipher.onOpen = misbehaviour;

      assertRefused(
          hostile(cipher, new HostileScheme()), "data cipher HOSTILE failed its startup self-test");
    }

    @ParameterizedTest
    @EnumSource(
        value = Misbehaviour.class,
        names = {"WRONG_LENGTH", "NULL"})
    void a_wrong_seal_output_is_an_illegal_state_naming_the_cipher(Misbehaviour misbehaviour) {
      var cipher = new HostileCipher();
      var bulla = hostile(cipher, new HostileScheme()).build();
      cipher.onSeal = misbehaviour;
      byte[] plaintext = {1, 2, 3};

      assertThatThrownBy(() -> Ops.seal(bulla, plaintext, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("data cipher HOSTILE returned the wrong length")
          .hasNoCause();
    }
  }

  @Nested
  class Seal_path {

    @Test
    void an_undeclared_checked_exception_from_a_cipher_seal_is_contained() {
      var cipher = new HostileCipher();
      var bulla = hostile(cipher, new HostileScheme()).build();
      cipher.onSeal = Misbehaviour.SNEAKY;
      byte[] plaintext = {1};

      assertThatThrownBy(() -> Ops.seal(bulla, plaintext, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("data cipher HOSTILE failed to seal")
          .hasNoCause();
    }

    @Test
    void an_unchecked_exception_from_a_cipher_seal_passes_through() {
      var cipher = new HostileCipher();
      var bulla = hostile(cipher, new HostileScheme()).build();
      cipher.onSeal = Misbehaviour.THROWS;
      byte[] plaintext = {1};

      assertThatThrownBy(() -> Ops.seal(bulla, plaintext, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("hostile secret");
    }

    @Test
    void an_undeclared_checked_exception_from_signing_is_contained() {
      var scheme = new HostileScheme();
      var bulla = hostile(new HostileCipher(), scheme).build();
      scheme.onSign = Misbehaviour.SNEAKY;
      byte[] plaintext = {1};

      assertThatThrownBy(() -> Ops.seal(bulla, plaintext, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("signature scheme HOSTILE-SIG failed to sign")
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(
        value = Misbehaviour.class,
        names = {"THROWS", "SNEAKY"})
    void new_fields_the_wrapper_itself_refuses_are_an_illegal_state(Misbehaviour misbehaviour) {
      var wrapper = new HostileWrapper();
      var bulla = wrapped(wrapper);
      wrapper.onValidateFields = misbehaviour;
      byte[] plaintext = {1};

      assertThatThrownBy(() -> Ops.seal(bulla, plaintext, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("key wrapper HOSTILE-KW returned fields it does not accept")
          .hasNoCause();
    }

    @Test
    void an_undeclared_checked_exception_from_wrapping_is_contained() {
      var wrapper = new HostileWrapper();
      var bulla = wrapped(wrapper);
      wrapper.onNew = Misbehaviour.SNEAKY;
      byte[] plaintext = {1};

      assertThatThrownBy(() -> Ops.seal(bulla, plaintext, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("key wrapper HOSTILE-KW failed to wrap")
          .hasNoCause();
    }
  }

  @Nested
  class Key_wrappers {

    @Test
    void a_correct_add_on_wrapper_round_trips() {
      var bulla = wrapped(new HostileWrapper());

      assertThat(
              Ops.open(bulla, Envelope.fromBytes(Ops.seal(bulla, new byte[] {7}, CTX).bytes()), CTX)
                  .value())
          .containsExactly(7);
    }

    @ParameterizedTest
    @EnumSource(
        value = Misbehaviour.class,
        names = {"THROWS", "SNEAKY"})
    void a_throwing_recover_fails_generically(Misbehaviour misbehaviour) {
      var wrapper = new HostileWrapper();
      var bulla = wrapped(wrapper);
      byte[] envelope = Ops.seal(bulla, new byte[] {1}, CTX).bytes();
      wrapper.onRecover = misbehaviour;

      assertOpenFails(bulla, envelope, CTX);
    }

    @ParameterizedTest
    @EnumSource(
        value = Misbehaviour.class,
        names = {"THROWS", "SNEAKY"})
    void a_throwing_field_check_fails_generically(Misbehaviour misbehaviour) {
      var wrapper = new HostileWrapper();
      var bulla = wrapped(wrapper);
      byte[] envelope = Ops.seal(bulla, new byte[] {1}, CTX).bytes();
      wrapper.onValidateFields = misbehaviour;

      assertOpenFails(bulla, envelope, CTX);
    }
  }

  @Nested
  class Signature_schemes {

    @ParameterizedTest
    @EnumSource(
        value = Misbehaviour.class,
        names = {"THROWS", "SNEAKY"})
    void a_throwing_verifier_fails_generically(Misbehaviour misbehaviour) {
      var scheme = new HostileScheme();
      var bulla = hostile(new HostileCipher(), scheme).build();
      byte[] envelope = Ops.seal(bulla, new byte[] {1}, CTX).bytes();
      scheme.onVerify = misbehaviour;

      assertOpenFails(bulla, envelope, CTX);
    }

    @ParameterizedTest
    @EnumSource(
        value = Misbehaviour.class,
        names = {"THROWS", "SNEAKY"})
    void a_probe_whose_verifier_throws_is_a_key_mismatch(Misbehaviour misbehaviour) {
      var scheme = new HostileScheme();
      scheme.onVerify = misbehaviour;

      assertRefused(
          hostile(new HostileCipher(), scheme),
          "signer 'w': key 'w-sid': private-key does not match public-key");
    }

    @Test
    void a_refusing_verifier_fails_generically() {
      var scheme = new HostileScheme();
      var bulla = hostile(new HostileCipher(), scheme).build();
      byte[] envelope = Ops.seal(bulla, new byte[] {1}, CTX).bytes();
      scheme.refuseVerify = true;

      assertOpenFails(bulla, envelope, CTX);
    }

    @ParameterizedTest
    @EnumSource(
        value = Misbehaviour.class,
        names = {"WRONG_LENGTH", "NULL"})
    void a_wrong_signature_on_seal_is_an_illegal_state(Misbehaviour misbehaviour) {
      var scheme = new HostileScheme();
      var bulla = hostile(new HostileCipher(), scheme).build();
      scheme.onSign = misbehaviour;
      byte[] plaintext = {1};

      assertThatThrownBy(() -> Ops.seal(bulla, plaintext, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("signature scheme HOSTILE-SIG returned a signature of the wrong length")
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(Misbehaviour.class)
    void a_misbehaving_startup_probe_is_a_key_mismatch(Misbehaviour misbehaviour) {
      var scheme = new HostileScheme();
      scheme.onSign = misbehaviour;

      assertRefused(
          hostile(new HostileCipher(), scheme),
          "signer 'w': key 'w-sid': private-key does not match public-key");
    }

    @Test
    void a_probe_that_does_not_verify_is_a_key_mismatch() {
      var scheme = new HostileScheme();
      scheme.refuseVerify = true;

      assertRefused(
          hostile(new HostileCipher(), scheme),
          "signer 'w': key 'w-sid': private-key does not match public-key");
    }

    @ParameterizedTest
    @EnumSource(
        value = Misbehaviour.class,
        names = {"THROWS", "SNEAKY", "NULL"})
    void a_misbehaving_signer_factory_is_an_invalid_private_key(Misbehaviour misbehaviour) {
      var scheme = new HostileScheme();
      scheme.onSignerFactory = misbehaviour;

      assertRefused(
          hostile(new HostileCipher(), scheme),
          "signer 'w': key 'w-sid': private-key is not a valid HOSTILE-SIG key");
    }

    @ParameterizedTest
    @EnumSource(
        value = Misbehaviour.class,
        names = {"THROWS", "SNEAKY", "NULL"})
    void a_misbehaving_verifier_factory_is_an_invalid_public_key(Misbehaviour misbehaviour) {
      var scheme = new HostileScheme();
      scheme.onVerifierFactory = misbehaviour;

      assertRefused(
          hostile(new HostileCipher(), scheme),
          "signer 'w': key 'w-sid': public-key is not a valid HOSTILE-SIG key");
    }
  }

  @Nested
  class Ordering {

    @Test
    void no_add_on_code_runs_before_header_mac() {
      var toy = ToyCipher.wide(CIPHER);
      var scheme = new HostileScheme();
      var bulla =
          builder()
              .key(LOCAL)
              .dataCipher(toy)
              .allowCipher(CIPHER)
              .sealCipher(CIPHER)
              .signatureScheme(scheme)
              .signer(signer())
              .sealSigner("w")
              .build();
      byte[] envelope = Ops.seal(bulla, new byte[] {1, 2, 3}, CTX).bytes();
      Header header = Envelopes.header(envelope);
      byte[] broken =
          Envelopes.withHeader(
              envelope,
              new Header(
                  header.headerVersion(),
                  header.data(),
                  header.slots(),
                  header.signature(),
                  Envelopes.flip(header.hdrMac(), 0)));
      int cipherCalls = toy.calls();
      int verifies = scheme.verifies.get();

      assertOpenFails(bulla, broken, CTX);
      assertThat(toy.calls()).isEqualTo(cipherCalls);
      assertThat(scheme.verifies).hasValue(verifies);
    }
  }
}
