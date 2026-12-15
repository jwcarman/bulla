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
import static org.jwcarman.bulla.EngineFixtures.DSA_44;
import static org.jwcarman.bulla.EngineFixtures.DSA_65;
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.withSignatures;
import static org.jwcarman.bulla.EngineFixtures.withState;
import static org.jwcarman.bulla.EngineFixtures.writer;
import static org.jwcarman.bulla.EngineFixtures.writerVerifier;

import java.util.Set;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.ScriptedKeyWrapper.Outcome;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.internal.header.DataSection;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.Slot;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ReencryptTest {

  private static final byte[] PLAINTEXT = plaintext(10_000);
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final KeyConfig X = ConfigFixtures.local("x");
  private static final Identity OTHER =
      ConfigFixtures.signer("other", "other-sid", "ML-DSA-65", DSA_65_OTHER);
  private static final Identity SEALING =
      ConfigFixtures.signer("sealing", "sealing-sid", "ML-DSA-44", DSA_44);
  private static final Staleness CURRENT = new Staleness.Current();

  private static void assertGeneric(ThrowingCallable call) {
    assertThatThrownBy(call)
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage(OPEN_FAILURE)
        .hasNoCause();
  }

  private static Header header(byte[] envelope) {
    return Envelopes.header(envelope);
  }

  @Nested
  class Data_layer {

    @Test
    void reencrypt_changes_cipher_and_body() {
      byte[] envelope =
          builder()
              .key(A)
              .sealCipher(Ciphers.CHACHA20_POLY1305)
              .build()
              .seal(PLAINTEXT, CTX)
              .bytes();
      var bulla = builder().key(A).build();

      byte[] fresh = bulla.reencrypt(Envelope.fromBytes(envelope), CTX).bytes();

      DataSection before = header(envelope).data();
      DataSection after = header(fresh).data();
      assertThat(after.enc()).isEqualTo(Ciphers.AES_256_GCM);
      assertThat(after.frameSize()).isEqualTo(65_536);
      assertThat(after.commit()).isNotEqualTo(before.commit());
      assertThat(after.noncePrefix()).isNotEqualTo(before.noncePrefix());
      assertThat(Envelopes.body(fresh)).isNotEqualTo(Envelopes.body(envelope));
      Opened<byte[]> opened = bulla.open(Envelope.fromBytes(fresh), CTX);
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.staleness()).isEqualTo(CURRENT);
    }

    @Test
    void a_new_data_key_every_time() {
      var bulla = builder().key(A).build();
      byte[] envelope = bulla.seal(PLAINTEXT, CTX).bytes();

      byte[] once = bulla.reencrypt(Envelope.fromBytes(envelope), CTX).bytes();
      byte[] twice = bulla.reencrypt(Envelope.fromBytes(envelope), CTX).bytes();

      assertThat(header(once).data().commit()).isNotEqualTo(header(twice).data().commit());
      assertThat(header(once).data().commit()).isNotEqualTo(header(envelope).data().commit());
    }

    @Test
    void slots_are_rebuilt_for_the_sealing_keys_only() {
      byte[] envelope =
          builder().key(A).key(B).sealKeys("a", "b").build().seal(PLAINTEXT, CTX).bytes();
      var bulla = builder().key(withState(A, KeyState.DECRYPT_ONLY)).key(B).sealKeys("b").build();

      byte[] fresh = bulla.reencrypt(Envelope.fromBytes(envelope), CTX).bytes();

      assertThat(header(fresh).slots()).extracting(Slot::kid).containsExactly("b-kid");
      assertThat(bulla.open(Envelope.fromBytes(fresh), CTX).staleness()).isEqualTo(CURRENT);
    }

    static Stream<Arguments> sealFailures() {
      return Stream.of(
          Arguments.of(Outcome.UNAVAILABLE, KeyServiceUnavailableException.class),
          Arguments.of(Outcome.UNUSABLE, KeyUnusableException.class));
    }

    @ParameterizedTest
    @MethodSource("sealFailures")
    void a_key_service_failure_while_wrapping_surfaces_unchanged(
        Outcome outcome, Class<? extends Throwable> expected) {
      byte[] envelope = builder().key(A).build().seal(PLAINTEXT, CTX).bytes();
      var backend = new ScriptedKeyWrapper().failOnSeal(outcome);
      var bulla =
          builder()
              .key(A)
              .key(ScriptedKeyWrapper.key("s"))
              .sealKeys("s")
              .keyWrapper(backend)
              .build();

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertThatThrownBy(() -> bulla.reencrypt(envelopeEnv, CTX).bytes())
          .isExactlyInstanceOf(expected);
    }

    @Test
    void a_tampered_body_fails_generically() {
      var bulla = builder().key(A).build();
      byte[] envelope = bulla.seal(PLAINTEXT, CTX).bytes();
      byte[] tampered = Envelopes.flip(envelope, envelope.length - 1);

      Envelope tamperedEnv = Envelope.fromBytes(tampered);
      assertGeneric(() -> bulla.reencrypt(tamperedEnv, CTX).bytes());
    }

    @Test
    void a_wrong_context_fails_generically() {
      var bulla = builder().key(A).build();
      byte[] envelope = bulla.seal(PLAINTEXT, CTX).bytes();

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertGeneric(() -> bulla.reencrypt(envelopeEnv, OTHER_CTX).bytes());
    }
  }

  @Nested
  class Foreign_slots {

    private final byte[] envelope =
        builder().key(A).key(X).sealKeys("a", "x").build().seal(PLAINTEXT, CTX).bytes();
    private final Bulla bulla = builder().key(A).build();

    @Test
    void reencrypt_refuses_foreign_slots_without_drop() {
      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertThatThrownBy(() -> bulla.reencrypt(envelopeEnv, CTX).bytes())
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "the envelope has slots for keys not configured here, which a new data key would"
                  + " lose; pass RewrapOption.DROP_FOREIGN to drop them")
          .hasNoCause();
    }

    @Test
    void foreign_slots_are_only_reported_after_the_header_authenticates() {
      byte[] tampered = Envelopes.tamperedNonce(envelope);

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertGeneric(() -> bulla.reencrypt(envelopeEnv, OTHER_CTX).bytes());
      Envelope tamperedEnv = Envelope.fromBytes(tampered);
      assertGeneric(() -> bulla.reencrypt(tamperedEnv, CTX).bytes());
    }

    @Test
    void drop_foreign_lets_it_through() {
      byte[] fresh =
          bulla.reencrypt(Envelope.fromBytes(envelope), CTX, RewrapOption.DROP_FOREIGN).bytes();

      assertThat(header(fresh).slots()).extracting(Slot::kid).containsExactly("a-kid");
      assertThat(bulla.open(Envelope.fromBytes(fresh), CTX).value()).isEqualTo(PLAINTEXT);
    }
  }

  @Nested
  class Signatures {

    private final byte[] signed =
        builder().key(A).signer(writer()).sealSigner("writer").build().seal(PLAINTEXT, CTX).bytes();

    @Test
    void a_signed_envelope_is_resigned_by_its_identitys_signing_key() {
      var rotated =
          Identity.of(
              "writer",
              ConfigFixtures.signingKey("other-sid", "ML-DSA-65", DSA_65_OTHER),
              ConfigFixtures.verifyingKey("writer-sid", "ML-DSA-65", DSA_65));
      var bulla = builder().key(A).signer(rotated).signer(SEALING).sealSigner("sealing").build();

      byte[] fresh = bulla.reencrypt(Envelope.fromBytes(signed), CTX).bytes();

      assertThat(bulla.open(Envelope.fromBytes(fresh), CTX).writer())
          .isEqualTo(new Writer.Signed("writer", "other-sid", "ML-DSA-65"));
    }

    @Test
    void a_signed_envelope_from_a_verifier_identity_is_not_resigned_by_another() {
      var bulla =
          builder().key(A).verifier(writerVerifier()).signer(OTHER).sealSigner("other").build();

      Envelope signedEnv = Envelope.fromBytes(signed);
      assertThatThrownBy(() -> bulla.reencrypt(signedEnv, CTX).bytes())
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "a signed envelope cannot be reencrypted here: its writer is not a signer identity"
                  + " of this service")
          .hasNoCause();
    }

    @Test
    void an_untrusted_signature_fails_generically() {
      var bulla = builder().key(A).signer(OTHER).sealSigner("other").build();

      Envelope signedEnv = Envelope.fromBytes(signed);
      assertGeneric(() -> bulla.reencrypt(signedEnv, CTX).bytes());
    }

    @Test
    void a_stale_cipher_on_a_value_this_service_cannot_re_sign_reports_reencrypt_that_is_refused() {
      byte[] oldCipher =
          builder()
              .key(A)
              .signer(writer())
              .sealSigner("writer")
              .sealCipher(Ciphers.CHACHA20_POLY1305)
              .build()
              .seal(PLAINTEXT, CTX)
              .bytes();
      var bulla = builder().key(A).verifier(writerVerifier()).build();

      assertThat(bulla.open(Envelope.fromBytes(oldCipher), CTX).staleness())
          .isEqualTo(new Staleness.Stale(Set.of(Reason.CIPHER)));
      Envelope oldCipherEnv = Envelope.fromBytes(oldCipher);
      assertThatThrownBy(() -> bulla.reencrypt(oldCipherEnv, CTX).bytes())
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "a signed envelope cannot be reencrypted here: its writer is not a signer identity"
                  + " of this service")
          .hasNoCause();
    }

    @Test
    void an_unsigned_envelope_stays_unsigned() {
      byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX).bytes();
      var bulla = builder().key(A).signer(writer()).sealSigner("writer").build();

      byte[] fresh = bulla.reencrypt(Envelope.fromBytes(unsigned), CTX).bytes();

      assertThat(header(fresh).signature()).isEqualTo(new SignatureSection.Absent());
    }

    @Test
    void unsigned_onto_a_required_key_is_refused() {
      byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX).bytes();
      var backend = new ScriptedKeyWrapper();
      var bulla =
          builder()
              .key(A)
              .key(withSignatures(ScriptedKeyWrapper.key("s"), SignaturePolicy.REQUIRED))
              .sealKeys("s")
              .keyWrapper(backend)
              .signer(writer())
              .sealSigner("writer")
              .build();

      Envelope unsignedEnv = Envelope.fromBytes(unsigned);
      assertThatThrownBy(() -> bulla.reencrypt(unsignedEnv, CTX).bytes())
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "unsigned envelope cannot be reencrypted onto a key that requires signatures;"
                  + " attest it first")
          .hasNoCause();
      assertThat(backend.newKwkCalls()).isZero();
    }
  }
}
