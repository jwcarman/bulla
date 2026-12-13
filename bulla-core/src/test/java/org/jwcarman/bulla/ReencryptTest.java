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
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.withSignatures;
import static org.jwcarman.bulla.EngineFixtures.withState;
import static org.jwcarman.bulla.EngineFixtures.writer;

import java.util.Set;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Staleness.Fix;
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
  private static final SignerConfig OTHER =
      ConfigFixtures.signer("other", "other-sid", "ML-DSA-65", DSA_65_OTHER);
  private static final Staleness CURRENT = new Staleness(false, Fix.NONE, Set.of());

  private static void assertGeneric(ThrowingCallable call) {
    assertThatThrownBy(call)
        .isExactlyInstanceOf(EnvelopeOpenException.class)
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
          builder().key(A).sealCipher(Ciphers.CHACHA20_POLY1305).build().seal(PLAINTEXT, CTX);
      var bulla = builder().key(A).frameSize(8192).build();

      byte[] fresh = bulla.reencrypt(envelope, CTX);

      DataSection before = header(envelope).data();
      DataSection after = header(fresh).data();
      assertThat(after.enc()).isEqualTo(Ciphers.AES_256_GCM);
      assertThat(after.frameSize()).isEqualTo(8192);
      assertThat(after.commit()).isNotEqualTo(before.commit());
      assertThat(after.noncePrefix()).isNotEqualTo(before.noncePrefix());
      assertThat(Envelopes.body(fresh)).isNotEqualTo(Envelopes.body(envelope));
      Opened opened = bulla.open(fresh, CTX);
      assertThat(opened.bytes()).isEqualTo(PLAINTEXT);
      assertThat(opened.staleness()).isEqualTo(CURRENT);
    }

    @Test
    void a_new_data_key_every_time() {
      var bulla = builder().key(A).build();
      byte[] envelope = bulla.seal(PLAINTEXT, CTX);

      byte[] once = bulla.reencrypt(envelope, CTX);
      byte[] twice = bulla.reencrypt(envelope, CTX);

      assertThat(header(once).data().commit()).isNotEqualTo(header(twice).data().commit());
      assertThat(header(once).data().commit()).isNotEqualTo(header(envelope).data().commit());
    }

    @Test
    void slots_are_rebuilt_for_the_sealing_keys_only() {
      byte[] envelope = builder().key(A).key(B).sealKeys("a", "b").build().seal(PLAINTEXT, CTX);
      var bulla = builder().key(withState(A, KeyState.DECRYPT_ONLY)).key(B).sealKeys("b").build();

      byte[] fresh = bulla.reencrypt(envelope, CTX);

      assertThat(header(fresh).slots()).extracting(Slot::kid).containsExactly("b-kid");
      assertThat(bulla.open(fresh, CTX).staleness()).isEqualTo(CURRENT);
    }

    @Test
    void a_tampered_body_fails_generically() {
      var bulla = builder().key(A).build();
      byte[] envelope = bulla.seal(PLAINTEXT, CTX);
      byte[] tampered = Envelopes.flip(envelope, envelope.length - 1);

      assertGeneric(() -> bulla.reencrypt(tampered, CTX));
    }

    @Test
    void a_wrong_context_fails_generically() {
      var bulla = builder().key(A).build();
      byte[] envelope = bulla.seal(PLAINTEXT, CTX);

      assertGeneric(() -> bulla.reencrypt(envelope, OTHER_CTX));
    }

    @Test
    void a_detached_header_is_refused() {
      var bulla = builder().key(A).build();
      byte[] header = bulla.sealDetached(PLAINTEXT, CTX).header();

      assertGeneric(() -> bulla.reencrypt(header, CTX));
    }
  }

  @Nested
  class Foreign_slots {

    private final byte[] envelope =
        builder().key(A).key(X).sealKeys("a", "x").build().seal(PLAINTEXT, CTX);
    private final Bulla bulla = builder().key(A).build();

    @Test
    void reencrypt_refuses_foreign_slots_without_drop() {
      assertThatThrownBy(() -> bulla.reencrypt(envelope, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "the envelope has slots for keys not configured here, which a new data key would"
                  + " lose; pass Slots.DROP_FOREIGN to drop them")
          .hasNoCause();
    }

    @Test
    void drop_foreign_lets_it_through() {
      byte[] fresh = bulla.reencrypt(envelope, CTX, Set.of(Slots.DROP_FOREIGN));

      assertThat(header(fresh).slots()).extracting(Slot::kid).containsExactly("a-kid");
      assertThat(bulla.open(fresh, CTX).bytes()).isEqualTo(PLAINTEXT);
    }
  }

  @Nested
  class Signatures {

    private final byte[] signed =
        builder().key(A).signer(writer()).sealSigner("writer").build().seal(PLAINTEXT, CTX);

    @Test
    void a_signed_envelope_is_resigned_by_the_current_signer() {
      var bulla = builder().key(A).signer(writer()).signer(OTHER).sealSigner("other").build();

      byte[] fresh = bulla.reencrypt(signed, CTX);

      assertThat(bulla.open(fresh, CTX).writer())
          .isEqualTo(new Writer.Signed("other-sid", "ML-DSA-65"));
    }

    @Test
    void a_signed_envelope_needs_a_seal_signer() {
      var bulla = builder().key(A).signer(writer()).build();

      assertThatThrownBy(() -> bulla.reencrypt(signed, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("a signed envelope cannot be reencrypted without a seal signer")
          .hasNoCause();
    }

    @Test
    void an_untrusted_signature_fails_generically() {
      var bulla = builder().key(A).signer(OTHER).sealSigner("other").build();

      assertGeneric(() -> bulla.reencrypt(signed, CTX));
    }

    @Test
    void an_unsigned_envelope_stays_unsigned() {
      byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX);
      var bulla = builder().key(A).signer(writer()).sealSigner("writer").build();

      byte[] fresh = bulla.reencrypt(unsigned, CTX);

      assertThat(header(fresh).signature()).isEqualTo(new SignatureSection.Absent());
    }

    @Test
    void unsigned_onto_a_required_key_is_refused() {
      byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX);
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

      assertThatThrownBy(() -> bulla.reencrypt(unsigned, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "unsigned envelope cannot be reencrypted onto a key that requires signatures; use"
                  + " attest or migrate")
          .hasNoCause();
      assertThat(backend.newKwkCalls()).isZero();
    }
  }
}
