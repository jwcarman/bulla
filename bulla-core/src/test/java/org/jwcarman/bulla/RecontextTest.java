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
import static org.jwcarman.bulla.EngineFixtures.DSA_65;
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.assertOpenFails;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.writer;
import static org.jwcarman.bulla.EngineFixtures.writerVerifier;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.SignatureSection;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RecontextTest {

  private static final byte[] PLAINTEXT = plaintext(5_000);
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig X = ConfigFixtures.local("x");
  private static final Identity OTHER =
      ConfigFixtures.signer("other", "other-sid", "ML-DSA-65", DSA_65_OTHER);

  private static void assertGeneric(ThrowingCallable call) {
    assertThatThrownBy(call)
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage(OPEN_FAILURE)
        .hasNoCause();
  }

  private static Header header(byte[] envelope) {
    return Envelopes.header(envelope);
  }

  private static SignatureSection.Present signature(byte[] envelope) {
    return (SignatureSection.Present) header(envelope).signature();
  }

  @Nested
  class Slots_and_data {

    @Test
    void recontext_keeps_every_slot_and_old_context_fails() {
      byte[] envelope =
          builder().key(A).key(X).sealKeys("a", "x").build().seal(PLAINTEXT, CTX).bytes();
      var backend = new ScriptedKeyWrapper();
      var bulla = builder().key(A).keyWrapper(backend).build();

      byte[] moved = bulla.recontext(Envelope.fromBytes(envelope), CTX, OTHER_CTX).bytes();

      assertThat(header(moved).slots()).isEqualTo(header(envelope).slots());
      assertThat(header(moved).data()).isEqualTo(header(envelope).data());
      assertThat(header(moved).signature()).isEqualTo(new SignatureSection.Absent());
      assertThat(Envelopes.body(moved)).isEqualTo(Envelopes.body(envelope));
      assertOpenFails(bulla, moved, CTX);
      assertThat(bulla.open(Envelope.fromBytes(moved), OTHER_CTX).value()).isEqualTo(PLAINTEXT);
      assertThat(builder().key(X).build().open(Envelope.fromBytes(moved), OTHER_CTX).value())
          .isEqualTo(PLAINTEXT);
      assertThat(backend.newKwkCalls()).isZero();
    }

    @Test
    void an_unsigned_envelope_stays_unsigned_where_a_signer_is_configured() {
      byte[] envelope = builder().key(A).build().seal(PLAINTEXT, CTX).bytes();
      var bulla = builder().key(A).signer(writer()).sealSigner("writer").build();

      byte[] moved = bulla.recontext(Envelope.fromBytes(envelope), CTX, OTHER_CTX).bytes();

      assertThat(bulla.open(Envelope.fromBytes(moved), OTHER_CTX).writer())
          .isEqualTo(new Writer.Unsigned());
    }
  }

  @Nested
  class Signatures {

    private final byte[] envelope =
        builder().key(A).signer(writer()).sealSigner("writer").build().seal(PLAINTEXT, CTX).bytes();

    @Test
    void recontext_resigns_signed_envelope_with_the_identitys_signing_key() {
      var rotated =
          Identity.of(
              "writer",
              ConfigFixtures.signingKey("other-sid", "ML-DSA-65", DSA_65_OTHER),
              ConfigFixtures.verifyingKey("writer-sid", "ML-DSA-65", DSA_65));
      var bulla = builder().key(A).signer(rotated).build();

      byte[] moved = bulla.recontext(Envelope.fromBytes(envelope), CTX, OTHER_CTX).bytes();

      assertThat(signature(moved).sid()).isEqualTo("other-sid");
      Opened<byte[]> opened = bulla.open(Envelope.fromBytes(moved), OTHER_CTX);
      assertThat(opened.writer()).isEqualTo(new Writer.Signed("writer", "other-sid", "ML-DSA-65"));
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertOpenFails(builder().key(A).verifier(writerVerifier()).build(), moved, OTHER_CTX);
    }

    @Test
    void the_same_signer_signs_again_with_a_fresh_salt() {
      var bulla = builder().key(A).signer(writer()).sealSigner("writer").build();

      byte[] moved = bulla.recontext(Envelope.fromBytes(envelope), CTX, OTHER_CTX).bytes();

      assertThat(signature(moved).sid()).isEqualTo("writer-sid");
      assertThat(signature(moved).sigSalt()).isNotEqualTo(signature(envelope).sigSalt());
      assertThat(header(moved).slots()).isEqualTo(header(envelope).slots());
      assertThat(bulla.open(Envelope.fromBytes(moved), OTHER_CTX).writer())
          .isEqualTo(new Writer.Signed("writer", "writer-sid", "ML-DSA-65"));
    }

    @Test
    void a_signed_envelope_is_never_re_signed_by_another_identity() {
      var bulla =
          builder().key(A).verifier(writerVerifier()).signer(OTHER).sealSigner("other").build();

      assertThatThrownBy(
              () -> bulla.recontext(Envelope.fromBytes(envelope), CTX, OTHER_CTX).bytes())
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "a signed envelope cannot be re-contexted here: its writer is not a signer identity"
                  + " of this service")
          .hasNoCause();
    }

    @Test
    void an_untrusted_signature_fails_generically() {
      var bulla = builder().key(A).signer(OTHER).sealSigner("other").build();

      assertGeneric(() -> bulla.recontext(Envelope.fromBytes(envelope), CTX, OTHER_CTX).bytes());
    }

    @Test
    void a_writer_outside_this_services_signers_is_only_reported_after_the_header_authenticates() {
      var bulla = builder().key(A).verifier(writerVerifier()).build();
      byte[] tampered = Envelopes.tamperedNonce(envelope);

      assertGeneric(() -> bulla.recontext(Envelope.fromBytes(envelope), OTHER_CTX, CTX).bytes());
      assertGeneric(() -> bulla.recontext(Envelope.fromBytes(tampered), CTX, OTHER_CTX).bytes());
    }
  }

  @Nested
  class Refusals {

    private final Bulla bulla = builder().key(A).build();
    private final byte[] envelope = bulla.seal(PLAINTEXT, CTX).bytes();

    @Test
    void a_wrong_old_context_fails_generically() {
      assertGeneric(() -> bulla.recontext(Envelope.fromBytes(envelope), OTHER_CTX, CTX).bytes());
    }

    @Test
    void a_detached_header_is_refused() {
      byte[] header = bulla.sealDetached(PLAINTEXT, CTX).header().bytes();

      assertGeneric(() -> bulla.recontext(Envelope.fromBytes(header), CTX, OTHER_CTX).bytes());
    }

    @Test
    void nulls_are_refused() {
      assertThatThrownBy(
              () -> bulla.recontext(Envelope.fromBytes(envelope), CTX, (Context) null).bytes())
          .isInstanceOf(NullPointerException.class)
          .hasMessage("newCtx");
    }
  }
}
