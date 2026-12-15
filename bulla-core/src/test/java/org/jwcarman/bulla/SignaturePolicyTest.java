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
import static org.junit.jupiter.api.Named.named;
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.DSA_44;
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.assertOpenFails;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.withSignatures;
import static org.jwcarman.bulla.EngineFixtures.writer;
import static org.jwcarman.bulla.EngineFixtures.writerVerifier;

import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.internal.header.SignatureSection;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SignaturePolicyTest {

  private static final byte[] PLAINTEXT = {9, 8, 7};
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");

  private static Bulla unsignedSealer() {
    return builder().key(A).build();
  }

  private static Bulla signedSealer() {
    return builder().key(A).signer(writer()).sealSigner("writer").build();
  }

  private static Bulla requiredOpener() {
    return builder()
        .key(withSignatures(A, SignaturePolicy.REQUIRED))
        .signer(writer())
        .sealSigner("writer")
        .build();
  }

  @Nested
  class Unsigned_envelopes {

    @Test
    void unsigned_under_required_refused() {
      byte[] envelope = Ops.seal(unsignedSealer(), PLAINTEXT, CTX).bytes();

      assertOpenFails(requiredOpener(), envelope, CTX);
    }

    @Test
    void unsigned_under_optional_opens_as_unsigned() {
      byte[] envelope = Ops.seal(unsignedSealer(), PLAINTEXT, CTX).bytes();
      var opener = builder().key(A).signer(writer()).build();

      Opened<byte[]> opened = Ops.open(opener, Envelope.fromBytes(envelope), CTX);

      assertThat(opened.provenance()).isEqualTo(new Provenance.Unsigned());
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
    }

    @Test
    void stripped_signature_refused_even_under_optional() {
      var sealer = signedSealer();
      byte[] stripped =
          Envelopes.withSignature(
              Ops.seal(sealer, PLAINTEXT, CTX).bytes(), new SignatureSection.Absent());

      assertOpenFails(sealer, stripped, CTX);
    }
  }

  @Nested
  class Signed_envelopes {

    @Test
    void signed_under_required_opens_as_signed() {
      byte[] envelope = Ops.seal(signedSealer(), PLAINTEXT, CTX).bytes();

      Opened<byte[]> opened = Ops.open(requiredOpener(), Envelope.fromBytes(envelope), CTX);

      assertThat(opened.provenance())
          .isEqualTo(new Provenance.Signed("writer", "writer-sid", "ML-DSA-65"));
    }

    @Test
    void a_signature_swapped_in_from_another_envelope_is_refused() {
      var sealer = signedSealer();
      byte[] envelope = Ops.seal(sealer, PLAINTEXT, CTX).bytes();
      var otherSignature = Envelopes.header(Ops.seal(sealer, PLAINTEXT, CTX).bytes()).signature();
      byte[] swapped = Envelopes.withSignature(envelope, otherSignature);

      assertOpenFails(sealer, swapped, CTX);
    }

    @Test
    void a_signature_added_to_an_unsigned_envelope_is_refused() {
      var signature =
          Envelopes.header(Ops.seal(signedSealer(), PLAINTEXT, CTX).bytes()).signature();
      byte[] added =
          Envelopes.withSignature(Ops.seal(unsignedSealer(), PLAINTEXT, CTX).bytes(), signature);

      assertOpenFails(signedSealer(), added, CTX);
    }

    static Stream<Named<Supplier<Bulla>>> openersThatDoNotTrustTheWriter() {
      return Stream.of(
          named("no signers configured", () -> builder().key(A).build()),
          named(
              "only another signer",
              () ->
                  builder()
                      .key(A)
                      .signer(
                          ConfigFixtures.signer("other", "other-sid", "ML-DSA-65", DSA_65_OTHER))
                      .build()),
          named(
              "the signature alg is forbidden",
              () -> builder().key(A).verifier(writerVerifier()).forbidAlg("ML-DSA-65").build()),
          named(
              "the sid belongs to another key pair",
              () ->
                  builder()
                      .key(A)
                      .verifier(
                          ConfigFixtures.verifyOnly("w", "writer-sid", "ML-DSA-65", DSA_65_OTHER))
                      .build()),
          named(
              "the sid is configured with another alg",
              () ->
                  builder()
                      .key(A)
                      .verifier(ConfigFixtures.verifyOnly("w", "writer-sid", "ML-DSA-44", DSA_44))
                      .build()));
    }

    @ParameterizedTest
    @MethodSource("openersThatDoNotTrustTheWriter")
    void untrusted_or_forbidden_signer_refused(Supplier<Bulla> opener) {
      byte[] envelope = Ops.seal(signedSealer(), PLAINTEXT, CTX).bytes();
      var bulla = opener.get();

      assertOpenFails(bulla, envelope, CTX);
    }

    @Test
    void signature_from_other_deployment_refused() {
      byte[] envelope = Ops.seal(signedSealer(), PLAINTEXT, CTX).bytes();
      var staging =
          Bulla.builder()
              .deployment("staging")
              .key(A)
              .signer(writer())
              .sealSigner("writer")
              .build();

      assertOpenFails(staging, envelope, CTX);
    }
  }

  @Nested
  class Which_key_decides {

    private Bulla sealer(String... sealKeys) {
      return builder().key(A).key(B).sealKeys(sealKeys).build();
    }

    private Bulla opener() {
      return builder()
          .key(withSignatures(A, SignaturePolicy.REQUIRED))
          .key(B)
          .sealKeys("b")
          .build();
    }

    @Test
    void policy_follows_the_slot_that_opened() {
      byte[] requiredFirst = Ops.seal(sealer("a", "b"), PLAINTEXT, CTX).bytes();
      byte[] optionalFirst = Ops.seal(sealer("b", "a"), PLAINTEXT, CTX).bytes();
      var opener = opener();

      assertOpenFails(opener, requiredFirst, CTX);
      Opened<byte[]> opened = Ops.open(opener, Envelope.fromBytes(optionalFirst), CTX);
      assertThat(opened.openedBy().keyName()).isEqualTo("b");
      assertThat(opened.provenance()).isEqualTo(new Provenance.Unsigned());
    }
  }

  @Nested
  class Reader_forgeries {

    private final Bulla sealer = signedSealer();
    private final byte[] envelope = Ops.seal(sealer, PLAINTEXT, CTX).bytes();

    private byte[] forgeSignature(SignatureSection signature) {
      return Envelopes.forge(envelope, CTX, A, Envelopes.header(envelope).data(), signature);
    }

    @Test
    void an_encrypted_signature_that_does_not_decrypt_is_refused() {
      byte[] forged =
          Envelopes.withTrailer(envelope, Envelopes.flip(Envelopes.trailer(envelope), 5));

      assertOpenFails(sealer, forged, CTX);
    }

    @Test
    void a_signature_that_does_not_verify_is_refused() {
      byte[] junk = Envelopes.padded(new byte[3309], 3309);

      assertOpenFails(sealer, Envelopes.withSealedTrailer(envelope, A, junk), CTX);
    }

    @Test
    void a_signature_claiming_another_alg_for_a_trusted_sid_is_refused() {
      var present = (SignatureSection.Present) Envelopes.header(envelope).signature();
      var claimed =
          new SignatureSection.Present("ML-DSA-44", "writer-sid", present.sigSalt(), 2420 + 18);

      assertOpenFails(sealer, forgeSignature(claimed), CTX);
    }

    @Test
    void an_unsigned_forgery_under_a_required_key_is_refused() {
      byte[] forged = forgeSignature(new SignatureSection.Absent());

      assertOpenFails(requiredOpener(), forged, CTX);
    }
  }
}
