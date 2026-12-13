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

import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.sig.SignatureBox;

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
      byte[] envelope = unsignedSealer().seal(PLAINTEXT, CTX);

      assertOpenFails(requiredOpener(), envelope, CTX);
    }

    @Test
    void unsigned_under_optional_opens_as_unsigned() {
      byte[] envelope = unsignedSealer().seal(PLAINTEXT, CTX);
      var opener = builder().key(A).signer(writer()).build();

      Opened opened = opener.open(envelope, CTX);

      assertThat(opened.writer()).isEqualTo(new Writer.Unsigned());
      assertThat(opened.bytes()).isEqualTo(PLAINTEXT);
    }

    @Test
    void stripped_signature_refused_even_under_optional() {
      var sealer = signedSealer();
      byte[] stripped =
          Envelopes.withSignature(sealer.seal(PLAINTEXT, CTX), new SignatureSection.Absent());

      assertOpenFails(sealer, stripped, CTX);
    }
  }

  @Nested
  class Signed_envelopes {

    @Test
    void signed_under_required_opens_as_signed() {
      byte[] envelope = signedSealer().seal(PLAINTEXT, CTX);

      Opened opened = requiredOpener().open(envelope, CTX);

      assertThat(opened.writer()).isEqualTo(new Writer.Signed("writer-sid", "ML-DSA-65"));
    }

    @Test
    void a_signature_swapped_in_from_another_envelope_is_refused() {
      var sealer = signedSealer();
      byte[] envelope = sealer.seal(PLAINTEXT, CTX);
      var otherSignature = Envelopes.header(sealer.seal(PLAINTEXT, CTX)).signature();
      byte[] swapped = Envelopes.withSignature(envelope, otherSignature);

      assertOpenFails(sealer, swapped, CTX);
    }

    @Test
    void a_signature_added_to_an_unsigned_envelope_is_refused() {
      var signature = Envelopes.header(signedSealer().seal(PLAINTEXT, CTX)).signature();
      byte[] added = Envelopes.withSignature(unsignedSealer().seal(PLAINTEXT, CTX), signature);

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
              "the sid is forbidden",
              () -> builder().key(A).signer(writer()).forbidSid("writer-sid").build()),
          named(
              "the signature alg is forbidden",
              () -> builder().key(A).signer(writer()).forbidAlg("ML-DSA-65").build()),
          named(
              "the sid belongs to another key pair",
              () ->
                  builder()
                      .key(A)
                      .signer(
                          ConfigFixtures.verifyOnly("w", "writer-sid", "ML-DSA-65", DSA_65_OTHER))
                      .build()),
          named(
              "the sid is configured with another alg",
              () ->
                  builder()
                      .key(A)
                      .signer(ConfigFixtures.verifyOnly("w", "writer-sid", "ML-DSA-44", DSA_44))
                      .build()));
    }

    @ParameterizedTest
    @MethodSource("openersThatDoNotTrustTheWriter")
    void untrusted_or_forbidden_signer_refused(Supplier<Bulla> opener) {
      byte[] envelope = signedSealer().seal(PLAINTEXT, CTX);
      var bulla = opener.get();

      assertOpenFails(bulla, envelope, CTX);
    }

    @Test
    void signature_from_other_deployment_refused() {
      byte[] envelope = signedSealer().seal(PLAINTEXT, CTX);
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
      byte[] requiredFirst = sealer("a", "b").seal(PLAINTEXT, CTX);
      byte[] optionalFirst = sealer("b", "a").seal(PLAINTEXT, CTX);
      var opener = opener();

      assertOpenFails(opener, requiredFirst, CTX);
      Opened opened = opener.open(optionalFirst, CTX);
      assertThat(opened.keyName()).isEqualTo("b");
      assertThat(opened.writer()).isEqualTo(new Writer.Unsigned());
    }
  }

  @Nested
  class Reader_forgeries {

    private final Bulla sealer = signedSealer();
    private final byte[] envelope = sealer.seal(PLAINTEXT, CTX);

    private byte[] forgeSignature(SignatureSection signature) {
      return Envelopes.forge(envelope, CTX, A, Envelopes.header(envelope).data(), signature);
    }

    @Test
    void an_encrypted_signature_that_does_not_decrypt_is_refused() {
      var present = (SignatureSection.Present) Envelopes.header(envelope).signature();
      byte[] forged =
          forgeSignature(
              new SignatureSection.Present(
                  present.sigAlg(),
                  present.sid(),
                  present.sigSalt(),
                  Envelopes.flip(present.encSig(), 5)));

      assertOpenFails(sealer, forged, CTX);
    }

    @Test
    void a_signature_that_does_not_verify_is_refused() {
      byte[] dek = Envelopes.dek(envelope, A);
      var junk =
          SignatureBox.seal(dek, "ML-DSA-65", "writer-sid", new byte[3309], Entropy.secure());

      assertOpenFails(sealer, forgeSignature(junk), CTX);
    }

    @Test
    void a_signature_claiming_another_alg_for_a_trusted_sid_is_refused() {
      byte[] dek = Envelopes.dek(envelope, A);
      var claimed =
          SignatureBox.seal(dek, "ML-DSA-44", "writer-sid", new byte[2420], Entropy.secure());

      assertOpenFails(sealer, forgeSignature(claimed), CTX);
    }

    @Test
    void an_unsigned_forgery_under_a_required_key_is_refused() {
      byte[] forged = forgeSignature(new SignatureSection.Absent());

      assertOpenFails(requiredOpener(), forged, CTX);
    }
  }
}
