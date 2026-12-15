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

import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.spi.SignatureScheme;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SignatureSchemeTest {

  private static final String TOY = "TOY-SIG";
  private static final KeyConfig LOCAL = ConfigFixtures.local("a");
  private static final byte[] TOY_KEY = new byte[32];

  private static Identity toySigner(String alg) {
    return Identity.of(
        "w", new IdentityKey("w-sid", alg, TOY_KEY, Optional.of(TOY_KEY), Optional.empty()));
  }

  private static Bulla toyBulla(int signatureLength) {
    return builder()
        .key(LOCAL)
        .signatureScheme(new ToyScheme(TOY, signatureLength))
        .signer(toySigner(TOY))
        .sealSigner("w")
        .build();
  }

  private static void assertRefused(BullaBuilder builder, String message) {
    assertThatThrownBy(builder::build)
        .isExactlyInstanceOf(ConfigurationException.class)
        .hasMessage(message)
        .hasNoCause();
  }

  @Nested
  class Add_on_schemes {

    @Test
    void sign_and_verify_through_an_add_on_scheme() {
      var bulla = toyBulla(100);

      Envelope envelope = Ops.seal(bulla, new byte[] {1, 2, 3}, CTX);

      assertThat(Ops.open(bulla, envelope, CTX).provenance())
          .isEqualTo(new Provenance.Signed("w", "w-sid", TOY));
    }

    @Test
    void large_signature_scheme_respects_65517() {
      var bulla = toyBulla(65517);

      Envelope envelope = Ops.seal(bulla, new byte[] {1}, CTX);

      assertThat(Envelopes.header(envelope.bytes()).signature())
          .isInstanceOfSatisfying(
              SignatureSection.Present.class,
              box -> assertThat(box.encSigLength()).isEqualTo(65535));
      assertThat(Envelopes.body(envelope.bytes())).hasSize(1 + 16 + 65535);
      assertThat(Ops.open(bulla, envelope, CTX).provenance())
          .isEqualTo(new Provenance.Signed("w", "w-sid", TOY));
    }

    @Test
    void a_scheme_whose_signatures_cannot_fit_is_refused() {
      var builder =
          builder().key(LOCAL).signatureScheme(new ToyScheme(TOY, 65518)).signer(toySigner(TOY));

      assertRefused(
          builder,
          "signature scheme TOY-SIG (org.jwcarman.bulla.ToyScheme): maximum signature length must be from 1 to 65517 bytes");
    }

    @Test
    void an_unknown_signer_alg_is_refused() {
      var builder = builder().key(LOCAL).signer(toySigner("NOPE"));

      assertRefused(builder, "signer 'w': key 'w-sid': alg NOPE is unknown");
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "SLH-DSA-SHA2-128s",
          "SLH-DSA-SHA2-128f",
          "SLH-DSA-SHA2-192s",
          "SLH-DSA-SHA2-192f",
          "SLH-DSA-SHA2-256s",
          "SLH-DSA-SHA2-256f",
          "SLH-DSA-SHAKE-128s",
          "SLH-DSA-SHAKE-128f",
          "SLH-DSA-SHAKE-192s",
          "SLH-DSA-SHAKE-192f",
          "SLH-DSA-SHAKE-256s",
          "SLH-DSA-SHAKE-256f"
        })
    void an_slh_dsa_signer_without_its_module_names_the_module(String alg) {
      var builder = builder().key(LOCAL).signer(toySigner(alg));

      assertRefused(
          builder, "signer 'w': key 'w-sid': alg " + alg + " needs the module bulla-bouncycastle");
    }

    @Test
    void forbid_alg_covers_signature_schemes() {
      byte[] envelope = Ops.seal(toyBulla(100), new byte[] {1}, CTX).bytes();
      var reader =
          builder()
              .key(LOCAL)
              .signatureScheme(new ToyScheme(TOY, 100))
              .verifier(Identity.of("w", IdentityKey.verifying("w-sid", TOY, TOY_KEY)))
              .forbidAlg(TOY)
              .build();

      assertOpenFails(reader, envelope, CTX);
    }
  }

  @Nested
  class Scheme_comes_from_configuration {

    @Test
    void header_sigAlg_must_match_the_configured_signer() {
      byte[] envelope = Ops.seal(toyBulla(100), new byte[] {1}, CTX).bytes();
      var reader =
          builder()
              .key(LOCAL)
              .signatureScheme(new ToyScheme("OTHER-SIG", 100))
              .signer(toySigner("OTHER-SIG"))
              .build();

      assertOpenFails(reader, envelope, CTX);
    }

    @Test
    void an_ml_dsa_signer_does_not_verify_a_toy_sigalg_under_its_sid() {
      byte[] envelope = Ops.seal(toyBulla(100), new byte[] {1}, CTX).bytes();
      var reader =
          builder()
              .key(LOCAL)
              .verifier(ConfigFixtures.verifyOnly("w", "w-sid", "ML-DSA-65", EngineFixtures.DSA_65))
              .build();

      assertOpenFails(reader, envelope, CTX);
    }

    private static Bulla lenientReader(Lenient lenient) {
      return builder()
          .key(LOCAL)
          .signatureScheme(lenient)
          .verifier(Identity.of("w", IdentityKey.verifying("w-sid", TOY, TOY_KEY)))
          .build();
    }

    @Test
    void an_enc_sig_longer_than_the_configured_scheme_allows_is_refused_before_verifying() {
      byte[] envelope = Ops.seal(toyBulla(101), new byte[] {1}, CTX).bytes();
      var lenient = new Lenient(100);
      var reader = lenientReader(lenient);

      assertOpenFails(reader, envelope, CTX);
      assertThat(lenient.verifies).hasValue(0);
    }

    @Test
    void an_enc_sig_at_the_configured_limit_reaches_the_verifier() {
      byte[] envelope = Ops.seal(toyBulla(100), new byte[] {1}, CTX).bytes();
      var lenient = new Lenient(100);
      var reader = lenientReader(lenient);

      assertThat(Ops.open(reader, Envelope.fromBytes(envelope), CTX).provenance())
          .isEqualTo(new Provenance.Signed("w", "w-sid", TOY));
      assertThat(lenient.verifies).hasValue(1);
    }

    @Test
    void an_enc_sig_at_the_configured_limit_opens() {
      byte[] envelope = Ops.seal(toyBulla(100), new byte[] {1}, CTX).bytes();
      var reader =
          builder()
              .key(LOCAL)
              .signatureScheme(new ToyScheme(TOY, 100))
              .verifier(Identity.of("w", IdentityKey.verifying("w-sid", TOY, TOY_KEY)))
              .build();

      assertThat(Ops.open(reader, Envelope.fromBytes(envelope), CTX).provenance())
          .isEqualTo(new Provenance.Signed("w", "w-sid", TOY));
    }
  }

  @Nested
  class Startup_key_checks {

    @Test
    void a_verifier_has_its_key_decoded_at_startup() {
      var reader = Identity.of("r", IdentityKey.verifying("r-sid", "ML-DSA-65", new byte[10]));
      var builder = builder().key(LOCAL).verifier(reader);

      assertRefused(builder, "verifier 'r': key 'r-sid': public-key is not a valid ML-DSA-65 key");
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 31, 33})
    void a_private_key_the_scheme_refuses_is_refused(int length) {
      var signer =
          Identity.of(
              "w",
              new IdentityKey(
                  "w-sid",
                  "ML-DSA-65",
                  ConfigFixtures.rawPublic(EngineFixtures.DSA_65),
                  Optional.of(new byte[length]),
                  Optional.empty()));
      var builder = builder().key(LOCAL).signer(signer);

      assertRefused(builder, "signer 'w': key 'w-sid': private-key is not a valid ML-DSA-65 key");
    }
  }

  /**
   * Accepts any signature and counts verifications, so only core's length check before decryption
   * can refuse an oversized one.
   */
  private static final class Lenient implements SignatureScheme {

    private final int maxSignatureLength;
    private final AtomicInteger verifies = new AtomicInteger();

    Lenient(int maxSignatureLength) {
      this.maxSignatureLength = maxSignatureLength;
    }

    @Override
    public String alg() {
      return TOY;
    }

    @Override
    public int maxSignatureLength() {
      return maxSignatureLength;
    }

    @Override
    public Signer signer(byte[] encodedPrivateKey) {
      throw new UnsupportedOperationException();
    }

    @Override
    public Verifier verifier(byte[] encodedPublicKey) {
      return (message, signature) -> verifies.incrementAndGet() > 0;
    }
  }
}
