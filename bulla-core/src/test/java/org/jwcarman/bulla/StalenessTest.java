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
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.DSA_65;
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.withState;
import static org.jwcarman.bulla.EngineFixtures.writer;

import java.util.Set;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class StalenessTest {

  private static final byte[] PLAINTEXT = {4, 5, 6};
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final Staleness CURRENT = new Staleness.Current();

  /** The identity {@code writer} after rotating: a new signing key, and the old one as earlier. */
  private static Identity rotatedWriter() {
    return Identity.of(
        "writer",
        ConfigFixtures.signingKey("writer-next", "ML-DSA-65", DSA_65_OTHER),
        ConfigFixtures.verifyingKey("writer-sid", "ML-DSA-65", DSA_65));
  }

  /** Another service's identity, signing with its own key pair under its own sid. */
  private static Identity partner() {
    return ConfigFixtures.signer("partner", "partner-sid", "ML-DSA-65", DSA_65_OTHER);
  }

  private static Staleness staleness(Bulla sealer, Bulla opener) {
    return Ops.open(opener, Envelope.fromBytes(Ops.seal(sealer, PLAINTEXT, CTX).bytes()), CTX)
        .staleness();
  }

  @Nested
  class Not_stale {

    @Test
    void current_envelope_not_stale() {
      var bulla = builder().key(A).build();

      assertThat(staleness(bulla, bulla)).isEqualTo(CURRENT);
    }

    @Test
    void edited_keyVersion_alone_never_stale() {
      var key = ScriptedKeyWrapper.key("s");
      var sealer =
          builder().key(key).keyWrapper(new ScriptedKeyWrapper().versions("1", "1")).build();
      var opener =
          builder().key(key).keyWrapper(new ScriptedKeyWrapper().versions("1", "7")).build();

      Opened<byte[]> opened =
          Ops.open(opener, Envelope.fromBytes(Ops.seal(sealer, PLAINTEXT, CTX).bytes()), CTX);

      assertThat(opened.openedBy().keyVersion()).contains("7");
      assertThat(opened.staleness()).isEqualTo(CURRENT);
    }

    @Test
    void unsigned_under_optional_not_stale() {
      var sealer = builder().key(A).build();
      var opener = builder().key(A).signer(writer()).sealSigner("writer").build();

      assertThat(staleness(sealer, opener)).isEqualTo(CURRENT);
    }

    @Test
    void a_signed_envelope_is_not_stale_where_nothing_signs_new_data() {
      var sealer = builder().key(A).signer(writer()).sealSigner("writer").build();
      var opener = builder().key(A).signer(writer()).build();

      assertThat(staleness(sealer, opener)).isEqualTo(CURRENT);
    }

    @Test
    void a_value_signed_by_a_verifier_identity_is_never_signer_stale() {
      var sealer = builder().key(A).signer(partner()).sealSigner("partner").build();
      var opener =
          builder()
              .key(A)
              .signer(writer())
              .sealSigner("writer")
              .verifier(
                  ConfigFixtures.verifyOnly("partner", "partner-sid", "ML-DSA-65", DSA_65_OTHER))
              .build();

      assertThat(staleness(sealer, opener)).isEqualTo(CURRENT);
    }

    @Test
    void a_value_signed_by_another_signer_identitys_signing_key_is_not_signer_stale() {
      var sealer = builder().key(A).signer(partner()).sealSigner("partner").build();
      var opener = builder().key(A).signer(writer()).signer(partner()).sealSigner("writer").build();

      assertThat(staleness(sealer, opener)).isEqualTo(CURRENT);
    }

    @Test
    void a_foreign_slot_does_not_make_it_stale() {
      var sealer = builder().key(A).key(B).sealKeys("a", "b").build();
      var opener = builder().key(A).build();

      assertThat(staleness(sealer, opener)).isEqualTo(CURRENT);
    }
  }

  @Nested
  class Stale {

    @Test
    void old_cipher_is_stale() {
      var sealer = builder().key(A).sealCipher(Ciphers.CHACHA20_POLY1305).build();
      var opener = builder().key(A).build();

      assertThat(staleness(sealer, opener)).isEqualTo(new Staleness.Stale(Set.of(Reason.CIPHER)));
    }

    @Test
    void missing_seal_key_slot_is_stale() {
      var sealer = builder().key(A).build();
      var opener = builder().key(A).key(B).sealKeys("a", "b").build();

      assertThat(staleness(sealer, opener)).isEqualTo(new Staleness.Stale(Set.of(Reason.SLOT_SET)));
    }

    @Test
    void a_slot_for_a_configured_key_no_longer_sealed_with_is_stale() {
      var sealer = builder().key(A).key(B).sealKeys("a", "b").build();
      var opener = builder().key(A).key(B).sealKeys("a").build();

      assertThat(staleness(sealer, opener)).isEqualTo(new Staleness.Stale(Set.of(Reason.SLOT_SET)));
    }

    @Test
    void decrypt_only_key_is_stale() {
      var sealer = builder().key(A).build();
      var opener = builder().key(withState(A, KeyState.DECRYPT_ONLY)).key(B).sealKeys("b").build();

      Opened<byte[]> opened =
          Ops.open(opener, Envelope.fromBytes(Ops.seal(sealer, PLAINTEXT, CTX).bytes()), CTX);

      assertThat(opened.openedBy().keyName()).isEqualTo("a");
      assertThat(opened.staleness())
          .isEqualTo(new Staleness.Stale(Set.of(Reason.DECRYPT_ONLY_KEY, Reason.SLOT_SET)));
    }

    @Test
    void a_slot_for_a_forbidden_key_is_stale() {
      var sealer = builder().key(A).key(B).sealKeys("a", "b").build();
      var opener = builder().key(A).forbidKid("b-kid").build();

      assertThat(staleness(sealer, opener))
          .isEqualTo(new Staleness.Stale(Set.of(Reason.DECRYPT_ONLY_KEY)));
    }

    @Test
    void a_value_signed_by_an_earlier_key_of_the_identity_is_stale() {
      var sealer = builder().key(A).signer(writer()).sealSigner("writer").build();
      var opener = builder().key(A).signer(rotatedWriter()).sealSigner("writer").build();

      var opened =
          Ops.open(opener, Envelope.fromBytes(Ops.seal(sealer, PLAINTEXT, CTX).bytes()), CTX);

      assertThat(opened.staleness()).isEqualTo(new Staleness.Stale(Set.of(Reason.SIGNER)));
      assertThat(opened.provenance())
          .isEqualTo(new Provenance.Signed("writer", "writer-sid", "ML-DSA-65"));
    }

    @Test
    void an_earlier_key_is_signer_stale_even_where_nothing_signs_new_data() {
      var sealer = builder().key(A).signer(writer()).sealSigner("writer").build();
      var opener = builder().key(A).signer(rotatedWriter()).build();

      assertThat(staleness(sealer, opener)).isEqualTo(new Staleness.Stale(Set.of(Reason.SIGNER)));
    }

    @Test
    void every_reason_is_reported_together() {
      var sealer =
          builder()
              .key(A)
              .signer(writer())
              .sealSigner("writer")
              .sealCipher(Ciphers.CHACHA20_POLY1305)
              .build();
      var opener =
          builder()
              .key(A)
              .key(B)
              .sealKeys("a", "b")
              .signer(rotatedWriter())
              .sealSigner("writer")
              .build();

      assertThat(staleness(sealer, opener))
          .isEqualTo(new Staleness.Stale(Set.of(Reason.CIPHER, Reason.SLOT_SET, Reason.SIGNER)));
    }

    @Test
    void slot_and_signer_reasons_are_reported_together() {
      var sealer = builder().key(A).signer(writer()).sealSigner("writer").build();
      var opener =
          builder()
              .key(A)
              .key(B)
              .sealKeys("a", "b")
              .signer(rotatedWriter())
              .sealSigner("writer")
              .build();

      assertThat(staleness(sealer, opener))
          .isEqualTo(new Staleness.Stale(Set.of(Reason.SLOT_SET, Reason.SIGNER)));
    }
  }
}
