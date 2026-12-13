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
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.withState;
import static org.jwcarman.bulla.EngineFixtures.writer;

import java.util.Set;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Staleness.Fix;
import org.jwcarman.bulla.Staleness.Reason;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class StalenessTest {

  private static final byte[] PLAINTEXT = {4, 5, 6};
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final Staleness CURRENT = new Staleness(false, Fix.NONE, Set.of());

  private static Staleness staleness(Bulla sealer, Bulla opener) {
    return opener.open(sealer.seal(PLAINTEXT, CTX), CTX).staleness();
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

      Opened opened = opener.open(sealer.seal(PLAINTEXT, CTX), CTX);

      assertThat(opened.keyVersion()).contains("7");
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
    void a_foreign_slot_does_not_make_it_stale() {
      var sealer = builder().key(A).key(B).sealKeys("a", "b").build();
      var opener = builder().key(A).build();

      assertThat(staleness(sealer, opener)).isEqualTo(CURRENT);
    }
  }

  @Nested
  class Stale {

    @Test
    void old_cipher_is_stale_reencrypt() {
      var sealer = builder().key(A).sealCipher(Ciphers.CHACHA20_POLY1305).build();
      var opener = builder().key(A).build();

      assertThat(staleness(sealer, opener))
          .isEqualTo(new Staleness(true, Fix.REENCRYPT, Set.of(Reason.CIPHER)));
    }

    @Test
    void missing_seal_key_slot_is_stale_rewrap() {
      var sealer = builder().key(A).build();
      var opener = builder().key(A).key(B).sealKeys("a", "b").build();

      assertThat(staleness(sealer, opener))
          .isEqualTo(new Staleness(true, Fix.REWRAP, Set.of(Reason.SLOT_SET)));
    }

    @Test
    void a_slot_for_a_configured_key_no_longer_sealed_with_is_stale_rewrap() {
      var sealer = builder().key(A).key(B).sealKeys("a", "b").build();
      var opener = builder().key(A).key(B).sealKeys("a").build();

      assertThat(staleness(sealer, opener))
          .isEqualTo(new Staleness(true, Fix.REWRAP, Set.of(Reason.SLOT_SET)));
    }

    @Test
    void decrypt_only_key_is_stale() {
      var sealer = builder().key(A).build();
      var opener = builder().key(withState(A, KeyState.DECRYPT_ONLY)).key(B).sealKeys("b").build();

      Opened opened = opener.open(sealer.seal(PLAINTEXT, CTX), CTX);

      assertThat(opened.keyName()).isEqualTo("a");
      assertThat(opened.staleness())
          .isEqualTo(
              new Staleness(true, Fix.REWRAP, Set.of(Reason.DECRYPT_ONLY_KEY, Reason.SLOT_SET)));
    }

    @Test
    void a_slot_for_a_forbidden_key_is_stale_rewrap() {
      var sealer = builder().key(A).key(B).sealKeys("a", "b").build();
      var opener = builder().key(A).forbidKid("b-kid").build();

      assertThat(staleness(sealer, opener))
          .isEqualTo(new Staleness(true, Fix.REWRAP, Set.of(Reason.DECRYPT_ONLY_KEY)));
    }

    @Test
    void another_current_signer_is_stale_resign() {
      var other = ConfigFixtures.signer("other", "other-sid", "ML-DSA-65", DSA_65_OTHER);
      var sealer = builder().key(A).signer(writer()).sealSigner("writer").build();
      var opener = builder().key(A).signer(writer()).signer(other).sealSigner("other").build();

      assertThat(staleness(sealer, opener))
          .isEqualTo(new Staleness(true, Fix.RESIGN, Set.of(Reason.SIGNER)));
    }

    @Test
    void reencrypt_wins_when_every_fix_is_needed() {
      var other = ConfigFixtures.signer("other", "other-sid", "ML-DSA-65", DSA_65_OTHER);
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
              .signer(writer())
              .signer(other)
              .sealSigner("other")
              .build();

      assertThat(staleness(sealer, opener))
          .isEqualTo(
              new Staleness(
                  true, Fix.REENCRYPT, Set.of(Reason.CIPHER, Reason.SLOT_SET, Reason.SIGNER)));
    }

    @Test
    void rewrap_comes_before_resign() {
      var other = ConfigFixtures.signer("other", "other-sid", "ML-DSA-65", DSA_65_OTHER);
      var sealer = builder().key(A).signer(writer()).sealSigner("writer").build();
      var opener =
          builder()
              .key(A)
              .key(B)
              .sealKeys("a", "b")
              .signer(writer())
              .signer(other)
              .sealSigner("other")
              .build();

      assertThat(staleness(sealer, opener))
          .isEqualTo(new Staleness(true, Fix.REWRAP, Set.of(Reason.SLOT_SET, Reason.SIGNER)));
    }
  }
}
