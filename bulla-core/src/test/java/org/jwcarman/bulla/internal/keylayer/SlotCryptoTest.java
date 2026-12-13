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
package org.jwcarman.bulla.internal.keylayer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Cipher;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.crypto.DataKeys;
import org.jwcarman.bulla.internal.format.Hex;
import org.jwcarman.bulla.internal.header.DataSection;
import org.jwcarman.bulla.internal.header.Field;
import org.jwcarman.bulla.internal.header.Slot;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.Kwk;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SlotCryptoTest {

  private static byte[] seq(int start, int length) {
    byte[] bytes = new byte[length];
    for (int i = 0; i < length; i++) {
      bytes[i] = (byte) (start + i);
    }
    return bytes;
  }

  private static byte[] filled(int length, int value) {
    byte[] bytes = new byte[length];
    Arrays.fill(bytes, (byte) value);
    return bytes;
  }

  private static DataSection data(byte[] noncePrefix, byte[] commit) {
    return new DataSection(1, Cipher.AES_256_GCM, 65536, noncePrefix, commit);
  }

  private static DataSection fixedData() {
    return data(filled(7, 0x11), filled(32, 0x22));
  }

  private static byte[] fieldBytes() {
    return new Slot(
            "LOCAL",
            "key-0",
            Optional.empty(),
            List.of(new Field("a", new byte[] {1, 2, 3})),
            new byte[48])
        .fieldBytes();
  }

  private final Kwk kwk = Kwk.of(seq(0, 32));
  private final byte[] dek = seq(0x40, 32);
  private final byte[] slotId = SlotCrypto.slotId(1, fixedData(), "LOCAL", "key-0");
  private final byte[] fieldBytes = fieldBytes();
  private final byte[] aad = SlotCrypto.slotAad(slotId, Optional.of("v1"), fieldBytes);

  @Nested
  class Known_answers {

    @Test
    void slot_id_matches_the_independently_computed_value() {
      assertThat(Hex.encode(slotId))
          .isEqualTo(
              "0f62756c6c612f6b6579312f736c6f7401010b4145532d3235362d47434d0001000011111111111111"
                  + "2222222222222222222222222222222222222222222222222222222222222222054c4f43414c00056b65792d30");
    }

    @Test
    void wrap_key_matches_the_independently_computed_value() {
      assertThat(Hex.encode(SlotCrypto.wrapKey(kwk, slotId)))
          .isEqualTo("15d8499fbe92c07678d6b03bd70a1d50433e5b5f5b60b0acb7569a7014c96c98");
    }

    @Test
    void wrap_matches_the_independently_computed_value() {
      assertThat(Hex.encode(SlotCrypto.wrap(kwk, slotId, aad, dek)))
          .isEqualTo(
              "75a4b1473a00905c4066c53ee10a72ec2e7b8b67b16358cd6f61b78ae379aa4d"
                  + "ecc582d90eb97af122cd7e0c98e90925");
    }

    @Test
    void an_absent_key_version_is_an_empty_str8_in_the_aad() {
      byte[] absentAad = SlotCrypto.slotAad(slotId, Optional.empty(), fieldBytes);
      assertThat(Hex.encode(SlotCrypto.wrap(kwk, slotId, absentAad, dek)))
          .isEqualTo(
              "75a4b1473a00905c4066c53ee10a72ec2e7b8b67b16358cd6f61b78ae379aa4d"
                  + "89595a6e4e57af5336210c842c8f7cc4");
    }

    @Test
    void bind_hash_matches_the_independently_computed_value() {
      assertThat(SlotCrypto.bindHash(slotId))
          .hasToString(
              "BindHash[855506c3428abe78ea097132bcd67c9f356bda95e828375a627b49a72e6a2ed9]");
    }
  }

  @Nested
  class Wrap_and_unwrap {

    @Test
    void round_trips_the_data_key() {
      byte[] ek = SlotCrypto.wrap(kwk, slotId, aad, dek);
      assertThat(ek).hasSize(48);
      assertThat(SlotCrypto.unwrap(kwk, slotId, aad, ek)).isEqualTo(dek);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 31, 33})
    void wrap_refuses_a_data_key_that_is_not_32_bytes(int length) {
      byte[] badDek = new byte[length];
      assertThatIllegalArgumentException()
          .isThrownBy(() -> SlotCrypto.wrap(kwk, slotId, aad, badDek));
    }

    @Test
    void unwrap_fails_for_another_kwk() {
      byte[] ek = SlotCrypto.wrap(kwk, slotId, aad, dek);
      Kwk other = Kwk.of(filled(32, 9));
      assertThatThrownBy(() -> SlotCrypto.unwrap(other, slotId, aad, ek))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void unwrap_fails_when_the_ek_is_tampered_with() {
      byte[] ek = SlotCrypto.wrap(kwk, slotId, aad, dek);
      ek[5] ^= 1;
      assertThatThrownBy(() -> SlotCrypto.unwrap(kwk, slotId, aad, ek))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 16, 47, 49, 64})
    void unwrap_fails_when_the_ek_is_not_48_bytes(int length) {
      byte[] ek = new byte[length];
      assertThatThrownBy(() -> SlotCrypto.unwrap(kwk, slotId, aad, ek))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void leaves_the_callers_key_and_data_key_intact() {
      byte[] ek = SlotCrypto.wrap(kwk, slotId, aad, dek);
      SlotCrypto.unwrap(kwk, slotId, aad, ek);
      assertThat(kwk.bytes()).isEqualTo(seq(0, 32));
      assertThat(dek).isEqualTo(seq(0x40, 32));
    }
  }

  @Nested
  class Binding {

    @Test
    void unwrap_fails_when_the_kid_changes() {
      byte[] ek = SlotCrypto.wrap(kwk, slotId, aad, dek);
      byte[] otherId = SlotCrypto.slotId(1, fixedData(), "LOCAL", "key-1");
      byte[] otherAad = SlotCrypto.slotAad(otherId, Optional.of("v1"), fieldBytes);
      assertThatThrownBy(() -> SlotCrypto.unwrap(kwk, otherId, otherAad, ek))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void unwrap_fails_when_the_alg_changes() {
      byte[] ek = SlotCrypto.wrap(kwk, slotId, aad, dek);
      byte[] otherId = SlotCrypto.slotId(1, fixedData(), "OTHER", "key-0");
      byte[] otherAad = SlotCrypto.slotAad(otherId, Optional.of("v1"), fieldBytes);
      assertThatThrownBy(() -> SlotCrypto.unwrap(kwk, otherId, otherAad, ek))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void unwrap_fails_when_the_header_version_changes() {
      byte[] ek = SlotCrypto.wrap(kwk, slotId, aad, dek);
      byte[] otherId = SlotCrypto.slotId(2, fixedData(), "LOCAL", "key-0");
      byte[] otherAad = SlotCrypto.slotAad(otherId, Optional.of("v1"), fieldBytes);
      assertThatThrownBy(() -> SlotCrypto.unwrap(kwk, otherId, otherAad, ek))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void unwrap_fails_when_the_key_version_changes() {
      byte[] ek = SlotCrypto.wrap(kwk, slotId, aad, dek);
      byte[] otherAad = SlotCrypto.slotAad(slotId, Optional.of("v2"), fieldBytes);
      assertThatThrownBy(() -> SlotCrypto.unwrap(kwk, slotId, otherAad, ek))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void unwrap_fails_when_the_key_version_is_removed() {
      byte[] ek = SlotCrypto.wrap(kwk, slotId, aad, dek);
      byte[] otherAad = SlotCrypto.slotAad(slotId, Optional.empty(), fieldBytes);
      assertThatThrownBy(() -> SlotCrypto.unwrap(kwk, slotId, otherAad, ek))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void unwrap_fails_when_a_field_changes() {
      byte[] ek = SlotCrypto.wrap(kwk, slotId, aad, dek);
      byte[] otherFields =
          new Slot(
                  "LOCAL",
                  "key-0",
                  Optional.empty(),
                  List.of(new Field("a", new byte[] {1, 2, 4})),
                  new byte[48])
              .fieldBytes();
      byte[] otherAad = SlotCrypto.slotAad(slotId, Optional.of("v1"), otherFields);
      assertThatThrownBy(() -> SlotCrypto.unwrap(kwk, slotId, otherAad, ek))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void unwrap_fails_when_the_commit_changes() {
      byte[] ek = SlotCrypto.wrap(kwk, slotId, aad, dek);
      byte[] otherId =
          SlotCrypto.slotId(1, data(filled(7, 0x11), filled(32, 0x23)), "LOCAL", "key-0");
      byte[] otherAad = SlotCrypto.slotAad(otherId, Optional.of("v1"), fieldBytes);
      assertThatThrownBy(() -> SlotCrypto.unwrap(kwk, otherId, otherAad, ek))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void unwrap_fails_when_the_nonce_prefix_changes() {
      byte[] ek = SlotCrypto.wrap(kwk, slotId, aad, dek);
      byte[] otherId =
          SlotCrypto.slotId(1, data(filled(7, 0x12), filled(32, 0x22)), "LOCAL", "key-0");
      byte[] otherAad = SlotCrypto.slotAad(otherId, Optional.of("v1"), fieldBytes);
      assertThatThrownBy(() -> SlotCrypto.unwrap(kwk, otherId, otherAad, ek))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void bind_hash_differs_per_envelope_and_never_contains_the_context() {
      byte[] otherId =
          SlotCrypto.slotId(1, data(filled(7, 0x12), filled(32, 0x22)), "LOCAL", "key-0");
      BindHash first = SlotCrypto.bindHash(slotId);
      BindHash second = SlotCrypto.bindHash(otherId);
      assertThat(first).isNotEqualTo(second).isEqualTo(SlotCrypto.bindHash(slotId));
    }
  }

  @Nested
  class Repeated_kwk {

    @Test
    void a_backend_returning_the_same_kwk_still_gives_distinct_wrap_keys_per_dek() {
      var wrapper = new FixedKwkWrapper(seq(0, 32));
      var key = new KeyRef("k", "FIXED", "kid", KeySettings.of(Map.of()));
      byte[] otherDek = seq(0x60, 32);
      byte[] firstId = slotIdFor(dek);
      byte[] secondId = slotIdFor(otherDek);
      byte[] firstWrapKey;
      byte[] secondWrapKey;
      try (Kwk first = wrapper.newKwk(key, SlotCrypto.bindHash(firstId)).kwk();
          Kwk second = wrapper.newKwk(key, SlotCrypto.bindHash(secondId)).kwk()) {
        assertThat(first.bytes()).isEqualTo(second.bytes());
        firstWrapKey = SlotCrypto.wrapKey(first, firstId);
        secondWrapKey = SlotCrypto.wrapKey(second, secondId);
      }
      assertThat(firstWrapKey).hasSize(32).isNotEqualTo(secondWrapKey);
    }

    private byte[] slotIdFor(byte[] dataKey) {
      try (DataKeys keys = DataKeys.derive(dataKey, Cipher.AES_256_GCM)) {
        return SlotCrypto.slotId(1, data(filled(7, 0x11), keys.commit()), "FIXED", "kid");
      }
    }
  }

  @Nested
  class Key_hygiene {

    @Test
    void a_closed_kwk_cannot_wrap() {
      Kwk closed = Kwk.of(seq(0, 32));
      closed.close();
      assertThatThrownBy(() -> SlotCrypto.wrap(closed, slotId, aad, dek))
          .isExactlyInstanceOf(IllegalStateException.class);
    }
  }
}
