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
import static org.junit.jupiter.params.provider.Arguments.argumentSet;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.crypto.DataKeys;
import org.jwcarman.bulla.internal.crypto.Hkdf;
import org.jwcarman.bulla.internal.crypto.JcaHash;
import org.jwcarman.bulla.internal.crypto.Sha256;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Hex;
import org.jwcarman.bulla.internal.format.Labels;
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
    return new DataSection(1, "AES-256-GCM-SHA256", 65536, noncePrefix, commit);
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

  private static void assertOpenFails(Kwk key, byte[] id, byte[] slotAad, byte[] ek) {
    assertThatThrownBy(() -> SlotCrypto.unwrap(JcaHash.SHA_256, key, id, slotAad, ek))
        .isExactlyInstanceOf(EnvelopeOpenException.class)
        .hasMessage("envelope could not be opened")
        .hasNoCause();
  }

  @Nested
  class Known_answers {

    @Test
    void slot_id_matches_the_independently_computed_value() {
      assertThat(Hex.encode(slotId))
          .isEqualTo(
              "0f62756c6c612f6b6579312f736c6f740101124145532d3235362d47434d2d534841323536000100"
                  + "001111111111111120"
                  + "2222222222222222222222222222222222222222222222222222222222222222054c4f43414c00056b65792d30");
    }

    @Test
    void wrap_key_matches_the_independently_computed_value() {
      assertThat(Hex.encode(SlotCrypto.wrapKey(JcaHash.SHA_256, kwk, slotId)))
          .isEqualTo("38c9f0be98bc004fb3fd816146ebc76107cbb51eba1597354af4c9b05693c5bd");
    }

    @Test
    void wrap_nonce_matches_the_independently_computed_value() {
      assertThat(Hex.encode(SlotCrypto.wrapNonce(JcaHash.SHA_256, kwk, slotId)))
          .isEqualTo("b5527bf453820ad9308e6f01");
    }

    @Test
    void wrap_key_and_nonce_are_bytes_0_to_32_and_32_to_44_of_one_44_byte_hkdf_output() {
      byte[] info =
          new ByteWriter().raw(Labels.label("key1/wrap")).raw(Sha256.digest(slotId)).toByteArray();
      byte[] okm = Hkdf.derive(JcaHash.SHA_256, kwk.bytes(), null, info, 44);

      assertThat(SlotCrypto.wrapKey(JcaHash.SHA_256, kwk, slotId))
          .isEqualTo(Arrays.copyOfRange(okm, 0, 32));
      assertThat(SlotCrypto.wrapNonce(JcaHash.SHA_256, kwk, slotId))
          .isEqualTo(Arrays.copyOfRange(okm, 32, 44));
    }

    @Test
    void wrap_matches_the_independently_computed_value() {
      assertThat(Hex.encode(SlotCrypto.wrap(JcaHash.SHA_256, kwk, slotId, aad, dek)))
          .isEqualTo(
              "22a4d002d5b399f1e065c76286f77650329cd3c1b54aadee42c2408356a993d8"
                  + "90dfc0187d9c6357718fa3c95a1b9c6c");
    }

    @Test
    void an_absent_key_version_is_an_empty_str8_in_the_aad() {
      byte[] absentAad = SlotCrypto.slotAad(slotId, Optional.empty(), fieldBytes);
      assertThat(Hex.encode(SlotCrypto.wrap(JcaHash.SHA_256, kwk, slotId, absentAad, dek)))
          .isEqualTo(
              "22a4d002d5b399f1e065c76286f77650329cd3c1b54aadee42c2408356a993d8"
                  + "8424bcc3fb504e9d64c15917fdcd2494");
    }

    @Test
    void bind_hash_matches_the_independently_computed_value() {
      assertThat(SlotCrypto.bindHash(JcaHash.SHA_256, slotId))
          .hasToString(
              "BindHash[2d2de8a895fa902bc1a1e99213d4b934007cc60e9f632cc2f35ebdb51222c830]");
    }
  }

  @Nested
  class Wrap_and_unwrap {

    @Test
    void round_trips_the_data_key() {
      byte[] ek = SlotCrypto.wrap(JcaHash.SHA_256, kwk, slotId, aad, dek);
      assertThat(ek).hasSize(48);
      assertThat(SlotCrypto.unwrap(JcaHash.SHA_256, kwk, slotId, aad, ek)).isEqualTo(dek);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 31, 33})
    void wrap_refuses_a_data_key_that_is_not_32_bytes(int length) {
      byte[] badDek = new byte[length];
      assertThatIllegalArgumentException()
          .isThrownBy(() -> SlotCrypto.wrap(JcaHash.SHA_256, kwk, slotId, aad, badDek));
    }

    @Test
    void unwrap_fails_for_another_kwk() {
      byte[] ek = SlotCrypto.wrap(JcaHash.SHA_256, kwk, slotId, aad, dek);
      Kwk other = Kwk.of(filled(32, 9));
      assertOpenFails(other, slotId, aad, ek);
    }

    @Test
    void unwrap_fails_when_the_ek_is_tampered_with() {
      byte[] ek = SlotCrypto.wrap(JcaHash.SHA_256, kwk, slotId, aad, dek);
      ek[5] ^= 1;
      assertOpenFails(kwk, slotId, aad, ek);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 16, 47, 49, 64})
    void unwrap_fails_when_the_ek_is_not_48_bytes(int length) {
      assertOpenFails(kwk, slotId, aad, new byte[length]);
    }

    @Test
    void leaves_the_callers_key_and_data_key_intact() {
      byte[] ek = SlotCrypto.wrap(JcaHash.SHA_256, kwk, slotId, aad, dek);
      SlotCrypto.unwrap(JcaHash.SHA_256, kwk, slotId, aad, ek);
      assertThat(kwk.bytes()).isEqualTo(seq(0, 32));
      assertThat(dek).isEqualTo(seq(0x40, 32));
    }
  }

  @Nested
  class Binding {

    static Stream<Arguments> slot_identity_changes() {
      return Stream.of(
          argumentSet("kid", 1, fixedData(), "LOCAL", "key-1"),
          argumentSet("alg", 1, fixedData(), "OTHER", "key-0"),
          argumentSet("header version", 2, fixedData(), "LOCAL", "key-0"),
          argumentSet("commit", 1, data(filled(7, 0x11), filled(32, 0x23)), "LOCAL", "key-0"),
          argumentSet(
              "nonce prefix", 1, data(filled(7, 0x12), filled(32, 0x22)), "LOCAL", "key-0"));
    }

    @ParameterizedTest
    @MethodSource("slot_identity_changes")
    void unwrap_fails_when_any_part_of_the_slot_id_changes(
        int headerVersion, DataSection data, String alg, String kid) {
      byte[] ek = SlotCrypto.wrap(JcaHash.SHA_256, kwk, slotId, aad, dek);
      byte[] otherId = SlotCrypto.slotId(headerVersion, data, alg, kid);
      byte[] otherAad = SlotCrypto.slotAad(otherId, Optional.of("v1"), fieldBytes);
      assertOpenFails(kwk, otherId, otherAad, ek);
    }

    static Stream<Arguments> slot_aad_changes() {
      return Stream.of(
          argumentSet("key version changed", Optional.of("v2"), changedFieldBytes(0x03)),
          argumentSet("key version removed", Optional.empty(), changedFieldBytes(0x03)),
          argumentSet("field changed", Optional.of("v1"), changedFieldBytes(0x04)));
    }

    private static byte[] changedFieldBytes(int last) {
      return new Slot(
              "LOCAL",
              "key-0",
              Optional.empty(),
              List.of(new Field("a", new byte[] {1, 2, (byte) last})),
              new byte[48])
          .fieldBytes();
    }

    @ParameterizedTest
    @MethodSource("slot_aad_changes")
    void unwrap_fails_when_the_key_version_or_fields_change(
        Optional<String> keyVersion, byte[] otherFields) {
      byte[] ek = SlotCrypto.wrap(JcaHash.SHA_256, kwk, slotId, aad, dek);
      byte[] otherAad = SlotCrypto.slotAad(slotId, keyVersion, otherFields);
      assertOpenFails(kwk, slotId, otherAad, ek);
    }

    @Test
    void bind_hash_differs_per_envelope_and_is_stable_for_one_slot_id() {
      byte[] otherId =
          SlotCrypto.slotId(1, data(filled(7, 0x12), filled(32, 0x22)), "LOCAL", "key-0");
      BindHash first = SlotCrypto.bindHash(JcaHash.SHA_256, slotId);
      BindHash second = SlotCrypto.bindHash(JcaHash.SHA_256, otherId);
      assertThat(first)
          .isNotEqualTo(second)
          .isEqualTo(SlotCrypto.bindHash(JcaHash.SHA_256, slotId));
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
      try (Kwk first = wrapper.newKwk(key, SlotCrypto.bindHash(JcaHash.SHA_256, firstId)).kwk();
          Kwk second = wrapper.newKwk(key, SlotCrypto.bindHash(JcaHash.SHA_256, secondId)).kwk()) {
        assertThat(first.bytes()).isEqualTo(second.bytes());
        firstWrapKey = SlotCrypto.wrapKey(JcaHash.SHA_256, first, firstId);
        secondWrapKey = SlotCrypto.wrapKey(JcaHash.SHA_256, second, secondId);
      }
      assertThat(firstWrapKey).hasSize(32).isNotEqualTo(secondWrapKey);
    }

    private byte[] slotIdFor(byte[] dataKey) {
      try (DataKeys keys = DataKeys.derive(dataKey, JcaHash.SHA_256, "AES-256-GCM-SHA256", 32)) {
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
      assertThatThrownBy(() -> SlotCrypto.wrap(JcaHash.SHA_256, closed, slotId, aad, dek))
          .isExactlyInstanceOf(IllegalStateException.class);
    }
  }
}
