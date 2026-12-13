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
package org.jwcarman.bulla.internal.header;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.data;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.filled;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.slot;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Cipher;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HeaderTest {

  private static final SignatureSection ABSENT = new SignatureSection.Absent();

  private static Header header(
      int version, DataSection data, List<Slot> slots, SignatureSection sig, byte[] mac) {
    return new Header(version, data, slots, sig, mac);
  }

  private static Header base() {
    return header(1, data(), List.of(slot("LOCAL", "k")), ABSENT, filled(32, 7));
  }

  @Nested
  class Validation {

    @Test
    void null_data_is_refused() {
      List<Slot> slots = List.of(slot("LOCAL", "k"));
      byte[] mac = filled(32, 7);
      assertThatNullPointerException().isThrownBy(() -> header(1, null, slots, ABSENT, mac));
    }

    @Test
    void null_signature_is_refused() {
      DataSection data = data();
      List<Slot> slots = List.of(slot("LOCAL", "k"));
      byte[] mac = filled(32, 7);
      assertThatNullPointerException().isThrownBy(() -> header(1, data, slots, null, mac));
    }

    @Test
    void wrong_length_mac_is_refused() {
      DataSection data = data();
      List<Slot> slots = List.of(slot("LOCAL", "k"));
      byte[] mac = filled(31, 7);
      assertThatIllegalArgumentException()
          .isThrownBy(() -> header(1, data, slots, ABSENT, mac))
          .withMessage("hdrMac must be 32 bytes");
    }
  }

  @Nested
  class Defensive_copies {

    @Test
    void mac_accessor_returns_a_copy() {
      Header header = base();

      header.hdrMac()[0] = 99;

      assertThat(header.hdrMac()).isEqualTo(filled(32, 7));
    }

    @Test
    void slots_are_copied_on_construction() {
      List<Slot> slots = new ArrayList<>(List.of(slot("LOCAL", "k")));
      Header header = header(1, data(), slots, ABSENT, filled(32, 7));

      slots.clear();

      assertThat(header.slots()).hasSize(1);
    }
  }

  @Test
  void bytes_before_mac_match_the_codec() {
    Header header = base();
    assertThat(header.bytesBeforeMac()).isEqualTo(HeaderCodec.encodeBeforeMac(header));
  }

  @Nested
  class Equality {

    @Test
    void equal_content_is_equal_with_the_same_hash_code() {
      assertThat(base()).isEqualTo(base()).hasSameHashCodeAs(base()).isEqualTo(base());
    }

    @Test
    void a_different_header_version_is_not_equal() {
      assertThat(base())
          .isNotEqualTo(header(2, data(), List.of(slot("LOCAL", "k")), ABSENT, filled(32, 7)));
    }

    @Test
    void different_data_is_not_equal() {
      DataSection other =
          new DataSection(1, Cipher.CHACHA20_POLY1305, 65536, filled(7, 0x11), filled(32, 0x22));
      assertThat(base())
          .isNotEqualTo(header(1, other, List.of(slot("LOCAL", "k")), ABSENT, filled(32, 7)));
    }

    @Test
    void different_slots_are_not_equal() {
      assertThat(base())
          .isNotEqualTo(header(1, data(), List.of(slot("LOCAL", "j")), ABSENT, filled(32, 7)));
    }

    @Test
    void a_different_signature_is_not_equal() {
      SignatureSection signed =
          new SignatureSection.Present("ML-DSA-65", "s", filled(32, 1), filled(4, 1));
      assertThat(base())
          .isNotEqualTo(header(1, data(), List.of(slot("LOCAL", "k")), signed, filled(32, 7)));
    }

    @Test
    void a_different_mac_is_not_equal() {
      assertThat(base())
          .isNotEqualTo(header(1, data(), List.of(slot("LOCAL", "k")), ABSENT, filled(32, 8)));
    }

    @Test
    void null_and_other_types_are_not_equal() {
      assertThat(base()).isNotEqualTo(null).isNotEqualTo("Header");
    }
  }

  @Test
  void to_string_omits_the_mac() {
    assertThat(base().toString())
        .startsWith("Header[headerVersion=1, data=DataSection[")
        .contains("slots=[Slot[alg=LOCAL")
        .endsWith("signature=Absent[]]")
        .doesNotContain("hdrMac");
  }
}
