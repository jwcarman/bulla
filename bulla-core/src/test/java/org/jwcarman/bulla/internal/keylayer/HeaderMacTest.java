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
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.argumentSet;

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
import org.jwcarman.bulla.internal.crypto.SuiteHash;
import org.jwcarman.bulla.internal.format.Hex;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HeaderMacTest {

  private static byte[] seq(int start, int length) {
    byte[] bytes = new byte[length];
    for (int i = 0; i < length; i++) {
      bytes[i] = (byte) (start + i);
    }
    return bytes;
  }

  private static final byte[] HDR_KEY =
      Hex.decode("113cee06566fd674c34a074466eecbd2436fa535f609bd13b72974eb39bcfdfe");
  private final byte[] hdrKey = HDR_KEY;
  private final byte[] before = seq(0, 64);
  private final byte[] ctx = {1, 0, 0};

  @Nested
  class Known_answers {

    @Test
    void the_header_key_is_derived_from_the_dek_as_the_independent_value() {
      try (DataKeys keys =
          DataKeys.derive(seq(0x40, 32), SuiteHash.SHA_256, "AES-256-GCM-SHA256", 32)) {
        assertThat(keys.hdrKey()).isEqualTo(hdrKey);
      }
    }

    @Test
    void mac_matches_the_independently_computed_value() {
      assertThat(Hex.encode(HeaderMac.compute(SuiteHash.SHA_256, hdrKey, 1, before, ctx)))
          .isEqualTo("3d3dbc253a88b7d61cfb303956617bda5a737741a4e40d282670ae95f4d6e147");
    }
  }

  @Nested
  class Sensitivity {

    @Test
    void any_changed_header_byte_changes_the_mac() {
      byte[] original = HeaderMac.compute(SuiteHash.SHA_256, hdrKey, 1, before, ctx);
      for (int i = 0; i < before.length; i++) {
        byte[] changed = before.clone();
        changed[i] ^= 1;
        assertThat(HeaderMac.compute(SuiteHash.SHA_256, hdrKey, 1, changed, ctx))
            .isNotEqualTo(original);
      }
    }

    static Stream<Arguments> other_inputs() {
      return Stream.of(
          argumentSet("context", 1, HDR_KEY, new byte[] {1, 0, 1}),
          argumentSet("header version", 2, HDR_KEY, new byte[] {1, 0, 0}),
          argumentSet("key", 1, seq(1, 32), new byte[] {1, 0, 0}));
    }

    @ParameterizedTest
    @MethodSource("other_inputs")
    void a_different_context_version_or_key_changes_the_mac(
        int headerVersion, byte[] key, byte[] otherCtx) {
      byte[] expected = HeaderMac.compute(SuiteHash.SHA_256, hdrKey, 1, before, ctx);
      assertThat(HeaderMac.compute(SuiteHash.SHA_256, key, headerVersion, before, otherCtx))
          .isNotEqualTo(expected);
    }
  }

  @Nested
  class Verification {

    @Test
    void accepts_the_correct_mac() {
      byte[] mac = HeaderMac.compute(SuiteHash.SHA_256, hdrKey, 1, before, ctx);
      assertThatCode(() -> HeaderMac.verify(SuiteHash.SHA_256, hdrKey, 1, before, ctx, mac))
          .doesNotThrowAnyException();
    }

    @Test
    void rejects_a_wrong_mac_with_a_bare_envelope_open_exception() {
      byte[] mac = HeaderMac.compute(SuiteHash.SHA_256, hdrKey, 1, before, ctx);
      mac[0] ^= 1;
      assertThatThrownBy(() -> HeaderMac.verify(SuiteHash.SHA_256, hdrKey, 1, before, ctx, mac))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasMessage("envelope could not be opened")
          .hasNoCause();
    }

    @Test
    void rejects_a_mac_over_different_context() {
      byte[] mac = HeaderMac.compute(SuiteHash.SHA_256, hdrKey, 1, before, ctx);
      byte[] otherCtx = {1, 0, 1};
      assertThatThrownBy(
              () -> HeaderMac.verify(SuiteHash.SHA_256, hdrKey, 1, before, otherCtx, mac))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 31, 33})
    void rejects_a_mac_of_the_wrong_length(int length) {
      byte[] mac = new byte[length];
      assertThatThrownBy(() -> HeaderMac.verify(SuiteHash.SHA_256, hdrKey, 1, before, ctx, mac))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }
  }
}
