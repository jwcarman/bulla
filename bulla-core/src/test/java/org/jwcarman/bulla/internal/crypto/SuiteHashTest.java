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
package org.jwcarman.bulla.internal.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SuiteHashTest {

  @ParameterizedTest
  @ValueSource(
      strings = {
        "AES-256-GCM-SHA256",
        "ChaCha20-Poly1305-SHA256",
        "AEGIS-256",
        "X-SHA384-1",
        "x-sha384"
      })
  void any_id_not_ending_in_the_sha384_suffix_is_a_sha256_suite(String enc) {
    assertThat(SuiteHash.of(enc)).isEqualTo(SuiteHash.SHA_256);
    assertThat(SuiteHash.of(enc).length()).isEqualTo(32);
  }

  @Test
  void an_id_ending_in_the_sha384_suffix_is_a_sha384_suite() {
    assertThat(SuiteHash.of("AES-256-GCM-SHA384")).isEqualTo(SuiteHash.SHA_384);
    assertThat(SuiteHash.SHA_384.length()).isEqualTo(48);
  }

  @Test
  void every_suite_hash_is_available_in_this_runtime() {
    for (SuiteHash hash : SuiteHash.values()) {
      assertThatCode(hash::checkAvailable).doesNotThrowAnyException();
      assertThat(hash.newDigest().getDigestLength()).isEqualTo(hash.length());
    }
  }
}
