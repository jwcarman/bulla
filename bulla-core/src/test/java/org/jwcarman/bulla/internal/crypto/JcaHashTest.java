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
import org.jwcarman.bulla.spi.SuiteHash;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class JcaHashTest {

  @Test
  void each_declared_hash_maps_to_its_suite_hash() {
    assertThat(JcaHash.of(SuiteHash.SHA_256)).isEqualTo(JcaHash.SHA_256);
    assertThat(JcaHash.of(SuiteHash.SHA_384)).isEqualTo(JcaHash.SHA_384);
  }

  @Test
  void the_lengths_are_the_digest_lengths() {
    assertThat(JcaHash.SHA_256.length()).isEqualTo(32);
    assertThat(JcaHash.SHA_384.length()).isEqualTo(48);
    for (SuiteHash hash : SuiteHash.values()) {
      assertThat(JcaHash.of(hash).length()).isEqualTo(hash.length());
    }
  }

  @Test
  void every_suite_hash_is_available_in_this_runtime() {
    for (JcaHash hash : JcaHash.values()) {
      assertThatCode(hash::checkAvailable).doesNotThrowAnyException();
      assertThat(hash.newDigest().getDigestLength()).isEqualTo(hash.length());
    }
  }
}
