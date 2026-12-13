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

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class EntropyTest {

  @Test
  void secure_is_one_shared_instance() {
    assertThat(Entropy.secure()).isSameAs(Entropy.secure());
  }

  @Test
  void secure_fills_the_whole_array_with_fresh_bytes() {
    byte[] first = new byte[32];
    byte[] second = new byte[32];

    Entropy.secure().nextBytes(first);
    Entropy.secure().nextBytes(second);

    assertThat(first).isNotEqualTo(new byte[32]).isNotEqualTo(second);
  }
}
