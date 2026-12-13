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
package org.jwcarman.bulla.internal.frame;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class FrameSealerLimitsTest {

  @Test
  void output_size_adds_one_tag_per_frame() {
    assertThat(FrameSealer.outputSize(0, 16, 16)).isEqualTo(16);
    assertThat(FrameSealer.outputSize(33, 16, 16)).isEqualTo(33 + 3 * 16);
  }

  @Test
  void more_than_2_pow_32_frames_is_refused() {
    assertThatIllegalArgumentException()
        .isThrownBy(() -> FrameSealer.outputSize((1L << 32) + 1, 1, 16))
        .withMessage("plaintext too large");
  }

  @Test
  void a_sealed_size_beyond_the_array_limit_is_refused() {
    assertThatIllegalArgumentException()
        .isThrownBy(() -> FrameSealer.outputSize(Integer.MAX_VALUE, 65536, 16))
        .withMessage("plaintext too large");
  }
}
