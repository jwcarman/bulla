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
import static org.jwcarman.bulla.internal.header.HeaderFixtures.filled;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class DataSectionTest {

  private static DataSection with(
      int version, String cipher, int frameSize, byte[] prefix, byte[] commit) {
    return new DataSection(version, cipher, frameSize, prefix, commit);
  }

  @Nested
  class Validation {

    @Test
    void null_cipher_is_refused() {
      byte[] prefix = filled(7, 1);
      byte[] commit = filled(32, 2);
      assertThatNullPointerException().isThrownBy(() -> with(1, null, 1, prefix, commit));
    }

    @Test
    void short_nonce_prefix_is_refused() {
      byte[] prefix = filled(6, 1);
      byte[] commit = filled(32, 2);
      assertThatIllegalArgumentException()
          .isThrownBy(() -> with(1, "AES-256-GCM-SHA256", 1, prefix, commit))
          .withMessage("noncePrefix must be 7 bytes");
    }

    @Test
    void short_commit_is_refused() {
      byte[] prefix = filled(7, 1);
      byte[] commit = filled(31, 2);
      assertThatIllegalArgumentException()
          .isThrownBy(() -> with(1, "AES-256-GCM-SHA256", 1, prefix, commit))
          .withMessage("commit must be as long as the suite's hash");
    }

    @Test
    void a_sha384_suite_takes_a_48_byte_commit() {
      byte[] prefix = filled(7, 1);
      byte[] commit = filled(32, 2);
      assertThat(with(1, "X-SHA384", 1, prefix, filled(48, 2)).commit()).hasSize(48);
      assertThatIllegalArgumentException()
          .isThrownBy(() -> with(1, "X-SHA384", 1, prefix, commit))
          .withMessage("commit must be as long as the suite's hash");
    }
  }

  @Nested
  class Defensive_copies {

    @Test
    void accessors_return_copies() {
      DataSection section = HeaderFixtures.data();

      section.noncePrefix()[0] = 99;
      section.commit()[0] = 99;

      assertThat(section.noncePrefix()).isEqualTo(filled(7, 0x11));
      assertThat(section.commit()).isEqualTo(filled(32, 0x22));
    }

    @Test
    void constructor_copies_its_inputs() {
      byte[] prefix = filled(7, 1);
      byte[] commit = filled(32, 2);
      DataSection section = with(1, "AES-256-GCM-SHA256", 1, prefix, commit);

      prefix[0] = 99;
      commit[0] = 99;

      assertThat(section.noncePrefix()).isEqualTo(filled(7, 1));
      assertThat(section.commit()).isEqualTo(filled(32, 2));
    }
  }

  @Nested
  class Equality {

    private final DataSection base =
        with(1, "AES-256-GCM-SHA256", 4096, filled(7, 1), filled(32, 2));

    @Test
    void equal_content_is_equal_with_the_same_hash_code() {
      DataSection same = with(1, "AES-256-GCM-SHA256", 4096, filled(7, 1), filled(32, 2));
      assertThat(base).isEqualTo(same).hasSameHashCodeAs(same).isEqualTo(base);
    }

    @Test
    void a_different_data_version_is_not_equal() {
      assertThat(base)
          .isNotEqualTo(with(2, "AES-256-GCM-SHA256", 4096, filled(7, 1), filled(32, 2)));
    }

    @Test
    void a_different_cipher_is_not_equal() {
      assertThat(base)
          .isNotEqualTo(with(1, "ChaCha20-Poly1305-SHA256", 4096, filled(7, 1), filled(32, 2)));
    }

    @Test
    void a_different_frame_size_is_not_equal() {
      assertThat(base)
          .isNotEqualTo(with(1, "AES-256-GCM-SHA256", 4097, filled(7, 1), filled(32, 2)));
    }

    @Test
    void a_different_nonce_prefix_is_not_equal() {
      assertThat(base)
          .isNotEqualTo(with(1, "AES-256-GCM-SHA256", 4096, filled(7, 9), filled(32, 2)));
    }

    @Test
    void a_different_commit_is_not_equal() {
      assertThat(base)
          .isNotEqualTo(with(1, "AES-256-GCM-SHA256", 4096, filled(7, 1), filled(32, 9)));
    }

    @Test
    void null_and_other_types_are_not_equal() {
      assertThat(base).isNotEqualTo(null).isNotEqualTo("DataSection");
    }
  }

  @Test
  void to_string_omits_nonce_prefix_and_commit() {
    assertThat(HeaderFixtures.data())
        .hasToString("DataSection[dataVersion=1, enc=AES-256-GCM-SHA256, frameSize=65536]");
  }
}
