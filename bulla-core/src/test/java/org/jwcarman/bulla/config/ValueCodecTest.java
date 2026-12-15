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
package org.jwcarman.bulla.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

import java.nio.charset.StandardCharsets;
import java.util.function.Function;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ValueCodecTest {

  @Nested
  class Utf8 {

    @Test
    void is_one_shared_instance() {
      assertThat(ValueCodec.utf8()).isSameAs(ValueCodec.utf8());
    }

    @Test
    void prints_the_factory_that_made_it() {
      assertThat(ValueCodec.utf8()).hasToString("ValueCodec.utf8()");
    }

    @Test
    void encodes_as_utf8() {
      assertThat(ValueCodec.utf8().encode("héllo ✓"))
          .isEqualTo("héllo ✓".getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void round_trips_non_ascii_text() {
      ValueCodec<String> codec = ValueCodec.utf8();

      assertThat(codec.decode(codec.encode("日本 😀"))).isEqualTo("日本 😀");
    }

    @Test
    void refuses_to_encode_a_lone_surrogate() {
      ValueCodec<String> codec = ValueCodec.utf8();

      assertThatIllegalArgumentException().isThrownBy(() -> codec.encode("a\uD800b"));
    }

    @Test
    void refuses_to_decode_malformed_bytes_rather_than_replace_them() {
      ValueCodec<String> codec = ValueCodec.utf8();
      byte[] malformed = {'a', (byte) 0xC3};

      assertThatIllegalArgumentException().isThrownBy(() -> codec.decode(malformed));
    }
  }

  @Nested
  class Bytes {

    @Test
    void is_one_shared_instance() {
      assertThat(ValueCodec.bytes()).isSameAs(ValueCodec.bytes());
    }

    @Test
    void prints_the_factory_that_made_it() {
      assertThat(ValueCodec.bytes()).hasToString("ValueCodec.bytes()");
    }

    @Test
    void encode_returns_an_equal_copy() {
      byte[] value = {1, 2, 3};

      byte[] encoded = ValueCodec.bytes().encode(value);

      assertThat(encoded).isEqualTo(value).isNotSameAs(value);
    }

    @Test
    void decode_returns_an_equal_copy() {
      byte[] bytes = {1, 2, 3};

      byte[] decoded = ValueCodec.bytes().decode(bytes);

      assertThat(decoded).isEqualTo(bytes).isNotSameAs(bytes);
    }

    @Test
    void wiping_the_input_after_decoding_leaves_the_value_intact() {
      byte[] bytes = {1, 2, 3};

      byte[] decoded = ValueCodec.bytes().decode(bytes);
      bytes[0] = 0;

      assertThat(decoded).containsExactly(1, 2, 3);
    }
  }

  @Nested
  class Of {

    private final Function<Integer, byte[]> encoder = i -> new byte[] {i.byteValue()};
    private final Function<byte[], Integer> decoder = b -> (int) b[0];

    @Test
    void delegates_to_the_functions() {
      ValueCodec<Integer> codec = ValueCodec.of(encoder, decoder);

      assertThat(codec.encode(5)).containsExactly(5);
      assertThat(codec.decode(new byte[] {9})).isEqualTo(9);
    }

    @Test
    void two_codecs_from_the_same_functions_are_not_equal() {
      assertThat(ValueCodec.of(encoder, decoder)).isNotEqualTo(ValueCodec.of(encoder, decoder));
    }

    @Test
    void a_null_encoder_is_refused() {
      assertThatNullPointerException().isThrownBy(() -> ValueCodec.of(null, decoder));
    }

    @Test
    void a_null_decoder_is_refused() {
      assertThatNullPointerException().isThrownBy(() -> ValueCodec.of(encoder, null));
    }
  }
}
