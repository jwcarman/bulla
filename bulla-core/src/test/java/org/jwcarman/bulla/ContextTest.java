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
package org.jwcarman.bulla;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ContextTest {

  private static List<String> keysInOrder(byte[] encoded) {
    List<String> keys = new ArrayList<>();
    int pos = 1;
    int count = ((encoded[pos] & 0xFF) << 8) | (encoded[pos + 1] & 0xFF);
    pos += 2;
    for (int i = 0; i < count; i++) {
      int keyLen = ((encoded[pos] & 0xFF) << 8) | (encoded[pos + 1] & 0xFF);
      pos += 2;
      keys.add(new String(encoded, pos, keyLen, StandardCharsets.UTF_8));
      pos += keyLen;
      int valueLen = ((encoded[pos] & 0xFF) << 8) | (encoded[pos + 1] & 0xFF);
      pos += 2 + valueLen;
    }
    return keys;
  }

  @Nested
  class Encoding {

    @Test
    void none_encodes_as_01_00_00() {
      assertThat(Context.none().encoded()).containsExactly(1, 0, 0);
      assertThat(Context.none().isNone()).isTrue();
    }

    @Test
    void single_entry_encoding() {
      assertThat(Context.of("a", "b").encoded()).containsExactly(1, 0, 1, 0, 1, 0x61, 0, 1, 0x62);
      assertThat(Context.of("a", "b").isNone()).isFalse();
    }

    @Test
    void encoded_returns_a_defensive_copy() {
      Context context = Context.of("a", "b");
      context.encoded()[0] = 9;
      assertThat(context.encoded()[0]).isEqualTo((byte) 1);
    }

    @Test
    void equality_is_on_encoded_bytes() {
      assertThat(Context.of("a", "b")).isEqualTo(Context.of(Map.of("a", "b")));
      assertThat(Context.of("a", "b")).hasSameHashCodeAs(Context.of("a", "b"));
      assertThat(Context.of("a", "b")).isNotEqualTo(Context.of("a", "c"));
      assertThat(Context.none()).isEqualTo(Context.none());
    }

    @Test
    void is_not_equal_to_null_or_another_type() {
      assertThat(Context.of("a", "b")).isNotEqualTo(null).isNotEqualTo("a");
    }

    @Test
    void toString_omits_values() {
      Context context = Context.of("table", "t", "id", "12345");
      assertThat(context).hasToString("Context[keys=[id, table]]");
      assertThat(context.toString()).doesNotContain("12345");
    }
  }

  @Nested
  class Sorting {

    @Test
    void sorts_by_unsigned_utf8_bytes_not_utf16() {
      byte[] encoded = Context.of("\uD83D\uDE00", "x", "\uFF61", "y").encoded();
      assertThat(keysInOrder(encoded)).containsExactly("\uFF61", "\uD83D\uDE00");
    }

    @Test
    void prefix_key_sorts_first() {
      assertThat(keysInOrder(Context.of("ab", "1", "a", "2").encoded())).containsExactly("a", "ab");
    }

    @Test
    void insertion_order_does_not_matter() {
      assertThat(Context.of("b", "1", "a", "2")).isEqualTo(Context.of("a", "2", "b", "1"));
    }
  }

  @Nested
  class Validation {

    @Test
    void empty_map_is_refused() {
      assertThatIllegalArgumentException().isThrownBy(() -> Context.of(Map.of()));
    }

    @Test
    void empty_key_is_refused() {
      assertThatIllegalArgumentException().isThrownBy(() -> Context.of("", "v"));
    }

    @Test
    void empty_value_is_allowed() {
      assertThat(Context.of("k", "").encoded()).containsExactly(1, 0, 1, 0, 1, 0x6B, 0, 0);
    }

    @Test
    void null_value_is_refused() {
      Map<String, String> map = new HashMap<>();
      map.put("k", null);
      assertThatNullPointerException().isThrownBy(() -> Context.of(map));
    }

    @Test
    void null_key_is_refused() {
      Map<String, String> map = new HashMap<>();
      map.put(null, "v");
      assertThatNullPointerException().isThrownBy(() -> Context.of(map));
    }

    @Test
    void null_map_is_refused() {
      assertThatNullPointerException().isThrownBy(() -> Context.of((Map<String, String>) null));
    }

    @Test
    void duplicate_key_in_varargs_is_refused() {
      assertThatIllegalArgumentException().isThrownBy(() -> Context.of("a", "1", "a", "2"));
    }

    @Test
    void odd_varargs_are_refused() {
      assertThatIllegalArgumentException().isThrownBy(() -> Context.of("a", "1", "b"));
    }

    @Test
    void lone_surrogate_value_is_refused() {
      assertThatIllegalArgumentException().isThrownBy(() -> Context.of("k", "\uD800"));
    }

    @Test
    void lone_surrogate_key_is_refused() {
      assertThatIllegalArgumentException().isThrownBy(() -> Context.of("\uDC00", "v"));
    }

    @Test
    void messages_never_include_values() {
      assertThatIllegalArgumentException()
          .isThrownBy(() -> Context.of("secret-key", "secret-value", "secret-key", "other"))
          .satisfies(e -> assertThat(e.getMessage()).doesNotContain("secret"));
    }
  }

  @Nested
  class Limits {

    @Test
    void thirty_two_entries_accepted() {
      assertThat(keysInOrder(Context.of(entries(32)).encoded())).hasSize(32);
    }

    @Test
    void thirty_three_entries_refused() {
      assertThatIllegalArgumentException().isThrownBy(() -> Context.of(entries(33)));
    }

    @Test
    void encoded_size_4096_accepted_and_4097_refused() {
      // 3-byte prefix + 2 + 1 (key "k") + 2 = 8 bytes of overhead
      assertThat(Context.of("k", "v".repeat(4096 - 8)).encoded()).hasSize(4096);
      assertThatIllegalArgumentException().isThrownBy(() -> Context.of("k", "v".repeat(4097 - 8)));
    }

    private Map<String, String> entries(int count) {
      Map<String, String> map = new LinkedHashMap<>();
      for (int i = 0; i < count; i++) {
        map.put("k" + i, "v");
      }
      return map;
    }
  }
}
