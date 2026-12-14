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
package org.jwcarman.bulla.openbao.client;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class JsonTest {

  private static byte[] bytes(String json) {
    return json.getBytes(UTF_8);
  }

  private static Json.JsonObject parsed(String json) {
    return Json.parse(bytes(json)).orElseThrow();
  }

  @Test
  void an_object_shows_its_member_names_never_their_values() {
    assertThat(parsed("{\"token\":\"s.secret\"}")).hasToString("JsonObject[token]");
  }

  @Nested
  class Parse {

    @Test
    void reads_nested_objects_strings_and_integers() {
      var root =
          parsed(
              "{\"data\":{\"ciphertext\":\"vault:v1:AA==\",\"key_version\":1},"
                  + "\"auth\":null,\"warnings\":[\"w\"],\"renewable\":true,\"x\":1.5}");
      var data = root.object("data").orElseThrow();

      assertThat(data.string("ciphertext")).contains("vault:v1:AA==");
      assertThat(data.integer("key_version")).hasValue(1);
      assertThat(root.strings("warnings")).containsExactly("w");
      assertThat(root.object("auth")).isEmpty();
    }

    @Test
    void a_value_of_another_type_reads_as_absent() {
      var root = parsed("{\"s\":1,\"i\":\"1\",\"o\":[],\"a\":{},\"f\":1.0,\"b\":false,\"n\":null}");

      assertThat(root.string("s")).isEmpty();
      assertThat(root.integer("i")).isEmpty();
      assertThat(root.object("o")).isEmpty();
      assertThat(root.strings("a")).isEmpty();
      assertThat(root.integer("f")).isEmpty();
      assertThat(root.string("b")).isEmpty();
      assertThat(root.string("n")).isEmpty();
      assertThat(root.string("missing")).isEmpty();
    }

    @Test
    void long_integers_read_and_bigger_ones_are_absent() {
      var root = parsed("{\"long\":9223372036854775807,\"big\":9223372036854775808}");

      assertThat(root.integer("long")).hasValue(Long.MAX_VALUE);
      assertThat(root.integer("big")).isEmpty();
    }

    @Test
    void an_array_with_a_non_string_reads_as_absent() {
      var root = parsed("{\"errors\":[\"a\",1]}");

      assertThat(root.strings("errors")).isEmpty();
    }

    @Test
    void nested_arrays_are_parsed() {
      var root = parsed("{\"a\":[[\"x\"],{\"k\":[]}],\"errors\":[\"e\"]}");

      assertThat(root.strings("errors")).containsExactly("e");
    }

    static Stream<Arguments> refused() {
      return Stream.of(
          Arguments.of("empty", ""),
          Arguments.of("whitespace", "  "),
          Arguments.of("an array root", "[]"),
          Arguments.of("a string root", "\"x\""),
          Arguments.of("a null root", "null"),
          Arguments.of("duplicate names", "{\"a\":\"1\",\"a\":\"2\"}"),
          Arguments.of("nested duplicate names", "{\"d\":{\"a\":1,\"a\":2}}"),
          Arguments.of("trailing content", "{} {}"),
          Arguments.of("trailing garbage", "{}x"),
          Arguments.of("truncated", "{\"a\":"),
          Arguments.of("truncated array", "{\"a\":[1,"),
          Arguments.of("single quotes", "{'a':'b'}"),
          Arguments.of("comments", "{/* c */}"),
          Arguments.of("unquoted names", "{a:1}"),
          Arguments.of("trailing comma", "{\"a\":1,}"),
          Arguments.of("NaN", "{\"a\":NaN}"),
          Arguments.of("leading zero", "{\"a\":01}"),
          Arguments.of("control character in a string", "{\"a\":\"\u0001\"}"),
          Arguments.of("too deep", "{\"a\":".repeat(40) + "1" + "}".repeat(40)),
          Arguments.of("a long number", "{\"a\":" + "1".repeat(100) + "}"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("refused")
    void malformed_documents_are_refused(String name, String json) {
      assertThat(Json.parse(bytes(json))).as(name).isEmpty();
    }

    @Test
    void invalid_utf8_bytes_are_refused() {
      var body = new byte[] {'{', '"', 'a', '"', ':', '"', (byte) 0xC3, '"', '}'};

      assertThat(Json.parse(body)).isEmpty();
    }

    @Test
    void a_document_over_the_size_limit_is_refused() {
      var json = "{\"a\":\"" + "x".repeat(Json.MAX_DOCUMENT_BYTES) + "\"}";

      assertThat(Json.parse(bytes(json))).isEmpty();
    }

    @Test
    void a_document_just_under_the_size_limit_is_read() {
      var json = "{\"a\":\"" + "x".repeat(Json.MAX_DOCUMENT_BYTES - 16) + "\"}";

      assertThat(Json.parse(bytes(json))).isPresent();
    }

    @Test
    void random_bytes_never_throw() {
      var random = new Random(20261213L);
      for (int i = 0; i < 20_000; i++) {
        var body = new byte[random.nextInt(64)];
        random.nextBytes(body);
        if (body.length > 0 && random.nextBoolean()) {
          body[0] = '{';
        }
        assertThat(Json.parse(body)).isNotNull();
      }
    }

    @Test
    void mutated_valid_documents_never_throw() {
      var valid = bytes("{\"data\":{\"plaintext\":\"AAAA\",\"key_version\":2},\"errors\":[\"e\"]}");
      var random = new Random(7L);
      for (int i = 0; i < 20_000; i++) {
        var body = valid.clone();
        body[random.nextInt(body.length)] = (byte) random.nextInt(256);
        assertThat(Json.parse(body)).isNotNull();
      }
    }
  }

  @Nested
  class Errors {

    @Test
    void reads_the_errors_array() {
      assertThat(Json.errors(bytes("{\"errors\":[\"a\",\"b\"]}"))).containsExactly("a", "b");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "not json", "{}", "{\"errors\":\"a\"}", "<html>"})
    void anything_else_has_no_errors(String body) {
      assertThat(Json.errors(bytes(body))).isEmpty();
    }
  }

  @Nested
  class Write {

    @Test
    void writes_strings_and_integers_in_order() {
      var fields = new LinkedHashMap<String, Object>();
      fields.put("bits", 256);
      fields.put("associated_data", "AQ==");

      assertThat(new String(Json.write(fields), UTF_8))
          .isEqualTo("{\"bits\":256,\"associated_data\":\"AQ==\"}");
    }

    @Test
    void escapes_strings() {
      var fields = Map.<String, Object>of("a", "q\"\\\n\u0001");

      assertThat(new String(Json.write(fields), UTF_8))
          .isEqualTo("{\"a\":\"q\\\"\\\\\\n\\u0001\"}");
    }

    @Test
    void round_trips_through_parse() {
      var written = Json.write(Map.of("role_id", "r", "secret_id", "s"));
      var root = Json.parse(written).orElseThrow();

      assertThat(root.string("role_id")).contains("r");
      assertThat(root.string("secret_id")).contains("s");
    }

    @Test
    void other_value_types_are_refused() {
      var fields = Map.<String, Object>of("a", List.of());

      assertThatThrownBy(() -> Json.write(fields)).isInstanceOf(IllegalArgumentException.class);
    }
  }
}
