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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import org.junit.jupiter.api.Test;

class JsonWriterTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();

  @Test
  void writes_nested_objects_and_arrays() throws IOException {
    JsonWriter json = new JsonWriter();
    json.object();
    json.name("a").value("x");
    json.name("n").value(42L);
    json.name("t").value(true);
    json.name("f").value(false);
    json.name("list").array();
    json.value("one");
    json.object();
    json.name("k").value("v");
    json.endObject();
    json.array();
    json.endArray();
    json.endArray();
    json.name("empty").object();
    json.endObject();
    json.endObject();

    assertThat(json)
        .hasToString(
            "{\"a\":\"x\",\"n\":42,\"t\":true,\"f\":false,"
                + "\"list\":[\"one\",{\"k\":\"v\"},[]],\"empty\":{}}");
    assertThat(MAPPER.readTree(json.toString()).path("list").get(1).path("k").asText())
        .isEqualTo("v");
  }

  @Test
  void escapes_hostile_strings() throws IOException {
    StringBuilder hostile = new StringBuilder("quote\" backslash\\ slash/ ");
    for (char c = 0; c < 0x20; c++) {
      hostile.append(c);
    }
    hostile.append(" \u007f \u2028 \u2029 caf\u00e9 \uD83D\uDD11 lone\uD800 end\uDC00");
    String hostileKey = "k\"\\\n\u2028\uD83D\uDD11";

    JsonWriter json = new JsonWriter();
    json.object();
    json.name(hostileKey).value(hostile.toString());
    json.name("list").array();
    json.value(hostile.toString());
    json.endArray();
    json.endObject();

    JsonNode root = MAPPER.readTree(json.toString());
    assertThat(root.get(hostileKey).asText()).isEqualTo(hostile.toString());
    assertThat(root.path("list").get(0).asText()).isEqualTo(hostile.toString());
    assertThat(json.toString()).doesNotContain("\u2028").doesNotContain("\u2029");
    assertThat(json.toString().chars().filter(c -> c < 0x20)).isEmpty();
  }

  @Test
  void escapes_a_high_surrogate_that_ends_the_string() {
    JsonWriter json = new JsonWriter();
    json.value("key\uD83D");

    assertThat(json).hasToString("\"key\\ud83d\"");
  }
}
