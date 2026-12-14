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

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.core.ObjectReadContext;
import tools.jackson.core.ObjectWriteContext;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.json.JsonFactory;

/**
 * The module's JSON, over Jackson's streaming parser and generator (jackson-core only, no
 * databind). Parsing is strict and total: standard JSON only (no comments, single quotes, unquoted
 * names, NaN, leading zeros or raw control characters), duplicate names refused, exactly one
 * top-level object with nothing after it, at most {@link #MAX_DOCUMENT_BYTES} bytes (or {@link
 * #MAX_KEY_INFO_BYTES} for a Transit key's metadata) and 16 levels deep. Anything else parses to
 * empty; parsing never throws. Jackson detects the encoding of a byte array itself, so a UTF-16 or
 * UTF-32 document (with or without a byte-order mark) is read too; invalid UTF-8 is refused.
 * OpenBao always sends UTF-8.
 */
final class Json {

  /** Far above any data-key, decrypt or login response; error bodies are tiny too. */
  static final int MAX_DOCUMENT_BYTES = 64 * 1024;

  /**
   * A Transit key's metadata lists every key version it can still decrypt with, about 18 bytes
   * each, so it outgrows {@link #MAX_DOCUMENT_BYTES} at about 3,500 versions. This is the default
   * transport's own response limit, about 58,000 versions.
   */
  static final int MAX_KEY_INFO_BYTES = 1 << 20;

  private static final int MAX_DEPTH = 16;
  private static final int MAX_NUMBER_LENGTH = 32;

  private static final JsonFactory FACTORY = factory(MAX_DOCUMENT_BYTES);
  private static final JsonFactory KEY_INFO_FACTORY = factory(MAX_KEY_INFO_BYTES);

  private Json() {}

  private static JsonFactory factory(int maxBytes) {
    return JsonFactory.builder()
        .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
        .streamReadConstraints(
            StreamReadConstraints.builder()
                .maxDocumentLength(maxBytes)
                .maxNestingDepth(MAX_DEPTH)
                .maxNumberLength(MAX_NUMBER_LENGTH)
                .build())
        .build();
  }

  /**
   * Parses one JSON object.
   *
   * @param body the document, as UTF-8
   * @return the object, or empty if {@code body} is anything else
   */
  static Optional<JsonObject> parse(byte[] body) {
    return parse(body, FACTORY, MAX_DOCUMENT_BYTES);
  }

  /**
   * Parses one JSON object of up to {@link #MAX_KEY_INFO_BYTES}: a Transit key's metadata.
   *
   * @param body the document, as UTF-8
   * @return the object, or empty if {@code body} is anything else
   */
  static Optional<JsonObject> parseKeyInfo(byte[] body) {
    return parse(body, KEY_INFO_FACTORY, MAX_KEY_INFO_BYTES);
  }

  private static Optional<JsonObject> parse(byte[] body, JsonFactory factory, int maxBytes) {
    if (body.length > maxBytes) {
      return Optional.empty();
    }
    try {
      return read(body, factory);
    } catch (JacksonException _) {
      return Optional.empty();
    }
  }

  private static Optional<JsonObject> read(byte[] body, JsonFactory factory) {
    try (var parser = factory.createParser(ObjectReadContext.empty(), body)) {
      var root =
          parser.nextToken() == JsonToken.START_OBJECT
              ? Optional.of(object(parser))
              : Optional.<JsonObject>empty();
      return root.filter(_ -> parser.nextToken() == null);
    }
  }

  /**
   * The {@code errors} array of an OpenBao error body.
   *
   * @param body the response body
   * @return its error messages, or an empty list if it has none or is not an OpenBao error body
   */
  static List<String> errors(byte[] body) {
    return parse(body).map(root -> root.strings("errors")).orElse(List.of());
  }

  /**
   * Writes a flat JSON object, in the map's iteration order.
   *
   * @param fields names to {@link String} or {@link Integer} values
   * @return the UTF-8 document
   * @throws IllegalArgumentException if a value is of another type
   */
  static byte[] write(Map<String, Object> fields) {
    var out = new ByteArrayOutputStream();
    try (var generator = FACTORY.createGenerator(ObjectWriteContext.empty(), out)) {
      generator.writeStartObject();
      for (var field : fields.entrySet()) {
        switch (field.getValue()) {
          case String text -> generator.writeStringProperty(field.getKey(), text);
          case Integer number -> generator.writeNumberProperty(field.getKey(), number);
          default -> throw new IllegalArgumentException("unsupported JSON value type");
        }
      }
      generator.writeEndObject();
    }
    return out.toByteArray();
  }

  private static JsonObject object(JsonParser parser) {
    var values = new LinkedHashMap<String, Object>();
    while (parser.nextToken() == JsonToken.PROPERTY_NAME) {
      var name = parser.currentName();
      values.put(name, value(parser, parser.nextToken()));
    }
    return new JsonObject(values);
  }

  private static List<Object> array(JsonParser parser) {
    var values = new ArrayList<>();
    for (var token = parser.nextToken(); token != JsonToken.END_ARRAY; token = parser.nextToken()) {
      values.add(value(parser, token));
    }
    return values;
  }

  /** A value: object, list, string, number, boolean, or null for JSON null. */
  private static Object value(JsonParser parser, JsonToken token) {
    if (token == JsonToken.START_OBJECT) {
      return object(parser);
    }
    if (token == JsonToken.START_ARRAY) {
      return array(parser);
    }
    if (token == JsonToken.VALUE_STRING) {
      return parser.getString();
    }
    if (token.isNumeric()) {
      return parser.getNumberValue();
    }
    return token.isBoolean() ? parser.getBooleanValue() : null;
  }

  /**
   * A parsed JSON object. Accessors return empty when a member is absent or of another type.
   *
   * @param values member names to values, in document order
   */
  record JsonObject(Map<String, Object> values) {

    Optional<JsonObject> object(String name) {
      return values.get(name) instanceof JsonObject object ? Optional.of(object) : Optional.empty();
    }

    Optional<String> string(String name) {
      return values.get(name) instanceof String text ? Optional.of(text) : Optional.empty();
    }

    /** An integer member that fits a {@code long}; floating-point and larger numbers are empty. */
    OptionalLong integer(String name) {
      return switch (values.get(name)) {
        case Integer number -> OptionalLong.of(number);
        case Long number -> OptionalLong.of(number);
        case null, default -> OptionalLong.empty();
      };
    }

    /** Names only: values can be a data key or a token. */
    @Override
    public String toString() {
      return "JsonObject" + values.keySet();
    }

    /** An array member whose elements are all strings; empty if absent or any is not. */
    List<String> strings(String name) {
      if (!(values.get(name) instanceof List<?> list)) {
        return List.of();
      }
      var strings = new ArrayList<String>();
      for (var element : list) {
        if (!(element instanceof String text)) {
          return List.of();
        }
        strings.add(text);
      }
      return List.copyOf(strings);
    }
  }
}
