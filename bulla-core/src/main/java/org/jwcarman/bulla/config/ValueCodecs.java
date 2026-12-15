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

import static java.nio.charset.StandardCharsets.UTF_8;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.util.function.Function;
import org.jwcarman.bulla.internal.format.Utf8;

/** The built-in {@link ValueCodec} implementations. */
final class ValueCodecs {

  static final ValueCodec<String> UTF8 = new Utf8Codec();
  static final ValueCodec<byte[]> BYTES = new BytesCodec();

  private ValueCodecs() {}

  /** Strict UTF-8; decoding refuses malformed bytes with {@link IllegalArgumentException}. */
  private static final class Utf8Codec implements ValueCodec<String> {

    @Override
    public byte[] encode(String value) {
      return Utf8.encode(value);
    }

    @Override
    public String decode(byte[] bytes) {
      try {
        return UTF_8
            .newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString();
      } catch (CharacterCodingException _) {
        throw new IllegalArgumentException("bytes are not well-formed UTF-8");
      }
    }

    @Override
    public String toString() {
      return "ValueCodec.utf8()";
    }
  }

  /** Copies on encode and on decode, so neither side shares an array Bulla later wipes. */
  private static final class BytesCodec implements ValueCodec<byte[]> {

    @Override
    public byte[] encode(byte[] value) {
      return value.clone();
    }

    @Override
    public byte[] decode(byte[] bytes) {
      return bytes.clone();
    }

    @Override
    public String toString() {
      return "ValueCodec.bytes()";
    }
  }

  /** A codec from two functions; equal only to itself. */
  static final class Adapted<V> implements ValueCodec<V> {

    private final Function<V, byte[]> encoder;
    private final Function<byte[], V> decoder;

    Adapted(Function<V, byte[]> encoder, Function<byte[], V> decoder) {
      this.encoder = encoder;
      this.decoder = decoder;
    }

    @Override
    public byte[] encode(V value) {
      return encoder.apply(value);
    }

    @Override
    public V decode(byte[] bytes) {
      return decoder.apply(bytes);
    }
  }
}
