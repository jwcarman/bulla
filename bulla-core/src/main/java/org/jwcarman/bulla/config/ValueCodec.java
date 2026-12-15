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

import java.util.Objects;
import java.util.function.Function;
import org.jwcarman.bulla.error.CodecException;

/**
 * How a kind's values become bytes and back. Core defines its own interface so it depends on no
 * codec library; adapt any other codec with {@link #of(Function, Function)}.
 *
 * <p>A codec is a storage format: once data exists it changes only through a migration, or by a
 * codec that writes a version marker inside the plaintext.
 *
 * <p>Bulla never passes {@code null} to {@link #encode}. A codec that returns {@code null} or
 * throws is reported as a {@link CodecException} carrying the purpose and the cause's class name
 * only. Bulla zeroes the encoded bytes after sealing and the plaintext bytes after {@link #decode}
 * returns, so {@code decode} must not keep a reference to its array.
 *
 * @param <V> the value type
 */
public interface ValueCodec<V> {

  /**
   * Encodes a value.
   *
   * @param value the value, never {@code null}
   * @return its bytes; Bulla zeroes them after use
   */
  byte[] encode(V value);

  /**
   * Decodes a value.
   *
   * @param bytes the plaintext; Bulla zeroes it after this returns, so do not keep it
   * @return the value
   */
  V decode(byte[] bytes);

  /**
   * {@code String} as strict UTF-8: text that cannot be encoded (a lone surrogate) and bytes that
   * are not well-formed UTF-8 are refused with {@link IllegalArgumentException}, never replaced.
   *
   * @return the shared instance
   */
  static ValueCodec<String> utf8() {
    return ValueCodecs.UTF8;
  }

  /**
   * {@code byte[]} as itself, copied on the way in and on the way out.
   *
   * @return the shared instance
   */
  static ValueCodec<byte[]> bytes() {
    return ValueCodecs.BYTES;
  }

  /**
   * Adapts a pair of functions, for example {@code ValueCodec.of(codec::encode, codec::decode)}.
   * Codecs made this way are equal only to themselves, so build each one once, as a constant.
   *
   * @param encoder turns a value into bytes
   * @param decoder turns bytes into a value
   * @param <V> the value type
   * @return the codec
   */
  static <V> ValueCodec<V> of(Function<V, byte[]> encoder, Function<byte[], V> decoder) {
    return new ValueCodecs.Adapted<>(
        Objects.requireNonNull(encoder, "encoder"), Objects.requireNonNull(decoder, "decoder"));
  }
}
