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

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;
import org.jwcarman.bulla.internal.engine.WriterNotAccepted;

/**
 * What a sealer or opener needs from a kind or a raw kind: its label (the purpose, or {@code raw}),
 * its codec, its writer rule, and how a reference becomes the current and previous contexts.
 *
 * @param label names the kind in errors, logs and stale reads
 * @param codec turns values into bytes and back
 * @param rule who writes the kind's values
 * @param context the current context for a reference
 * @param previous the previous contexts for a reference, in declaration order
 * @param <R> the reference type
 * @param <V> the value type
 */
record Binding<R, V>(
    String label,
    ValueCodec<V> codec,
    WriterRule rule,
    Function<R, Context> context,
    Function<R, List<Context>> previous) {

  static <R, V> Binding<R, V> of(Kind<R, V> kind) {
    return new Binding<>(
        kind.purpose(),
        kind.codec(),
        kind.writerRule(),
        kind::contextFor,
        kind::previousContextsFor);
  }

  static Binding<Context, byte[]> of(RawKind kind) {
    return new Binding<>(
        kind.label(),
        ValueCodec.bytes(),
        kind.writerRule(),
        ref -> Objects.requireNonNull(ref, "ref"),
        kind::previousContextsFor);
  }

  /** The contexts to try for a reference: the current one, then each previous one in order. */
  List<Context> candidates(R ref) {
    Context current = context.apply(ref);
    List<Context> earlier = previous.apply(ref);
    List<Context> candidates = new ArrayList<>(1 + earlier.size());
    candidates.add(current);
    candidates.addAll(earlier);
    return List.copyOf(candidates);
  }

  /**
   * Runs an open that applies the writer rule only after everything authenticated, naming the kind
   * in the exception a writer it does not accept becomes.
   *
   * @throws RejectedWriterException if the open authenticated in full but the writer is not
   *     accepted
   */
  <T> T opening(Supplier<T> open) {
    try {
      return open.get();
    } catch (WriterNotAccepted e) {
      throw new RejectedWriterException(label, e.provenance());
    }
  }

  /**
   * As {@link #opening(Supplier)}, for a streamed open, refresh or endorse.
   *
   * @throws RejectedWriterException if it authenticated in full but the writer is not accepted
   * @throws IOException if reading or writing a caller's stream fails
   */
  <T> T streaming(Streamed<T> open) throws IOException {
    try {
      return open.run();
    } catch (WriterNotAccepted e) {
      throw new RejectedWriterException(label, e.provenance());
    }
  }

  /**
   * Refuses a streamed seal or open of a kind whose codec is not {@link ValueCodec#bytes()}, before
   * anything is read or written: streaming hands bytes to the caller and bypasses the codec.
   *
   * @throws IllegalStateException if the codec is any other
   */
  void requireBytes() {
    if (!ValueCodec.bytes().equals(codec)) {
      throw new IllegalStateException(
          "kind '"
              + label
              + "' encodes values with its codec, which streaming bypasses; stream with a RawKind"
              + " or a kind built with ValueCodec.bytes()");
    }
  }

  /** A streamed operation, which may fail reading or writing a caller's stream. */
  @FunctionalInterface
  interface Streamed<T> {
    T run() throws IOException;
  }

  /**
   * Encodes a value; the caller wipes the result.
   *
   * @throws CodecException if the codec throws or returns {@code null}, without the cause; a {@code
   *     CodecException} the codec throws itself is rethrown as it is
   */
  byte[] encode(V value) {
    byte[] bytes;
    try {
      bytes = codec.encode(value);
    } catch (CodecException e) {
      // The codec's own CodecException already carries only a purpose and a class name.
      throw e;
    } catch (Exception e) {
      // Exception, not only RuntimeException: a codec may throw an undeclared checked one.
      throw new CodecException(label, e);
    }
    if (bytes == null) {
      throw CodecException.returnedNull(label);
    }
    return bytes;
  }

  /**
   * Decodes a value; the caller wipes {@code plaintext} afterwards.
   *
   * @throws CodecException if the codec throws or returns {@code null}, without the cause; a {@code
   *     CodecException} the codec throws itself is rethrown as it is
   */
  V decode(byte[] plaintext) {
    V value;
    try {
      value = codec.decode(plaintext);
    } catch (CodecException e) {
      // The codec's own CodecException already carries only a purpose and a class name.
      throw e;
    } catch (Exception e) {
      // Exception, not only RuntimeException: a codec may throw an undeclared checked one.
      throw new CodecException(label, e);
    }
    if (value == null) {
      throw CodecException.returnedNull(label);
    }
    return value;
  }
}
