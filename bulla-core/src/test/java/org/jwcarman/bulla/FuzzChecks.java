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

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.function.UnaryOperator;

/**
 * The checks behind the fuzz targets, shared by the JUnit {@code @FuzzTest} classes ({@link
 * HeaderDecodeFuzzTest}, {@link OpenMutationFuzzTest}) and the ClusterFuzzLite entry points ({@link
 * HeaderDecodeFuzzer}, {@link OpenMutationFuzzer}) so both run one implementation.
 *
 * <p>The only accepted outcomes are success and the bare generic {@link EnvelopeOpenException}.
 * Every other {@code Throwable} escapes and the fuzzer records it as a finding.
 */
final class FuzzChecks {

  private static final String OPEN_FAILURE = "envelope could not be opened";
  private static final long MAX_PLAINTEXT = 1L << 20;

  private static final Fixture ATTACHED = Fixture.load("two-slot-local-mlkem768.vec");
  private static final Fixture DETACHED = Fixture.load("aes256gcm-mlkem768-signed-detached.vec");

  /** Which container form a mutation is applied to. */
  private enum Form {
    ATTACHED,
    STREAMED,
    TEXT,
    DETACHED_HEADER,
    DETACHED_BODY
  }

  private FuzzChecks() {}

  /**
   * Feeds arbitrary bytes to every key-less or keyed entry point that parses untrusted input:
   * {@link Envelope#header}, {@link Bulla#open} and {@link Envelope#fromText}.
   */
  static void decodeArbitraryBytes(byte[] input) {
    allowGenericFailure(() -> Envelope.header(input));
    allowGenericFailure(() -> ATTACHED.bulla.open(input, ATTACHED.ctx));
    allowGenericFailure(() -> Envelope.fromText(new String(input, StandardCharsets.ISO_8859_1)));
  }

  /**
   * Mutates one form of a fixed signed envelope and opens it: it must fail with the generic
   * exception, unless the edits cancel out, when it must open to the original plaintext.
   */
  static void openMutatedEnvelope(FuzzedDataProvider data) {
    Form form = data.pickValue(Form.values());
    switch (form) {
      case ATTACHED ->
          check(
              ATTACHED.envelope,
              mutate(ATTACHED.envelope, data),
              bytes -> ATTACHED.bulla.open(bytes, ATTACHED.ctx).bytes(),
              ATTACHED.plaintext);
      case STREAMED ->
          check(
              ATTACHED.envelope,
              mutate(ATTACHED.envelope, data),
              FuzzChecks::openVerified,
              ATTACHED.plaintext);
      case TEXT -> {
        byte[] text = Envelope.toText(ATTACHED.envelope).getBytes(StandardCharsets.ISO_8859_1);
        check(
            text,
            mutate(text, data),
            bytes -> {
              byte[] decoded = Envelope.fromText(new String(bytes, StandardCharsets.ISO_8859_1));
              return ATTACHED.bulla.open(decoded, ATTACHED.ctx).bytes();
            },
            ATTACHED.plaintext);
      }
      case DETACHED_HEADER ->
          check(
              DETACHED.header,
              mutate(DETACHED.header, data),
              bytes -> DETACHED.bulla.openDetached(bytes, DETACHED.body, DETACHED.ctx).bytes(),
              DETACHED.plaintext);
      case DETACHED_BODY ->
          check(
              DETACHED.body,
              mutate(DETACHED.body, data),
              bytes -> DETACHED.bulla.openDetached(DETACHED.header, bytes, DETACHED.ctx).bytes(),
              DETACHED.plaintext);
    }
  }

  private static byte[] openVerified(byte[] bytes) {
    try (InputStream in = new ByteArrayInputStream(bytes)) {
      return ATTACHED.bulla.openVerified(in, ATTACHED.ctx, MAX_PLAINTEXT);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** Opens {@code mutated}, an edit of {@code original}, with {@code open}. */
  private static void check(
      byte[] original, byte[] mutated, UnaryOperator<byte[]> open, byte[] plaintext) {
    if (Arrays.equals(original, mutated)) {
      if (!Arrays.equals(open.apply(mutated), plaintext)) {
        throw new AssertionError("an unmutated envelope opened to the wrong plaintext");
      }
      return;
    }
    try {
      open.apply(mutated);
    } catch (EnvelopeOpenException e) {
      requireGeneric(e);
      return;
    }
    throw new AssertionError("a mutated envelope opened");
  }

  private static void allowGenericFailure(Runnable action) {
    try {
      action.run();
    } catch (EnvelopeOpenException e) {
      requireGeneric(e);
    }
  }

  private static void requireGeneric(EnvelopeOpenException e) {
    if (e.getClass() != EnvelopeOpenException.class
        || e.getCause() != null
        || !OPEN_FAILURE.equals(e.getMessage())
        || e.getSuppressed().length != 0) {
      throw new AssertionError("not the bare generic EnvelopeOpenException", e);
    }
  }

  /** Applies one to four edits (flip, insert, delete, truncate) chosen by the fuzzer. */
  private static byte[] mutate(byte[] original, FuzzedDataProvider data) {
    byte[] out = original.clone();
    int edits = data.consumeInt(1, 4);
    for (int i = 0; i < edits; i++) {
      int at = data.consumeInt(0, out.length);
      out =
          switch (data.consumeInt(0, 3)) {
            case 0 -> flip(out, at, data.consumeByte());
            case 1 -> insert(out, at, data.consumeByte());
            case 2 -> delete(out, at);
            default -> Arrays.copyOf(out, at);
          };
    }
    return out;
  }

  private static byte[] flip(byte[] bytes, int at, byte mask) {
    if (bytes.length > 0) {
      bytes[at % bytes.length] ^= mask;
    }
    return bytes;
  }

  private static byte[] insert(byte[] bytes, int at, byte value) {
    byte[] out = new byte[bytes.length + 1];
    System.arraycopy(bytes, 0, out, 0, at);
    out[at] = value;
    System.arraycopy(bytes, at, out, at + 1, bytes.length - at);
    return out;
  }

  private static byte[] delete(byte[] bytes, int at) {
    if (at == bytes.length) {
      return bytes;
    }
    byte[] out = new byte[bytes.length - 1];
    System.arraycopy(bytes, 0, out, 0, at);
    System.arraycopy(bytes, at + 1, out, at, bytes.length - at - 1);
    return out;
  }

  /** A committed vector with the configuration that opens it. */
  private static final class Fixture {

    private final Bulla bulla;
    private final Context ctx;
    private final byte[] plaintext;
    private final byte[] envelope;
    private final byte[] header;
    private final byte[] body;

    private Fixture(VectorFile vector) {
      bulla = Vectors.opener(vector);
      ctx = Vectors.context(vector);
      plaintext = vector.hex("plaintext");
      envelope = hexOrEmpty(vector, "envelope");
      header = hexOrEmpty(vector, "header");
      body = hexOrEmpty(vector, "body");
    }

    private static byte[] hexOrEmpty(VectorFile vector, String key) {
      return vector.has(key) ? vector.hex(key) : new byte[0];
    }

    static Fixture load(String name) {
      try (InputStream in = FuzzChecks.class.getResourceAsStream("/vectors/" + name)) {
        if (in == null) {
          throw new IllegalStateException("missing vector " + name);
        }
        String text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        return new Fixture(VectorFile.parse(text));
      } catch (IOException e) {
        throw new UncheckedIOException(e);
      }
    }
  }
}
