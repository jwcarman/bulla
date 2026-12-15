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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.header.TextForm;
import org.jwcarman.bulla.refresh.RefreshOption;

/**
 * The checks behind the fuzz targets, shared by the JUnit {@code @FuzzTest} classes ({@link
 * HeaderDecodeFuzzTest}, {@link OpenMutationFuzzTest}, {@link EntryPointFuzzTest}) and the
 * ClusterFuzzLite entry points ({@link HeaderDecodeFuzzer}, {@link OpenMutationFuzzer}, {@link
 * EntryPointFuzzer}) so both run one implementation.
 *
 * <p>The only accepted outcomes are success and the bare generic {@link RefusedException}. Every
 * other {@code Throwable} escapes and the fuzzer records it as a finding.
 */
final class FuzzChecks {

  private static final String OPEN_FAILURE = "envelope could not be opened";

  private static final Fixture ATTACHED = Fixture.load("two-slot-local-mlkem768.vec");
  private static final Fixture DETACHED = Fixture.load("aes256gcm-mlkem768-signed-detached.vec");

  /**
   * Endorsing refuses unless the audit logger records INFO. Held here because {@link Logger} keeps
   * only weak references to its loggers, which would drop the level.
   */
  private static final Logger AUDIT = auditAtInfo();

  private static final String REASON = "fuzzing a fixed test vector";
  private static final Context OTHER_CTX = Context.of(Map.of("id", "other"));

  /** Which container form a mutation is applied to; the fuzzer picks it first. */
  enum Form {
    ATTACHED,
    STREAMED,
    TEXT,
    DETACHED_HEADER,
    DETACHED_BODY,
    TRAILER
  }

  private FuzzChecks() {}

  /**
   * Feeds arbitrary bytes to every key-less or keyed entry point that parses untrusted input:
   * {@link Envelope#header}, opening and {@link Envelope#fromText}.
   */
  static void decodeArbitraryBytes(byte[] input) {
    allowRefusal(() -> Envelope.fromBytes(input).header());
    allowRefusal(() -> Header.fromBytes(input).slots());
    parseEnvelope(input)
        .ifPresent(envelope ->
            allowGenericFailure(() -> Ops.open(ATTACHED.bulla, envelope, ATTACHED.ctx)));
    allowGenericFailure(() -> TextForm.decode(new String(input, StandardCharsets.ISO_8859_1)));
  }

  /**
   * Mutates one form of a fixed signed envelope and opens it: it must fail with the generic
   * exception, unless the edits cancel out, when it must open to the original plaintext. The {@link
   * Form#TRAILER} form edits only the encrypted signature after the final frame and opens the
   * result as a stream.
   */
  static void openMutatedEnvelope(byte[] input) {
    Choices data = new Choices(input);
    switch (data.form()) {
      case ATTACHED ->
          check(
              ATTACHED.envelope,
              mutate(ATTACHED.envelope, data),
              bytes ->
                  Ops.open(
                          ATTACHED.bulla,
                          wholeEnvelope(() -> Envelope.fromBytes(bytes)),
                          ATTACHED.ctx)
                      .value(),
              ATTACHED.plaintext);
      case STREAMED ->
          check(
              ATTACHED.envelope,
              mutate(ATTACHED.envelope, data),
              FuzzChecks::streamed,
              ATTACHED.plaintext);
      case TEXT -> {
        byte[] text = TextForm.encode(ATTACHED.envelope).getBytes(StandardCharsets.ISO_8859_1);
        check(
            text,
            mutate(text, data),
            bytes -> {
              String mutated = new String(bytes, StandardCharsets.ISO_8859_1);
              Envelope decoded = wholeEnvelope(() -> Envelope.fromText(mutated));
              return Ops.open(ATTACHED.bulla, decoded, ATTACHED.ctx).value();
            },
            ATTACHED.plaintext);
      }
      case DETACHED_HEADER ->
          check(
              DETACHED.header,
              mutate(DETACHED.header, data),
              bytes ->
                  Ops.openBody(DETACHED.bulla, storedHeader(bytes), DETACHED.body, DETACHED.ctx)
                      .value(),
              DETACHED.plaintext);
      case DETACHED_BODY ->
          check(
              DETACHED.body,
              mutate(DETACHED.body, data),
              bytes ->
                  Ops.openBody(
                          DETACHED.bulla, Header.fromBytes(DETACHED.header), bytes, DETACHED.ctx)
                      .value(),
              DETACHED.plaintext);
      case TRAILER ->
          check(
              ATTACHED.trailer,
              mutate(ATTACHED.trailer, data),
              trailer -> streamed(Envelopes.concat(ATTACHED.beforeTrailer, trailer)),
              ATTACHED.plaintext);
    }
  }

  /**
   * Whether the mutation an input encodes is an attached envelope that still parses, so it reaches
   * {@code open} rather than being refused as malformed.
   */
  static boolean mutationReachesOpen(byte[] input) {
    Choices data = new Choices(input);
    return data.form() == Form.ATTACHED
        && parseEnvelope(mutate(ATTACHED.envelope, data)).isPresent();
  }

  /** The form a mutation input selects: its first byte, the first choice it makes. */
  static Form form(byte[] input) {
    return new Choices(input).form();
  }

  /**
   * Feeds arbitrary bytes, as the envelope, header or body, to every other public method that
   * parses untrusted envelopes: the detached and streaming opens, and every operation that
   * authenticates an envelope before changing it.
   *
   * <p>The oracle is the same as on open, with no allowance for the documented {@code
   * IllegalStateException} and {@code IllegalArgumentException} refusals. Those can only follow a
   * successful authentication, and under these fixtures none can: both configurations have a seal
   * signer, every key requires signatures, the audit logger records INFO, the reason is valid, and
   * the only input that authenticates is the fixture's own envelope, which is signed and has no
   * foreign slots, so every operation on it succeeds. A refusal escaping here would therefore mean
   * one was raised before authentication, and is a finding.
   */
  static void reachEveryEntryPoint(byte[] input) {
    if (!AUDIT.isLoggable(Level.INFO)) {
      throw new IllegalStateException("the audit logger must record INFO to endorse");
    }
    reachBodyOpens(input);
    reachAttachedOperations(input);
    reachHeaderOperations(input);
  }

  private static void reachBodyOpens(byte[] input) {
    Bulla bulla = DETACHED.bulla;
    Context ctx = DETACHED.ctx;
    Header own = Header.fromBytes(DETACHED.header);
    allowGenericFailure(() -> Ops.openBody(bulla, own, input, ctx));
    allowRefusal(() -> {
      InputStream in = stream(input);
      return Ops.openBody(bulla, Header.fromStream(in), in, ctx);
    });
    parseHeader(input)
        .ifPresent(
            header -> allowGenericFailure(() -> Ops.openBody(bulla, header, DETACHED.body, ctx)));
  }

  private static void reachAttachedOperations(byte[] input) {
    Bulla bulla = ATTACHED.bulla;
    Context ctx = ATTACHED.ctx;
    allowGenericFailure(() -> Ops.openStreamed(bulla, stream(input), ctx));
    Refresher<Context> streaming = bulla.refresher(Kind.raw());
    allowGenericFailure(() ->
        unchecked(() -> streaming.refresh(ctx, stream(input), OutputStream.nullOutputStream())));
    allowGenericFailure(() ->
        unchecked(() ->
            bulla
                .sealer(Kind.raw())
                .endorse(ctx, stream(input), OutputStream.nullOutputStream(), REASON)));
    parseEnvelope(input)
        .ifPresent(envelope -> {
          allowGenericFailure(() -> Ops.open(bulla, envelope, ctx));
          Refresher<Context> refresher = bulla.refresher(Kind.raw());
          allowGenericFailure(() -> refresher.refresh(ctx, envelope));
          allowGenericFailure(() ->
              refresher.refresh(
                  ctx, envelope, RefreshOption.DROP_FOREIGN_SLOTS, RefreshOption.ALWAYS_REWRAP));
          allowGenericFailure(
              () -> bulla.refresher(Kind.raw().previously(_ -> ctx)).refresh(OTHER_CTX, envelope));
          allowGenericFailure(() -> bulla.sealer(Kind.raw()).endorse(ctx, envelope, REASON));
        });
  }

  private static void reachHeaderOperations(byte[] input) {
    Refresher<Context> refresher = DETACHED.bulla.refresher(Kind.raw());
    Context ctx = DETACHED.ctx;
    Header own = Header.fromBytes(DETACHED.header);
    allowGenericFailure(() ->
        unchecked(
            () -> refresher.refreshBody(ctx, own, stream(input), OutputStream.nullOutputStream())));
    parseHeader(input)
        .ifPresent(header -> {
          allowGenericFailure(() -> refresher.refreshHeader(ctx, header));
          allowGenericFailure(
              () -> refresher.refreshHeader(ctx, header, RefreshOption.DROP_FOREIGN_SLOTS));
          allowGenericFailure(() ->
              unchecked(() ->
                  refresher.refreshBody(
                      ctx, header, stream(DETACHED.body), OutputStream.nullOutputStream())));
        });
  }

  /** A streamed operation, run with its {@link IOException} unchecked. */
  @FunctionalInterface
  private interface Streamed<T> {
    T run() throws IOException;
  }

  private static <T> T unchecked(Streamed<T> operation) {
    try {
      return operation.run();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /**
   * Parses a whole envelope with {@code parse}, but turns its refusal of the other parts, which
   * names the part, into the generic one, so the open oracle applies.
   */
  private static Envelope wholeEnvelope(Supplier<Envelope> parse) {
    try {
      return parse.get();
    } catch (RefusedException e) {
      requireGenericOrNamingThePart(e);
      throw new RefusedException();
    }
  }

  /**
   * Parses a stored header as {@link Header#fromBytes} does, but turns its refusal of the other
   * parts, which names the part, into the generic one, so the open oracle applies.
   */
  private static Header storedHeader(byte[] bytes) {
    try {
      return Header.fromBytes(bytes);
    } catch (RefusedException e) {
      requireGenericOrNamingThePart(e);
      throw new RefusedException();
    }
  }

  /**
   * Runs {@code action}, which may refuse with the generic exception or, parsing a part, with the
   * refusal that names the part it was given instead.
   */
  private static void allowRefusal(Streamed<?> action) {
    try {
      action.run();
    } catch (RefusedException e) {
      requireGenericOrNamingThePart(e);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static void requireGenericOrNamingThePart(RefusedException e) {
    String message = e.getMessage();
    if (message != null && message.startsWith("this is a ") && e.getCause() == null) {
      return;
    }
    requireGeneric(e);
  }

  /** The input as an envelope, or empty if it is refused with the generic exception. */
  private static Optional<Envelope> parseEnvelope(byte[] input) {
    try {
      return Optional.of(Envelope.fromBytes(input));
    } catch (RefusedException e) {
      requireGenericOrNamingThePart(e);
      return Optional.empty();
    }
  }

  /** The input as a stored header, or empty if it is refused. */
  private static Optional<Header> parseHeader(byte[] input) {
    try {
      return Optional.of(Header.fromBytes(input));
    } catch (RefusedException e) {
      requireGenericOrNamingThePart(e);
      return Optional.empty();
    }
  }

  private static InputStream stream(byte[] bytes) {
    return new ByteArrayInputStream(bytes);
  }

  private static Logger auditAtInfo() {
    Logger logger = Logger.getLogger("org.jwcarman.bulla.audit");
    logger.setLevel(Level.INFO);
    return logger;
  }

  /** Opens an attached envelope as a stream and reads it to the end. */
  private static byte[] streamed(byte[] envelope) {
    return Ops.openStreamed(ATTACHED.bulla, stream(envelope), ATTACHED.ctx).value();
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
    } catch (RefusedException e) {
      requireGeneric(e);
      return;
    }
    throw new AssertionError("a mutated envelope opened");
  }

  private static void allowGenericFailure(Runnable action) {
    try {
      action.run();
    } catch (RefusedException e) {
      requireGeneric(e);
    }
  }

  private static void requireGeneric(RefusedException e) {
    if (e.getClass() != RefusedException.class
        || e.getCause() != null
        || !OPEN_FAILURE.equals(e.getMessage())
        || e.getSuppressed().length != 0) {
      throw new AssertionError("not the bare generic RefusedException", e);
    }
  }

  /** Applies one to four edits (flip, insert, delete, truncate) chosen by the fuzzer. */
  private static byte[] mutate(byte[] original, Choices data) {
    byte[] out = original.clone();
    int edits = 1 + data.below(4);
    for (int i = 0; i < edits; i++) {
      int at = data.position(out.length + 1);
      out =
          switch (data.below(4)) {
            case 0 -> flip(out, at, data.nextByte());
            case 1 -> insert(out, at, data.nextByte());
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

  /**
   * The choices a mutation input makes, read from its front: the form, then for each edit its
   * position, kind and byte. Past the end of the input every choice reads as zero. A plain reader
   * rather than Jazzer's {@code FuzzedDataProvider}, so a test can decode the committed seeds.
   */
  private static final class Choices {

    private final byte[] input;
    private int next;

    Choices(byte[] input) {
      this.input = input;
    }

    Form form() {
      Form[] forms = Form.values();
      return forms[below(forms.length)];
    }

    /** A value in {@code [0, bound)} from one byte; {@code bound} is at most 256. */
    int below(int bound) {
      return Byte.toUnsignedInt(nextByte()) % bound;
    }

    /** A value in {@code [0, bound)} from two bytes, enough for any fixture's length. */
    int position(int bound) {
      int high = Byte.toUnsignedInt(nextByte());
      return ((high << 8) | Byte.toUnsignedInt(nextByte())) % bound;
    }

    byte nextByte() {
      return next < input.length ? input[next++] : 0;
    }
  }

  /** A committed vector with the configuration that opens it. */
  private static final class Fixture {

    private final Bulla bulla;
    private final Context ctx;
    private final byte[] plaintext;
    private final byte[] envelope;
    private final byte[] header;
    private final byte[] body;
    private final byte[] beforeTrailer;
    private final byte[] trailer;

    private Fixture(VectorFile vector) {
      bulla = Vectors.opener(vector);
      ctx = Vectors.context(vector);
      plaintext = vector.hex("plaintext");
      envelope = hexOrEmpty(vector, "envelope");
      header = hexOrEmpty(vector, "header");
      body = hexOrEmpty(vector, "body");
      trailer = envelope.length == 0 ? new byte[0] : Envelopes.trailer(envelope);
      beforeTrailer = Arrays.copyOf(envelope, envelope.length - trailer.length);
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
