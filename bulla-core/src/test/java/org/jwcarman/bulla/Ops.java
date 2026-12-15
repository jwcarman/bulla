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
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import org.jwcarman.bulla.refresh.RefreshOption;
import org.jwcarman.bulla.refresh.RefreshOutcome;

/**
 * What the 0.2 byte-level operations of {@link Bulla} became, for tests about mechanics (vectors,
 * tampering, framing, slots, signatures, policy) rather than the API: each goes through the raw
 * kind's sealer or opener, in memory or streamed, whose reference is the context itself and which
 * signs as the default signer, if any, and accepts any trusted writer.
 */
final class Ops {

  private Ops() {}

  /** Seals {@code plaintext} under {@code ctx}. */
  static Envelope seal(Bulla bulla, byte[] plaintext, Context ctx) {
    return bulla.sealer(Kind.raw()).seal(ctx, plaintext);
  }

  /** Opens and fully verifies {@code envelope} under {@code ctx}. */
  static Opened<byte[]> open(Bulla bulla, Envelope envelope, Context ctx) {
    return bulla.opener(Kind.raw()).open(ctx, envelope);
  }

  /** A header and the body stored apart from it, as {@link ByteSealer#sealBody} gives them. */
  record Stored(Header header, byte[] body) {}

  /** Seals {@code plaintext} under {@code ctx} into a header and a body stored apart. */
  static Stored sealBody(Bulla bulla, byte[] plaintext, Context ctx) {
    var body = new ByteArrayOutputStream();
    try {
      Header header = bulla.sealer(Kind.raw()).sealBody(ctx, body, out -> out.write(plaintext));
      return new Stored(header, body.toByteArray());
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** Opens and fully verifies a header and its stored body under {@code ctx}. */
  static Opened<byte[]> openBody(Bulla bulla, Header header, byte[] body, Context ctx) {
    return openBody(bulla, header, new ByteArrayInputStream(body), ctx);
  }

  /** Opens and fully verifies a header and its body read from {@code body} under {@code ctx}. */
  static Opened<byte[]> openBody(Bulla bulla, Header header, InputStream body, Context ctx) {
    try {
      return bulla.opener(Kind.raw()).openBody(ctx, header, body, InputStream::readAllBytes);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** Seals {@code plaintext} under {@code ctx} as a stream, into a whole envelope. */
  static byte[] sealStreamed(Bulla bulla, byte[] plaintext, Context ctx) {
    var out = new ByteArrayOutputStream();
    try {
      bulla.sealer(Kind.raw()).seal(ctx, out, body -> body.write(plaintext));
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    return out.toByteArray();
  }

  /** Opens a whole envelope read from {@code source} as a stream, reading all of it. */
  static Opened<byte[]> openStreamed(Bulla bulla, InputStream source, Context ctx) {
    try {
      return bulla.opener(Kind.raw()).open(ctx, source, InputStream::readAllBytes);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** The replacement of a refresh that must have fixed everything: {@code Replaced}, none left. */
  static <E> E replaced(RefreshOutcome<E> outcome) {
    if (outcome instanceof RefreshOutcome.Replaced<E>(E replacement, var remaining)
        && remaining.isEmpty()) {
      return replacement;
    }
    throw new AssertionError("expected a complete replacement, was " + outcome);
  }

  /** Refreshes {@code envelope} under {@code ctx}, which must update it, and returns its bytes. */
  static byte[] refreshed(Bulla bulla, byte[] envelope, Context ctx, RefreshOption... options) {
    return replaced(bulla.refresher(Kind.raw()).refresh(ctx, Envelope.fromBytes(envelope), options))
        .bytes();
  }

  /**
   * Moves {@code envelope} from {@code from} to {@code to} with a refresh, and returns its bytes.
   */
  static byte[] moved(Bulla bulla, byte[] envelope, Context from, Context to) {
    return replaced(
            bulla
                .refresher(Kind.raw().previously(_ -> from))
                .refresh(to, Envelope.fromBytes(envelope)))
        .bytes();
  }

  /** Endorses for {@code envelope} under {@code ctx} with {@code reason}, and returns its bytes. */
  static byte[] endorsed(Bulla bulla, byte[] envelope, Context ctx, String reason) {
    return bulla.sealer(Kind.raw()).endorse(ctx, Envelope.fromBytes(envelope), reason).bytes();
  }
}
