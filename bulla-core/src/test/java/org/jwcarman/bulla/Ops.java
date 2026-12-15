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

import java.io.InputStream;
import java.io.OutputStream;

/**
 * What the 0.2 byte-level operations of {@link Bulla} became, for tests about mechanics (vectors,
 * tampering, framing, slots, signatures, policy) rather than the API: each goes through the raw
 * kind's sealer, opener, stream sealer or stream opener, whose reference is the context itself and
 * which signs as the default signer, if any, and accepts any trusted writer.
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

  /** Seals {@code plaintext} under {@code ctx} into a detached header and body. */
  static DetachedEnvelope sealDetached(Bulla bulla, byte[] plaintext, Context ctx) {
    return bulla.streamSealer(Kind.raw()).sealDetached(ctx, plaintext);
  }

  /** Opens and fully verifies a detached header and body under {@code ctx}. */
  static Opened<byte[]> openDetached(Bulla bulla, DetachedHeader header, byte[] body, Context ctx) {
    return bulla.streamOpener(Kind.raw()).openDetached(ctx, new DetachedEnvelope(header, body));
  }

  /** Starts sealing an attached envelope to {@code target} under {@code ctx}. */
  static SealingStream sealing(Bulla bulla, OutputStream target, Context ctx) {
    return bulla.streamSealer(Kind.raw()).sealing(ctx, target);
  }

  /** Opens an attached envelope read from {@code source} as a stream, under {@code ctx}. */
  static OpeningStream opening(Bulla bulla, InputStream source, Context ctx) {
    return bulla.streamOpener(Kind.raw()).opening(ctx, source);
  }

  /** Opens a detached header and a streamed body as a stream, under {@code ctx}. */
  static OpeningStream openingDetached(
      Bulla bulla, DetachedHeader header, InputStream body, Context ctx) {
    return bulla.streamOpener(Kind.raw()).openingDetached(ctx, header, body);
  }

  /** Reads an attached envelope from {@code source}, verifies all of it, then returns it. */
  static Opened<byte[]> openVerified(Bulla bulla, InputStream source, Context ctx, long maxBytes) {
    return bulla.streamOpener(Kind.raw()).openVerified(ctx, source, maxBytes);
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
