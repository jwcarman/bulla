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
package org.jwcarman.bulla.internal.engine;

import java.io.ByteArrayOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.frame.FrameParams;
import org.jwcarman.bulla.internal.frame.FramingInputStream;
import org.jwcarman.bulla.internal.frame.FramingOutputStream;
import org.jwcarman.bulla.internal.frame.TrailerOpener;
import org.jwcarman.bulla.internal.frame.TrailerSealer;

/**
 * The one streaming body pipeline of refresh and endorse: it reads an authenticated envelope's body
 * (its frames, then the sealed signature, if any) and writes the body of the envelope that replaces
 * it, after the caller has written the new header.
 *
 * <p>Every old frame is read through a {@link FramingInputStream}, so it is authenticated before
 * anything derived from it is written, and the old signature is decrypted and verified over every
 * frame at the end of the body. Then {@code atEnd} runs (the writer rule of a refresh), and only
 * then is the signature that ends the new body written: the old one carried over, or a new one. A
 * failure at the end (a signature that does not verify, a writer the rule does not accept)
 * therefore throws after the new header and the frames before it have reached the output, which the
 * caller must discard.
 *
 * <p>Memory is bounded by the format, whatever the body's size: a copy holds about one frame (the
 * frame being passed on, and the look-ahead the opener needs to find the final frame: the sealed
 * signature and one byte); a re-encrypt holds about two frames, since it also holds one frame of
 * plaintext until the next byte shows whether it is the final one. A copy holds back the final
 * frame until the end checks pass, so a body refused at the end never reaches the output whole.
 * Plaintext is wiped as soon as it has been passed on; the frame keys and signature keys are owned
 * by the streams that use them and wiped when they close. The caller's streams are never closed.
 */
final class BodyRewrite {

  private static final int CHUNK = 8192;
  private static final byte[] NO_BYTES = new byte[0];

  private BodyRewrite() {}

  /**
   * Copies the frames unchanged, each once it authenticates, then the old signature once it
   * verifies and {@code atEnd} has passed: a rewrap or a move of an unsigned value, whose body does
   * not change.
   *
   * @param frames the old body from its first frame; read to its end, never closed
   * @param out where the new body goes, after the new header; never closed
   * @param params the old frame keys; owned and wiped
   * @param opener checks the old signature; owned and wiped
   * @param atEnd runs once every frame and the old signature have verified
   * @throws RefusedException if a frame or the old signature does not authenticate
   * @throws IOException if reading or writing fails
   */
  static void carry(
      InputStream frames,
      OutputStream out,
      FrameParams params,
      TrailerOpener opener,
      Runnable atEnd)
      throws IOException {
    copy(frames, out, params, opener, TrailerSealer.none(), true, atEnd);
  }

  /**
   * Copies the frames unchanged, each once it authenticates, and signs them anew: once the old
   * signature (if any) has verified and {@code atEnd} has passed, writes {@code signature}'s sealed
   * signature over the same frames. A re-sign, the move of a signed value, or an endorse.
   *
   * @param frames the old body from its first frame; read to its end, never closed
   * @param out where the new body goes, after the new header; never closed
   * @param params the old frame keys; owned and wiped
   * @param opener checks the old signature, or skips one dropped unread; owned and wiped
   * @param signature signs the frames for the new header; owned and wiped
   * @param atEnd runs once every frame and the old signature have verified
   * @throws RefusedException if a frame or the old signature does not authenticate
   * @throws IOException if reading or writing fails
   */
  static void resign(
      InputStream frames,
      OutputStream out,
      FrameParams params,
      TrailerOpener opener,
      TrailerSealer signature,
      Runnable atEnd)
      throws IOException {
    copy(frames, out, params, opener, signature, false, atEnd);
  }

  private static void copy(
      InputStream frames,
      OutputStream out,
      FrameParams params,
      TrailerOpener opener,
      TrailerSealer signature,
      boolean carry,
      Runnable atEnd)
      throws IOException {
    var tee = new Tee(opener, signature);
    byte[] chunk = new byte[CHUNK];
    try (signature;
        InputStream opened = new FramingInputStream(new BorrowedStream(frames), params, tee)) {
      // Each read loads at most one frame, which reaches the tee only once it authenticates. The
      // final frame is held back until atEnd passes, so a refused writer never gets a complete
      // body, not even an unsigned one.
      while (opened.read(chunk) >= 0) {
        tee.writeAuthenticated(out);
      }
      atEnd.run();
      tee.writeFinal(out);
      out.write(carry ? tee.verifiedSignature() : signature.finish());
    } finally {
      Arrays.fill(chunk, (byte) 0);
    }
  }

  /**
   * Decrypts every old frame and seals its plaintext into new frames under new keys; once the old
   * signature (if any) has verified and {@code atEnd} has passed, writes the final new frame and
   * {@code signature}'s sealed signature: a re-encrypt.
   *
   * @param frames the old body from its first frame; read to its end, never closed
   * @param out where the new body goes, after the new header; never closed
   * @param oldParams the old frame keys; owned and wiped
   * @param opener checks the old signature; owned and wiped
   * @param newParams the new frame keys; owned and wiped
   * @param signature signs the new frames, or nothing for an unsigned value; owned and wiped
   * @param atEnd runs once every frame and the old signature have verified
   * @throws RefusedException if a frame or the old signature does not authenticate
   * @throws IOException if reading or writing fails
   */
  static void reencrypt(
      InputStream frames,
      OutputStream out,
      FrameParams oldParams,
      TrailerOpener opener,
      FrameParams newParams,
      TrailerSealer signature,
      Runnable atEnd)
      throws IOException {
    byte[] chunk = new byte[CHUNK];
    try (InputStream opened =
            new FramingInputStream(new BorrowedStream(frames), oldParams, opener);
        FramingOutputStream sealing =
            new FramingOutputStream(new Lent(out), newParams, NO_BYTES, signature)) {
      // The opener releases the final frame's plaintext only once the old signature verifies.
      for (int n = opened.read(chunk); n >= 0; n = opened.read(chunk)) {
        sealing.write(chunk, 0, n);
      }
      atEnd.run();
      sealing.finish();
    } finally {
      Arrays.fill(chunk, (byte) 0);
    }
  }

  /**
   * A signature dropped unread (an endorse over a retired signer's): {@code length} bytes after the
   * frames that are skipped, never decrypted or checked.
   */
  static TrailerOpener unread(int length) {
    return new Unread(length);
  }

  /** Skips a sealed signature of a fixed length. */
  private record Unread(int length) implements TrailerOpener {

    @Override
    public void update(byte[] bytes, int offset, int count) {
      // a signature dropped unread hashes nothing
    }

    @Override
    public void verify(byte[] trailer) {
      // dropped unread: the endorse that drops it says so in its audit record
    }

    @Override
    public void close() {
      // holds no key
    }
  }

  /**
   * Stands between the frame opener and the old signature's opener: every frame the opener hands it
   * has authenticated, so it keeps a copy to write and feeds the new signature, if any; and it
   * keeps the old sealed signature once it has verified, to carry over.
   */
  private static final class Tee implements TrailerOpener {

    private final TrailerOpener old;
    private final TrailerSealer signature;
    private final ByteArrayOutputStream authenticated = new ByteArrayOutputStream();
    private byte[] verified = NO_BYTES;
    private boolean ended;

    Tee(TrailerOpener old, TrailerSealer signature) {
      this.old = old;
      this.signature = signature;
    }

    @Override
    public int length() {
      return old.length();
    }

    @Override
    public void update(byte[] bytes, int offset, int length) {
      old.update(bytes, offset, length);
      signature.update(bytes, offset, length);
      authenticated.write(bytes, offset, length);
    }

    @Override
    public void verify(byte[] trailer) {
      old.verify(trailer);
      verified = trailer.clone();
      ended = true;
    }

    /**
     * Writes the frames that have authenticated since the last call, unless the final one is among
     * them: the opener checks the signature right after the final frame, so once it has, what is
     * held is the final frame, kept for {@link #writeFinal}.
     */
    void writeAuthenticated(OutputStream out) throws IOException {
      if (!ended) {
        authenticated.writeTo(out);
        authenticated.reset();
      }
    }

    /** Writes the final frame, once the body has ended and everything after it has passed. */
    void writeFinal(OutputStream out) throws IOException {
      authenticated.writeTo(out);
      authenticated.reset();
    }

    /** The old sealed signature, once it has verified; empty for an unsigned body. */
    byte[] verifiedSignature() {
      return verified;
    }

    @Override
    public void close() {
      old.close();
    }
  }

  /** The caller's output, lent to a framing stream: writes go straight through; close does not. */
  private static final class Lent extends FilterOutputStream {

    Lent(OutputStream out) {
      super(out);
    }

    @Override
    public void write(byte[] b, int off, int len) throws IOException {
      out.write(b, off, len);
    }

    @Override
    public void close() {
      // The caller owns the stream.
    }
  }
}
