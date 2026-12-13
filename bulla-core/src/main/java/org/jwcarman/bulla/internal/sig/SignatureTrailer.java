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
package org.jwcarman.bulla.internal.sig;

import java.util.Arrays;
import java.util.function.BiPredicate;
import java.util.function.UnaryOperator;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.format.ByteReader;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.frame.TrailerOpener;
import org.jwcarman.bulla.internal.frame.TrailerSealer;

/**
 * The trailer of a signed body (spec section 9): {@code encSig}, right after the final frame.
 *
 * <pre>
 * sigPlain = u16 sigLength ‖ sig ‖ zero padding up to maxSignatureLength
 * encSig   = signature box (sigKey, sigNonce) over sigPlain
 * </pre>
 *
 * Padding to the scheme's maximum fixes the trailer's length per scheme, so it is in the header
 * ({@code encSigLength}) before the first frame is written. The signature covers {@link SigInput}
 * completed with the {@link BodyHash} of every frame.
 */
public final class SignatureTrailer {

  private static final int LENGTH_PREFIX = 2;
  private static final int TAG_LENGTH = 16;

  private SignatureTrailer() {}

  /** Returns {@code encSigLength} for a scheme: {@code 2 + maxSignatureLength + 16}. */
  public static int encSigLength(int maxSignatureLength) {
    return LENGTH_PREFIX + maxSignatureLength + TAG_LENGTH;
  }

  /** Returns {@code u16 sigLength ‖ sig ‖ zero padding} of exactly {@code 2 + max} bytes. */
  static byte[] pad(byte[] sig, int maxSignatureLength) {
    byte[] prefixed = new ByteWriter().u16(sig.length).raw(sig).toByteArray();
    try {
      return Arrays.copyOf(prefixed, LENGTH_PREFIX + maxSignatureLength);
    } finally {
      Arrays.fill(prefixed, (byte) 0);
    }
  }

  /**
   * Returns the signature inside {@code sigPlain}.
   *
   * @throws EnvelopeOpenException if {@code sigLength} exceeds {@code maxSignatureLength} or any
   *     padding byte is not zero
   */
  static byte[] unpad(byte[] sigPlain, int maxSignatureLength) {
    int sigLength = new ByteReader(sigPlain).u16();
    if (sigLength > maxSignatureLength) {
      throw new EnvelopeOpenException();
    }
    int end = LENGTH_PREFIX + sigLength;
    int padding = 0;
    for (int i = end; i < sigPlain.length; i++) {
      padding |= sigPlain[i];
    }
    if (padding != 0) {
      throw new EnvelopeOpenException();
    }
    return Arrays.copyOfRange(sigPlain, LENGTH_PREFIX, end);
  }

  /**
   * Hashes the frames of a body being sealed, then signs and encrypts. Owns its box and wipes it on
   * close.
   */
  public static final class Sealer implements TrailerSealer {

    private final SignatureBox box;
    private final SigInput input;
    private final int maxSignatureLength;
    private final UnaryOperator<byte[]> sign;
    private final BodyHash hash;

    /**
     * @param box the signature box under the data key and this signature's salt; owned from now on
     * @param input the signature input, to be completed with the body hash
     * @param maxSignatureLength the scheme's longest signature
     * @param sign signs a complete input; checks the result's length
     */
    public Sealer(
        SignatureBox box, SigInput input, int maxSignatureLength, UnaryOperator<byte[]> sign) {
      this.box = box;
      this.input = input;
      this.maxSignatureLength = maxSignatureLength;
      this.sign = sign;
      this.hash = new BodyHash(input.hash());
    }

    @Override
    public void update(byte[] bytes, int offset, int length) {
      hash.update(bytes, offset, length);
    }

    @Override
    public byte[] finish() {
      byte[] sig = sign.apply(input.withBodyHash(hash.digest()));
      byte[] plain = pad(sig, maxSignatureLength);
      try {
        return box.seal(plain);
      } finally {
        Arrays.fill(sig, (byte) 0);
        Arrays.fill(plain, (byte) 0);
      }
    }

    @Override
    public void close() {
      box.close();
    }
  }

  /**
   * Hashes the frames of a body being opened, then decrypts and verifies the trailer. Owns its box
   * and wipes it on close.
   */
  public static final class Opener implements TrailerOpener {

    private final SignatureBox box;
    private final SigInput input;
    private final int maxSignatureLength;
    private final BiPredicate<byte[], byte[]> verify;
    private final BodyHash hash;

    /**
     * @param box the signature box under the data key and the header's salt; owned from now on
     * @param input the signature input, to be completed with the body hash
     * @param maxSignatureLength the configured scheme's longest signature
     * @param verify tests a signature (second argument) over a complete input (first argument); may
     *     throw {@link BullaConfigurationException} for an algorithm missing from the runtime
     */
    public Opener(
        SignatureBox box,
        SigInput input,
        int maxSignatureLength,
        BiPredicate<byte[], byte[]> verify) {
      this.box = box;
      this.input = input;
      this.maxSignatureLength = maxSignatureLength;
      this.verify = verify;
      this.hash = new BodyHash(input.hash());
    }

    @Override
    public int length() {
      return encSigLength(maxSignatureLength);
    }

    @Override
    public void update(byte[] bytes, int offset, int length) {
      hash.update(bytes, offset, length);
    }

    @Override
    public void verify(byte[] trailer) {
      byte[] plain = box.open(trailer);
      byte[] sig = null;
      try {
        sig = unpad(plain, maxSignatureLength);
        if (!verify.test(input.withBodyHash(hash.digest()), sig)) {
          throw new EnvelopeOpenException();
        }
      } finally {
        Arrays.fill(plain, (byte) 0);
        if (sig != null) {
          Arrays.fill(sig, (byte) 0);
        }
      }
    }

    @Override
    public void close() {
      box.close();
    }
  }
}
