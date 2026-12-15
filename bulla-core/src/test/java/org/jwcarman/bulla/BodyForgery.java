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

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.internal.crypto.DataKeys;
import org.jwcarman.bulla.internal.crypto.JcaHash;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.frame.FrameSealer;
import org.jwcarman.bulla.internal.header.DataSection;
import org.jwcarman.bulla.internal.header.Header;

/**
 * Body forgeries by a reader: someone who knows a LOCAL key's secret, and so every envelope's data
 * key under it. The forged bodies are valid STREAM frames under that data key; whatever followed
 * the frames in the original body is kept as it is.
 */
final class BodyForgery {

  static final String AES_GCM = "AES-256-GCM-SHA256";
  static final String CHACHA = "ChaCha20-Poly1305-SHA256";

  private static final int TAG_LENGTH = 16;
  private static final int TAG_BITS = 128;
  private static final int BLOCK = 16;
  private static final int KEY_LENGTH = 32;
  private static final BigInteger P = BigInteger.ONE.shiftLeft(130).subtract(BigInteger.valueOf(5));
  private static final BigInteger TWO_128 = BigInteger.ONE.shiftLeft(128);
  private static final BigInteger CLAMP = new BigInteger("0ffffffc0ffffffc0ffffffc0fffffff", 16);

  private BodyForgery() {}

  /** The length of the frames for a plaintext of {@code plaintextLength} bytes. */
  static int framesLength(int plaintextLength, int frameSize) {
    int frames = Math.max(1, (plaintextLength + frameSize - 1) / frameSize);
    return plaintextLength + frames * TAG_LENGTH;
  }

  /**
   * Re-seals the body of {@code envelope} as {@code plaintext}, which must be as long as the
   * original, under the same data key, then re-seals the header as the reader would: a fresh slot
   * for {@code localKey} and a header MAC recomputed for {@code ctx}. Anything after the frames is
   * kept.
   */
  static byte[] reBody(byte[] envelope, Context ctx, KeyConfig localKey, byte[] plaintext) {
    Header header = Envelopes.header(envelope);
    byte[] forged = Envelopes.forge(envelope, ctx, localKey, header.data(), header.signature());
    return reFrame(forged, localKey, plaintext);
  }

  /**
   * Re-seals the frames of {@code envelope} as {@code plaintext}, which must be as long as the
   * original, under the same data key; the header and anything after the frames are kept.
   */
  static byte[] reFrame(byte[] envelope, KeyConfig localKey, byte[] plaintext) {
    DataSection data = Envelopes.header(envelope).data();
    byte[] body = Envelopes.body(envelope);
    int framesLength = framesLength(plaintext.length, data.frameSize());
    byte[] frames = frames(Envelopes.dek(envelope, localKey), data, plaintext);
    System.arraycopy(frames, 0, body, 0, framesLength);
    return replaceBody(envelope, body);
  }

  /**
   * Changes the first two ciphertext blocks of frame 0 so that its tag stays valid: GHASH and
   * Poly1305 are linear in the ciphertext blocks, so a change {@code d} in block {@code j} is
   * cancelled by {@code d * H} (GCM) or {@code -d * r mod p} (Poly1305) in block {@code j + 1}.
   * Every frame tag is kept and every frame still authenticates, but the plaintext differs. Frame 0
   * must hold at least 32 bytes; {@code frame0Last} says whether it is the final frame.
   */
  static byte[] keepTags(byte[] envelope, KeyConfig localKey, boolean frame0Last) {
    DataSection data = Envelopes.header(envelope).data();
    byte[] body = Envelopes.body(envelope);
    try (DataKeys keys =
        DataKeys.derive(
            Envelopes.dek(envelope, localKey), JcaHash.SHA_256, data.enc(), KEY_LENGTH)) {
      byte[] key = keys.encKey();
      if (data.enc().equals(AES_GCM)) {
        keepGcmTag(body, hashKey(key));
      } else {
        keepPolyTag(body, polyR(key, nonce(data.noncePrefix(), 0, frame0Last)));
      }
    }
    return replaceBody(envelope, body);
  }

  private static byte[] replaceBody(byte[] envelope, byte[] body) {
    int offset = envelope.length - Envelopes.body(envelope).length;
    byte[] out = Arrays.copyOf(envelope, offset + body.length);
    System.arraycopy(body, 0, out, offset, body.length);
    return out;
  }

  /** Seals {@code plaintext} into frames per spec section 6.5, with the JDK directly. */
  private static byte[] frames(byte[] dek, DataSection data, byte[] plaintext) {
    byte[] aad =
        FrameSealer.dataAAD(
            data.dataVersion(), data.enc(), data.frameSize(), data.noncePrefix(), data.commit());
    int size = data.frameSize();
    int count = Math.max(1, (plaintext.length + size - 1) / size);
    var out = new ByteWriter();
    try (DataKeys keys = DataKeys.derive(dek, JcaHash.SHA_256, data.enc(), KEY_LENGTH)) {
      byte[] key = keys.encKey();
      for (int i = 0; i < count; i++) {
        byte[] chunk =
            Arrays.copyOfRange(plaintext, i * size, Math.min(plaintext.length, (i + 1) * size));
        out.raw(seal(data.enc(), key, nonce(data.noncePrefix(), i, i == count - 1), chunk, aad));
      }
    }
    return out.toByteArray();
  }

  private static byte[] nonce(byte[] prefix, long index, boolean last) {
    return new ByteWriter().raw(prefix).u32(index).u8(last ? 1 : 0).toByteArray();
  }

  private static byte[] seal(String enc, byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
    try {
      Cipher cipher;
      if (enc.equals(AES_GCM)) {
        cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(
            Cipher.ENCRYPT_MODE,
            new SecretKeySpec(key, "AES"),
            new GCMParameterSpec(TAG_BITS, nonce));
      } else {
        cipher = Cipher.getInstance("ChaCha20-Poly1305");
        cipher.init(
            Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
      }
      cipher.updateAAD(aad);
      return cipher.doFinal(plaintext);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  // ------------------------------------------------------------------------------ GCM (GHASH)

  /** {@code H = AES(encKey, 0^128)}, the GHASH key. */
  private static byte[] hashKey(byte[] key) {
    try {
      Cipher aes = Cipher.getInstance("AES/ECB/NoPadding");
      aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
      return aes.doFinal(new byte[BLOCK]);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Flips one bit of block 0 and cancels it in block 1: {@code d1 = d0 * H}. */
  private static void keepGcmTag(byte[] body, byte[] h) {
    byte[] d0 = new byte[BLOCK];
    d0[0] = (byte) 0x80;
    byte[] d1 = gfMultiply(d0, h);
    for (int i = 0; i < BLOCK; i++) {
      body[i] ^= d0[i];
      body[BLOCK + i] ^= d1[i];
    }
  }

  /** Multiplication in GF(2^128) with GCM's bit order (NIST SP 800-38D, Algorithm 1). */
  private static byte[] gfMultiply(byte[] x, byte[] y) {
    byte[] z = new byte[BLOCK];
    byte[] v = y.clone();
    for (int i = 0; i < 128; i++) {
      if ((x[i / 8] >> (7 - i % 8) & 1) == 1) {
        for (int j = 0; j < BLOCK; j++) {
          z[j] ^= v[j];
        }
      }
      boolean carry = (v[BLOCK - 1] & 1) == 1;
      for (int j = BLOCK - 1; j > 0; j--) {
        v[j] = (byte) ((v[j] & 0xFF) >>> 1 | (v[j - 1] & 1) << 7);
      }
      v[0] = (byte) ((v[0] & 0xFF) >>> 1);
      if (carry) {
        v[0] ^= (byte) 0xE1;
      }
    }
    return z;
  }

  // ----------------------------------------------------------------- ChaCha20-Poly1305 (Poly1305)

  /** The clamped Poly1305 {@code r} for a frame: ChaCha20 block 0 under its nonce (RFC 8439). */
  private static BigInteger polyR(byte[] key, byte[] nonce) {
    try {
      Cipher chacha = Cipher.getInstance("ChaCha20");
      chacha.init(
          Cipher.ENCRYPT_MODE,
          new SecretKeySpec(key, "ChaCha20"),
          new ChaCha20ParameterSpec(nonce, 0));
      byte[] block = chacha.doFinal(new byte[BLOCK]);
      return littleEndian(block).and(CLAMP);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Changes block 0 by {@code d} and block 1 by {@code -d * r mod p}, trying one bit of block 0 at
   * a time until block 1's new value still fits in 128 bits.
   */
  private static void keepPolyTag(byte[] body, BigInteger r) {
    BigInteger c0 = littleEndian(Arrays.copyOfRange(body, 0, BLOCK));
    BigInteger c1 = littleEndian(Arrays.copyOfRange(body, BLOCK, 2 * BLOCK));
    for (int bit = 0; bit < 128; bit++) {
      BigInteger n0 = c0.flipBit(bit);
      BigInteger n1 = c1.subtract(n0.subtract(c0).multiply(r)).mod(P);
      if (n1.compareTo(TWO_128) < 0) {
        System.arraycopy(littleEndianBytes(n0), 0, body, 0, BLOCK);
        System.arraycopy(littleEndianBytes(n1), 0, body, BLOCK, BLOCK);
        return;
      }
    }
    throw new IllegalStateException("no tag-preserving change found");
  }

  private static BigInteger littleEndian(byte[] bytes) {
    byte[] big = new byte[bytes.length + 1];
    for (int i = 0; i < bytes.length; i++) {
      big[bytes.length - i] = bytes[i];
    }
    return new BigInteger(big);
  }

  private static byte[] littleEndianBytes(BigInteger value) {
    byte[] out = new byte[BLOCK];
    for (int i = 0; i < BLOCK; i++) {
      out[i] = value.shiftRight(8 * i).byteValue();
    }
    return out;
  }
}
