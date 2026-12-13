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

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.spi.AuthenticationException;
import org.jwcarman.bulla.spi.DataCipher;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * A test-only add-on AEAD with configurable lengths: an HMAC-SHA256 keystream and an
 * encrypt-then-MAC tag over the nonce, the AAD and the ciphertext. Not for real use. It records
 * every call and every nonce, and can be told to ignore the AAD.
 */
public final class ToyCipher implements DataCipher {

  private final String id;
  private final int keyLength;
  private final int nonceLength;
  private final int tagLength;
  private final boolean ignoreAad;
  private final AtomicInteger calls = new AtomicInteger();
  private final List<byte[]> nonces = new CopyOnWriteArrayList<>();
  private final List<Integer> keyLengths = new CopyOnWriteArrayList<>();

  public ToyCipher(String id, int keyLength, int nonceLength, int tagLength) {
    this(id, keyLength, nonceLength, tagLength, false);
  }

  private ToyCipher(String id, int keyLength, int nonceLength, int tagLength, boolean ignoreAad) {
    this.id = id;
    this.keyLength = keyLength;
    this.nonceLength = nonceLength;
    this.tagLength = tagLength;
    this.ignoreAad = ignoreAad;
  }

  /** The usual test add-on: a 48-byte key, a 24-byte nonce and a 32-byte tag. */
  public static ToyCipher wide(String id) {
    return new ToyCipher(id, 48, 24, 32);
  }

  /** A broken add-on that does not authenticate its AAD. */
  public static ToyCipher ignoringAad(String id) {
    return new ToyCipher(id, 32, 12, 16, true);
  }

  public int calls() {
    return calls.get();
  }

  public List<byte[]> nonces() {
    return nonces;
  }

  public List<Integer> keyLengths() {
    return keyLengths;
  }

  @Override
  public String id() {
    return id;
  }

  @Override
  public SuiteHash hash() {

    return SuiteHash.SHA_256;
  }

  @Override
  public int keyLength() {
    return keyLength;
  }

  @Override
  public int nonceLength() {
    return nonceLength;
  }

  @Override
  public int tagLength() {
    return tagLength;
  }

  @Override
  public byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
    recordCall(key, nonce);
    byte[] ciphertext = xor(key, nonce, plaintext);
    return new ByteWriter().raw(ciphertext).raw(tag(key, nonce, aad, ciphertext)).toByteArray();
  }

  @Override
  public byte[] open(byte[] key, byte[] nonce, byte[] sealed, byte[] aad)
      throws AuthenticationException {
    recordCall(key, nonce);
    if (sealed.length < tagLength) {
      throw new AuthenticationException();
    }
    byte[] ciphertext = Arrays.copyOf(sealed, sealed.length - tagLength);
    byte[] tag = Arrays.copyOfRange(sealed, ciphertext.length, sealed.length);
    if (!MessageDigest.isEqual(tag, tag(key, nonce, aad, ciphertext))) {
      throw new AuthenticationException();
    }
    return xor(key, nonce, ciphertext);
  }

  private void recordCall(byte[] key, byte[] nonce) {
    calls.incrementAndGet();
    nonces.add(nonce.clone());
    keyLengths.add(key.length);
  }

  private byte[] tag(byte[] key, byte[] nonce, byte[] aad, byte[] ciphertext) {
    var input =
        new ByteWriter()
            .raw(new byte[] {'t'})
            .bytes16(nonce)
            .bytes16(ignoreAad ? new byte[0] : aad)
            .raw(ciphertext)
            .toByteArray();
    return Arrays.copyOf(hmac(key, input), tagLength);
  }

  private static byte[] xor(byte[] key, byte[] nonce, byte[] input) {
    byte[] out = new byte[input.length];
    for (int block = 0; block * 32 < input.length; block++) {
      byte[] stream =
          hmac(key, new ByteWriter().raw(new byte[] {'k'}).raw(nonce).u32(block).toByteArray());
      for (int i = 0; i < 32 && block * 32 + i < input.length; i++) {
        out[block * 32 + i] = (byte) (input[block * 32 + i] ^ stream[i]);
      }
    }
    return out;
  }

  private static byte[] hmac(byte[] key, byte[] input) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(key, "HmacSHA256"));
      return mac.doFinal(input);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }
}
