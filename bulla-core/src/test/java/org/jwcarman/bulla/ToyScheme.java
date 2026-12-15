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
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * A test-only add-on signature scheme with a configurable signature length: the "signature" is an
 * HMAC-SHA256 stream under a key that serves as both private and public key. Not for real use.
 */
public final class ToyScheme implements SignatureScheme {

  private final String alg;
  private final int signatureLength;

  public ToyScheme(String alg, int signatureLength) {
    this.alg = alg;
    this.signatureLength = signatureLength;
  }

  @Override
  public String alg() {
    return alg;
  }

  @Override
  public int maxSignatureLength() {
    return signatureLength;
  }

  @Override
  public Signer signer(byte[] encodedPrivateKey) {
    byte[] key = checked(encodedPrivateKey);
    return message -> sign(key, message);
  }

  @Override
  public Verifier verifier(byte[] encodedPublicKey) {
    byte[] key = checked(encodedPublicKey);
    return (message, signature) -> MessageDigest.isEqual(signature, sign(key, message));
  }

  private byte[] checked(byte[] key) {
    if (key.length != 32) {
      throw new ConfigurationException(alg + " key must be 32 bytes");
    }
    return key.clone();
  }

  private byte[] sign(byte[] key, byte[] message) {
    byte[] out = new byte[signatureLength];
    for (int block = 0; block * 32 < out.length; block++) {
      byte[] chunk = hmac(key, new ByteWriter().u32(block).raw(message).toByteArray());
      System.arraycopy(chunk, 0, out, block * 32, Math.min(32, out.length - block * 32));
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
