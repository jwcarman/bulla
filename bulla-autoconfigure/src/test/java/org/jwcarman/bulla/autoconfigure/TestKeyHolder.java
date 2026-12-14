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
package org.jwcarman.bulla.autoconfigure;

import java.security.GeneralSecurityException;
import java.security.Signature;
import javax.crypto.KEM;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * A {@link PrivateKeyHolder} for tests: {@code test:kem} is {@link TestKeys#ML_KEM_768} and {@code
 * test:dsa} is {@link TestKeys#ML_DSA_65}, used through the JDK.
 */
final class TestKeyHolder implements PrivateKeyHolder {

  static final String KEM_REF = "test:kem";
  static final String DSA_REF = "test:dsa";

  @Override
  public boolean holds(String ref) {
    return ref.startsWith("test:");
  }

  @Override
  public byte[] decapsulate(String keyName, String ref, byte[] ciphertext) {
    try {
      return KEM.getInstance("ML-KEM")
          .newDecapsulator(TestKeys.ML_KEM_768.getPrivate())
          .decapsulate(ciphertext)
          .getEncoded();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public SignatureScheme.Signer signer(
      String signerName, String ref, String alg, byte[] publicKey) {
    return message -> {
      try {
        var signature = Signature.getInstance(alg);
        signature.initSign(TestKeys.ML_DSA_65.getPrivate());
        signature.update(message);
        return signature.sign();
      } catch (GeneralSecurityException e) {
        throw new IllegalStateException(e);
      }
    };
  }
}
