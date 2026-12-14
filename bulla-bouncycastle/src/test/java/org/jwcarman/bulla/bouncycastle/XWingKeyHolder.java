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
package org.jwcarman.bulla.bouncycastle;

import java.util.HashMap;
import java.util.Map;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * A {@link PrivateKeyHolder} for tests that holds X-Wing seeds under references starting {@code
 * xwing:}, as a key management service would. Decapsulation can be scripted to throw.
 */
final class XWingKeyHolder implements PrivateKeyHolder {

  private final Map<String, byte[]> seeds = new HashMap<>();
  private RuntimeException failure;

  /** Holds the X-Wing key with this 32-byte seed under {@code ref}. */
  XWingKeyHolder hold(String ref, byte[] seed) {
    seeds.put(ref, seed.clone());
    return this;
  }

  /** Every later decapsulation throws {@code failure}. */
  XWingKeyHolder fail(RuntimeException failure) {
    this.failure = failure;
    return this;
  }

  @Override
  public boolean holds(String ref) {
    return ref.startsWith("xwing:");
  }

  @Override
  public byte[] decapsulate(String keyName, String ref, byte[] ciphertext) {
    if (failure != null) {
      throw failure;
    }
    return new XWingKEMExtractor(new XWingPrivateKeyParameters(seeds.get(ref)))
        .extractSecret(ciphertext);
  }

  @Override
  public SignatureScheme.Signer signer(
      String signerName, String ref, String alg, byte[] publicKey) {
    throw new UnsupportedOperationException("X-Wing keys do not sign");
  }
}
