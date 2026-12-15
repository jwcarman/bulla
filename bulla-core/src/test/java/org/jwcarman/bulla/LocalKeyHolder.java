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
import java.security.KeyPair;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.KEM;
import org.jwcarman.bulla.config.SignatureSchemes;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.internal.sig.MlDsaScheme;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * A {@link PrivateKeyHolder} for tests that holds JDK key pairs under references starting {@code
 * local:}. Any call can be scripted to throw.
 */
public final class LocalKeyHolder implements PrivateKeyHolder {

  private final Map<String, KeyPair> pairs = new HashMap<>();
  private RuntimeException failure;
  private RuntimeException signerFailure;

  /** Holds an ML-KEM or ML-DSA key pair under {@code ref}. */
  public LocalKeyHolder hold(String ref, KeyPair pair) {
    pairs.put(ref, pair);
    return this;
  }

  /** Every later decapsulation and signature throws {@code failure}. */
  public LocalKeyHolder fail(RuntimeException failure) {
    this.failure = failure;
    return this;
  }

  @Override
  public boolean holds(String ref) {
    return ref.startsWith("local:");
  }

  @Override
  public byte[] decapsulate(String keyName, String ref, byte[] ciphertext) {
    throwScripted();
    try {
      return KEM.getInstance("ML-KEM")
          .newDecapsulator(pairs.get(ref).getPrivate())
          .decapsulate(ciphertext)
          .getEncoded();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Every later {@code signer} call throws {@code failure}, as a holder checking the key would. */
  public LocalKeyHolder failSigner(RuntimeException failure) {
    this.signerFailure = failure;
    return this;
  }

  @Override
  public SignatureScheme.Signer signer(
      String signerName, String ref, String alg, byte[] publicKey) {
    if (signerFailure != null) {
      throw signerFailure;
    }
    if (!alg.startsWith("ML-DSA-")) {
      throw new ConfigurationException("cannot sign with " + alg);
    }
    var scheme =
        switch (alg) {
          case SignatureSchemes.ML_DSA_44 -> MlDsaScheme.mlDsa44();
          case SignatureSchemes.ML_DSA_87 -> MlDsaScheme.mlDsa87();
          default -> MlDsaScheme.mlDsa65();
        };
    var signer = scheme.signer(ConfigFixtures.seed(pairs.get(ref)));
    return message -> {
      throwScripted();
      return signer.sign(message);
    };
  }

  private void throwScripted() {
    if (failure != null) {
      throw failure;
    }
  }
}
