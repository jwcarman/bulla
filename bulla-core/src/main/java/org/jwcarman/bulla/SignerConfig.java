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

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Objects;
import java.util.Optional;
import org.jwcarman.bulla.internal.sig.MlDsa;

/**
 * A trusted writer: a name, the signer id stored in envelopes, an ML-DSA parameter set and its
 * keys. A verify-only signer has no private key.
 *
 * @param name a human label for configuration and logs
 * @param sid the signer id written in clear in the envelope header
 * @param alg {@code ML-DSA-44}, {@code ML-DSA-65} (the usual choice) or {@code ML-DSA-87}
 * @param publicKey the verification key
 * @param privateKey the signing key, absent for a verify-only signer
 */
public record SignerConfig(
    String name, String sid, String alg, PublicKey publicKey, Optional<PrivateKey> privateKey) {

  /**
   * @throws NullPointerException if any component is null
   * @throws BullaConfigurationException if {@code alg} is not a supported ML-DSA parameter set
   */
  public SignerConfig {
    Objects.requireNonNull(name, "name");
    Objects.requireNonNull(sid, "sid");
    Objects.requireNonNull(alg, "alg");
    Objects.requireNonNull(publicKey, "publicKey");
    Objects.requireNonNull(privateKey, "privateKey");
    if (!MlDsa.isSupported(alg)) {
      throw new BullaConfigurationException(
          "signer alg must be one of ML-DSA-44, ML-DSA-65, ML-DSA-87");
    }
  }

  @Override
  public String toString() {
    return "SignerConfig[name=" + name + ", sid=" + sid + ", alg=" + alg + "]";
  }
}
