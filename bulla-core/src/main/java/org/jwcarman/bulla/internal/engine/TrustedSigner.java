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

import java.util.Objects;
import java.util.Optional;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * One configured key of an identity, with its keys decoded once by its scheme at startup.
 *
 * @param identity the name of the identity that owns the key
 * @param signerIdentity whether that identity is under {@code signers} (this service signs as it),
 *     rather than under {@code verifiers}
 * @param signingKey whether this key holds the private material its identity signs with
 * @param key the configured key
 * @param maxSignatureLength the scheme's longest signature, read once
 * @param verifier verifies with the public key
 * @param signer signs with the private key; present exactly when {@code signingKey} is
 */
public record TrustedSigner(
    String identity,
    boolean signerIdentity,
    boolean signingKey,
    IdentityKey key,
    int maxSignatureLength,
    SignatureScheme.Verifier verifier,
    Optional<SignatureScheme.Signer> signer) {

  /** Rejects nulls. */
  public TrustedSigner {
    Objects.requireNonNull(identity, "identity");
    Objects.requireNonNull(key, "key");
    Objects.requireNonNull(verifier, "verifier");
    Objects.requireNonNull(signer, "signer");
  }

  /** The signer id. */
  public String sid() {
    return key.sid();
  }

  /** The signature scheme id. */
  public String alg() {
    return key.alg();
  }

  /** Prints the configuration only; never anything a scheme's objects might hold. */
  @Override
  public String toString() {
    return "TrustedSigner[identity="
        + identity
        + ", signerIdentity="
        + signerIdentity
        + ", signingKey="
        + signingKey
        + ", "
        + key
        + "]";
  }
}
