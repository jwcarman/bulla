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

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * A trusted writer: a name, the signer id stored in envelopes, a signature scheme id and its
 * encoded keys. A verify-only signer has no private key. The key encodings are the scheme's; for
 * the built-in ML-DSA schemes ({@link SignatureSchemes}) the public key is the raw FIPS 204
 * encoding and the private key the 32-byte seed. In place of the private key, a signer may name one
 * that a {@code PrivateKeyHolder} holds, such as an AWS KMS ML-DSA key, by {@code privateKeyRef}:
 * its signatures are the same, and verifiers need only the public key. The builder checks {@code
 * alg} against the available schemes and decodes both keys at startup.
 *
 * @param name a human label for configuration and logs
 * @param sid the signer id written in clear in the envelope header
 * @param alg the signature scheme id, such as {@code ML-DSA-65} (the usual choice)
 * @param publicKey the encoded verification key
 * @param privateKey the encoded signing key, absent for a verify-only signer
 * @param privateKeyRef the {@code private-key-ref} of a held signing key, in place of {@code
 *     privateKey}; setting both is refused at startup
 */
public record SignerConfig(
    String name,
    String sid,
    String alg,
    byte[] publicKey,
    Optional<byte[]> privateKey,
    Optional<String> privateKeyRef) {

  /**
   * Copies the keys.
   *
   * @throws NullPointerException if any component, or a present private key, is null
   */
  public SignerConfig {
    Objects.requireNonNull(name, "name");
    Objects.requireNonNull(sid, "sid");
    Objects.requireNonNull(alg, "alg");
    publicKey = Objects.requireNonNull(publicKey, "publicKey").clone();
    privateKey = Objects.requireNonNull(privateKey, "privateKey").map(byte[]::clone);
    Objects.requireNonNull(privateKeyRef, "privateKeyRef");
  }

  /**
   * A signer whose private key, if any, is local.
   *
   * @param name a human label for configuration and logs
   * @param sid the signer id written in clear in the envelope header
   * @param alg the signature scheme id
   * @param publicKey the encoded verification key
   * @param privateKey the encoded signing key, absent for a verify-only signer
   * @throws NullPointerException if any argument, or a present private key, is null
   */
  public SignerConfig(
      String name, String sid, String alg, byte[] publicKey, Optional<byte[]> privateKey) {
    this(name, sid, alg, publicKey, privateKey, Optional.empty());
  }

  /**
   * Returns a copy of the encoded public key.
   *
   * @return a new array
   */
  @Override
  public byte[] publicKey() {
    return publicKey.clone();
  }

  /**
   * Returns a copy of the encoded private key, if any.
   *
   * @return a new array, or empty for a verify-only signer
   */
  @Override
  public Optional<byte[]> privateKey() {
    return privateKey.map(byte[]::clone);
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof SignerConfig that && sameAs(that);
  }

  private boolean sameAs(SignerConfig that) {
    return name.equals(that.name)
        && sid.equals(that.sid)
        && alg.equals(that.alg)
        && Arrays.equals(publicKey, that.publicKey)
        && MessageDigest.isEqual(privateKey.orElse(null), that.privateKey.orElse(null))
        && privateKeyRef.equals(that.privateKeyRef);
  }

  @Override
  public int hashCode() {
    // The private key is left out, so no hash is ever computed from secret bytes.
    return Objects.hash(name, sid, alg, Arrays.hashCode(publicKey));
  }

  /** Never prints either key. */
  @Override
  public String toString() {
    return "SignerConfig[name=" + name + ", sid=" + sid + ", alg=" + alg + "]";
  }
}
