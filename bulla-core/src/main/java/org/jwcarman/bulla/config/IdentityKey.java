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
package org.jwcarman.bulla.config;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * One key of an {@link Identity}: the signer id stored in envelopes, a signature scheme id and its
 * encoded keys. The key encodings are the scheme's; for the built-in ML-DSA schemes ({@link
 * SignatureSchemes}) the public key is the raw FIPS 204 encoding and the private key the 32-byte
 * seed. In place of the private key, a key may name one that a {@code PrivateKeyHolder} holds, such
 * as an AWS KMS ML-DSA key, by {@code privateKeyRef}: its signatures are the same, and verifiers
 * need only the public key. The builder checks {@code alg} against the available schemes and
 * decodes the keys at startup.
 *
 * <p>The {@code sid} is permanent: it is what envelopes carry. Never point an existing sid at a
 * different public key.
 *
 * @param sid the signer id written in clear in the envelope header
 * @param alg the signature scheme id, such as {@code ML-DSA-65} (the usual choice)
 * @param publicKey the encoded verification key
 * @param privateKey the encoded signing key, present only on the signing key of a signer identity
 * @param privateKeyRef the {@code private-key-ref} of a held signing key, in place of {@code
 *     privateKey}; setting both is refused at startup
 */
public record IdentityKey(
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
  public IdentityKey {
    Objects.requireNonNull(sid, "sid");
    Objects.requireNonNull(alg, "alg");
    publicKey = Objects.requireNonNull(publicKey, "publicKey").clone();
    privateKey = Objects.requireNonNull(privateKey, "privateKey").map(byte[]::clone);
    Objects.requireNonNull(privateKeyRef, "privateKeyRef");
  }

  /**
   * A key that only verifies: an earlier key of a signer identity, or a key of a verifier identity.
   *
   * @param sid the signer id
   * @param alg the signature scheme id
   * @param publicKey the encoded verification key
   * @return the key
   * @throws NullPointerException if any argument is null
   */
  public static IdentityKey verifying(String sid, String alg, byte[] publicKey) {
    return new IdentityKey(sid, alg, publicKey, Optional.empty(), Optional.empty());
  }

  /**
   * A signing key whose private key is local.
   *
   * @param sid the signer id
   * @param alg the signature scheme id
   * @param publicKey the encoded verification key
   * @param privateKey the encoded signing key
   * @return the key
   * @throws NullPointerException if any argument is null
   */
  public static IdentityKey signing(String sid, String alg, byte[] publicKey, byte[] privateKey) {
    return new IdentityKey(
        sid,
        alg,
        publicKey,
        Optional.of(Objects.requireNonNull(privateKey, "privateKey")),
        Optional.empty());
  }

  /**
   * A signing key whose private key a {@code PrivateKeyHolder} holds.
   *
   * @param sid the signer id
   * @param alg the signature scheme id
   * @param publicKey the encoded verification key
   * @param privateKeyRef the holder's reference to the private key
   * @return the key
   * @throws NullPointerException if any argument is null
   */
  public static IdentityKey held(String sid, String alg, byte[] publicKey, String privateKeyRef) {
    return new IdentityKey(
        sid,
        alg,
        publicKey,
        Optional.empty(),
        Optional.of(Objects.requireNonNull(privateKeyRef, "privateKeyRef")));
  }

  /**
   * Returns whether this key carries private material, local or held.
   *
   * @return true if it can sign
   */
  public boolean hasPrivateMaterial() {
    return privateKey.isPresent() || privateKeyRef.isPresent();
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
   * @return a new array, or empty for a key that only verifies or is held
   */
  @Override
  public Optional<byte[]> privateKey() {
    return privateKey.map(byte[]::clone);
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof IdentityKey that && sameAs(that);
  }

  private boolean sameAs(IdentityKey that) {
    return sid.equals(that.sid)
        && alg.equals(that.alg)
        && Arrays.equals(publicKey, that.publicKey)
        && MessageDigest.isEqual(privateKey.orElse(null), that.privateKey.orElse(null))
        && privateKeyRef.equals(that.privateKeyRef);
  }

  @Override
  public int hashCode() {
    // The private key is left out, so no hash is ever computed from secret bytes.
    return Objects.hash(sid, alg, Arrays.hashCode(publicKey));
  }

  /** Never prints either key, nor the private key's reference. */
  @Override
  public String toString() {
    return "IdentityKey[sid=" + sid + ", alg=" + alg + "]";
  }
}
