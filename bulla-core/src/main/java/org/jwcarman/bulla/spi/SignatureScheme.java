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
package org.jwcarman.bulla.spi;

import java.util.ServiceLoader;
import org.jwcarman.bulla.BullaConfigurationException;

/**
 * A writer-signature scheme.
 *
 * <p>Implementations are discovered with {@link ServiceLoader} or registered explicitly. A scheme
 * is only ever used through a configured signer, which names it by {@link #alg()}; the scheme that
 * verifies an envelope comes from that configuration, never from the envelope header. The built-in
 * {@code ML-DSA-44}, {@code ML-DSA-65} and {@code ML-DSA-87} are part of core and cannot be
 * replaced.
 *
 * <p>Contract:
 *
 * <ul>
 *   <li>Signs the exact bytes given: pure mode, no pre-hash, the empty context string for schemes
 *       that have one. Randomized or deterministic signing are both allowed.
 *   <li>Stateless schemes only: stateful hash-based signatures (LMS, XMSS) must not be exposed.
 *   <li>The scheme defines and documents its key encodings, and decodes them itself, so no globally
 *       registered key factory is needed.
 *   <li>{@link Verifier#verify} returns {@code false} for any malformed signature and never throws,
 *       except as below. {@link Signer} and {@link Verifier} are thread-safe and never print
 *       secrets.
 *   <li>An algorithm the scheme needs that this runtime lacks (a provider without it) is a {@link
 *       BullaConfigurationException} naming it, never a failed verification. From {@link
 *       #checkAvailable} it refuses startup. From {@link #signer} and {@link #verifier} at startup
 *       core replaces it with a message saying the key is not valid, but {@link #checkAvailable}
 *       runs first, so a missing algorithm is reported there. From {@link Signer#sign} it reaches
 *       the caller unchanged. From {@link Verifier#verify} it reaches the caller only if {@link
 *       #checkAvailable}, which takes no arguments, also throws one, and then as that report;
 *       otherwise the verification fails, the generic open failure.
 *   <li>Retention contract: {@link Signer#sign} and {@link Verifier#verify} never keep the message,
 *       the signature or anything derived from them beyond the call. The decoded key a signer or
 *       verifier is bound to is configuration, and keeping it, or other configuration, is allowed.
 *       Core relies on this when it lets a missing algorithm through on open: {@link
 *       #checkAvailable} is given no envelope data, and a scheme that kept none has none to report.
 *   <li>The scheme must not register JCE providers globally.
 * </ul>
 *
 * <p><b>Provisional until 0.2.0.</b> This SPI has no add-on implementation yet and may change when
 * the first one is written; the {@code KeyWrapper} SPI is the stable one.
 */
public interface SignatureScheme {

  /**
   * The id written into the envelope header as {@code sigAlg}: characters {@code [A-Za-z0-9._+-]},
   * 1 to 64 bytes, unique across every kind of algorithm.
   *
   * @return the id
   */
  String alg();

  /**
   * The longest signature this scheme produces. It is an exact format constant, not a limit: every
   * signature is padded to it, and its value fixes the length of the signature trailer of every
   * envelope signed under this {@link #alg() id}. Changing it makes every existing envelope of this
   * scheme fail to open, so a scheme whose maximum must change needs a new id.
   *
   * @return bytes, 1 to 65517, so that the encrypted signature (a 2-byte length, the signature
   *     padded to this maximum and a 16-byte tag) fits its 16-bit length
   */
  int maxSignatureLength();

  /**
   * Decodes a private key once, for signing.
   *
   * @param encodedPrivateKey the private key in the scheme's documented encoding
   * @return a signer bound to the key
   * @throws BullaConfigurationException if the key is not valid for this scheme; the message never
   *     contains key bytes
   */
  Signer signer(byte[] encodedPrivateKey);

  /**
   * Decodes a public key once, for verifying.
   *
   * @param encodedPublicKey the public key in the scheme's documented encoding
   * @return a verifier bound to the key
   * @throws BullaConfigurationException if the key is not valid for this scheme; the message never
   *     contains key bytes
   */
  Verifier verifier(byte[] encodedPublicKey);

  /**
   * Checks that every algorithm the scheme needs is available in this runtime. Core calls it once
   * at startup for each scheme a configured signer names, before any key is decoded. It looks the
   * algorithms up and does nothing more: no key material, no I/O. The default accepts, for a scheme
   * that needs no provider. On open, core calls it again to confirm a configuration error from
   * {@link Verifier#verify}.
   *
   * <p>Throw a {@link BullaConfigurationException} naming the missing algorithm; startup refuses
   * the configuration with that message. A {@link LinkageError} (a class or native library that
   * will not link) is refused as unavailable, without its message; anything else is refused as a
   * failed check, also without its message.
   *
   * @throws BullaConfigurationException naming the missing algorithm
   */
  default void checkAvailable() {}

  /** Signs with one private key. */
  interface Signer {

    /**
     * Signs a message.
     *
     * @param message the exact bytes to sign
     * @return the signature, at most {@link SignatureScheme#maxSignatureLength()} bytes
     */
    byte[] sign(byte[] message);
  }

  /** Verifies with one public key. */
  interface Verifier {

    /**
     * Verifies a signature. Never throws, except when the scheme's algorithm is missing from this
     * runtime.
     *
     * @param message the signed bytes
     * @param signature the signature, possibly malformed
     * @return whether the signature is valid
     * @throws BullaConfigurationException if an algorithm the scheme needs is missing from this
     *     runtime
     */
    boolean verify(byte[] message, byte[] signature);
  }
}
