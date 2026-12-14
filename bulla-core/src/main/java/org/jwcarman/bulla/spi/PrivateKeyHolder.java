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

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.ServiceLoader;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.internal.engine.PrivateKeyHolders;

/**
 * A place outside the process that holds private keys, such as a key management service. It lets
 * the built-in ML-KEM key wrappers and signature schemes, and add-on KEM key wrappers such as
 * X-Wing, use a private key that never leaves it. The algorithm ids stay the same: an ML-KEM key
 * held here still makes ordinary {@code ML-KEM-768-SHA256} slots, and an ML-DSA key still makes
 * ordinary {@code ML-DSA-65} signatures, so readers and verifiers holding the public key, or a
 * local copy of the private key, need nothing from the holder.
 *
 * <p>Configuration names a held key by a reference, the setting {@code private-key-ref}, in place
 * of the private key itself. The holder that {@link #holds} the reference serves it.
 * Implementations are discovered with {@link ServiceLoader}, only when a reference no registered
 * holder holds is configured, or registered explicitly; an explicit registration settles a
 * reference that two discovered holders both claim. Core resolves a key's holder once, at startup,
 * and hands it to the key's wrapper on {@link KeyRef#privateKeyHolder()}; a wrapper that accepts
 * {@code private-key-ref} uses {@link #decapsulateHeld} and {@link #checkHeld}.
 *
 * <p>Implementations are thread-safe, never print secrets and never keep a call's arguments or
 * results beyond the call.
 *
 * <p><b>Provisional.</b> This SPI is new in 0.2.0 and may change in a later release, for example to
 * pass the key's algorithm to {@link #decapsulate} as {@link #signer} already gets it.
 */
public interface PrivateKeyHolder {

  /**
   * Whether this holder serves a reference, judged by its form alone: no I/O.
   *
   * @param ref the configured {@code private-key-ref}
   * @return whether it names a key this holder holds
   */
  boolean holds(String ref);

  /**
   * Decapsulates a KEM ciphertext for the held key's algorithm with the held decapsulation key.
   *
   * @param keyName the configured key name, for exceptions
   * @param ref the reference, one this holder {@link #holds}
   * @param ciphertext the KEM ciphertext, already checked to have the algorithm's length
   * @return the 32-byte shared secret, a new array the caller wipes
   * @throws KeyServiceUnavailableException if the holder is unreachable, throttled or otherwise
   *     temporarily failing; built with {@code keyName}
   * @throws KeyUnusableException if the key is permanently unusable; built with {@code keyName}
   * @throws EnvelopeOpenException for any other refusal, such as access denied
   * @throws BullaConfigurationException if this holder cannot decapsulate this ciphertext, such as
   *     one of an algorithm it does not hold keys for
   */
  byte[] decapsulate(String keyName, String ref, byte[] ciphertext);

  /**
   * Decapsulates with a key's held private key: the holder core resolved for its {@code
   * private-key-ref}. For key wrappers that accept {@code private-key-ref}.
   *
   * @param key the configured key, with a {@code private-key-ref} setting
   * @param ciphertext the KEM ciphertext, already checked to have the algorithm's length
   * @return the shared secret, a new array the caller wipes
   * @throws BullaConfigurationException if the key has no holder, as when its wrapper is called
   *     outside a {@code Bulla}, or the holder cannot decapsulate this ciphertext
   * @throws KeyServiceUnavailableException as {@link #decapsulate(String, String, byte[])}
   * @throws KeyUnusableException as {@link #decapsulate(String, String, byte[])}
   * @throws EnvelopeOpenException as {@link #decapsulate(String, String, byte[])}
   */
  static byte[] decapsulateHeld(KeyRef key, byte[] ciphertext) {
    var holder =
        key.privateKeyHolder()
            .orElseThrow(() ->
                new BullaConfigurationException(
                    "private-key-ref is not held by any private key holder"));
    return holder.decapsulate(key.name(), key.settings().require("private-key-ref"), ciphertext);
  }

  /**
   * The startup check of a held key, for a key wrapper's {@link KeyWrapper#validate}: decapsulates
   * {@code ciphertext}, sealed to the configured {@code public-key}, and refuses unless the held
   * key gives back {@code sharedSecret}.
   *
   * @param key the configured key, with a {@code private-key-ref} setting
   * @param ciphertext a ciphertext encapsulated to the configured public key
   * @param sharedSecret the shared secret that encapsulation made
   * @throws BullaConfigurationException if the held key gives another secret, the holder cannot
   *     decapsulate, or the holder failed; a failure is named, and kept as the cause
   */
  static void checkHeld(KeyRef key, byte[] ciphertext, byte[] sharedSecret) {
    byte[] secret;
    try {
      secret = decapsulateHeld(key, ciphertext);
    } catch (BullaConfigurationException e) {
      throw e;
    } catch (RuntimeException e) {
      throw PrivateKeyHolders.uncheckable("", e);
    }
    try {
      if (!MessageDigest.isEqual(sharedSecret, secret)) {
        throw new BullaConfigurationException(
            "key setting does not match the public key: private-key-ref");
      }
    } finally {
      Arrays.fill(secret, (byte) 0);
    }
  }

  /**
   * Returns a signer for a held signing key. It signs pure, with the empty context, exactly as
   * {@link SignatureScheme} requires, so the signature verifies with the scheme's own verifier and
   * the configured public key; core checks this once at startup by signing and verifying.
   *
   * @param signerName the configured signer name, for exceptions
   * @param ref the reference, one this holder {@link #holds}
   * @param alg the signature scheme id, such as {@code ML-DSA-65}
   * @param publicKey the configured public key, in the scheme's encoding
   * @return the signer; its {@code sign} throws {@link KeyServiceUnavailableException} or {@link
   *     KeyUnusableException}, built with {@code signerName}, when the holder fails
   * @throws BullaConfigurationException if this holder cannot sign with {@code alg}, or the held
   *     key is not one it can sign with; core reports it with this exception as the cause
   * @throws KeyServiceUnavailableException if a holder that checks the key here could not reach it;
   *     built with {@code signerName}
   * @throws KeyUnusableException if a holder that checks the key here was refused; built with
   *     {@code signerName}
   */
  SignatureScheme.Signer signer(String signerName, String ref, String alg, byte[] publicKey);
}
