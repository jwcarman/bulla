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
package org.jwcarman.bulla.internal.crypto;

import java.util.Arrays;
import java.util.function.Function;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.BullaException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.spi.DataCipher;
import org.jwcarman.bulla.spi.DataHash;

/**
 * Core's guard around a {@link DataCipher}. Reads the id and lengths once, so no cipher code runs
 * on the open path before the header MAC; passes fresh copies of key, nonce, input and AAD on every
 * call and wipes its key copy; checks every output length and refuses null. A bad output on seal is
 * an {@link IllegalStateException} naming the id, so nothing unopenable is written; on open, any
 * failure at all is the generic {@link EnvelopeOpenException} with no cause, except a {@link
 * BullaConfigurationException} that the cipher's argument-free {@code checkAvailable()} confirms,
 * which reports an algorithm missing from this runtime.
 */
public final class CheckedCipher {

  private static final String NOUN = "data cipher";

  private final DataCipher cipher;
  private final String id;
  private final DataHash hash;
  private final int keyLength;
  private final int nonceLength;
  private final int tagLength;

  /**
   * Reads the id and the lengths of {@code cipher} once.
   *
   * @param cipher the cipher
   * @throws BullaConfigurationException naming the cipher's class if a getter throws
   */
  public CheckedCipher(DataCipher cipher) {
    this.cipher = cipher;
    this.id = AddOns.report(NOUN, cipher, "id", cipher::id);
    this.hash = AddOns.report(NOUN, cipher, "hash", cipher::hash);
    this.keyLength = AddOns.report(NOUN, cipher, "key length", cipher::keyLength);
    this.nonceLength = AddOns.report(NOUN, cipher, "nonce length", cipher::nonceLength);
    this.tagLength = AddOns.report(NOUN, cipher, "tag length", cipher::tagLength);
  }

  public String id() {
    return id;
  }

  /** The hash the cipher declares; null only for an add-on that registration then refuses. */
  public DataHash hash() {
    return hash;
  }

  /** The suite's hash, for every derivation from the data key. */
  public SuiteHash suiteHash() {
    return SuiteHash.of(hash);
  }

  public int keyLength() {
    return keyLength;
  }

  public int nonceLength() {
    return nonceLength;
  }

  public int tagLength() {
    return tagLength;
  }

  /** Returns the guarded cipher, for the startup self-test. */
  public DataCipher cipher() {
    return cipher;
  }

  /**
   * Seals one frame.
   *
   * @throws IllegalStateException if the cipher returns null or the wrong length
   */
  public byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
    byte[] keyCopy = key.clone();
    byte[] sealed;
    try {
      sealed =
          AddOns.onSeal(
              "data cipher " + id + " failed to seal",
              () -> cipher.seal(keyCopy, nonce.clone(), plaintext.clone(), aad.clone()));
    } finally {
      Arrays.fill(keyCopy, (byte) 0);
    }
    if (sealed == null || sealed.length != plaintext.length + tagLength) {
      throw new IllegalStateException("data cipher " + id + " returned the wrong length");
    }
    return sealed;
  }

  /**
   * Opens one frame.
   *
   * @throws EnvelopeOpenException on any failure: authentication, any exception from the cipher, a
   *     null result or the wrong length
   * @throws BullaConfigurationException the cipher's own {@code checkAvailable()} report, when the
   *     cipher threw one on open and that argument-free check confirms an algorithm is missing
   */
  public byte[] open(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad) {
    byte[] keyCopy = key.clone();
    byte[] opened;
    try {
      opened = cipher.open(keyCopy, nonce.clone(), ciphertext.clone(), aad.clone());
    } catch (BullaConfigurationException _) {
      // An algorithm missing from this runtime is a configuration error, not tampering, but only
      // when the cipher's argument-free check confirms it; that report is what escapes.
      throw AddOns.confirmedUnavailable(cipher::checkAvailable)
          .<BullaException>map(Function.identity())
          .orElseGet(EnvelopeOpenException::new);
    } catch (Exception _) {
      // Exception, not only the declared AuthenticationException: an add-on may throw an
      // undeclared checked exception, and letting its type escape would be an oracle.
      throw new EnvelopeOpenException();
    } finally {
      Arrays.fill(keyCopy, (byte) 0);
    }
    if (opened == null || opened.length != ciphertext.length - tagLength) {
      throw new EnvelopeOpenException();
    }
    return opened;
  }

  @Override
  public String toString() {
    return "CheckedCipher[" + id + "]";
  }
}
