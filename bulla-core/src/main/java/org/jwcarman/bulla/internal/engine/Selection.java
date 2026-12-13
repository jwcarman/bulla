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

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.internal.crypto.DataKeys;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.sig.SignatureBox;

/**
 * The slot that unwrapped a data key. Owns the data key it is given and wipes it on {@link
 * #close()}; the key never leaves except as a copy ({@link #copy()}) or through the derivations
 * below. After {@code close()} every use of the data key throws {@link IllegalStateException}
 * rather than use zeros; {@link #key()} and {@link #keyVersion()}, which are not key material, stay
 * readable.
 *
 * <p>Equality compares the data key in constant time ({@link MessageDigest#isEqual}); the hash
 * leaves it out, which is consistent with that; {@code toString} never prints it.
 */
final class Selection implements AutoCloseable {

  private final KeyConfig key;
  private final Optional<String> keyVersion;
  private final byte[] dek;
  private volatile boolean closed;

  /**
   * Takes ownership of the data key.
   *
   * @param key the configured key whose slot unwrapped the data key
   * @param keyVersion the key version the backend reported on recovery
   * @param dek the data key, owned by this selection
   */
  Selection(KeyConfig key, Optional<String> keyVersion, byte[] dek) {
    this.key = key;
    this.keyVersion = keyVersion;
    this.dek = dek;
  }

  /** The configured key whose slot unwrapped the data key. */
  KeyConfig key() {
    return key;
  }

  /** The key version the backend reported on recovery. */
  Optional<String> keyVersion() {
    return keyVersion;
  }

  /** Returns a copy of the data key; the caller wipes it. */
  byte[] dek() {
    requireOpen();
    return dek.clone();
  }

  private void requireOpen() {
    if (closed) {
      throw new IllegalStateException("Selection is closed");
    }
  }

  /** Returns an independent selection with its own copy of the data key. */
  Selection copy() {
    requireOpen();
    return new Selection(key, keyVersion, dek.clone());
  }

  /** Derives the data keys for a cipher; the caller closes them. */
  DataKeys keys(String enc, int encKeyLength) {
    requireOpen();
    return DataKeys.derive(dek, enc, encKeyLength);
  }

  /** Returns the box of a writer signature under the data key; the caller closes it. */
  SignatureBox signatureBox(SignatureSection.Present section) {
    requireOpen();
    return new SignatureBox(dek, section.sigSalt(), section.sigAlg(), section.sid());
  }

  @Override
  public void close() {
    Arrays.fill(dek, (byte) 0);
    closed = true;
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof Selection that && sameAs(that);
  }

  private boolean sameAs(Selection that) {
    return key.equals(that.key)
        && keyVersion.equals(that.keyVersion)
        && MessageDigest.isEqual(dek, that.dek);
  }

  @Override
  public int hashCode() {
    return Objects.hash(key, keyVersion);
  }

  @Override
  public String toString() {
    return "Selection[key=" + key.name() + ", keyVersion=" + keyVersion + "]";
  }
}
