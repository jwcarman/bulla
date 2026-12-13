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
 * below.
 *
 * <p>Equality compares the data key in constant time ({@link MessageDigest#isEqual}); the hash
 * leaves it out, which is consistent with that; {@code toString} never prints it.
 *
 * @param key the configured key whose slot unwrapped the data key
 * @param keyVersion the key version the backend reported on recovery
 * @param dek the data key, owned by this selection
 */
record Selection(KeyConfig key, Optional<String> keyVersion, byte[] dek) implements AutoCloseable {

  /** Returns a copy of the data key; the caller wipes it. */
  @Override
  public byte[] dek() {
    return dek.clone();
  }

  /** Returns an independent selection with its own copy of the data key. */
  Selection copy() {
    return new Selection(key, keyVersion, dek.clone());
  }

  /** Derives the data keys for a cipher; the caller closes them. */
  DataKeys keys(String enc, int encKeyLength) {
    return DataKeys.derive(dek, enc, encKeyLength);
  }

  /** Decrypts a writer signature under the data key; the caller wipes the result. */
  byte[] openSignature(SignatureSection.Present box) {
    return SignatureBox.open(dek, box);
  }

  @Override
  public void close() {
    Arrays.fill(dek, (byte) 0);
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
