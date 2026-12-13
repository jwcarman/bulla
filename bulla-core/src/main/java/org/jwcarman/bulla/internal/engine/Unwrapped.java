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

import java.util.Arrays;
import java.util.Optional;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.Writer;
import org.jwcarman.bulla.internal.header.Header;

/**
 * An authenticated envelope header and its data key: the slot unwrapped, the header MAC and the
 * commitment verified and signature policy applied. Owns its copy of the data key and wipes it on
 * {@link #close()}. Not a record, so the key never takes part in equality or {@code toString}.
 */
final class Unwrapped implements AutoCloseable {

  private final Header header;
  private final byte[] dek;
  private final KeyConfig openedWith;
  private final Optional<String> keyVersion;
  private final Writer writer;

  /** Takes a private copy of {@code dek}. */
  Unwrapped(
      Header header, byte[] dek, KeyConfig openedWith, Optional<String> keyVersion, Writer writer) {
    this.header = header;
    this.dek = dek.clone();
    this.openedWith = openedWith;
    this.keyVersion = keyVersion;
    this.writer = writer;
  }

  Header header() {
    return header;
  }

  /** A copy of the data key; the caller wipes it. */
  byte[] dek() {
    return dek.clone();
  }

  /** The configured key whose slot opened the envelope. */
  KeyConfig openedWith() {
    return openedWith;
  }

  /** The key version the backend reported on recovery. */
  Optional<String> keyVersion() {
    return keyVersion;
  }

  Writer writer() {
    return writer;
  }

  @Override
  public void close() {
    Arrays.fill(dek, (byte) 0);
  }
}
