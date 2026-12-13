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

/**
 * The slot that unwrapped a data key, before the header MAC and commitment are checked. Owns its
 * copy of the data key and wipes it on {@link #close()}.
 */
final class Selection implements AutoCloseable {

  private final KeyConfig key;
  private final Optional<String> keyVersion;
  private final byte[] dek;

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

  /** A copy of the data key; the caller wipes it. */
  byte[] dek() {
    return dek.clone();
  }

  @Override
  public void close() {
    Arrays.fill(dek, (byte) 0);
  }
}
