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

import java.util.Optional;

/** The AEAD ciphers an envelope's data frames can use. */
public enum Cipher {
  AES_256_GCM("AES-256-GCM"),
  CHACHA20_POLY1305("ChaCha20-Poly1305");

  private final String id;

  Cipher(String id) {
    this.id = id;
  }

  /** Returns the identifier written into the envelope. */
  public String id() {
    return id;
  }

  /** Returns the cipher with the given identifier, or empty when it is unknown. */
  public static Optional<Cipher> fromId(String id) {
    for (Cipher cipher : values()) {
      if (cipher.id.equals(id)) {
        return Optional.of(cipher);
      }
    }
    return Optional.empty();
  }
}
