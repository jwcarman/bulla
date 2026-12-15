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

/** The ids of the built-in data ciphers. */
public final class Ciphers {

  /**
   * AES-256-GCM with SHA-256 as the suite's hash: 32-byte key, 12-byte nonce, 16-byte tag. The
   * default seal cipher.
   */
  public static final String AES_256_GCM = "AES-256-GCM-SHA256";

  /**
   * AES-256-GCM with SHA-384 as the suite's hash: 32-byte key, 12-byte nonce, 16-byte tag, 48-byte
   * {@code commit} and {@code hdrMac}. The CNSA 2.0 data suite.
   */
  public static final String AES_256_GCM_SHA384 = "AES-256-GCM-SHA384";

  /**
   * ChaCha20-Poly1305 (RFC 8439) with SHA-256 as the suite's hash: 32-byte key, 12-byte nonce,
   * 16-byte tag.
   */
  public static final String CHACHA20_POLY1305 = "ChaCha20-Poly1305-SHA256";

  private Ciphers() {}
}
