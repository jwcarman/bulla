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

import java.util.HexFormat;

/**
 * The short fingerprint the startup summary shows for a public key. Only ever applied to public
 * keys: a fingerprint of a secret would help an attacker confirm a guess, so none is ever made.
 */
public final class Fingerprint {

  private static final int HEAD = 8;
  private static final int TAIL = 4;

  private Fingerprint() {}

  /**
   * Returns {@code sha256:}, the first 8 hex characters, an ellipsis and the last 4 hex characters
   * of SHA-256 over a public key's raw encoding.
   *
   * @param publicKey the raw public key; never a private key or any other secret
   * @return the fingerprint, such as {@code sha256:ba7816bf…15ad}
   */
  public static String of(byte[] publicKey) {
    var hex = HexFormat.of().formatHex(Sha256.digest(publicKey));
    return "sha256:" + hex.substring(0, HEAD) + "\u2026" + hex.substring(hex.length() - TAIL);
  }
}
