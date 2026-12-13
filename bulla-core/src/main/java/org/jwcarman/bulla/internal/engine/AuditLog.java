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

import java.lang.System.Logger.Level;
import java.util.Arrays;
import org.jwcarman.bulla.internal.crypto.Sha256;
import org.jwcarman.bulla.internal.format.Hex;

/**
 * The audit record of every attest (spec section 9): one {@code INFO} line on the {@code
 * org.jwcarman.bulla.audit} logger, {@code attest sid=<sid> reason=<reason> header=<digest>}, where
 * the digest is the hex SHA-256 of the attested envelope's header bytes before the MAC, as stored.
 * It names the signer that vouched and the envelope it vouched for, never the context or content.
 *
 * @param logger where the records go
 */
record AuditLog(System.Logger logger) {

  /** The name of the audit logger. */
  static final String NAME = "org.jwcarman.bulla.audit";

  private static final int MAC_LENGTH = 32;

  /** The audit log through the platform's logging. */
  static AuditLog system() {
    return new AuditLog(System.getLogger(NAME));
  }

  /**
   * Checks an attest reason before anything else happens: it is required, and one line, so it can
   * neither be omitted nor forge another audit record.
   *
   * @throws IllegalArgumentException if the reason is blank or holds a control character
   */
  static void requireReason(String reason) {
    if (reason.isBlank()) {
      throw new IllegalArgumentException("reason must not be blank");
    }
    if (reason.chars().anyMatch(Character::isISOControl)) {
      throw new IllegalArgumentException("reason must be one line without control characters");
    }
  }

  /**
   * Records an attest.
   *
   * @param sid the signer id of the new signature
   * @param reason the operator's reason, already checked by {@link #requireReason}
   * @param headerBytes the attested envelope's header, as stored and authenticated
   */
  void attested(String sid, String reason, byte[] headerBytes) {
    byte[] beforeMac = Arrays.copyOf(headerBytes, headerBytes.length - MAC_LENGTH);
    logger.log(
        Level.INFO,
        "attest sid="
            + sid
            + " reason="
            + reason
            + " header="
            + Hex.encode(Sha256.digest(beforeMac)));
  }
}
