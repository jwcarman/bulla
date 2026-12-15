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
import org.jwcarman.bulla.internal.crypto.Sha256;
import org.jwcarman.bulla.internal.format.Hex;

/**
 * The audit record of every attest (spec section 9): one {@code INFO} line on the {@code
 * org.jwcarman.bulla.audit} logger.
 *
 * <pre>
 * attest sid=&lt;sid&gt; header=&lt;in&gt; out=&lt;out&gt; reason="&lt;reason&gt;"
 * </pre>
 *
 * <p>{@code header} and {@code out} are the hex SHA-256 of the attested envelope's header and of
 * the new envelope's header, each as stored and without its MAC. The record names the signer that
 * vouched, the envelope it vouched for and the envelope it produced, never the context or the
 * content. The reason is the last field, in double quotes with {@code \} and {@code "} escaped, and
 * may not hold a line or paragraph separator, a control or a format character, so every field
 * before it is Bulla's own and the record stays one line.
 *
 * <p>Attest bypasses signature policy, and this record is what accounts for that, so it refuses to
 * run when it would not be written ({@link #requireRecording}).
 *
 * @param logger where the records go
 */
record AuditLog(System.Logger logger) {

  /** The name of the audit logger. */
  static final String NAME = "org.jwcarman.bulla.audit";

  /** The audit log through the platform's logging. */
  static AuditLog system() {
    return new AuditLog(System.getLogger(NAME));
  }

  /**
   * Checks an attest reason before anything else happens: it is required, and one line of plain
   * text, so it can be neither omitted nor made to look like another record.
   *
   * @throws IllegalArgumentException if the reason is blank, or holds a control, format, line
   *     separator or paragraph separator character
   */
  static void requireReason(String reason) {
    if (reason.isBlank()) {
      throw new IllegalArgumentException("reason must not be blank");
    }
    if (reason.codePoints().anyMatch(AuditLog::unprintable)) {
      throw new IllegalArgumentException(
          "reason must be one line without control, format or separator characters");
    }
  }

  private static boolean unprintable(int codePoint) {
    int type = Character.getType(codePoint);
    return Character.isISOControl(codePoint)
        || type == Character.LINE_SEPARATOR
        || type == Character.PARAGRAPH_SEPARATOR
        || type == Character.FORMAT;
  }

  /**
   * Refuses, before anything is read or signed, when the audit logger would drop the record.
   *
   * @throws IllegalStateException if the logger does not record {@code INFO}
   */
  void requireRecording() {
    requireRecording("attest");
  }

  /**
   * As {@link #requireRecording()}, naming the operation that needs the record.
   *
   * @throws IllegalStateException if the logger does not record {@code INFO}
   */
  void requireRecording(String operation) {
    if (!logger.isLoggable(Level.INFO)) {
      throw new IllegalStateException(
          "the audit logger " + NAME + " must allow INFO to " + operation);
    }
  }

  /**
   * Records an attest.
   *
   * @param sid the signer id of the new signature
   * @param in the attested envelope's header, as stored, without its MAC
   * @param out the new envelope's header, without its MAC
   * @param reason the operator's reason, already checked by {@link #requireReason}
   */
  void attested(String sid, byte[] in, byte[] out, String reason) {
    log("attest sid=" + sid + digests(in, out, reason));
  }

  /**
   * Records a vouch: {@code vouch kind="<label>" sid=<sid> previous=<writer> header=<in> out=<out>
   * reason="<reason>"}. The label is the kind's purpose or {@code raw}; the previous writer is
   * {@code identity/sid}, {@code unsigned} or {@code dropped unread}. Never a value or a context.
   *
   * @param label the purpose, or {@code raw}
   * @param sid the signer id of the new signature
   * @param previousWriter who the value was signed by before, as described above
   * @param in the vouched envelope's header, as stored, without its MAC
   * @param out the new envelope's header, without its MAC
   * @param reason the operator's reason, already checked by {@link #requireReason}
   */
  void vouched(
      String label, String sid, String previousWriter, byte[] in, byte[] out, String reason) {
    log(
        "vouch kind=\""
            + escaped(label)
            + "\" sid="
            + sid
            + " previous="
            + previousWriter
            + digests(in, out, reason));
  }

  /**
   * Escapes text for a double-quoted field: {@code \} and {@code "} get a backslash, and every
   * control, format, line or paragraph separator character becomes {@code \}{@code uXXXX}, so the
   * text can neither end its quotes nor the line.
   */
  private static String escaped(String text) {
    StringBuilder out = new StringBuilder(text.length());
    text.codePoints()
        .forEach(codePoint -> {
          if (codePoint == '\\' || codePoint == '"') {
            out.append('\\').appendCodePoint(codePoint);
          } else if (unprintable(codePoint)) {
            out.append(String.format("\\u%04x", codePoint));
          } else {
            out.appendCodePoint(codePoint);
          }
        });
    return out.toString();
  }

  private void log(String line) {
    logger.log(Level.INFO, line);
  }

  private static String digests(byte[] in, byte[] out, String reason) {
    return " header="
        + Hex.encode(Sha256.digest(in))
        + " out="
        + Hex.encode(Sha256.digest(out))
        + " reason=\""
        + reason.replace("\\", "\\\\").replace("\"", "\\\"")
        + "\"";
  }
}
