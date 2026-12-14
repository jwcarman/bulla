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
package org.jwcarman.bulla.openbao.client;

import java.util.Collection;
import java.util.List;
import java.util.stream.Collectors;

/**
 * A failed OpenBao request: OpenBao answered with an error status, answered with a body this client
 * cannot read, or did not answer. {@link #retryable()} says whether the same request may succeed
 * later: no answer (a network error or a timeout), 429, any 5xx, and any other status that is
 * neither success nor 4xx (a 3xx, such as a standby's redirect, which is never followed). A 4xx and
 * an unreadable success body are not.
 *
 * <p>The message names the HTTP status and OpenBao's error messages (control characters replaced,
 * at most five of at most 200 characters each), with every credential the request carried replaced
 * by {@code [redacted]}. It never contains a token, secret id or JWT.
 */
public class OpenBaoException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private static final int MAX_MESSAGES = 5;
  private static final int MAX_MESSAGE_LENGTH = 200;

  /** The status of a request that got no response. */
  public static final int NO_RESPONSE = 0;

  /** The HTTP status, or {@link #NO_RESPONSE}. */
  private final int status;

  /** OpenBao's error messages, cleaned and redacted. */
  private final String[] errors;

  /** Whether the same request may succeed later. */
  private final boolean retryable;

  OpenBaoException(
      String message, int status, List<String> errors, boolean retryable, Throwable cause) {
    super(message, cause);
    this.status = status;
    this.errors = errors.toArray(String[]::new);
    this.retryable = retryable;
  }

  /** OpenBao answered {@code status} with these (already redacted) error messages. */
  static OpenBaoException status(int status, List<String> errors) {
    var cleaned = errors.stream().limit(MAX_MESSAGES).map(OpenBaoException::clean).toList();
    var message = "OpenBao returned HTTP " + status;
    if (!cleaned.isEmpty()) {
      message += cleaned.stream().collect(Collectors.joining(", ", ": [", "]"));
    }
    return new OpenBaoException(message, status, cleaned, retryable(status), null);
  }

  /** OpenBao answered {@code status}, a success, with a body this client cannot use. */
  static OpenBaoException malformed(int status, String what) {
    return new OpenBaoException(
        "OpenBao returned " + what + " this client cannot read", status, List.of(), false, null);
  }

  /** No answer: a network error, a timeout or an interruption. */
  static OpenBaoException noResponse(Throwable cause) {
    return new OpenBaoException("no response", NO_RESPONSE, List.of(), true, cause);
  }

  /** A client that cannot be used as configured; {@code message} names the setting at fault. */
  static OpenBaoException configuration(String message) {
    return new OpenBaoException(message, NO_RESPONSE, List.of(), false, null);
  }

  /**
   * This failure, its message prefixed with the server it came from, such as {@code OpenBao at
   * https://127.0.0.1:8200 (the default; set BAO_ADDR)}.
   */
  OpenBaoException at(String where) {
    return new OpenBaoException(
        where + ": " + getMessage(), status, List.of(errors), retryable, getCause());
  }

  /**
   * The HTTP status OpenBao answered with.
   *
   * @return the status, or {@link #NO_RESPONSE} if there was no answer
   */
  public int status() {
    return status;
  }

  /**
   * OpenBao's error messages, cleaned and with credentials redacted.
   *
   * @return at most five messages, possibly none
   */
  public List<String> errors() {
    return List.of(errors);
  }

  /**
   * Whether the same request may succeed later.
   *
   * @return true for no answer, 429, 5xx and other statuses that are neither success nor 4xx
   */
  public boolean retryable() {
    return retryable;
  }

  /**
   * Removes credentials from OpenBao's error messages, in case a server echoes what it was sent.
   *
   * @param errors OpenBao's error messages
   * @param secrets values to remove, such as the token, secret id or JWT sent; empty ones ignored
   * @return the messages with every occurrence of each secret replaced by {@code [redacted]}
   */
  static List<String> redact(List<String> errors, Collection<String> secrets) {
    return errors.stream()
        .map(message -> {
          var redacted = message;
          for (var secret : secrets) {
            if (!secret.isEmpty()) {
              redacted = redacted.replace(secret, "[redacted]");
            }
          }
          return redacted;
        })
        .toList();
  }

  static boolean retryable(int status) {
    return status < 400 || status == 429 || status >= 500;
  }

  private static String clean(String message) {
    var cleaned = message.strip().replaceAll("\\p{Cntrl}", " ");
    return cleaned.length() > MAX_MESSAGE_LENGTH
        ? cleaned.substring(0, MAX_MESSAGE_LENGTH)
        : cleaned;
  }
}
