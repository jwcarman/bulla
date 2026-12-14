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
package org.jwcarman.bulla.openbao;

import java.io.IOException;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;

/**
 * Maps OpenBao failures to Bulla's exceptions, exactly per the OpenBao table of spec section 7.3.
 *
 * <ul>
 *   <li>Retryable, for every operation: 429, any 5xx (including 503 sealed or standby), timeouts
 *       and connection errors, and any other status that is neither success nor 4xx (a 3xx, such as
 *       a standby's redirect, which is never followed): {@link KeyServiceUnavailableException}.
 *   <li>On data key: every 4xx (403 permission denied, 404 missing mount or namespace, 400 "key not
 *       found", "not supported for key type", "missing 'context' for key derivation" and any other
 *       refusal): {@link KeyUnusableException}. A seal request carries nothing from an envelope, so
 *       every refusal is about the key or its configuration.
 *   <li>On decrypt: 404 (key or mount missing), and 400 refusals about the key rather than the
 *       ciphertext (see {@link #KEY_LEVEL}): {@link KeyUnusableException}. Every other 4xx,
 *       including 400 invalid ciphertext or authentication failure and 403: the generic {@link
 *       EnvelopeOpenException}, with no cause and no detail.
 *   <li>On reading the key's metadata, and on signing with a held key: every 4xx: {@link
 *       KeyUnusableException}.
 *   <li>On login: every 4xx (400 or 403 from the auth method, 404 missing auth mount): {@link
 *       KeyUnusableException}. Login failures that are not 4xx are retryable, as above. Credential
 *       failures cannot be caused by editing an envelope, so reporting them distinctly is safe.
 * </ul>
 *
 * <p>OpenBao reports 400 both for a bad ciphertext and for a missing or unsuitable key (verified on
 * OpenBao 2.7.3: {@code "encryption key not found"} is a 400, not a 404), so decrypt's 400s are
 * told apart by message. An unrecognised 400 on decrypt stays generic. The distinguishable
 * exceptions carry an {@link IOException} cause naming the HTTP status and OpenBao's error messages
 * (control characters replaced, at most five of at most 200 characters each). OpenBao's Transit and
 * login error messages name keys, paths and reasons, never tokens, secret ids, ciphertexts or
 * plaintexts.
 */
final class OpenBaoErrors {

  /**
   * Lowercase fragments of OpenBao 400 messages that refuse the key, not the ciphertext. The first
   * three were observed on OpenBao 2.7.3. {@code "is disabled"} was not observed: it is taken from
   * the spec's wording ("key is disabled for this operation" style refusals) and is speculative.
   */
  static final List<String> KEY_LEVEL =
      List.of(
          "encryption key not found",
          "not supported for key type",
          "for key derivation",
          "is disabled");

  private static final int BAD_REQUEST = 400;
  private static final int NOT_FOUND = 404;
  private static final int TOO_MANY_REQUESTS = 429;
  private static final int MAX_MESSAGES = 5;
  private static final int MAX_MESSAGE_LENGTH = 200;

  private OpenBaoErrors() {}

  /**
   * Maps a failed {@code datakey/plaintext} response.
   *
   * @param keyName the configured key name
   * @param status the HTTP status, not 2xx
   * @param errors OpenBao's error messages, possibly empty
   * @return the exception to throw
   */
  static RuntimeException onDataKey(String keyName, int status, List<String> errors) {
    if (retryable(status)) {
      return new KeyServiceUnavailableException(keyName, cause(status, errors));
    }
    return new KeyUnusableException(keyName, cause(status, errors));
  }

  /**
   * Maps a failed {@code decrypt} response.
   *
   * @param keyName the configured key name
   * @param status the HTTP status, not 2xx
   * @param errors OpenBao's error messages, possibly empty
   * @return the exception to throw
   */
  static RuntimeException onDecrypt(String keyName, int status, List<String> errors) {
    if (retryable(status)) {
      return new KeyServiceUnavailableException(keyName, cause(status, errors));
    }
    if (status == NOT_FOUND || (status == BAD_REQUEST && keyLevel(errors))) {
      return new KeyUnusableException(keyName, cause(status, errors));
    }
    return new EnvelopeOpenException();
  }

  /**
   * Maps a failed read of the Transit key's metadata: retryable as for every operation, else {@link
   * KeyUnusableException} saying what the read needs.
   *
   * @param keyName the configured key name
   * @param status the HTTP status, not 2xx
   * @param errors OpenBao's error messages, possibly empty
   * @return the exception to throw
   */
  static RuntimeException onKeyRead(String keyName, int status, List<String> errors) {
    if (retryable(status)) {
      return new KeyServiceUnavailableException(keyName, cause(status, errors));
    }
    return new KeyUnusableException(
        keyName,
        new IOException(
            "OpenBao refused to read the Transit key: it may be missing, or the token may lack"
                + " read on <mount>/keys/<key>",
            cause(status, errors)));
  }

  /**
   * Maps a failed {@code sign} response, as for a data key: a signing request carries nothing from
   * an envelope being opened.
   *
   * @param keyName the configured signer name
   * @param status the HTTP status, not 2xx
   * @param errors OpenBao's error messages, possibly empty
   * @return the exception to throw
   */
  static RuntimeException onSign(String keyName, int status, List<String> errors) {
    return onDataKey(keyName, status, errors);
  }

  /**
   * Maps a failed login response.
   *
   * @param keyName the configured key name
   * @param status the HTTP status, not 2xx
   * @param errors OpenBao's error messages, possibly empty
   * @return the exception to throw
   */
  static RuntimeException onLogin(String keyName, int status, List<String> errors) {
    return onDataKey(keyName, status, errors);
  }

  /**
   * Maps a request that got no response, or a credential that could not be read.
   *
   * @param keyName the configured key name
   * @param e the failure
   * @return the retryable exception
   */
  static KeyServiceUnavailableException unavailable(String keyName, IOException e) {
    return new KeyServiceUnavailableException(keyName, e);
  }

  /**
   * Removes credentials from OpenBao's error messages before they reach an exception cause, in case
   * a server echoes what it was sent.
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

  private static boolean retryable(int status) {
    return status < BAD_REQUEST || status == TOO_MANY_REQUESTS || status >= 500;
  }

  private static boolean keyLevel(List<String> errors) {
    return errors.stream()
        .map(message -> message.toLowerCase(Locale.ROOT))
        .anyMatch(message -> KEY_LEVEL.stream().anyMatch(message::contains));
  }

  private static IOException cause(int status, List<String> errors) {
    var message = "OpenBao returned HTTP " + status;
    if (errors.isEmpty()) {
      return new IOException(message);
    }
    return new IOException(
        errors.stream()
            .limit(MAX_MESSAGES)
            .map(OpenBaoErrors::clean)
            .collect(Collectors.joining(", ", message + ": [", "]")));
  }

  private static String clean(String message) {
    var cleaned = message.strip().replaceAll("\\p{Cntrl}", " ");
    return cleaned.length() > MAX_MESSAGE_LENGTH
        ? cleaned.substring(0, MAX_MESSAGE_LENGTH)
        : cleaned;
  }
}
