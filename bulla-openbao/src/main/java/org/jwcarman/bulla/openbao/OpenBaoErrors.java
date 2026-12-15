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
import java.util.List;
import java.util.Locale;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.openbao.client.OpenBaoAuthException;
import org.jwcarman.bulla.openbao.client.OpenBaoException;

/**
 * Maps the OpenBao client's failures to Bulla's exceptions, exactly per the OpenBao table of spec
 * section 7.3. The distinguishable exceptions keep the {@link OpenBaoException} as their cause; its
 * message names the HTTP status and OpenBao's error messages, never a credential.
 *
 * <ul>
 *   <li>Retryable, for every operation ({@link OpenBaoException#retryable()}: no answer, 429, any
 *       5xx, a 3xx, a credential file that cannot be read, a login response the client cannot
 *       read): {@link KeyServiceUnavailableException}.
 *   <li>Any other failure to get a token ({@link OpenBaoAuthException}: no token, a login refused
 *       with a 4xx), for every operation: {@link KeyUnusableException}. Credential failures cannot
 *       be caused by editing an envelope, so reporting them distinctly is safe.
 *   <li>On data key, on reading the key's metadata and on signing with a held key: every other
 *       failure (a 4xx, or a success Bulla cannot read): {@link KeyUnusableException}. A seal or
 *       sign request carries nothing from an envelope, so every refusal is about the key or its
 *       configuration.
 *   <li>On decrypt: 404 (key or mount missing), and 400 refusals about the key rather than the
 *       ciphertext (see {@link #KEY_LEVEL}): {@link KeyUnusableException}. Every other failure,
 *       including 400 invalid ciphertext or authentication failure, 403 and a success Bulla cannot
 *       read: the generic {@link RefusedException}, with no cause and no detail.
 * </ul>
 *
 * <p>OpenBao reports 400 both for a bad ciphertext and for a missing or unsuitable key (verified on
 * OpenBao 2.7.3: {@code "encryption key not found"} is a 400, not a 404), so decrypt's 400s are
 * told apart by message. An unrecognised 400 on decrypt stays generic.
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

  private OpenBaoErrors() {}

  /**
   * Maps a failed data key request, or a failed signing request.
   *
   * @param keyName the configured key or signer name
   * @param failure the client's failure
   * @return the exception to throw
   */
  static RuntimeException onDataKey(String keyName, OpenBaoException failure) {
    if (failure.retryable()) {
      return new KeyServiceUnavailableException(keyName, failure);
    }
    return new KeyUnusableException(keyName, failure);
  }

  /**
   * Maps a failed decrypt request.
   *
   * @param keyName the configured key name
   * @param failure the client's failure
   * @return the exception to throw
   */
  static RuntimeException onDecrypt(String keyName, OpenBaoException failure) {
    if (failure.retryable()) {
      return new KeyServiceUnavailableException(keyName, failure);
    }
    if (failure instanceof OpenBaoAuthException
        || failure.status() == NOT_FOUND
        || (failure.status() == BAD_REQUEST && keyLevel(failure.errors()))) {
      return new KeyUnusableException(keyName, failure);
    }
    return new RefusedException();
  }

  /**
   * Maps a failed read of the Transit key's metadata: as for a data key, with a refusal (4xx)
   * saying what the read needs.
   *
   * @param keyName the configured key or signer name
   * @param failure the client's failure
   * @return the exception to throw
   */
  static RuntimeException onKeyRead(String keyName, OpenBaoException failure) {
    if (failure.retryable()
        || failure instanceof OpenBaoAuthException
        || failure.status() / 100 != 4) {
      return onDataKey(keyName, failure);
    }
    return new KeyUnusableException(
        keyName,
        new IOException(
            failure.getMessage()
                + "; the Transit key may be missing, or the token may lack read on"
                + " <mount>/keys/<name>",
            failure));
  }

  private static boolean keyLevel(List<String> errors) {
    return errors.stream()
        .map(message -> message.toLowerCase(Locale.ROOT))
        .anyMatch(message -> KEY_LEVEL.stream().anyMatch(message::contains));
  }
}
