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
package org.jwcarman.bulla.azure;

import com.azure.core.exception.HttpResponseException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;

/**
 * Maps Key Vault failures to Bulla's exceptions, by HTTP status. The statuses were observed against
 * a Premium vault (2026-12-13):
 *
 * <ul>
 *   <li>Retryable, on seal and open: 401 (credentials the vault would not take; about the caller,
 *       not the envelope), 408, 429 (throttling), any 5xx, and every failure without an HTTP
 *       response: a network failure (the JDK client's {@code UncheckedIOException}) or a credential
 *       that could not get a token. {@link KeyServiceUnavailableException}.
 *   <li>The key is unusable, on seal and open: 403 and 404. Key Vault answers 403 {@code Forbidden}
 *       for a disabled key (inner error {@code KeyDisabled}), an expired key on encrypt ({@code
 *       KeyExpired}), an operation the key does not allow ({@code KeyOperationForbidden}) and a
 *       caller without the role, and 404 {@code KeyNotFound} for a missing key or version. {@link
 *       KeyUnusableException}.
 *   <li>On seal, everything else is {@link KeyUnusableException}: a 400 there means the key can't
 *       do A256GCM (it is not a 256-bit AES key).
 *   <li>On open, everything else is the generic {@link EnvelopeOpenException}, with no cause and no
 *       detail. A wrong AAD, tag, IV or ciphertext is 400 {@code BadParameter}, "Unable to decrypt
 *       specified value with this key."
 * </ul>
 *
 * <p>The two distinguishable exceptions carry the SDK's exception as their cause, for operators.
 *
 * <p>One limit: the slot's {@code version} picks the URL that {@code decrypt} calls, and nothing
 * can authenticate it first. A slot whose version was edited to one that doesn't exist (404) or is
 * disabled (403) is therefore reported as {@link KeyUnusableException}, like a deleted or disabled
 * key, not as the generic refusal: Key Vault gives both the same answer, and reporting a deleted
 * key as tampering would hide it from operators. It reveals nothing and opens nothing.
 *
 * <p>The SDK has retried a retryable failure (up to 3 times) before it gets here.
 */
final class AzureErrors {

  private AzureErrors() {}

  /**
   * Maps a failure of an encrypt call.
   *
   * @param keyName the configured key name
   * @param e the SDK failure
   * @return the exception to throw
   */
  static RuntimeException onSeal(String keyName, RuntimeException e) {
    if (retryable(e)) {
      return new KeyServiceUnavailableException(keyName, e);
    }
    return new KeyUnusableException(keyName, e);
  }

  /**
   * Maps a failure of a decrypt call.
   *
   * @param keyName the configured key name
   * @param e the SDK failure
   * @return the exception to throw
   */
  static RuntimeException onOpen(String keyName, RuntimeException e) {
    if (retryable(e)) {
      return new KeyServiceUnavailableException(keyName, e);
    }
    var status = status(e);
    if (status == 403 || status == 404) {
      return new KeyUnusableException(keyName, e);
    }
    return new EnvelopeOpenException();
  }

  private static boolean retryable(RuntimeException e) {
    var status = status(e);
    return status < 0 || status == 401 || status == 408 || status == 429 || status >= 500;
  }

  /** The HTTP status, or -1 for a failure without a response. */
  private static int status(RuntimeException e) {
    if (e instanceof HttpResponseException http && http.getResponse() != null) {
      return http.getResponse().getStatusCode();
    }
    return -1;
  }
}
