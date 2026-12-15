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
package org.jwcarman.bulla.gcp;

import com.google.api.gax.rpc.ApiException;
import com.google.api.gax.rpc.StatusCode.Code;
import java.util.EnumSet;
import java.util.Set;
import java.util.zip.CRC32C;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.error.RefusedException;

/**
 * Maps Cloud KMS failures (the client's {@link ApiException}, by status code) to Bulla's
 * exceptions.
 *
 * <ul>
 *   <li>Retryable, on seal and open: {@code UNAVAILABLE}, {@code DEADLINE_EXCEEDED}, {@code
 *       RESOURCE_EXHAUSTED} (quota), {@code INTERNAL}, {@code ABORTED}, {@code UNAUTHENTICATED}
 *       (credentials that could not be used; about the caller, not the envelope) and {@code
 *       UNKNOWN}, which the HTTP/JSON transport reports for a network failure such as a refused
 *       connection: {@link KeyServiceUnavailableException}.
 *   <li>The key is unusable, on seal and open: {@code PERMISSION_DENIED}, {@code NOT_FOUND}, {@code
 *       FAILED_PRECONDITION}, and any failure carrying a {@code google.rpc.PreconditionFailure}
 *       detail (a disabled or destroyed key version): {@link KeyUnusableException}. The detail is
 *       the signal that matters over HTTP/JSON, which takes the status code from the HTTP status
 *       alone: Cloud KMS answers a disabled version with HTTP 400, which the client reports as
 *       {@code INVALID_ARGUMENT}, with a {@code PreconditionFailure} ({@code KEY_DISABLED}); a
 *       damaged ciphertext is HTTP 400 with no such detail. Bulla always names the configured key
 *       and Cloud KMS has no policy on associated data, so an edited envelope cannot cause a
 *       permission refusal; it is reported as such.
 *   <li>On seal, everything else is {@link KeyUnusableException}.
 *   <li>On open, everything else ({@code INVALID_ARGUMENT} for a wrong associated data or a damaged
 *       ciphertext, and any unlisted code) is the generic {@link RefusedException}, with no cause
 *       and no detail.
 * </ul>
 *
 * <p>The two distinguishable exceptions carry the client's exception as their cause, for operators.
 *
 * <p>A response whose CRC32C does not match the data it covers was damaged in transit, not tampered
 * with: callers report it as {@link KeyServiceUnavailableException}.
 */
final class GcpErrors {

  private static final Set<Code> UNAVAILABLE =
      EnumSet.of(
          Code.UNAVAILABLE,
          Code.DEADLINE_EXCEEDED,
          Code.RESOURCE_EXHAUSTED,
          Code.INTERNAL,
          Code.ABORTED,
          Code.UNAUTHENTICATED,
          Code.UNKNOWN);

  private static final Set<Code> UNUSABLE =
      EnumSet.of(Code.PERMISSION_DENIED, Code.NOT_FOUND, Code.FAILED_PRECONDITION);

  private GcpErrors() {}

  /**
   * Maps a failure of a call made to seal: {@code Encrypt}, or {@code AsymmetricSign} and {@code
   * GetPublicKey} for a held signing key.
   *
   * @param keyName the configured key or signer name
   * @param e the client failure
   * @return the exception to throw
   */
  static RuntimeException onSeal(String keyName, ApiException e) {
    if (UNAVAILABLE.contains(e.getStatusCode().getCode())) {
      return new KeyServiceUnavailableException(keyName, e);
    }
    return new KeyUnusableException(keyName, e);
  }

  /**
   * Maps a failure of a call made to open: {@code Decrypt}, or {@code Decapsulate} for a held
   * ML-KEM key.
   *
   * @param keyName the configured key name
   * @param e the client failure
   * @return the exception to throw
   */
  static RuntimeException onOpen(String keyName, ApiException e) {
    var code = e.getStatusCode().getCode();
    if (UNAVAILABLE.contains(code)) {
      return new KeyServiceUnavailableException(keyName, e);
    }
    if (UNUSABLE.contains(code) || preconditionFailed(e)) {
      return new KeyUnusableException(keyName, e);
    }
    return new RefusedException();
  }

  /** Whether the failure carries a {@code PreconditionFailure}: the key version's state. */
  private static boolean preconditionFailed(ApiException e) {
    var details = e.getErrorDetails();
    return details != null && details.getPreconditionFailure() != null;
  }

  /**
   * Whether a response's data fails its CRC32C, as Cloud KMS documents for checking integrity in
   * transit.
   *
   * @param present whether the response carries the checksum
   * @param crc32c the checksum
   * @param data the data it covers
   * @return true if the checksum is present and does not match
   */
  static boolean corrupted(boolean present, long crc32c, byte[] data) {
    if (!present) {
      return false;
    }
    var crc = new CRC32C();
    crc.update(data);
    return crc.getValue() != crc32c;
  }
}
