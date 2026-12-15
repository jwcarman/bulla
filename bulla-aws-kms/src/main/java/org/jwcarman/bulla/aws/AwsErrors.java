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
package org.jwcarman.bulla.aws;

import java.util.Objects;
import java.util.Set;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.error.RefusedException;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.awssdk.core.exception.SdkServiceException;
import software.amazon.awssdk.services.kms.model.DependencyTimeoutException;
import software.amazon.awssdk.services.kms.model.DisabledException;
import software.amazon.awssdk.services.kms.model.InvalidKeyUsageException;
import software.amazon.awssdk.services.kms.model.KeyUnavailableException;
import software.amazon.awssdk.services.kms.model.KmsInternalException;
import software.amazon.awssdk.services.kms.model.KmsInvalidStateException;
import software.amazon.awssdk.services.kms.model.NotFoundException;

/**
 * Maps AWS SDK failures to Bulla's exceptions, exactly per the AWS table of spec section 7.3.
 *
 * <ul>
 *   <li>Retryable, on seal and open: throttling (any throttling error code or HTTP 429), any 5xx,
 *       {@code KMSInternalException}, {@code DependencyTimeoutException}, {@code
 *       KeyUnavailableException}, every client-side failure (timeouts, network errors, credentials
 *       that could not be loaded), and the credential and authentication refusals {@code
 *       ExpiredTokenException}, {@code UnrecognizedClientException}, {@code
 *       InvalidSignatureException}, {@code MissingAuthenticationToken}, {@code ExpiredToken},
 *       {@code InvalidClientTokenId}, {@code RequestExpired} and {@code IncompleteSignature}
 *       (matched by error code; the SDK has no classes for them): {@link
 *       KeyServiceUnavailableException}. Like a credentials-load failure, these are about the
 *       caller's identity, not the envelope, so an edited envelope cannot trigger them.
 *   <li>The configured key is unusable, on seal and open: {@code DisabledException}, {@code
 *       KMSInvalidStateException}, {@code NotFoundException}, {@code InvalidKeyUsageException}:
 *       {@link KeyUnusableException}.
 *   <li>On seal, everything else (including {@code AccessDeniedException}) is {@link
 *       KeyUnusableException}: a request KMS refuses for a reason that is not transient.
 *   <li>On open, everything else ({@code InvalidCiphertextException}, {@code
 *       IncorrectKeyException}, {@code AccessDeniedException} including encryption-context policy
 *       conditions, and any unlisted refusal) is the generic {@link RefusedException}, with no
 *       cause and no detail.
 * </ul>
 *
 * <p>The two distinguishable exceptions carry the SDK exception as their cause, for operators. KMS
 * error messages name keys and requests, never plaintexts, blobs or encryption-context values.
 */
final class AwsErrors {

  private static final Set<Class<?>> UNAVAILABLE =
      Set.of(
          KmsInternalException.class,
          DependencyTimeoutException.class,
          KeyUnavailableException.class);

  private static final Set<Class<?>> UNUSABLE =
      Set.of(
          DisabledException.class,
          KmsInvalidStateException.class,
          NotFoundException.class,
          InvalidKeyUsageException.class);

  private static final Set<String> AUTH_FAILURES =
      Set.of(
          "ExpiredTokenException",
          "UnrecognizedClientException",
          "InvalidSignatureException",
          "MissingAuthenticationToken",
          "ExpiredToken",
          "InvalidClientTokenId",
          "RequestExpired",
          "IncompleteSignature");

  private static final int SERVER_ERROR = 500;

  private AwsErrors() {}

  /**
   * Maps a failure of a call made to seal: {@code GenerateDataKey}, or {@code Sign} for a held
   * signing key.
   *
   * @param keyName the configured key name
   * @param e the SDK failure
   * @return the exception to throw
   */
  static RuntimeException onSeal(String keyName, SdkException e) {
    if (unavailable(e)) {
      return new KeyServiceUnavailableException(keyName, e);
    }
    return new KeyUnusableException(keyName, e);
  }

  /**
   * Maps a failure of a call made to open: {@code Decrypt}, or {@code Decapsulate} for a held
   * ML-KEM key.
   *
   * @param keyName the configured key name
   * @param e the SDK failure
   * @return the exception to throw
   */
  static RuntimeException onOpen(String keyName, SdkException e) {
    if (unavailable(e)) {
      return new KeyServiceUnavailableException(keyName, e);
    }
    if (UNUSABLE.contains(e.getClass())) {
      return new KeyUnusableException(keyName, e);
    }
    return new RefusedException();
  }

  private static boolean unavailable(SdkException e) {
    if (!(e instanceof SdkServiceException service)) {
      return true;
    }
    return service.isThrottlingException()
        || service.statusCode() >= SERVER_ERROR
        || UNAVAILABLE.contains(e.getClass())
        || authFailure(service);
  }

  private static boolean authFailure(SdkServiceException e) {
    return e instanceof AwsServiceException aws
        && aws.awsErrorDetails() != null
        && AUTH_FAILURES.contains(
            Objects.requireNonNullElse(aws.awsErrorDetails().errorCode(), ""));
  }
}
