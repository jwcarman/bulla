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

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.error.RefusedException;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.core.exception.ApiCallAttemptTimeoutException;
import software.amazon.awssdk.core.exception.ApiCallTimeoutException;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.awssdk.core.exception.SdkServiceException;
import software.amazon.awssdk.services.kms.model.DependencyTimeoutException;
import software.amazon.awssdk.services.kms.model.DisabledException;
import software.amazon.awssdk.services.kms.model.IncorrectKeyException;
import software.amazon.awssdk.services.kms.model.InvalidCiphertextException;
import software.amazon.awssdk.services.kms.model.InvalidKeyUsageException;
import software.amazon.awssdk.services.kms.model.KeyUnavailableException;
import software.amazon.awssdk.services.kms.model.KmsException;
import software.amazon.awssdk.services.kms.model.KmsInternalException;
import software.amazon.awssdk.services.kms.model.KmsInvalidStateException;
import software.amazon.awssdk.services.kms.model.NotFoundException;

/** The spec section 7.3 AWS error table, row by row, in both directions. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class AwsErrorsTest {

  private static final String KEY = "prod-aws";

  static KmsException coded(String code, int status) {
    return (KmsException)
        KmsException.builder()
            .message(code)
            .statusCode(status)
            .awsErrorDetails(AwsErrorDetails.builder().errorCode(code).errorMessage(code).build())
            .build();
  }

  private static KmsException uncoded() {
    return (KmsException)
        KmsException.builder()
            .message("no code")
            .statusCode(400)
            .awsErrorDetails(AwsErrorDetails.builder().errorMessage("no code").build())
            .build();
  }

  private static SdkServiceException plainService() {
    return SdkServiceException.builder().message("plain").statusCode(400).build();
  }

  private static Arguments row(String name, SdkException error, Class<?> expected) {
    return Arguments.of(Named.of(name, error), expected);
  }

  /** Rows that map the same way on seal and on open. */
  private static Stream<Arguments> eitherDirection() {
    return Stream.of(
        row("ThrottlingException", coded("ThrottlingException", 400), unavailable()),
        row("HTTP 429", coded("TooManyRequests", 429), unavailable()),
        row("HTTP 500", coded("InternalFailure", 500), unavailable()),
        row("HTTP 503", coded("ServiceUnavailable", 503), unavailable()),
        row(
            "call timeout",
            ApiCallTimeoutException.builder().message("timeout").build(),
            unavailable()),
        row(
            "attempt timeout",
            ApiCallAttemptTimeoutException.builder().message("timeout").build(),
            unavailable()),
        row(
            "network error",
            SdkClientException.builder().message("io").cause(new IOException("reset")).build(),
            unavailable()),
        row("non-service SdkException", SdkException.create("odd", null), unavailable()),
        row(
            "KMSInternalException",
            KmsInternalException.builder().message("x").build(),
            unavailable()),
        row(
            "DependencyTimeoutException",
            DependencyTimeoutException.builder().message("x").build(),
            unavailable()),
        row(
            "KeyUnavailableException",
            KeyUnavailableException.builder().message("x").build(),
            unavailable()),
        row("ExpiredTokenException", coded("ExpiredTokenException", 400), unavailable()),
        row(
            "UnrecognizedClientException",
            coded("UnrecognizedClientException", 400),
            unavailable()),
        row("InvalidSignatureException", coded("InvalidSignatureException", 400), unavailable()),
        row("MissingAuthenticationToken", coded("MissingAuthenticationToken", 403), unavailable()),
        row("ExpiredToken", coded("ExpiredToken", 403), unavailable()),
        row("InvalidClientTokenId", coded("InvalidClientTokenId", 403), unavailable()),
        row("RequestExpired", coded("RequestExpired", 400), unavailable()),
        row("IncompleteSignature", coded("IncompleteSignature", 400), unavailable()),
        row("DisabledException", DisabledException.builder().message("x").build(), unusable()),
        row(
            "KMSInvalidStateException",
            KmsInvalidStateException.builder().message("x").build(),
            unusable()),
        row("NotFoundException", NotFoundException.builder().message("x").build(), unusable()),
        row(
            "InvalidKeyUsageException",
            InvalidKeyUsageException.builder().message("x").build(),
            unusable()));
  }

  /** Rows that only arise, or map differently, on open. */
  private static Stream<Arguments> openOnly() {
    return Stream.of(
        row(
            "InvalidCiphertextException",
            InvalidCiphertextException.builder().message("x").build(),
            generic()),
        row(
            "IncorrectKeyException",
            IncorrectKeyException.builder().message("x").build(),
            generic()),
        row("AccessDeniedException", coded("AccessDeniedException", 400), generic()),
        row("an unlisted 4xx", coded("ValidationException", 400), generic()),
        row("a 4xx without an error code", uncoded(), generic()),
        row("a non-AWS service 4xx", plainService(), generic()));
  }

  /** Rows that only arise, or map differently, on seal. */
  private static Stream<Arguments> sealOnly() {
    return Stream.of(
        row("AccessDeniedException", coded("AccessDeniedException", 400), unusable()),
        row("an unlisted 4xx", coded("ValidationException", 400), unusable()),
        row("a 4xx without an error code", uncoded(), unusable()),
        row("a non-AWS service 4xx", plainService(), unusable()));
  }

  private static Class<?> unavailable() {
    return KeyServiceUnavailableException.class;
  }

  private static Class<?> unusable() {
    return KeyUnusableException.class;
  }

  private static Class<?> generic() {
    return RefusedException.class;
  }

  private static void assertMapped(RuntimeException mapped, SdkException error, Class<?> expected) {
    assertThat(mapped).isExactlyInstanceOf(expected);
    if (expected == RefusedException.class) {
      assertThat(mapped).hasMessage("envelope could not be opened").hasNoCause();
    } else {
      assertThat(mapped).hasMessageContaining("'" + KEY + "'").hasCause(error);
    }
  }

  @Nested
  class OnSeal {

    static Stream<Arguments> rows() {
      return Stream.concat(eitherDirection(), sealOnly());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("rows")
    void maps_per_the_table(SdkException error, Class<?> expected) {
      assertMapped(AwsErrors.onSeal(KEY, error), error, expected);
    }
  }

  @Nested
  class OnOpen {

    static Stream<Arguments> rows() {
      return Stream.concat(eitherDirection(), openOnly());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("rows")
    void maps_per_the_table(SdkException error, Class<?> expected) {
      assertMapped(AwsErrors.onOpen(KEY, error), error, expected);
    }
  }
}
