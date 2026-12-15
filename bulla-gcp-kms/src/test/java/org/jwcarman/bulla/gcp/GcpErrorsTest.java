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

import static org.assertj.core.api.Assertions.assertThat;

import com.google.api.gax.httpjson.HttpJsonStatusCode;
import com.google.api.gax.rpc.ApiExceptionFactory;
import com.google.api.gax.rpc.ErrorDetails;
import com.google.api.gax.rpc.StatusCode.Code;
import com.google.protobuf.Any;
import com.google.rpc.ErrorInfo;
import java.util.List;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.error.RefusedException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class GcpErrorsTest {

  @Nested
  class Retryable {

    @ParameterizedTest
    @EnumSource(
        value = Code.class,
        names = {
          "UNAVAILABLE",
          "DEADLINE_EXCEEDED",
          "RESOURCE_EXHAUSTED",
          "INTERNAL",
          "ABORTED",
          "UNAUTHENTICATED",
          "UNKNOWN"
        })
    void is_service_unavailable_on_seal_and_open_with_its_cause(Code code) {
      var error = FakeKms.error(code);

      assertThat(GcpErrors.onSeal("k", error))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class)
          .hasMessageContaining("'k'")
          .hasCause(error);
      assertThat(GcpErrors.onOpen("k", error))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class)
          .hasCause(error);
    }
  }

  @Nested
  class Unusable {

    @ParameterizedTest
    @EnumSource(
        value = Code.class,
        names = {"PERMISSION_DENIED", "NOT_FOUND", "FAILED_PRECONDITION"})
    void is_key_unusable_on_seal_and_open_with_its_cause(Code code) {
      var error = FakeKms.error(code);

      assertThat(GcpErrors.onSeal("k", error))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasCause(error);
      assertThat(GcpErrors.onOpen("k", error))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasCause(error);
    }

    @Test
    void a_disabled_key_version_over_http_json_is_key_unusable_on_open_with_its_cause() {
      var error = FakeKms.disabled("k");

      assertThat(error.getStatusCode().getCode()).isEqualTo(Code.INVALID_ARGUMENT);
      assertThat(GcpErrors.onOpen("k", error))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasCause(error);
    }
  }

  @Nested
  class Everything_else {

    @Test
    void an_invalid_argument_with_other_details_is_the_generic_failure_on_open() {
      var info =
          ErrorInfo.newBuilder()
              .setReason("INDECIPHERABLE_CIPHERTEXT_FOR_CRYPTOKEY")
              .setDomain("cloudkms.googleapis.com")
              .build();
      var error =
          ApiExceptionFactory.createException(
              "Decryption failed",
              null,
              HttpJsonStatusCode.of(Code.INVALID_ARGUMENT),
              false,
              ErrorDetails.builder().setRawErrorMessages(List.of(Any.pack(info))).build());

      assertThat(GcpErrors.onOpen("k", error))
          .isExactlyInstanceOf(RefusedException.class)
          .hasNoCause();
    }

    @ParameterizedTest
    @EnumSource(
        value = Code.class,
        names = {"INVALID_ARGUMENT", "CANCELLED", "ALREADY_EXISTS", "OUT_OF_RANGE"})
    void is_key_unusable_on_seal_and_the_generic_failure_on_open(Code code) {
      var error = FakeKms.error(code);

      assertThat(GcpErrors.onSeal("k", error)).isExactlyInstanceOf(KeyUnusableException.class);
      assertThat(GcpErrors.onOpen("k", error))
          .isExactlyInstanceOf(RefusedException.class)
          .hasNoCause();
    }
  }
}
