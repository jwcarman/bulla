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

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpTimeoutException;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.openbao.client.OpenBaoException;
import org.jwcarman.bulla.openbao.client.TestClients;

/** The spec section 7.3 OpenBao error table, row by row, for each operation. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OpenBaoErrorsTest {

  private static final String KEY = "bao-main";

  private static Arguments row(int status, String message, Class<?> expected) {
    return Arguments.of(status, message, expected);
  }

  private static Class<?> unavailable() {
    return KeyServiceUnavailableException.class;
  }

  private static Class<?> unusable() {
    return KeyUnusableException.class;
  }

  private static Class<?> generic() {
    return EnvelopeOpenException.class;
  }

  private static OpenBaoException failure(int status, String message) {
    return TestClients.status(status, message.isEmpty() ? List.of() : List.of(message));
  }

  private static void assertMapped(RuntimeException mapped, int status, Class<?> expected) {
    assertThat(mapped).isExactlyInstanceOf(expected);
    if (expected == EnvelopeOpenException.class) {
      assertThat(mapped).hasMessage("envelope could not be opened").hasNoCause();
    } else {
      assertThat(mapped)
          .hasMessageContaining("'" + KEY + "'")
          .cause()
          .isInstanceOf(OpenBaoException.class)
          .hasMessageContaining("HTTP " + status);
    }
  }

  /** Rows that map the same way for every operation. */
  static Stream<Arguments> anyOperation() {
    return Stream.of(
        row(429, "", unavailable()),
        row(500, "internal error", unavailable()),
        row(502, "", unavailable()),
        row(503, "Vault is sealed", unavailable()),
        row(307, "", unavailable()),
        row(100, "", unavailable()));
  }

  @Nested
  class OnDataKey {

    static Stream<Arguments> rows() {
      return Stream.concat(
          anyOperation(),
          Stream.of(
              row(403, "permission denied", unusable()),
              row(404, "no handler for route", unusable()),
              row(404, "namespace not found", unusable()),
              row(400, "encryption key not found", unusable()),
              row(400, "key is disabled for this operation", unusable()),
              row(400, "message encryption not supported for key type ed25519", unusable()),
              row(400, "missing 'context' for key derivation", unusable()),
              row(400, "an unlisted refusal", unusable()),
              row(405, "", unusable()),
              row(412, "", unusable())));
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("rows")
    void maps_per_the_table(int status, String message, Class<?> expected) {
      assertMapped(OpenBaoErrors.onDataKey(KEY, failure(status, message)), status, expected);
    }
  }

  @Nested
  class OnDecrypt {

    static Stream<Arguments> rows() {
      return Stream.concat(
          anyOperation(),
          Stream.of(
              row(400, "invalid ciphertext: no prefix", generic()),
              row(400, "invalid ciphertext: version is too new", generic()),
              row(400, "invalid ciphertext length", generic()),
              row(400, "cipher: message authentication failed", generic()),
              row(400, "chacha20poly1305: message authentication failed", generic()),
              row(
                  400,
                  "ciphertext or signature version is disallowed by policy (too old)",
                  generic()),
              row(400, "", generic()),
              row(403, "permission denied", generic()),
              row(405, "", generic()),
              row(412, "", generic()),
              row(404, "no handler for route", unusable()),
              row(404, "", unusable()),
              row(400, "encryption key not found", unusable()),
              row(400, "Encryption Key Not Found", unusable()),
              row(400, "key is disabled for this operation", unusable()),
              row(400, "message decryption not supported for key type ed25519", unusable()),
              row(400, "missing 'context' for key derivation; the key was created", unusable())));
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("rows")
    void maps_per_the_table(int status, String message, Class<?> expected) {
      assertMapped(OpenBaoErrors.onDecrypt(KEY, failure(status, message)), status, expected);
    }

    @Test
    void a_key_level_message_among_others_is_key_unusable() {
      var failure =
          TestClients.status(400, List.of("1 error occurred", "encryption key not found"));

      assertMapped(OpenBaoErrors.onDecrypt(KEY, failure), 400, unusable());
    }
  }

  /** A login or credential failure, which maps the same for every operation. */
  @Nested
  class OnAuth {

    @ParameterizedTest
    @ValueSource(ints = {400, 403, 404, 405})
    void a_refused_login_is_key_unusable_for_every_operation(int status) {
      var failure = TestClients.login(TestClients.status(status, List.of("invalid role")));

      assertThat(
              List.of(
                  OpenBaoErrors.onDataKey(KEY, failure),
                  OpenBaoErrors.onDecrypt(KEY, failure),
                  OpenBaoErrors.onKeyRead(KEY, failure)))
          .allSatisfy(mapped ->
              assertThat(mapped).isExactlyInstanceOf(KeyUnusableException.class).hasCause(failure));
    }

    @ParameterizedTest
    @ValueSource(ints = {429, 503})
    void a_login_to_a_busy_server_is_service_unavailable(int status) {
      var failure = TestClients.login(TestClients.status(status, List.of()));

      assertThat(OpenBaoErrors.onDecrypt(KEY, failure))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
    }
  }

  /** A success whose body the client cannot read. */
  @Nested
  class Malformed {

    @Test
    void is_key_unusable_on_data_key_key_read_and_sign_and_generic_on_decrypt() {
      var failure = TestClients.malformed(200);

      assertThat(OpenBaoErrors.onDataKey(KEY, failure))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasCause(failure);
      assertThat(OpenBaoErrors.onKeyRead(KEY, failure))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasCause(failure);
      assertThat(OpenBaoErrors.onDecrypt(KEY, failure))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasNoCause();
    }
  }

  @Nested
  class OnKeyRead {

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("org.jwcarman.bulla.openbao.OpenBaoErrorsTest#anyOperation")
    void retryable_statuses_map_as_for_every_operation(
        int status, String message, Class<?> expected) {
      assertMapped(OpenBaoErrors.onKeyRead(KEY, failure(status, message)), status, expected);
    }

    @ParameterizedTest
    @ValueSource(ints = {400, 403, 404})
    void a_refusal_is_key_unusable_and_says_what_the_read_needs(int status) {
      assertThat(OpenBaoErrors.onKeyRead(KEY, failure(status, "permission denied")))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasMessageContaining("'" + KEY + "'")
          .cause()
          .hasMessage(
              "OpenBao returned HTTP "
                  + status
                  + ": [permission denied]; the Transit key may be missing, or the token may lack"
                  + " read on <mount>/keys/<name>")
          .cause()
          .hasMessage("OpenBao returned HTTP " + status + ": [permission denied]");
    }
  }

  @Nested
  class Unavailable {

    @Test
    void connection_errors_and_timeouts_are_service_unavailable() {
      var timeout = TestClients.noResponse(new HttpTimeoutException("request timed out"));

      assertThat(OpenBaoErrors.onDataKey(KEY, timeout))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class)
          .hasMessageContaining("'" + KEY + "'")
          .hasCause(timeout)
          .hasRootCauseInstanceOf(HttpTimeoutException.class);
    }
  }
}
