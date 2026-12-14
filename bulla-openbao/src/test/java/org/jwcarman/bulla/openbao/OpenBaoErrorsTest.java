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

import java.io.IOException;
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

  private static List<String> errors(String message) {
    return message.isEmpty() ? List.of() : List.of(message);
  }

  private static void assertMapped(RuntimeException mapped, int status, Class<?> expected) {
    assertThat(mapped).isExactlyInstanceOf(expected);
    if (expected == EnvelopeOpenException.class) {
      assertThat(mapped).hasMessage("envelope could not be opened").hasNoCause();
    } else {
      assertThat(mapped)
          .hasMessageContaining("'" + KEY + "'")
          .cause()
          .isInstanceOf(IOException.class)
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
        row(100, "", unavailable()),
        row(204, "", unavailable()));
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
      assertMapped(OpenBaoErrors.onDataKey(KEY, status, errors(message)), status, expected);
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
      assertMapped(OpenBaoErrors.onDecrypt(KEY, status, errors(message)), status, expected);
    }

    @Test
    void a_key_level_message_among_others_is_key_unusable() {
      var errors = List.of("1 error occurred", "encryption key not found");

      assertMapped(OpenBaoErrors.onDecrypt(KEY, 400, errors), 400, unusable());
    }
  }

  @Nested
  class OnLogin {

    static Stream<Arguments> rows() {
      return Stream.concat(
          anyOperation(),
          Stream.of(
              row(400, "invalid role or secret ID", unusable()),
              row(403, "permission denied", unusable()),
              row(404, "", unusable()),
              row(405, "", unusable())));
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("rows")
    void maps_per_the_table(int status, String message, Class<?> expected) {
      assertMapped(OpenBaoErrors.onLogin(KEY, status, errors(message)), status, expected);
    }
  }

  @Nested
  class OnKeyRead {

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("org.jwcarman.bulla.openbao.OpenBaoErrorsTest#anyOperation")
    void retryable_statuses_map_as_for_every_operation(
        int status, String message, Class<?> expected) {
      assertMapped(OpenBaoErrors.onKeyRead(KEY, status, errors(message)), status, expected);
    }

    @ParameterizedTest
    @ValueSource(ints = {400, 403, 404})
    void a_refusal_is_key_unusable_and_says_what_the_read_needs(int status) {
      assertThat(OpenBaoErrors.onKeyRead(KEY, status, errors("permission denied")))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasMessageContaining("'" + KEY + "'")
          .cause()
          .hasMessage(
              "OpenBao refused to read the Transit key: it may be missing, or the token may lack"
                  + " read on <mount>/keys/<key>")
          .cause()
          .hasMessage("OpenBao returned HTTP " + status + ": [permission denied]");
    }
  }

  @Nested
  class Unavailable {

    @Test
    void connection_errors_and_timeouts_are_service_unavailable() {
      var timeout = new HttpTimeoutException("request timed out");

      assertThat(OpenBaoErrors.unavailable(KEY, timeout))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class)
          .hasMessageContaining("'" + KEY + "'")
          .hasCause(timeout);
    }
  }

  @Nested
  class Redact {

    @Test
    void every_occurrence_of_each_secret_is_replaced_and_empty_secrets_are_ignored() {
      var errors = List.of("token s.abc refused for s.abc", "secret xyz", "plain");

      assertThat(OpenBaoErrors.redact(errors, List.of("s.abc", "", "xyz")))
          .containsExactly("token [redacted] refused for [redacted]", "secret [redacted]", "plain");
    }
  }

  @Nested
  class Causes {

    @Test
    void the_cause_carries_the_status_and_openbao_messages() {
      var mapped = OpenBaoErrors.onDataKey(KEY, 400, List.of("encryption key not found"));

      assertThat(mapped.getCause())
          .hasMessage("OpenBao returned HTTP 400: [encryption key not found]");
    }

    @Test
    void openbao_messages_are_cleaned_and_bounded() {
      var noisy = "1 error occurred:\n\t* permission denied\n\n" + "x".repeat(500);
      var many = List.of(noisy, "two", "three", "four", "five", "sixth", "seventh");
      var mapped = OpenBaoErrors.onDataKey(KEY, 403, many);

      assertThat(mapped.getCause().getMessage())
          .doesNotContain("\n", "\t", "x".repeat(201), "sixth", "seventh")
          .contains("five")
          .contains("1 error occurred:  * permission denied");
    }

    @Test
    void without_messages_the_cause_has_only_the_status() {
      var mapped = OpenBaoErrors.onLogin(KEY, 503, List.of());

      assertThat(mapped.getCause()).hasMessage("OpenBao returned HTTP 503");
    }
  }
}
