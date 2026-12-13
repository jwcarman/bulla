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
package org.jwcarman.bulla.internal.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.GeneralSecurityException;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class JceTest {

  @Test
  void returns_the_result_of_the_call() {
    assertThat(Jce.call("unused", () -> "ok")).isEqualTo("ok");
  }

  @Test
  void wraps_a_checked_security_exception_in_an_illegal_state_exception() {
    GeneralSecurityException cause = new GeneralSecurityException("boom");
    Jce.Call<String> failing =
        () -> {
          throw cause;
        };

    assertThatThrownBy(() -> Jce.call("thing unavailable", failing))
        .isExactlyInstanceOf(IllegalStateException.class)
        .hasMessage("thing unavailable")
        .hasCause(cause);
  }
}
