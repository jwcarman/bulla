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
package org.jwcarman.bulla.internal.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class InMemoryTest {

  private static final IOException FAILURE = new IOException("disk on fire");

  @Nested
  class Call {

    @Test
    void returns_what_the_operation_returned() {
      assertThat(InMemory.call(() -> "done")).isEqualTo("done");
    }

    @Test
    void passes_an_io_failure_on_unchecked_with_the_failure_as_its_cause() {
      InMemory.IoCall<String> failing =
          () -> {
            throw FAILURE;
          };

      assertThatThrownBy(() -> InMemory.call(failing))
          .isExactlyInstanceOf(UncheckedIOException.class)
          .hasCause(FAILURE);
    }
  }

  @Nested
  class Run {

    @Test
    void runs_the_operation() {
      var ran = new AtomicBoolean();

      InMemory.run(() -> ran.getAndSet(true));

      assertThat(ran).isTrue();
    }

    @Test
    void passes_an_io_failure_on_unchecked_with_the_failure_as_its_cause() {
      InMemory.IoCall<Void> failing =
          () -> {
            throw FAILURE;
          };

      assertThatThrownBy(() -> InMemory.run(failing))
          .isExactlyInstanceOf(UncheckedIOException.class)
          .hasCause(FAILURE);
    }
  }
}
