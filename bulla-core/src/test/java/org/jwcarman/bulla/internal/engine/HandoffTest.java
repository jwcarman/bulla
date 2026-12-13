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
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.EnvelopeOpenException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HandoffTest {

  /** Records whether it was closed, and optionally fails to close. */
  private static final class Resource implements AutoCloseable {
    private final boolean failOnClose;
    private boolean closed;

    Resource(boolean failOnClose) {
      this.failOnClose = failOnClose;
    }

    @Override
    public void close() throws IOException {
      closed = true;
      if (failOnClose) {
        throw new IOException("close failed");
      }
    }
  }

  @Nested
  class Success {

    @Test
    void returns_what_was_built_and_leaves_the_resource_open() {
      var resource = new Resource(false);

      assertThat(Handoff.closingOnFailure(resource, () -> "built")).isEqualTo("built");
      assertThat(resource.closed).isFalse();
    }
  }

  @Nested
  class Failure {

    @Test
    void closes_the_resource_and_rethrows_the_same_exception() {
      var resource = new Resource(false);
      var failure = new IllegalStateException("boom");

      assertThatThrownBy(() -> Handoff.closingOnFailure(resource, () -> raise(failure)))
          .isSameAs(failure)
          .hasNoSuppressedExceptions();
      assertThat(resource.closed).isTrue();
    }

    @Test
    void a_close_failure_is_suppressed_onto_an_ordinary_exception() {
      var resource = new Resource(true);
      var failure = new IllegalStateException("boom");

      assertThatThrownBy(() -> Handoff.closingOnFailure(resource, () -> raise(failure)))
          .isSameAs(failure);
      assertThat(failure).hasSuppressedException(new IOException("close failed"));
    }

    @Test
    void a_close_failure_is_dropped_from_the_generic_open_failure() {
      var resource = new Resource(true);
      var failure = new EnvelopeOpenException();

      assertThatThrownBy(() -> Handoff.closingOnFailure(resource, () -> raise(failure)))
          .isSameAs(failure)
          .hasNoSuppressedExceptions()
          .hasNoCause();
      assertThat(resource.closed).isTrue();
    }
  }

  private static String raise(RuntimeException e) {
    throw e;
  }
}
