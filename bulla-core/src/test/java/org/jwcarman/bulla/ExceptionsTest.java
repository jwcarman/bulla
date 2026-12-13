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
package org.jwcarman.bulla;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Constructor;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ExceptionsTest {

  @Nested
  class EnvelopeOpen {

    @Test
    void has_the_single_fixed_message_and_no_cause() {
      EnvelopeOpenException exception = new EnvelopeOpenException();

      assertThat(exception).hasMessage("envelope could not be opened").hasNoCause();
    }

    @Test
    void has_exactly_one_constructor_and_it_takes_no_arguments() {
      Constructor<?>[] constructors = EnvelopeOpenException.class.getDeclaredConstructors();

      assertThat(constructors).hasSize(1);
      assertThat(constructors[0].getParameterCount()).isZero();
    }

    @Test
    void has_a_writable_stack_trace() {
      assertThat(new EnvelopeOpenException().getStackTrace()).isNotEmpty();
    }
  }

  @Nested
  class Distinguishable {

    @Test
    void key_service_unavailable_names_the_key_and_keeps_the_cause() {
      Throwable cause = new IllegalStateException("boom");
      KeyServiceUnavailableException exception = new KeyServiceUnavailableException("prod", cause);

      assertThat(exception).hasMessageContaining("prod").hasCause(cause);
    }

    @Test
    void key_unusable_names_the_key_and_keeps_the_cause() {
      Throwable cause = new IllegalStateException("boom");
      KeyUnusableException exception = new KeyUnusableException("prod", cause);

      assertThat(exception).hasMessageContaining("prod").hasCause(cause);
    }

    @Test
    void configuration_exception_carries_its_message() {
      assertThat(new BullaConfigurationException("bulla.keys[0].kid is missing"))
          .hasMessage("bulla.keys[0].kid is missing");
    }

    @Test
    void every_exception_is_a_bulla_exception() {
      assertThat(BullaException.class)
          .isAssignableFrom(EnvelopeOpenException.class)
          .isAssignableFrom(KeyServiceUnavailableException.class)
          .isAssignableFrom(KeyUnusableException.class)
          .isAssignableFrom(BullaConfigurationException.class);
    }

    @Test
    void bulla_exception_is_sealed_over_exactly_the_four_subtypes() {
      assertThat(BullaException.class.getPermittedSubclasses())
          .containsExactlyInAnyOrder(
              EnvelopeOpenException.class,
              KeyServiceUnavailableException.class,
              KeyUnusableException.class,
              BullaConfigurationException.class);
    }
  }
}
