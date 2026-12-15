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
package org.jwcarman.bulla.error;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

import java.lang.reflect.Constructor;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Provenance;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ExceptionsTest {

  @Nested
  class EnvelopeOpen {

    @Test
    void has_the_single_fixed_message_and_no_cause() {
      RefusedException exception = new RefusedException();

      assertThat(exception).hasMessage("envelope could not be opened").hasNoCause();
    }

    @Test
    void has_exactly_one_public_constructor_and_it_takes_no_arguments() {
      Constructor<?>[] constructors = RefusedException.class.getConstructors();

      assertThat(constructors).hasSize(1);
      assertThat(constructors[0].getParameterCount()).isZero();
    }

    @Test
    void has_a_writable_stack_trace() {
      assertThat(new RefusedException().getStackTrace()).isNotEmpty();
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
      assertThat(new ConfigurationException("bulla.keys[0].kid is missing"))
          .hasMessage("bulla.keys[0].kid is missing");
    }

    @Test
    void every_exception_is_a_bulla_exception() {
      assertThat(BullaException.class)
          .isAssignableFrom(RefusedException.class)
          .isAssignableFrom(KeyServiceUnavailableException.class)
          .isAssignableFrom(KeyUnusableException.class)
          .isAssignableFrom(ConfigurationException.class)
          .isAssignableFrom(CodecException.class)
          .isAssignableFrom(RejectedWriterException.class);
    }

    @Test
    void bulla_exception_is_sealed_over_exactly_the_six_subtypes() {
      assertThat(BullaException.class.getPermittedSubclasses())
          .containsExactlyInAnyOrder(
              RefusedException.class,
              KeyServiceUnavailableException.class,
              KeyUnusableException.class,
              ConfigurationException.class,
              CodecException.class,
              RejectedWriterException.class);
    }
  }

  @Nested
  class Rejected_writer {

    @Test
    void names_the_kind_and_a_signed_writer_and_how_to_fix_it() {
      var provenance = new Provenance.Signed("partner", "partner-sid", "ML-DSA-65");

      var exception = new RejectedWriterException("api-token", provenance);

      assertThat(exception)
          .hasMessage(
              "kind 'api-token': written by partner, which the kind does not accept; a person can"
                  + " endorse it with Sealer.endorse(...) or delete it")
          .hasNoCause();
      assertThat(exception.provenance()).isSameAs(provenance);
    }

    @Test
    void names_an_unsigned_writer() {
      var exception = new RejectedWriterException("api-token", new Provenance.Unsigned());

      assertThat(exception)
          .hasMessage(
              "kind 'api-token': written by an unsigned writer, which the kind does not accept; a"
                  + " person can endorse it with Sealer.endorse(...) or delete it");
    }

    @Test
    void refuses_a_null_provenance() {
      assertThatNullPointerException()
          .isThrownBy(() -> new RejectedWriterException("api-token", null));
    }
  }

  @Nested
  class Codec {

    @Test
    void names_the_purpose_and_the_cause_class_only_and_chains_no_cause() {
      Throwable cause = new IllegalStateException("quoted secret input");

      CodecException exception = new CodecException("plaid-access-token", cause);

      assertThat(exception)
          .hasMessage(
              "value codec for 'plaid-access-token' failed: java.lang.IllegalStateException")
          .hasNoCause();
    }

    @Test
    void a_codec_returning_null_names_the_purpose() {
      CodecException exception = CodecException.returnedNull("plaid-access-token");

      assertThat(exception)
          .hasMessage("value codec for 'plaid-access-token' returned null")
          .hasNoCause();
    }

    @Test
    void a_null_cause_is_refused() {
      assertThatNullPointerException().isThrownBy(() -> new CodecException("p", null));
    }
  }
}
