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
package org.jwcarman.bulla.internal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.InputStream;
import java.lang.invoke.MethodHandles;
import java.util.function.BiFunction;
import java.util.function.Function;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.error.CodecException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.error.RejectedWriterException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ErrorAccessTest {

  @Nested
  class Accessors {

    @Test
    void refused_builds_a_refused_exception_with_the_message() {
      RefusedException e = ErrorAccess.refused("this is a body, not a header");

      assertThat(e)
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage("this is a body, not a header")
          .hasNoCause();
    }

    @Test
    void rejected_writer_builds_a_rejected_writer_exception_naming_the_kind_and_writer() {
      var provenance = new Provenance.Signed("acme.billing", "billing-2026", "ML-DSA-65");

      RejectedWriterException e = ErrorAccess.rejectedWriter("acme.notes", provenance);

      assertThat(e).isExactlyInstanceOf(RejectedWriterException.class);
      assertThat(e.provenance()).isSameAs(provenance);
      assertThat(e.getMessage()).contains("kind 'acme.notes'").contains("acme.billing");
    }

    @Test
    void codec_returned_null_builds_a_codec_exception_naming_the_purpose() {
      CodecException e = ErrorAccess.codecReturnedNull("acme.notes");

      assertThat(e)
          .isExactlyInstanceOf(CodecException.class)
          .hasMessage("value codec for 'acme.notes' returned null")
          .hasNoCause();
    }
  }

  @Nested
  class Initializing {

    /** A type to define again as a hidden class, which no loader can find by name. */
    interface Seed {
      String name();
    }

    @Test
    void a_class_its_own_loader_cannot_find_by_name_is_an_illegal_state()
        throws IOException, IllegalAccessException {
      byte[] bytes;
      try (InputStream in =
          Seed.class.getResourceAsStream("ErrorAccessTest$Initializing$Seed.class")) {
        bytes = in.readAllBytes();
      }
      Class<?> hidden = MethodHandles.lookup().defineHiddenClass(bytes, false).lookupClass();

      assertThatThrownBy(() -> ErrorAccess.initialize(hidden))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("cannot initialize " + hidden.getName())
          .hasCauseExactlyInstanceOf(ClassNotFoundException.class);
    }
  }

  @Nested
  class Installing {

    private final Function<String, RefusedException> refused = _ -> new RefusedException();
    private final BiFunction<String, Provenance, RejectedWriterException> rejectedWriter =
        (_, _) -> null;
    private final Function<String, CodecException> codec = _ -> null;

    @Test
    void a_second_refused_install_is_refused() {
      ErrorAccess.refused("installed");

      assertThatThrownBy(() -> ErrorAccess.installRefused(refused))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessageContaining("RefusedException factory is already installed");
    }

    @Test
    void a_second_rejected_writer_install_is_refused() {
      ErrorAccess.rejectedWriter("installed", new Provenance.Unsigned());

      assertThatThrownBy(() -> ErrorAccess.installRejectedWriter(rejectedWriter))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessageContaining("RejectedWriterException factory is already installed");
    }

    @Test
    void a_second_codec_install_is_refused() {
      ErrorAccess.codecReturnedNull("installed");

      assertThatThrownBy(() -> ErrorAccess.installCodecReturnedNull(codec))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessageContaining("CodecException factory is already installed");
    }

    @Test
    void a_null_install_is_refused_and_changes_nothing() {
      assertThatThrownBy(() -> ErrorAccess.installRefused(null))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> ErrorAccess.installRejectedWriter(null))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> ErrorAccess.installCodecReturnedNull(null))
          .isExactlyInstanceOf(NullPointerException.class);

      assertThat(ErrorAccess.refused("still works")).hasMessage("still works");
    }
  }
}
