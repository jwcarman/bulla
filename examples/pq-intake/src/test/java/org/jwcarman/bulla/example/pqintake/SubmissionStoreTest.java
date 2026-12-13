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
package org.jwcarman.bulla.example.pqintake;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.function.LongFunction;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.jwcarman.bulla.Context;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SubmissionStoreTest {

  private static final String ENVELOPE = "bulla1.example";

  @TempDir Path directory;

  private List<String> names() throws IOException {
    try (var files = Files.list(directory)) {
      return files.map(Path::getFileName).map(Path::toString).toList();
    }
  }

  @Nested
  class Adding {

    @Test
    void creates_the_directory_and_starts_at_one() throws IOException {
      var store = new SubmissionStore(directory.resolve("new"));

      long id = store.add(n -> ENVELOPE);

      assertThat(id).isOne();
      assertThat(directory.resolve("new").resolve("1.bulla")).hasContent(ENVELOPE);
    }

    @Test
    void passes_the_new_id_to_the_sealer() throws IOException {
      var store = new SubmissionStore(directory);
      store.add(n -> ENVELOPE);

      long id = store.add(n -> "sealed as " + n);

      assertThat(id).isEqualTo(2);
      assertThat(store.read(2)).contains("sealed as 2");
    }

    @Test
    void numbers_after_the_highest_id_and_ignores_other_files() throws IOException {
      Files.writeString(directory.resolve("41.bulla"), ENVELOPE, UTF_8);
      Files.writeString(directory.resolve("notes.txt"), "not a submission", UTF_8);
      Files.writeString(directory.resolve("x.bulla"), "not a submission", UTF_8);
      var store = new SubmissionStore(directory);

      assertThat(store.add(n -> ENVELOPE)).isEqualTo(42);
    }

    @Test
    void leaves_no_temporary_file_behind() throws IOException {
      var store = new SubmissionStore(directory);

      store.add(n -> ENVELOPE);

      try (var files = Files.list(directory)) {
        assertThat(files).map(Path::getFileName).map(Path::toString).containsExactly("1.bulla");
      }
    }
  }

  @Nested
  class Failing {

    @Test
    void removes_the_temporary_file_when_sealing_fails() throws IOException {
      var store = new SubmissionStore(directory);
      LongFunction<String> failing =
          n -> {
            throw new IllegalStateException("cannot seal");
          };

      assertThatThrownBy(() -> store.add(failing)).isInstanceOf(IllegalStateException.class);

      assertThat(names()).isEmpty();
    }

    @Test
    void removes_the_temporary_file_when_the_move_fails() throws IOException {
      var store = new SubmissionStore(directory);
      LongFunction<String> takesTheId =
          n -> {
            try {
              Files.writeString(directory.resolve(n + ".bulla"), "taken", UTF_8);
            } catch (IOException e) {
              throw new UncheckedIOException(e);
            }
            return ENVELOPE;
          };

      assertThatThrownBy(() -> store.add(takesTheId))
          .isInstanceOf(FileAlreadyExistsException.class);

      assertThat(names()).containsExactly("1.bulla");
      assertThat(directory.resolve("1.bulla")).hasContent("taken");
    }
  }

  @Nested
  class Reading {

    @Test
    void finds_nothing_for_an_id_that_was_never_added() throws IOException {
      var store = new SubmissionStore(directory);

      assertThat(store.read(7)).isEmpty();
    }

    @Test
    void finds_nothing_when_nothing_was_ever_stored() throws IOException {
      var store = new SubmissionStore(directory.resolve("never-created"));

      assertThat(store.read(1)).isEmpty();
    }
  }

  @Nested
  class Context_binding {

    @Test
    void binds_each_submission_to_its_id() {
      assertThat(SubmissionStore.context(3)).isEqualTo(Context.of("submission", "3"));
    }
  }
}
