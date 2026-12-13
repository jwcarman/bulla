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
package org.jwcarman.bulla.example.cli;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** {@code seal-file} and {@code open-file}. Memory use is checked in StreamingMemoryTest. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class FileCommandsTest {

  @TempDir Path dir;
  private Driver driver;
  private Path plain;
  private Path sealed;
  private Path opened;

  @BeforeEach
  void start() throws IOException, GeneralSecurityException {
    driver = Driver.in(dir.resolve("data"));
    plain = dir.resolve("plain.txt");
    sealed = dir.resolve("plain.txt.bulla");
    opened = dir.resolve("opened.txt");
    Files.writeString(
        plain,
        """
        line one
        line two
        """
            .repeat(10_000),
        UTF_8);
  }

  private String line(String command, Path source, Path target) {
    return command + " " + source + " " + target;
  }

  @Nested
  class SealingAndOpening {

    @Test
    void a_sealed_file_opens_to_the_same_bytes() throws IOException {
      String sealing = driver.run(line("seal-file", plain, sealed));
      String opening = driver.run(line("open-file", sealed, opened));

      assertThat(sealing)
          .contains("sealed " + plain + " into " + sealed)
          .contains("180,000 bytes in")
          .contains("65,536-byte frames");
      assertThat(opening)
          .contains("opened " + sealed + " into " + opened)
          .contains("180,000 bytes");
      assertThat(Files.mismatch(plain, opened)).isEqualTo(-1L);
      assertThat(new String(Files.readAllBytes(sealed), ISO_8859_1)).doesNotContain("line one");
    }

    @Test
    void a_renamed_sealed_file_does_not_open_and_leaves_no_output() throws IOException {
      driver.run(line("seal-file", plain, sealed));
      Path renamed = dir.resolve("renamed.bulla");
      Files.move(sealed, renamed);

      String out = driver.run(line("open-file", renamed, opened));

      assertThat(out).contains("EnvelopeOpenException");
      assertThat(opened).doesNotExist();
    }

    @Test
    void a_cut_sealed_file_fails_at_the_end_and_its_partial_output_is_deleted() throws IOException {
      driver.run(line("seal-file", plain, sealed));
      byte[] bytes = Files.readAllBytes(sealed);
      Files.write(sealed, Arrays.copyOf(bytes, bytes.length - 100));

      String out = driver.run(line("open-file", sealed, opened));

      assertThat(out).contains("EnvelopeOpenException");
      assertThat(opened).doesNotExist();
    }

    @Test
    void a_missing_input_is_reported() {
      assertThat(driver.run(line("seal-file", dir.resolve("missing"), sealed)))
          .contains("NoSuchFileException");
      assertThat(driver.run(line("open-file", dir.resolve("missing"), opened)))
          .contains("NoSuchFileException");
    }

    @Test
    void an_existing_output_is_kept_when_the_input_is_missing() throws IOException {
      Files.writeString(opened, "keep me", UTF_8);

      driver.run(line("open-file", dir.resolve("missing"), opened));

      assertThat(opened).hasContent("keep me");
    }
  }

  @Nested
  class Arguments {

    @ParameterizedTest
    @ValueSource(strings = {"seal-file", "seal-file one", "open-file a b c"})
    void need_exactly_two_files(String line) {
      assertThat(driver.run(line)).contains("usage: ");
    }

    @Test
    void the_output_must_differ_from_the_input() {
      assertThat(driver.run(line("seal-file", plain, plain)))
          .contains("the output must be a different file from the input");
    }
  }
}
