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
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.CopyOption;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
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
  private Path sealedFile;
  private Path opened;

  @BeforeEach
  void start() throws IOException, GeneralSecurityException {
    driver = Driver.in(dir.resolve("data"));
    plain = dir.resolve("plain.txt");
    sealedFile = dir.resolve("plain.txt.bulla");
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
      String sealing = driver.run(line("seal-file", plain, sealedFile));
      String opening = driver.run(line("open-file", sealedFile, opened));

      assertThat(sealing)
          .contains("sealed " + plain + " into " + sealedFile)
          .contains("180,000 bytes in")
          .contains("65,536-byte frames");
      assertThat(opening)
          .contains("opened " + sealedFile + " into " + opened)
          .contains("180,000 bytes");
      assertThat(Files.mismatch(plain, opened)).isEqualTo(-1L);
      assertThat(new String(Files.readAllBytes(sealedFile), ISO_8859_1)).doesNotContain("line one");
    }

    @Test
    void a_renamed_sealed_file_does_not_open_and_leaves_no_output() throws IOException {
      driver.run(line("seal-file", plain, sealedFile));
      Path renamed = dir.resolve("renamed.bulla");
      Files.move(sealedFile, renamed);

      String out = driver.run(line("open-file", renamed, opened));

      assertThat(out).contains("EnvelopeOpenException");
      assertThat(opened).doesNotExist();
    }

    @Test
    void a_cut_sealed_file_fails_at_the_end_and_its_partial_output_is_deleted() throws IOException {
      driver.run(line("seal-file", plain, sealedFile));
      byte[] bytes = Files.readAllBytes(sealedFile);
      Files.write(sealedFile, Arrays.copyOf(bytes, bytes.length - 100));

      String out = driver.run(line("open-file", sealedFile, opened));

      assertThat(out).contains("EnvelopeOpenException");
      assertThat(opened).doesNotExist();
    }

    @Test
    void a_failed_open_keeps_a_file_that_was_already_at_the_target() throws IOException {
      driver.run(line("seal-file", plain, sealedFile));
      byte[] bytes = Files.readAllBytes(sealedFile);
      Files.write(sealedFile, Arrays.copyOf(bytes, bytes.length - 100));
      Files.writeString(opened, "keep me", UTF_8);

      String out = driver.run(line("open-file", sealedFile, opened));

      assertThat(out).contains("EnvelopeOpenException");
      assertThat(opened).hasContent("keep me");
      assertThat(leftovers()).isEmpty();
    }

    @Test
    void an_input_that_fails_part_way_leaves_no_sealed_file_and_keeps_the_old_one()
        throws IOException {
      Path folder = Files.createDirectory(dir.resolve("a-folder"));
      Files.writeString(sealedFile, "keep me", UTF_8);

      String out = driver.run(line("seal-file", folder, sealedFile));

      assertThat(out).contains("IOException");
      assertThat(sealedFile).hasContent("keep me");
      assertThat(leftovers()).isEmpty();
    }

    @Test
    void an_existing_target_is_replaced_only_once_the_whole_file_is_done() throws IOException {
      Files.writeString(sealedFile, "old", UTF_8);
      Files.writeString(opened, "old", UTF_8);

      driver.run(line("seal-file", plain, sealedFile));
      driver.run(line("open-file", sealedFile, opened));

      assertThat(Files.mismatch(plain, opened)).isEqualTo(-1L);
      assertThat(leftovers()).isEmpty();
    }

    @Test
    void a_missing_input_is_reported() {
      assertThat(driver.run(line("seal-file", dir.resolve("missing"), sealedFile)))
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
  class Replacing {

    @Test
    void keeps_the_permissions_of_the_file_it_replaces() throws IOException {
      Set<PosixFilePermission> shared = PosixFilePermissions.fromString("rw-r-----");
      Files.writeString(sealedFile, "old", UTF_8);
      Files.setPosixFilePermissions(sealedFile, shared);

      driver.run(line("seal-file", plain, sealedFile));

      assertThat(Files.getPosixFilePermissions(sealedFile)).isEqualTo(shared);
    }

    @Test
    void makes_a_new_file_readable_by_its_owner_only() throws IOException {
      driver.run(line("seal-file", plain, sealedFile));
      driver.run(line("open-file", sealedFile, opened));

      Set<PosixFilePermission> ownerOnly = PosixFilePermissions.fromString("rw-------");
      assertThat(Files.getPosixFilePermissions(sealedFile)).isEqualTo(ownerOnly);
      assertThat(Files.getPosixFilePermissions(opened)).isEqualTo(ownerOnly);
    }

    @Test
    void copies_no_permissions_where_the_file_system_has_none_of_that_kind() throws IOException {
      Path existing = Files.writeString(dir.resolve("existing"), "old", UTF_8);
      Path temp = Files.writeString(dir.resolve("temp"), "new", UTF_8);
      Files.setPosixFilePermissions(existing, PosixFilePermissions.fromString("rwxr-xr-x"));
      Files.setPosixFilePermissions(temp, PosixFilePermissions.fromString("rw-------"));

      FileCommands.keepPermissions(existing, temp, Set.of("basic", "dos"));

      assertThat(Files.getPosixFilePermissions(temp))
          .isEqualTo(PosixFilePermissions.fromString("rw-------"));
    }

    @Test
    void falls_back_to_a_plain_move_where_an_atomic_one_is_not_supported() throws IOException {
      Path target = dir.resolve("target");
      Files.writeString(target, "old", UTF_8);
      List<List<CopyOption>> attempts = new ArrayList<>();
      FileCommands.Mover noAtomicMoves =
          (from, to, options) -> {
            attempts.add(List.of(options));
            if (List.of(options).contains(StandardCopyOption.ATOMIC_MOVE)) {
              throw new AtomicMoveNotSupportedException(from.toString(), to.toString(), "no");
            }
            Files.move(from, to, options);
          };

      FileCommands.replace(target, file -> file.write('x'), noAtomicMoves);

      assertThat(target).hasContent("x");
      assertThat(attempts).hasSize(2);
      assertThat(attempts.getLast()).containsExactly(StandardCopyOption.REPLACE_EXISTING);
      assertThat(leftovers()).isEmpty();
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

    @Test
    void a_link_to_the_input_is_the_same_file() throws IOException {
      Path link = Files.createSymbolicLink(dir.resolve("link.txt"), plain);

      assertThat(driver.run(line("seal-file", plain, link)))
          .contains("the output must be a different file from the input");
      assertThat(driver.run(line("open-file", plain, dir.resolve("./plain.txt"))))
          .contains("the output must be a different file from the input");
      assertThat(Files.size(plain)).isEqualTo(180_000L);
    }
  }

  /** Temporary files left beside the targets. */
  private List<Path> leftovers() throws IOException {
    try (Stream<Path> files = Files.list(dir)) {
      return files.filter(file -> file.getFileName().toString().endsWith(".part")).toList();
    }
  }
}
