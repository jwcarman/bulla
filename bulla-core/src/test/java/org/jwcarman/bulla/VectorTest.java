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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.header.TextForm;

/**
 * Runs the committed format test vectors in {@code src/test/resources/vectors}: the format contract
 * another implementation checks itself against.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class VectorTest {

  private static final String OPEN_FAILURE = "envelope could not be opened";

  /**
   * The committed files, read from the source tree ({@link VectorGenerator#DEFAULT_DIRECTORY},
   * relative to the module) rather than the classpath, so a stale copy left under {@code target}
   * cannot stand in for a file that is missing from the commit.
   */
  private static Map<String, String> committed() {
    try (Stream<Path> files = Files.list(VectorGenerator.DEFAULT_DIRECTORY)) {
      return files
          .filter(file -> file.getFileName().toString().endsWith(".vec"))
          .collect(
              Collectors.toMap(
                  file -> file.getFileName().toString(),
                  VectorTest::read,
                  (a, _) -> a,
                  TreeMap::new));
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static String read(Path file) {
    try {
      return Files.readString(file, StandardCharsets.UTF_8);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static List<VectorFile> vectors() {
    return committed().values().stream().map(VectorFile::parse).toList();
  }

  @Nested
  class Open_vectors {

    static Stream<VectorFile> openVectors() {
      return vectors().stream().filter(VectorFile::expectsOpen);
    }

    static Stream<VectorFile> reproducibleVectors() {
      return vectors().stream().filter(VectorFile::reproducible);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("openVectors")
    void open_to_their_plaintext_and_writer(VectorFile vector) {
      Provenance writer =
          vector
              .optional("seal.signer")
              .flatMap(name ->
                  Vectors.signers(vector).stream()
                      .filter(signer -> signer.name().equals(name))
                      .findFirst())
              .<Provenance>map(signer ->
                  new Provenance.Signed(
                      signer.name(),
                      signer.keys().getFirst().sid(),
                      signer.keys().getFirst().alg()))
              .orElseGet(Provenance.Unsigned::new);

      Opened<byte[]> opened = Vectors.open(vector);

      assertThat(opened.value()).isEqualTo(vector.hex("plaintext"));
      assertThat(opened.provenance()).isEqualTo(writer);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("reproducibleVectors")
    void reseal_to_exactly_the_same_bytes(VectorFile vector) {
      if (vector.has("header")) {
        Ops.Stored detached = Vectors.resealStored(vector);
        assertThat(detached.header().bytes()).isEqualTo(vector.hex("header"));
        assertThat(detached.body()).isEqualTo(vector.hex("body"));
      } else if (vector.has("header-text")) {
        Ops.Stored detached = Vectors.resealStored(vector);
        assertThat(TextForm.encode(detached.header().bytes())).isEqualTo(vector.get("header-text"));
        assertThat(TextForm.encode(detached.body())).isEqualTo(vector.get("body-text"));
      } else if (vector.has("text")) {
        assertThat(TextForm.encode(Vectors.resealAttached(vector))).isEqualTo(vector.get("text"));
      } else {
        assertThat(Vectors.resealAttached(vector)).isEqualTo(vector.hex("envelope"));
      }
    }
  }

  @Nested
  class Fail_vectors {

    static Stream<VectorFile> failVectors() {
      return vectors().stream().filter(v -> !v.expectsOpen());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("failVectors")
    void fail_with_the_bare_generic_exception(VectorFile vector) {
      assertThatThrownBy(() -> Vectors.open(vector))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }
  }

  @Nested
  class The_committed_set {

    @Test
    void is_exactly_what_the_generator_writes() {
      Map<String, String> expected = new TreeMap<>();
      VectorCatalog.all().forEach(v -> expected.put(v.name() + ".vec", v.format()));

      assertThat(committed()).isEqualTo(expected);
    }
  }
}
