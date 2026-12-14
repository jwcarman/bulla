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
package org.jwcarman.bulla.bouncycastle;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Writes this module's test vectors. Tagged {@code generate}, which the build excludes; run it on
 * purpose with {@code ./mvnw -pl bulla-bouncycastle test -Dgroups=generate -DexcludedGroups=}. The
 * vectors live here, not in {@code bulla-core}, whose generator replaces every file in its own
 * directory.
 */
@Tag("generate")
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class GenerateVectorsTest {

  /**
   * Writes only the vectors missing from the directory: none is reproducible, so none is redone.
   * Delete a file to regenerate it.
   */
  @Test
  void writes_the_missing_vectors() throws IOException {
    Path directory = Path.of("src", "test", "resources", "vectors");
    Files.createDirectories(directory);
    for (String name : Vectors.NAMES) {
      Path file = directory.resolve(name + ".vec");
      if (Files.notExists(file)) {
        Files.writeString(file, Vectors.generate(name), UTF_8);
      }
      assertThat(file).isRegularFile();
    }
  }
}
