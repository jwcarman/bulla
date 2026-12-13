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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

/**
 * Writes the format test vectors of {@link VectorCatalog} as {@code .vec} files, replacing any
 * already there. Run it through the {@code generate}-tagged {@link GenerateVectorsTest} ({@code
 * ./mvnw -pl bulla-core test -Dgroups=generate -DexcludedGroups=}) or this class's {@code main}.
 */
final class VectorGenerator {

  static final Path DEFAULT_DIRECTORY = Path.of("src", "test", "resources", "vectors");

  private VectorGenerator() {}

  /**
   * Writes every vector.
   *
   * @param args optionally, the directory to write to; by default {@link #DEFAULT_DIRECTORY},
   *     relative to the {@code bulla-core} module
   */
  static void main(String[] args) throws IOException {
    write(args.length > 0 ? Path.of(args[0]) : DEFAULT_DIRECTORY);
  }

  /** Writes every vector to {@code directory}, deleting the {@code .vec} files already there. */
  static List<Path> write(Path directory) throws IOException {
    Files.createDirectories(directory);
    try (Stream<Path> existing = Files.list(directory)) {
      for (Path file : existing.filter(f -> f.toString().endsWith(".vec")).toList()) {
        Files.delete(file);
      }
    }
    var written = new ArrayList<Path>();
    for (VectorFile vector : VectorCatalog.all()) {
      Path file = directory.resolve(vector.name() + ".vec");
      Files.writeString(file, vector.format(), StandardCharsets.UTF_8);
      written.add(file);
    }
    return written;
  }
}
