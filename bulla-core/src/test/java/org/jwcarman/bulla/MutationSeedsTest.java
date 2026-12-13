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

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.FuzzChecks.Form;

/**
 * Keeps the committed {@link OpenMutationFuzzTest} seeds honest: each is named after the form it
 * selects, and together they select every form.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class MutationSeedsTest {

  private static final String SEEDS =
      "/org/jwcarman/bulla/OpenMutationFuzzTestInputs/mutated_valid_envelope_never_opens";

  static List<Path> seeds() {
    try {
      Path dir = Path.of(MutationSeedsTest.class.getResource(SEEDS).toURI());
      try (Stream<Path> files = Files.list(dir)) {
        return files.sorted().toList();
      }
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    } catch (URISyntaxException e) {
      throw new IllegalStateException(e);
    }
  }

  private static Form form(Path seed) {
    try {
      return FuzzChecks.form(Files.readAllBytes(seed));
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static String label(Form form) {
    return form.name().toLowerCase(Locale.ROOT).replace('_', '-');
  }

  @Nested
  class Each_seed {

    @ParameterizedTest(name = "{0}")
    @MethodSource("org.jwcarman.bulla.MutationSeedsTest#seeds")
    void is_named_after_the_form_it_selects(Path seed) {
      String name = seed.getFileName().toString();
      String label = label(form(seed));

      assertThat(name.equals(label) || name.startsWith(label + "-"))
          .as("%s selects %s", name, label)
          .isTrue();
    }
  }

  @Nested
  class The_seeds {

    @Test
    void select_every_form() {
      Set<Form> selected =
          seeds().stream()
              .map(MutationSeedsTest::form)
              .collect(Collectors.toCollection(() -> EnumSet.noneOf(Form.class)));

      assertThat(selected).containsExactlyInAnyOrder(Form.values());
    }
  }
}
