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
package org.jwcarman.bulla.autoconfigure;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.BullaConfigurationException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class BullaConfigurationFailureAnalyzerTest {

  @Test
  void explains_a_configuration_failure_wrapped_in_a_bean_failure() {
    var cause = new BullaConfigurationException("key 'main': kid is required");
    var failure = new IllegalStateException("factory method threw", cause);

    var analysis = new BullaConfigurationFailureAnalyzer().analyze(failure);

    assertThat(analysis.getDescription())
        .isEqualTo("Bulla's configuration is invalid: key 'main': kid is required");
    assertThat(analysis.getAction()).contains("bulla.*");
    assertThat(analysis.getCause()).isSameAs(cause);
  }

  @Test
  void ignores_other_failures() {
    var failure = new IllegalStateException("something else");

    assertThat(new BullaConfigurationFailureAnalyzer().analyze(failure)).isNull();
  }

  @Test
  void is_registered_with_spring_boot() throws IOException {
    try (var in = getClass().getClassLoader().getResourceAsStream("META-INF/spring.factories")) {
      assertThat(in).isNotNull();
      assertThat(new String(in.readAllBytes(), UTF_8))
          .contains(
              "org.springframework.boot.diagnostics.FailureAnalyzer=\\\n"
                  + BullaConfigurationFailureAnalyzer.class.getName());
    }
  }
}
