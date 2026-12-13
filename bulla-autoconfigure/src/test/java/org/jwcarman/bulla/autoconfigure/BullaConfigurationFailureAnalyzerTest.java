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

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.BullaConfigurationException;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.context.properties.bind.UnboundConfigurationPropertiesException;
import org.springframework.boot.context.properties.source.ConfigurationProperty;
import org.springframework.boot.context.properties.source.ConfigurationPropertyName;
import org.springframework.boot.diagnostics.FailureAnalyzer;
import org.springframework.boot.origin.Origin;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class BullaConfigurationFailureAnalyzerTest {

  private static final String PLANTED = "planted-secret-value";

  /** Spring Boot's own analyzer for unknown properties, which is not public. */
  private static final String SPRINGS_ANALYZER =
      "org.springframework.boot.diagnostics.analyzer.UnboundConfigurationPropertyFailureAnalyzer";

  private static FailureAnalyzer springs(List<FailureAnalyzer> analyzers) {
    return analyzers.stream()
        .filter(analyzer -> analyzer.getClass().getName().equals(SPRINGS_ANALYZER))
        .findFirst()
        .orElseThrow();
  }

  private static UnboundConfigurationPropertiesException unbound(String name, Origin origin) {
    return new UnboundConfigurationPropertiesException(
        Set.of(new ConfigurationProperty(ConfigurationPropertyName.of(name), PLANTED, origin)));
  }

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
  void names_unknown_bulla_properties_and_where_they_were_set_but_never_their_values() {
    var origin =
        new Origin() {
          @Override
          public String toString() {
            return "application.yml - 4:7";
          }
        };
    var failure = new IllegalStateException("bind failed", unbound("bulla.keys.main.stat", origin));

    var analysis = new BullaConfigurationFailureAnalyzer().analyze(failure);

    assertThat(analysis.getDescription())
        .isEqualTo(
            "Bulla does not know these properties: bulla.keys.main.stat (application.yml - 4:7)");
    assertThat(analysis.getDescription() + analysis.getAction()).doesNotContain(PLANTED);
  }

  @Test
  void names_an_unknown_property_with_no_origin_alone() {
    var analysis = new BullaConfigurationFailureAnalyzer().analyze(unbound("bulla.seal.key", null));

    assertThat(analysis.getDescription())
        .isEqualTo("Bulla does not know these properties: bulla.seal.key");
  }

  @Test
  void leaves_unknown_properties_of_other_prefixes_to_spring_boot() {
    assertThat(new BullaConfigurationFailureAnalyzer().analyze(unbound("other.thing", null)))
        .isNull();
  }

  @Test
  void ignores_other_failures() {
    var failure = new IllegalStateException("something else");

    assertThat(new BullaConfigurationFailureAnalyzer().analyze(failure)).isNull();
  }

  @Test
  void is_registered_with_spring_boot_ahead_of_its_unbound_property_analyzer() {
    var analyzers = Analyzers.registered();

    var ours =
        analyzers.stream().filter(BullaConfigurationFailureAnalyzer.class::isInstance).findFirst();
    assertThat(ours).isPresent();
    assertThat(analyzers.indexOf(ours.get())).isLessThan(analyzers.indexOf(springs(analyzers)));
  }

  @Test
  void wins_over_spring_boot_whose_own_report_would_print_the_value() {
    new ApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(BullaAutoConfiguration.class))
        .withPropertyValues(
            "bulla.keys.main.alg=LOCAL-HKDF-SHA256",
            "bulla.keys.main.kid=main-2026",
            "bulla.keys.main.secret=" + TestKeys.localSecret(),
            "bulla.forbid.kids=" + PLANTED)
        .run(context -> {
          var failure = context.getStartupFailure();
          var springs = springs(Analyzers.registered()).analyze(failure);
          var reported = Analyzers.analyze(failure);

          assertThat(springs.getDescription()).contains(PLANTED);
          assertThat(reported.analyzer()).isInstanceOf(BullaConfigurationFailureAnalyzer.class);
          assertThat(reported.text()).contains("bulla.forbid.kids").doesNotContain(PLANTED);
        });
  }
}
