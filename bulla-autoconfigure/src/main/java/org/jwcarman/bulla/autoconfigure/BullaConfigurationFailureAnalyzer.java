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

import java.util.stream.Collectors;
import org.jwcarman.bulla.BullaConfigurationException;
import org.springframework.boot.context.properties.bind.UnboundConfigurationPropertiesException;
import org.springframework.boot.context.properties.source.ConfigurationProperty;
import org.springframework.boot.context.properties.source.ConfigurationPropertyName;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.diagnostics.FailureAnalyzer;
import org.springframework.core.Ordered;

/**
 * Reports Bulla's startup failures in Spring Boot's failure report, naming the setting at fault and
 * never a value. It handles two failures:
 *
 * <ul>
 *   <li>a {@link BullaConfigurationException}, whose message names the entry and setting;
 *   <li>properties under {@code bulla.*} that Bulla does not know (an {@link
 *       UnboundConfigurationPropertiesException}), usually misspellings. Spring Boot's own analyzer
 *       for these prints each value, which may be a secret, so this one runs first and prints only
 *       the names and where they were set.
 * </ul>
 */
class BullaConfigurationFailureAnalyzer implements FailureAnalyzer, Ordered {

  private static final ConfigurationPropertyName BULLA = ConfigurationPropertyName.of("bulla");

  @Override
  public int getOrder() {
    return Ordered.HIGHEST_PRECEDENCE;
  }

  @Override
  public FailureAnalysis analyze(Throwable failure) {
    var invalid = cause(failure, BullaConfigurationException.class);
    if (invalid != null) {
      return new FailureAnalysis(
          "Bulla's configuration is invalid: " + invalid.getMessage(),
          "Fix the bulla.* setting named above. Bulla never prints configured values, so check the"
              + " value you gave that setting.",
          invalid);
    }
    var unbound = cause(failure, UnboundConfigurationPropertiesException.class);
    if (unbound != null && unbound.getUnboundProperties().stream().allMatch(this::isBulla)) {
      return new FailureAnalysis(
          "Bulla does not know these properties: "
              + unbound.getUnboundProperties().stream()
                  .sorted()
                  .map(BullaConfigurationFailureAnalyzer::describe)
                  .collect(Collectors.joining(", ")),
          "Correct or remove them; a misspelled setting would otherwise be ignored. Their values"
              + " are not shown. Settings for an add-on key wrapper go under"
              + " bulla.keys.<name>.extra.",
          unbound);
    }
    return null;
  }

  private boolean isBulla(ConfigurationProperty property) {
    return BULLA.isAncestorOf(property.getName());
  }

  private static String describe(ConfigurationProperty property) {
    var origin = property.getOrigin();
    return origin == null
        ? property.getName().toString()
        : property.getName() + " (" + origin + ")";
  }

  private static <T extends Throwable> T cause(Throwable failure, Class<T> type) {
    for (Throwable t = failure; t != null; t = t.getCause()) {
      if (type.isInstance(t)) {
        return type.cast(t);
      }
    }
    return null;
  }
}
