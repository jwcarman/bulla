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

import org.jwcarman.bulla.BullaConfigurationException;
import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Turns a {@link BullaConfigurationException} at startup into Spring Boot's failure report, so the
 * setting at fault is the first thing shown rather than the last line of a stack trace. The
 * exception's message names the entry and setting, never a value.
 */
class BullaConfigurationFailureAnalyzer
    extends AbstractFailureAnalyzer<BullaConfigurationException> {

  @Override
  protected FailureAnalysis analyze(Throwable rootFailure, BullaConfigurationException cause) {
    return new FailureAnalysis(
        "Bulla's configuration is invalid: " + cause.getMessage(),
        "Fix the bulla.* setting named above. Bulla never prints configured values, so check the"
            + " value you gave that setting.",
        cause);
  }
}
