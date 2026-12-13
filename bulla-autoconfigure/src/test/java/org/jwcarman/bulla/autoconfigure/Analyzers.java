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

import java.util.List;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.diagnostics.FailureAnalyzer;
import org.springframework.core.io.support.SpringFactoriesLoader;
import org.springframework.core.io.support.SpringFactoriesLoader.ArgumentResolver;
import org.springframework.core.io.support.SpringFactoriesLoader.FailureHandler;

/**
 * Analyzes a startup failure the way Spring Boot's {@code FailureAnalyzers} does: every registered
 * analyzer, loaded and sorted by {@code SpringFactoriesLoader}, is asked in order and the first
 * answer is reported.
 */
final class Analyzers {

  /**
   * The reported analysis and the analyzer that produced it.
   *
   * @param analyzer the first analyzer that answered
   * @param analysis its analysis
   */
  record Result(FailureAnalyzer analyzer, FailureAnalysis analysis) {

    /** Everything the report prints: description, action and the cause's message. */
    String text() {
      return analysis.getDescription()
          + "\n"
          + analysis.getAction()
          + "\n"
          + analysis.getCause().getMessage();
    }
  }

  private Analyzers() {}

  /** Every registered analyzer, in the order Spring Boot asks them. */
  static List<FailureAnalyzer> registered() {
    // Analyzers that need the application's bean factory or environment are skipped; none of
    // them handles Bulla's failures.
    return SpringFactoriesLoader.forDefaultResourceLocation()
        .load(
            FailureAnalyzer.class,
            ArgumentResolver.none(),
            FailureHandler.handleMessage((m, e) -> {}));
  }

  static Result analyze(Throwable failure) {
    for (FailureAnalyzer analyzer : registered()) {
      var analysis = analyzer.analyze(failure);
      if (analysis != null) {
        return new Result(analyzer, analysis);
      }
    }
    throw new AssertionError("no analyzer answered", failure);
  }
}
