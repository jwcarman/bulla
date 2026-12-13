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
package org.jwcarman.bulla.example;

import org.springframework.core.env.Environment;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Tells the explorer page ({@code static/index.html}) which buttons to show: the demo profile gets
 * the destructive ones, every other profile a read-only page.
 */
@RestController
class ExplorerController {

  private final Environment environment;

  ExplorerController(Environment environment) {
    this.environment = environment;
  }

  @GetMapping("/explorer/features")
  Features features() {
    return new Features(environment.matchesProfiles("demo"));
  }
}
