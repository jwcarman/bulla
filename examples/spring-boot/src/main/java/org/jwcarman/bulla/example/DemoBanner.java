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

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.SignatureSchemes;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.annotation.Profile;
import org.springframework.context.event.EventListener;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

/**
 * Says hello once the demo is ready: what it holds (names and algorithms only; Bulla's own
 * configuration summary, logged above it, has the details) and where to start.
 */
@Component
@Profile("demo")
class DemoBanner {

  private static final Logger LOG = System.getLogger(DemoBanner.class.getName());

  private final Environment environment;

  DemoBanner(Environment environment) {
    this.environment = environment;
  }

  @EventListener(ApplicationReadyEvent.class)
  void ready() {
    String port = environment.getProperty("local.server.port", "8080");
    LOG.log(
        Level.INFO,
        "Bulla demo: keys generated in memory for this run only: "
            + DemoKeys.MAIN_KID
            + " ("
            + KeyAlgs.LOCAL_HKDF_SHA256
            + ") + "
            + DemoKeys.KEM_KID
            + " ("
            + KeyAlgs.ML_KEM_768
            + "), signed by "
            + DemoKeys.SID
            + " ("
            + SignatureSchemes.ML_DSA_65
            + ")\n  Explorer: http://localhost:"
            + port
            + "/\n  Try:      curl -s -X POST localhost:"
            + port
            + "/connections -H 'Content-Type: application/json'"
            + " -d '{\"provider\": \"github\", \"accessToken\": \"gho_example\"}'");
  }
}
