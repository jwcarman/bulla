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

import static org.assertj.core.api.Assertions.assertThat;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.http.HttpStatus;
import org.springframework.test.web.servlet.client.RestTestClient;

/**
 * The read-only {@code bulla} actuator endpoint over real HTTP: on in the demo profile only, absent
 * (404) unless both opt-ins are set, and never showing the master key.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ActuatorEndpointTest {

  private static final String ENDPOINT = "/actuator/bulla";
  private static final String ACCESS = "--management.endpoint.bulla.access=read-only";
  private static final String EXPOSE = "--management.endpoints.web.exposure.include=health,bulla";
  private static final SecureRandom RANDOM = new SecureRandom();

  private static RestTestClient http(ConfigurableApplicationContext app) {
    var port = app.getEnvironment().getProperty("local.server.port");
    return RestTestClient.bindToServer().baseUrl("http://localhost:" + port).build();
  }

  private static String read(ConfigurableApplicationContext app) {
    return http(app)
        .get()
        .uri(ENDPOINT)
        .exchange()
        .expectStatus()
        .isOk()
        .returnResult(String.class)
        .getResponseBody();
  }

  /** Starts the env profile with a known master key and the given arguments. */
  private static ConfigurableApplicationContext startDefault(String secret, String... more) {
    var args =
        new ArrayList<>(List.of("--spring.profiles.active=env", "--BULLA_MAIN_SECRET=" + secret));
    args.addAll(List.of(more));
    return Apps.start("actuator", args.toArray(String[]::new));
  }

  private static byte[] newSecret() {
    var bytes = new byte[32];
    RANDOM.nextBytes(bytes);
    return bytes;
  }

  @Test
  void the_demo_profile_serves_it() {
    try (var app = Apps.start("actuator-demo", "--spring.profiles.active=demo")) {
      assertThat(read(app))
          .startsWith(
              "{\"header\":{\"deployment\":\"demo\",\"mode\":\"sealing\","
                  + "\"cipher\":\"AES-256-GCM-SHA256\",\"frameSize\":65536,"
                  + "\"staleReads\":\"reported to "
                  + "org.jwcarman.bulla.autoconfigure.MicrometerStaleListener\"},"
                  + "\"keys\":["
                  + "{\"name\":\"main\",\"role\":\"seal\",\"alg\":\"LOCAL-HKDF-SHA256\","
                  + "\"signatures\":\"required\",\"description\":\"kid demo-main\"},"
                  + "{\"name\":\"kem\",\"role\":\"seal\",\"alg\":\"ML-KEM-768-SHA256\","
                  + "\"signatures\":\"required\",\"description\":\"kid demo-kem");
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"neither", "access only", "exposure only"})
  void the_env_profile_answers_404_unless_both_opt_ins_are_set(String optIns) {
    var args =
        switch (optIns) {
          case "access only" -> new String[] {ACCESS};
          case "exposure only" -> new String[] {EXPOSE};
          default -> new String[0];
        };
    var secret = Base64.getEncoder().encodeToString(newSecret());
    try (var app = startDefault(secret, args)) {
      http(app).get().uri(ENDPOINT).exchange().expectStatus().isEqualTo(HttpStatus.NOT_FOUND);
    }
  }

  @Test
  void with_both_opt_ins_it_shows_the_key_and_no_form_of_its_secret() {
    var bytes = newSecret();
    var secret = Base64.getEncoder().encodeToString(bytes);
    var hex = HexFormat.of().formatHex(bytes);
    try (var app = startDefault(secret, ACCESS, EXPOSE)) {
      assertThat(read(app))
          .contains("\"name\":\"main\"", "\"description\":\"kid main-2026\"")
          .doesNotContain(
              secret,
              secret.substring(0, 16),
              Base64.getUrlEncoder().withoutPadding().encodeToString(bytes),
              hex,
              hex.toUpperCase(Locale.ROOT));
    }
  }
}
