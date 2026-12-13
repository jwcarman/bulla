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
import static org.assertj.core.api.Assertions.catchThrowable;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.example.ConnectionController.OpenedToken;
import org.jwcarman.bulla.example.ConnectionService.Listed;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.web.server.context.WebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.test.web.servlet.client.RestTestClient;

/** The profiles other than the default demo, and the demo's own start and restart. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ProfilesTest {

  private static final String ENV = "--spring.profiles.active=env";
  private static final String DEMO = "--spring.profiles.active=demo";
  private static final String TOKEN = "gho_example";
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final String EXPLORER_TITLE = "<title>Bulla explorer</title>";

  private static RestTestClient http(ConfigurableApplicationContext app) {
    var port = app.getEnvironment().getProperty("local.server.port");
    return RestTestClient.bindToServer().baseUrl("http://localhost:" + port).build();
  }

  private static String secret() {
    byte[] bytes = new byte[32];
    RANDOM.nextBytes(bytes);
    return "--BULLA_MAIN_SECRET=" + Base64.getEncoder().encodeToString(bytes);
  }

  @Nested
  class The_env_profile {

    @Test
    void fails_fast_without_its_master_key() {
      var failure = catchThrowable(() -> Apps.start("env-no-secret", ENV));

      assertThat(failure)
          .rootCause()
          .isInstanceOf(BullaConfigurationException.class)
          .hasMessageContaining("key 'main': secret still contains an unresolved ${...}");
    }

    @Test
    void has_no_demo_endpoints_and_a_read_only_explorer() {
      try (var app = Apps.start("env-endpoints", ENV, secret())) {
        long id = app.getBean(ConnectionService.class).create("github", TOKEN);
        var http = http(app);

        assertThat(app.getBeanNamesForType(DemoController.class)).isEmpty();
        assertThat(app.getBeanNamesForType(DemoKeys.class)).isEmpty();
        http.post()
            .uri("/demo/connections/{id}/tamper", id)
            .header(ConnectionController.MARKER, "1")
            .exchange()
            .expectStatus()
            .isNotFound();
        http.get()
            .uri("/demo/connections/{id}/open-as/{otherId}", id, id)
            .exchange()
            .expectStatus()
            .isNotFound();
        http.get()
            .uri("/explorer/features")
            .exchange()
            .expectBody(Features.class)
            .isEqualTo(new Features(false));
        http.get()
            .uri("/")
            .exchange()
            .expectBody(String.class)
            .value(page -> assertThat(page).contains(EXPLORER_TITLE));
      }
    }

    @Test
    void opens_unsigned_tokens_and_shows_their_envelope_without_a_signer() {
      try (var app = Apps.start("env-unsigned", ENV, secret())) {
        long id = app.getBean(ConnectionService.class).create("github", TOKEN);
        var http = http(app);
        var unsigned = new WriterView(false, null, null);

        http.get()
            .uri("/connections/{id}/token", id)
            .exchange()
            .expectBody(OpenedToken.class)
            .isEqualTo(new OpenedToken(TOKEN, unsigned));
        http.get()
            .uri("/connections/{id}/envelope", id)
            .exchange()
            .expectBody()
            .jsonPath("$.writer")
            .isEqualTo(Map.of("signed", false))
            .jsonPath("$.slots[0].kid")
            .isEqualTo("main-2026");
      }
    }
  }

  @Nested
  @ExtendWith(OutputCaptureExtension.class)
  class The_demo_profile {

    @Test
    void logs_a_friendly_banner_with_the_first_curl_and_no_key_material(CapturedOutput output) {
      try (var app = Apps.start("demo-banner", DEMO)) {
        var port = app.getEnvironment().getProperty("local.server.port");

        assertThat(output)
            .contains(
                "Bulla demo: keys generated in memory for this run only:"
                    + " demo-main (LOCAL-HKDF-SHA256) + demo-kem (ML-KEM-768),"
                    + " signed by demo-app (ML-DSA-65)",
                "Explorer: http://localhost:" + port + "/",
                "curl -s -X POST localhost:"
                    + port
                    + "/connections -H 'Content-Type: application/json'"
                    + " -d '{\"provider\": \"github\", \"accessToken\": \"gho_example\"}'");
        var keys = app.getBean(DemoKeys.class);
        assertThat(output)
            .doesNotContain(
                Base64.getEncoder().encodeToString(keys.main().settings().requireBase64("secret")),
                keys.kem().settings().require("private-key"));
      }
    }

    @Test
    void serves_the_explorer_page_at_the_root() {
      try (var app = Apps.start("demo-page", DEMO)) {
        var page =
            http(app)
                .get()
                .uri("/")
                .exchange()
                .expectStatus()
                .isOk()
                .returnResult(String.class)
                .getResponseBody();

        assertThat(page).contains(EXPLORER_TITLE);
      }
    }

    @Test
    void listens_on_the_loopback_address_only() {
      try (var app = Apps.start("demo-loopback", DEMO)) {
        assertThat(app.getEnvironment().getProperty("server.address")).isEqualTo("127.0.0.1");
        var server = ((WebServerApplicationContext) app).getWebServer();

        http(app)
            .get()
            .uri("http://127.0.0.1:" + server.getPort() + "/explorer/features")
            .exchange()
            .expectStatus()
            .isOk();
      }
    }

    /**
     * The demo's own datasource, as application-demo.yml configures it (an H2 file and {@code
     * sql.init.mode: always}), only moved into a temporary directory: its envelopes outlive a
     * restart, and its keys don't.
     */
    @Test
    void keeps_its_envelopes_in_a_file_that_outlives_a_restart(@TempDir Path directory) {
      var database = "--example.demo-db=" + directory;
      long id;
      try (var before = Apps.startWithItsOwnDatabase(DEMO, database)) {
        assertThat(before.getEnvironment().getProperty("spring.datasource.url"))
            .isEqualTo("jdbc:h2:file:" + directory + "/connections");
        id = before.getBean(ConnectionService.class).create("github", TOKEN);
        assertThat(before.getBean(ConnectionService.class).accessToken(id)).contains(TOKEN);
      }
      try (var after = Apps.startWithItsOwnDatabase(DEMO, database)) {
        assertThat(after.getBean(ConnectionService.class).list())
            .containsExactly(new Listed(id, "github", "unreadable"));
      }
      assertThat(directory.resolve("connections.mv.db")).isRegularFile();
    }
  }
}
