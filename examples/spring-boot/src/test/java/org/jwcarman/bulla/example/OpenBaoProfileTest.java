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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import java.io.IOException;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.HeaderView.SlotView;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.example.ConnectionController.ConnectionCreated;
import org.jwcarman.bulla.example.ConnectionController.NewConnection;
import org.jwcarman.bulla.example.ConnectionController.OpenedToken;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.web.context.WebApplicationContext;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/** The openbao profile end to end: OpenBao Transit as the key service, in a real OpenBao. */
@SpringBootTest
@ActiveProfiles("openbao")
@Testcontainers
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OpenBaoProfileTest {

  private static final String TOKEN = "gho_example-token";

  @Container static final OpenBaoContainer OPENBAO = new OpenBaoContainer();

  @Autowired private WebApplicationContext context;
  @Autowired private JdbcClient jdbc;

  private RestTestClient http;

  @BeforeAll
  static void createTheTransitKey() {
    OPENBAO.createTransitKey("bulla-example");
  }

  @DynamicPropertySource
  static void openBao(DynamicPropertyRegistry registry) {
    registry.add("bulla.openbao.address", OPENBAO::address);
    registry.add("VAULT_TOKEN", () -> OpenBaoContainer.ROOT_TOKEN);
  }

  @BeforeEach
  void setUp() {
    http = RestTestClient.bindToApplicationContext(context).build();
  }

  @Test
  void creates_reads_and_refreshes_a_connection() {
    var created =
        http.post()
            .uri("/connections")
            .contentType(MediaType.APPLICATION_JSON)
            .body(new NewConnection("github", TOKEN))
            .exchange()
            .expectStatus()
            .isEqualTo(HttpStatus.CREATED)
            .returnResult(ConnectionCreated.class)
            .getResponseBody();
    assertThat(created).isNotNull();

    var token =
        http.get()
            .uri("/connections/{id}/token", created.id())
            .exchange()
            .expectStatus()
            .isOk()
            .returnResult(OpenedToken.class)
            .getResponseBody();
    var report =
        http.post()
            .uri("/maintenance/refresh")
            .header(ConnectionController.MARKER, "1")
            .exchange()
            .expectStatus()
            .isOk()
            .returnResult(RefreshReport.class)
            .getResponseBody();
    var stored =
        jdbc.sql("select access_token from connection where id = :id")
            .param("id", created.id())
            .query(String.class)
            .single();

    assertThat(token).isEqualTo(new OpenedToken(TOKEN, WriterView.UNSIGNED));
    assertThat(report).isEqualTo(new RefreshReport(1, 1, 0, 0, 0, 0, 0, 0, List.of()));
    assertThat(Envelope.fromText(stored).header().slots())
        .extracting(SlotView::alg, SlotView::kid)
        .containsExactly(tuple("OPENBAO-AES-256-GCM-SHA256", "bao-example-2026"));
  }

  @Test
  void has_no_demo_endpoints() {
    assertThat(context.getBeanNamesForType(DemoController.class)).isEmpty();
    http.post()
        .uri("/demo/connections/{id}/tamper", 1)
        .header(ConnectionController.MARKER, "1")
        .exchange()
        .expectStatus()
        .isNotFound();
    http.get()
        .uri("/demo/connections/{id}/open-as/{otherId}", 1, 2)
        .exchange()
        .expectStatus()
        .isNotFound();
  }

  @Test
  void runs_the_image_compose_yaml_runs() throws IOException {
    var compose = Files.readString(Path.of("compose.yaml"), UTF_8);

    assertThat(compose).contains("image: " + OpenBaoContainer.IMAGE);
  }

  @Test
  void an_unreachable_openbao_is_key_service_unavailable() throws IOException {
    int closedPort;
    try (var socket = new ServerSocket(0)) {
      closedPort = socket.getLocalPort();
    }
    try (var app =
        Apps.start(
            "openbao-unreachable",
            "--spring.profiles.active=openbao",
            "--VAULT_TOKEN=" + OpenBaoContainer.ROOT_TOKEN,
            "--bulla.openbao.address=http://127.0.0.1:" + closedPort)) {
      var connections = app.getBean(ConnectionService.class);

      assertThatThrownBy(() -> connections.create("github", TOKEN))
          .isInstanceOf(KeyServiceUnavailableException.class);
    }
  }
}
