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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.HeaderView.SlotView;
import org.jwcarman.bulla.RefusedException;
import org.jwcarman.bulla.example.ConnectionController.ConnectionCreated;
import org.jwcarman.bulla.example.ConnectionController.NewConnection;
import org.jwcarman.bulla.example.ConnectionController.OpenedToken;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.web.context.WebApplicationContext;

@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:connections")
@ActiveProfiles("demo")
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ConnectionsTest {

  private static final String GITHUB = "github";
  private static final String GITHUB_TOKEN = "gho_example-github-token";
  private static final String SLACK_TOKEN = "xoxb-example-slack-token";

  @Autowired private WebApplicationContext context;
  @Autowired private ConnectionService connections;
  @Autowired private JdbcClient jdbc;

  private RestTestClient http;

  @BeforeEach
  void setUp() {
    jdbc.sql("delete from connection").update();
    http = RestTestClient.bindToApplicationContext(context).build();
  }

  private long create(String provider, String token) {
    var created =
        http.post()
            .uri("/connections")
            .contentType(MediaType.APPLICATION_JSON)
            .body(new NewConnection(provider, token))
            .exchange()
            .expectStatus()
            .isEqualTo(HttpStatus.CREATED)
            .returnResult(ConnectionCreated.class)
            .getResponseBody();
    assertThat(created).isNotNull();
    return created.id();
  }

  private String storedToken(long id) {
    return jdbc.sql("select access_token from connection where id = :id")
        .param("id", id)
        .query(String.class)
        .single();
  }

  @Nested
  class Round_trip {

    @Test
    void reads_back_the_token_it_stored() {
      long id = create(GITHUB, GITHUB_TOKEN);

      var token =
          http.get()
              .uri("/connections/{id}/token", id)
              .exchange()
              .expectStatus()
              .isOk()
              .returnResult(OpenedToken.class)
              .getResponseBody();

      assertThat(token)
          .isEqualTo(new OpenedToken(GITHUB_TOKEN, new WriterView(true, "demo-app", "ML-DSA-65")));
    }

    @Test
    void stores_the_token_sealed_in_text_form() {
      long id = create(GITHUB, GITHUB_TOKEN);

      assertThat(storedToken(id)).startsWith("bulla1.").doesNotContain(GITHUB_TOKEN);
    }

    @Test
    void seals_with_the_keys_the_demo_profile_generates() {
      long id = create(GITHUB, GITHUB_TOKEN);

      var slots = Envelope.fromText(storedToken(id)).header().slots();

      assertThat(slots).extracting(SlotView::kid).containsExactly("demo-main", "demo-kem");
    }

    @Test
    void answers_not_found_for_an_unknown_connection() {
      http.get().uri("/connections/{id}/token", 404).exchange().expectStatus().isNotFound();
    }
  }

  @Nested
  class Context_binding {

    @Test
    void a_token_copied_onto_another_row_does_not_open() {
      long github = create(GITHUB, GITHUB_TOKEN);
      long slack = create("slack", SLACK_TOKEN);
      jdbc.sql("update connection set access_token = :token where id = :id")
          .param("token", storedToken(github))
          .param("id", slack)
          .update();

      assertThatThrownBy(() -> connections.accessToken(slack))
          .isExactlyInstanceOf(RefusedException.class);
    }
  }

  @Nested
  class Refresh {

    @Test
    void leaves_current_rows_alone() {
      long id = create(GITHUB, GITHUB_TOKEN);
      String before = storedToken(id);

      var report =
          http.post()
              .uri("/maintenance/refresh")
              .header(ConnectionController.MARKER, "1")
              .exchange()
              .expectStatus()
              .isOk()
              .returnResult(RefreshReport.class)
              .getResponseBody();

      assertThat(report).isEqualTo(new RefreshReport(1, 1, 0, 0, 0, 0, 0, 0, List.of()));
      assertThat(storedToken(id)).isEqualTo(before);
    }
  }

  @Nested
  class Invalid_requests {

    static Stream<NewConnection> incomplete() {
      return Stream.of(
          new NewConnection(null, GITHUB_TOKEN),
          new NewConnection(" ", GITHUB_TOKEN),
          new NewConnection(GITHUB, null),
          new NewConnection(GITHUB, ""));
    }

    @ParameterizedTest
    @MethodSource("incomplete")
    void are_refused_with_bad_request(NewConnection connection) {
      http.post()
          .uri("/connections")
          .contentType(MediaType.APPLICATION_JSON)
          .body(connection)
          .exchange()
          .expectStatus()
          .isBadRequest();

      assertThat(jdbc.sql("select count(*) from connection").query(Long.class).single()).isZero();
    }
  }
}
