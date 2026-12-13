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

import java.util.List;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.HeaderView.SlotView;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * Key rotation as the README walks through it: the application runs with the demo profile, then
 * again with the demo-rotated profile added, against the same database.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class KeyRotationTest {

  private static final List<String> MAIN = List.of("main-2026");
  private static final List<String> NEXT = List.of("next-2026");

  private static ConfigurableApplicationContext start(String database, String profiles) {
    return SpringApplication.from(ExampleApplication::main)
        .run(
            "--server.port=0",
            "--spring.datasource.url=jdbc:h2:mem:" + database,
            "--spring.profiles.active=" + profiles)
        .getApplicationContext();
  }

  /** The kid of every slot, row by row. */
  private static List<List<String>> kids(ConfigurableApplicationContext app) {
    return app
        .getBean(JdbcClient.class)
        .sql("select access_token from connection order by id")
        .query(String.class)
        .stream()
        .map(text -> Envelope.header(Envelope.fromText(text)).slots())
        .map(slots -> slots.stream().map(SlotView::kid).toList())
        .toList();
  }

  @Test
  void rewrap_moves_every_row_onto_the_new_key() {
    try (var before = start("rotation", "demo")) {
      var connections = before.getBean(ConnectionService.class);
      long github = connections.create("github", "gho_token");
      long slack = connections.create("slack", "xoxb-token");

      try (var after = start("rotation", "demo,demo-rotated")) {
        var rotated = after.getBean(ConnectionService.class);
        assertThat(kids(after)).containsExactly(MAIN, MAIN);

        assertThat(rotated.rewrapStale()).isEqualTo(new RewrapReport(2, 2));

        assertThat(kids(after)).containsExactly(NEXT, NEXT);
        assertThat(rotated.accessToken(github)).contains("gho_token");
        assertThat(rotated.accessToken(slack)).contains("xoxb-token");
        assertThat(rotated.rewrapStale()).isEqualTo(new RewrapReport(2, 0));
      }
    }
  }

  @Test
  void the_openbao_profile_starts_without_calling_openbao() {
    try (var app = start("openbao", "openbao")) {
      assertThat(app.getBean(Bulla.class)).isNotNull();
    }
  }
}
