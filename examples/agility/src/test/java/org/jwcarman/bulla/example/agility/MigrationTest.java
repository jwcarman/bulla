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
package org.jwcarman.bulla.example.agility;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import org.cyclonedx.exception.ParseException;
import org.cyclonedx.model.Property;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.jwcarman.bulla.example.agility.Migration.Report;
import org.jwcarman.bulla.example.agility.RecordController.Created;
import org.jwcarman.bulla.example.agility.RecordController.RecordSummary;
import org.jwcarman.bulla.example.agility.RecordController.RecordView;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * The walk-through end to end, over HTTP: OpenBao Transit in a real OpenBao, then the build host's
 * SoftHSM token over PKCS#11. Each stage is a fresh application, started with that stage's profile,
 * on the same record directory, as a change of profile and a restart is in the example.
 */
@Testcontainers
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class MigrationTest {

  private static final MediaType CYCLONEDX_JSON =
      MediaType.parseMediaType("application/vnd.cyclonedx+json");

  @Container static final OpenBaoContainer OPENBAO = new OpenBaoContainer();

  private static SoftHsm hsm;

  @TempDir private Path data;

  @BeforeAll
  static void createTheToken() throws IOException, GeneralSecurityException {
    hsm = SoftHsm.token();
  }

  @Test
  void records_written_under_openbao_open_after_moving_to_the_hsm() {
    List<String> ids;
    try (var openbao = stage("openbao", OPENBAO.arguments())) {
      ids = List.of(openbao.write("first"), openbao.write("second"));
    }

    try (var moving = stage("moving", OPENBAO.arguments())) {
      assertThat(ids.stream().map(moving::read).toList())
          .containsExactly(
              new RecordView(ids.get(0), "first", List.of("openbao"), true),
              new RecordView(ids.get(1), "second", List.of("openbao"), true));
    }
  }

  @Test
  void moving_reports_old_records_stale_and_new_ones_current() {
    String old;
    try (var openbao = stage("openbao", OPENBAO.arguments())) {
      old = openbao.write("old");
    }

    try (var moving = stage("moving", OPENBAO.arguments())) {
      var fresh = moving.write("new");

      assertThat(moving.list())
          .extracting(RecordSummary::id, RecordSummary::keys, RecordSummary::stale)
          .containsExactly(
              tuple(old, List.of("openbao"), true), tuple(fresh, List.of("hsm"), false));
    }
  }

  @Test
  void migrate_rewraps_every_stale_record_onto_the_hsm() {
    try (var openbao = stage("openbao", OPENBAO.arguments())) {
      openbao.write("one");
      openbao.write("two");
    }

    try (var moving = stage("moving", OPENBAO.arguments())) {
      moving.write("three");

      assertThat(moving.migrate()).isEqualTo(new Report(2, 1, 0));
      assertThat(moving.list())
          .extracting(RecordSummary::keys, RecordSummary::stale)
          .containsOnly(tuple(List.of("hsm"), false))
          .hasSize(3);
      assertThat(moving.list().stream().map(summary -> moving.read(summary.id()).text()))
          .containsExactly("one", "two", "three");
    }
  }

  @Test
  void a_second_migrate_moves_nothing() {
    try (var openbao = stage("openbao", OPENBAO.arguments())) {
      openbao.write("one");
      openbao.write("two");
    }

    try (var moving = stage("moving", OPENBAO.arguments())) {
      moving.write("three");
      moving.migrate();

      assertThat(moving.migrate()).isEqualTo(new Report(0, 3, 0));
    }
  }

  @Test
  void every_record_opens_with_openbao_forbidden() {
    List<String> ids = new ArrayList<>();
    // Its own server, so stopping it leaves the other tests theirs.
    try (var server = new OpenBaoContainer()) {
      server.start();
      try (var openbao = stage("openbao", server.arguments())) {
        ids.add(openbao.write("one"));
        ids.add(openbao.write("two"));
      }
      try (var moving = stage("moving", server.arguments())) {
        ids.add(moving.write("three"));
        moving.migrate();
      }
      server.stop();

      try (var forbidden = stage("hsm", List.of())) {
        assertThat(ids.stream().map(forbidden::read).toList())
            .containsExactly(
                new RecordView(ids.get(0), "one", List.of("hsm"), false),
                new RecordView(ids.get(1), "two", List.of("hsm"), false),
                new RecordView(ids.get(2), "three", List.of("hsm"), false));
      }
    }
  }

  @Test
  void the_list_marks_a_record_it_cannot_open_and_lists_the_rest() {
    String stranded;
    try (var openbao = stage("openbao", OPENBAO.arguments())) {
      stranded = openbao.write("never migrated");
    }
    String moved;
    try (var moving = stage("moving", OPENBAO.arguments())) {
      moved = moving.write("on the hsm");
    }

    try (var forbidden = stage("hsm", List.of())) {
      assertThat(forbidden.list())
          .containsExactly(
              new RecordSummary(stranded, null, null, "envelope could not be opened"),
              new RecordSummary(moved, List.of("hsm"), false, null));
    }
  }

  @Test
  void serves_the_cbom_over_http_showing_both_custodies_while_moving() throws ParseException {
    try (var moving = stage("moving", OPENBAO.arguments())) {
      var body =
          moving
              .http
              .get()
              .uri("/actuator/bulla/cbom")
              .exchange()
              .expectStatus()
              .isOk()
              .expectHeader()
              .contentType(CYCLONEDX_JSON)
              .returnResult(byte[].class)
              .getResponseBody();

      var bom = new JsonParser().parse(body);

      assertThat(bom.getSpecVersion()).isEqualTo("1.6");
      assertThat(
              bom.getComponents().stream()
                  .filter(component -> component.getProperties() != null)
                  .flatMap(component -> component.getProperties().stream())
                  .filter(property -> "bulla:custody".equals(property.getName()))
                  .map(Property::getValue))
          .contains("openbao", "pkcs11");
    }
  }

  /**
   * Starts the application with a stage's profile on this test's record directory, with the token's
   * settings and {@code openbao}'s, if the stage uses OpenBao.
   */
  private Stage stage(String profile, List<String> openbao) {
    List<String> args = new ArrayList<>();
    // Bound to the address the client calls: on all interfaces, the random port can match one
    // Docker forwards on 127.0.0.1 for an OpenBao container, and a call meant for the app reaches
    // OpenBao instead (it answers 404).
    args.add("--server.address=127.0.0.1");
    args.add("--server.port=0");
    args.add("--spring.profiles.active=" + profile);
    args.add("--agility.data=" + data);
    args.addAll(hsm.arguments());
    args.addAll(openbao);
    var app =
        SpringApplication.from(AgilityApplication::main)
            .run(args.toArray(String[]::new))
            .getApplicationContext();
    return new Stage(app);
  }

  /** One running stage, called over HTTP as the walk-through calls it. */
  private static final class Stage implements AutoCloseable {

    private final ConfigurableApplicationContext app;
    private final RestTestClient http;

    Stage(ConfigurableApplicationContext app) {
      this.app = app;
      this.http =
          RestTestClient.bindToServer()
              .baseUrl("http://127.0.0.1:" + app.getEnvironment().getProperty("local.server.port"))
              .build();
    }

    String write(String text) {
      var created =
          http.post()
              .uri("/records")
              .contentType(MediaType.TEXT_PLAIN)
              .body(text)
              .exchange()
              .expectStatus()
              .isEqualTo(HttpStatus.CREATED)
              .returnResult(Created.class)
              .getResponseBody();
      assertThat(created).isNotNull();
      return created.id();
    }

    RecordView read(String id) {
      return http.get()
          .uri("/records/{id}", id)
          .exchange()
          .expectStatus()
          .isOk()
          .returnResult(RecordView.class)
          .getResponseBody();
    }

    List<RecordSummary> list() {
      return List.of(
          http.get()
              .uri("/records")
              .exchange()
              .expectStatus()
              .isOk()
              .returnResult(RecordSummary[].class)
              .getResponseBody());
    }

    Report migrate() {
      return http.post()
          .uri("/migrate")
          .exchange()
          .expectStatus()
          .isOk()
          .returnResult(Report.class)
          .getResponseBody();
    }

    @Override
    public void close() {
      app.close();
    }
  }
}
