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
package org.jwcarman.bulla.example.hibernate;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.hibernate.BullaHibernate;
import org.jwcarman.mimeo.MimeoDatabase;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.client.RestClient;

@MimeoDatabase
@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = "bulla.keys.main.secret=" + Keys.MAIN)
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class PatientTest {

  @LocalServerPort int port;
  @Autowired JdbcTemplate jdbc;
  @Autowired BullaHibernate sealed;

  private RestClient clinic(String clinic) {
    return RestClient.builder()
        .baseUrl("http://localhost:" + port)
        .defaultHeader("X-Clinic", clinic)
        .build();
  }

  private PatientView admit(String clinic, String name, String ssn) {
    return clinic(clinic)
        .post()
        .uri("/patients")
        .body(Map.of("name", name, "ssn", ssn))
        .retrieve()
        .body(PatientView.class);
  }

  @Test
  void sealed_bindings_are_unchanged() {
    sealed.assertBindingsUnchanged();
  }

  @Test
  void a_patient_round_trips_and_the_column_holds_an_envelope() {
    var admitted = admit("north", "Ann", "123-45-6789");
    var fetched =
        clinic("north")
            .get()
            .uri("/patients/{id}", admitted.id())
            .retrieve()
            .body(PatientView.class);
    assertThat(fetched).isEqualTo(new PatientView(admitted.id(), "Ann", "123-45-6789"));
    var column =
        jdbc.queryForObject("select ssn from patient where id = ?", String.class, admitted.id());
    assertThat(column).startsWith("bulla").doesNotContain("123-45-6789");
  }

  @Test
  void another_clinic_cannot_read_the_patient() {
    UUID id = admit("north", "Ann", "123-45-6789").id();
    var status =
        clinic("south")
            .get()
            .uri("/patients/{id}", id)
            .exchange((request, response) -> response.getStatusCode());
    assertThat(status).isEqualTo(HttpStatus.NOT_FOUND);
  }

  @Test
  void the_history_shows_each_ssn_and_the_audit_table_holds_only_envelopes() {
    UUID id = admit("north", "Ann", "123-45-6789").id();
    clinic("north")
        .put()
        .uri("/patients/{id}/ssn", id)
        .contentType(MediaType.TEXT_PLAIN)
        .body("987-65-4321")
        .retrieve()
        .toBodilessEntity();

    var history =
        clinic("north")
            .get()
            .uri("/patients/{id}/history", id)
            .retrieve()
            .body(new ParameterizedTypeReference<List<PatientRevision>>() {});

    assertThat(history)
        .extracting(PatientRevision::ssn)
        .containsExactly("123-45-6789", "987-65-4321");
    var columns = jdbc.queryForList("select ssn from patient_aud where id = ?", String.class, id);
    assertThat(columns)
        .hasSize(2)
        .allSatisfy(
            column -> assertThat(column).startsWith("bulla").doesNotContain("123-45", "987-65"));
  }

  @Test
  void another_clinic_cannot_read_the_history() {
    UUID id = admit("north", "Ann", "123-45-6789").id();
    var status =
        clinic("south")
            .get()
            .uri("/patients/{id}/history", id)
            .exchange((request, response) -> response.getStatusCode());
    assertThat(status).isEqualTo(HttpStatus.NOT_FOUND);
  }
}
