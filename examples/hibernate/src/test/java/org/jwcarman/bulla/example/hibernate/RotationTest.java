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

import java.util.Map;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.hibernate.BullaHibernate;
import org.jwcarman.bulla.hibernate.RefreshBatch;
import org.jwcarman.mimeo.MimeoDatabase;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.client.RestClient;

/** After a rotation the main key only opens; the sweep reseals what it sealed under the next. */
@MimeoDatabase
@ActiveProfiles("rotated")
@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {"bulla.keys.main.secret=" + Keys.MAIN, "bulla.keys.next.secret=" + Keys.NEXT})
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RotationTest {

  @LocalServerPort int port;
  @Autowired JdbcTemplate jdbc;
  @Autowired BullaHibernate sealed;
  @Autowired Bulla bulla;

  @Test
  void the_sweep_refreshes_after_a_key_rotation() {
    var north =
        RestClient.builder()
            .baseUrl("http://localhost:" + port)
            .defaultHeader("X-Clinic", "north")
            .build();
    var admitted =
        north
            .post()
            .uri("/patients")
            .body(Map.of("name", "Ann", "ssn", "123-45-6789"))
            .retrieve()
            .body(PatientView.class);
    var kind = sealed.kind(Patient.class, "ssn");
    var key = sealed.rowKey(Patient.class, admitted.id(), "north");
    var beforeRotation =
        Bulla.builder()
            .deployment("example")
            .key(KeyConfig.local("main", "main-2026", Keys.MAIN))
            .build();
    var old = beforeRotation.sealer(kind).seal(key, "123-45-6789").text();
    jdbc.update("update patient set ssn = ? where id = ?", old, admitted.id());

    var batch = north.post().uri("/patients/refresh").retrieve().body(RefreshBatch.class);

    assertThat(batch.replaced()).isEqualTo(1);
    assertThat(batch.after()).isEmpty();
    var column =
        jdbc.queryForObject("select ssn from patient where id = ?", String.class, admitted.id());
    assertThat(bulla.opener(kind).open(key, Envelope.fromText(column)).staleness())
        .isInstanceOf(Staleness.Current.class);
    assertThat(north.get().uri("/patients/{id}", admitted.id()).retrieve().body(PatientView.class))
        .isEqualTo(new PatientView(admitted.id(), "Ann", "123-45-6789"));
  }

  @Test
  void the_next_batch_starts_after_the_id_given() {
    var south =
        RestClient.builder()
            .baseUrl("http://localhost:" + port)
            .defaultHeader("X-Clinic", "south")
            .build();
    var admitted =
        south
            .post()
            .uri("/patients")
            .body(Map.of("name", "Bo", "ssn", "987-65-4321"))
            .retrieve()
            .body(PatientView.class);

    var batch =
        south
            .post()
            .uri("/patients/refresh?after={after}", admitted.id())
            .retrieve()
            .body(RefreshBatch.class);

    assertThat(batch.current()).isZero();
    assertThat(batch.after()).isEmpty();
  }
}
