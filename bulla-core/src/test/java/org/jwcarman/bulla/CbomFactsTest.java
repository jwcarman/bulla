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
package org.jwcarman.bulla;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.SignatureSchemes;

class CbomFactsTest {

  /** Ids that live in the add-on modules, which core cannot reference. */
  private static final List<String> MODULE_IDS =
      List.of(
          "X-WING-DRAFT-11-SHA256",
          "HQC-128-20261012-SHA256",
          "HQC-192-20261012-SHA256",
          "HQC-256-20261012-SHA256",
          "SLH-DSA-SHA2-128s",
          "SLH-DSA-SHA2-128f",
          "SLH-DSA-SHA2-192s",
          "SLH-DSA-SHA2-192f",
          "SLH-DSA-SHA2-256s",
          "SLH-DSA-SHA2-256f",
          "SLH-DSA-SHAKE-128s",
          "SLH-DSA-SHAKE-128f",
          "SLH-DSA-SHAKE-192s",
          "SLH-DSA-SHAKE-192f",
          "SLH-DSA-SHAKE-256s",
          "SLH-DSA-SHAKE-256f",
          "AES-256-GCM",
          "HKDF-SHA256",
          "HKDF-SHA384",
          "HMAC-SHA256",
          "HMAC-SHA384");

  static Stream<String> shippedIds() throws IllegalAccessException {
    List<String> ids = new ArrayList<>();
    for (Class<?> holder : List.of(KeyAlgs.class, Ciphers.class, SignatureSchemes.class)) {
      for (Field field : holder.getDeclaredFields()) {
        if (Modifier.isPublic(field.getModifiers())
            && Modifier.isStatic(field.getModifiers())
            && field.getType() == String.class) {
          ids.add((String) field.get(null));
        }
      }
    }
    ids.addAll(MODULE_IDS);
    return ids.stream();
  }

  @ParameterizedTest
  @MethodSource("shippedIds")
  void every_shipped_id_has_facts(String id) {
    Optional<CbomFacts> facts = CbomFacts.of(id);

    assertThat(facts).isPresent();
    assertThat(facts.get().id()).isEqualTo(id);
    assertThat(facts.get().primitive()).isNotBlank();
    assertThat(facts.get().functions()).isNotEmpty();
  }

  @Test
  void x_wing_and_hqc_have_no_oid() {
    assertThat(CbomFacts.of("X-WING-DRAFT-11-SHA256").orElseThrow().oid()).isNull();
    assertThat(CbomFacts.of("HQC-128-20261012-SHA256").orElseThrow().oid()).isNull();
    assertThat(CbomFacts.of("HQC-192-20261012-SHA256").orElseThrow().oid()).isNull();
    assertThat(CbomFacts.of("HQC-256-20261012-SHA256").orElseThrow().oid()).isNull();
  }

  @Test
  void ml_kem_768_has_the_nist_oid() {
    CbomFacts facts = CbomFacts.of(KeyAlgs.ML_KEM_768).orElseThrow();

    assertThat(facts.oid()).isEqualTo("2.16.840.1.101.3.4.4.2");
    assertThat(facts.primitive()).isEqualTo("kem");
    assertThat(facts.quantumLevel()).isEqualTo(3);
  }

  @Test
  void an_unknown_id_has_no_facts() {
    assertThat(CbomFacts.of("NOT-AN-ALGORITHM")).isEmpty();
  }
}
