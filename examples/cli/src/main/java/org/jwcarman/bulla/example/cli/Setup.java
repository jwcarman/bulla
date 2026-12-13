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
package org.jwcarman.bulla.example.cli;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import org.jwcarman.bulla.Ciphers;
import org.jwcarman.bulla.KeyAlgs;

/**
 * The choices the commands change, which in a real system would be a few lines of configuration:
 * the algorithm new envelopes are sealed with, the data cipher, the signature scheme (if any), and
 * which key algorithms are retired. Immutable; every change makes a new one, and {@link Workspace}
 * builds a new {@code Bulla} from it.
 *
 * @param sealAlg the key algorithm every new envelope gets a slot for
 * @param cipher the data cipher for new envelopes
 * @param signScheme the signature scheme new envelopes are signed with; empty for none
 * @param retired the retired key algorithms, and how far each is retired
 */
record Setup(
    String sealAlg, String cipher, Optional<String> signScheme, Map<String, Retirement> retired) {

  /**
   * Where every session starts: a local key, AES-256-GCM-SHA256, no signatures, nothing retired.
   */
  static final Setup START =
      new Setup(KeyAlgs.LOCAL_HKDF_SHA256, Ciphers.AES_256_GCM, Optional.empty(), Map.of());

  private static final String SEAL = "seal";
  private static final String CIPHER = "cipher";
  private static final String SIGN = "sign";
  private static final String RETIRED = "retired.";

  /** How far a key algorithm is retired. */
  enum Retirement {
    /** Its keys open old envelopes but never seal; what they protect is reported stale. */
    DECRYPT_ONLY,
    /** Nothing opens or seals with it. */
    FORBIDDEN
  }

  /** Copies the retirements, keeping their order. */
  Setup {
    retired = Collections.unmodifiableMap(new LinkedHashMap<>(retired));
  }

  Setup withSealAlg(String alg) {
    return new Setup(alg, cipher, signScheme, retired);
  }

  Setup withCipher(String id) {
    return new Setup(sealAlg, id, signScheme, retired);
  }

  Setup withSignScheme(Optional<String> scheme) {
    return new Setup(sealAlg, cipher, scheme, retired);
  }

  Setup retire(String alg, Retirement how) {
    var next = new LinkedHashMap<>(retired);
    next.put(alg, how);
    return new Setup(sealAlg, cipher, signScheme, next);
  }

  Setup enable(String alg) {
    var next = new LinkedHashMap<>(retired);
    next.remove(alg);
    return new Setup(sealAlg, cipher, signScheme, next);
  }

  /** How far an algorithm is retired, if at all. */
  Optional<Retirement> retirement(String alg) {
    return Optional.ofNullable(retired.get(alg));
  }

  /** The forbidden algorithms. */
  List<String> forbidden() {
    return retired.entrySet().stream()
        .filter(entry -> entry.getValue() == Retirement.FORBIDDEN)
        .map(Map.Entry::getKey)
        .toList();
  }

  /** The setup as properties: names and choices only, nothing secret. */
  Properties toProperties() {
    var properties = new Properties();
    properties.setProperty(SEAL, sealAlg);
    properties.setProperty(CIPHER, cipher);
    signScheme.ifPresent(scheme -> properties.setProperty(SIGN, scheme));
    retired.forEach((alg, how) -> properties.setProperty(RETIRED + alg, how.name()));
    return properties;
  }

  /**
   * A setup read back from {@link #toProperties()}. What is missing takes the starting value.
   *
   * @throws IllegalArgumentException if a retirement is neither {@code DECRYPT_ONLY} nor {@code
   *     FORBIDDEN}
   */
  static Setup fromProperties(Properties properties) {
    var retired = new LinkedHashMap<String, Retirement>();
    properties.stringPropertyNames().stream()
        .filter(name -> name.startsWith(RETIRED))
        .sorted()
        .forEach(name ->
            retired.put(
                name.substring(RETIRED.length()),
                Retirement.valueOf(properties.getProperty(name))));
    return new Setup(
        properties.getProperty(SEAL, START.sealAlg()),
        properties.getProperty(CIPHER, START.cipher()),
        Optional.ofNullable(properties.getProperty(SIGN)),
        retired);
  }
}
