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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.KeyAlgs;

/**
 * The choices the commands change, which in a real system would be a few lines of configuration:
 * the algorithm new envelopes are sealed with, the data cipher, the writer identity's keys and
 * which of them signs (if any), and which key algorithms are retired. Immutable; every change makes
 * a new one, and {@link Workspace} builds a new {@code Bulla} from it.
 *
 * <p>The writer is one identity whose key list grows: each signature scheme chosen with {@code
 * sign} adds its key, and the keys added before stay as earlier keys, so what they signed still
 * opens, is reported signer-stale, and is re-signed by {@code refresh} with the current key.
 *
 * @param sealAlg the key algorithm every new envelope gets a slot for
 * @param cipher the data cipher for new envelopes
 * @param signScheme the scheme of the writer's key that signs new envelopes; empty for none
 * @param signKeys the schemes of the writer identity's keys, in the order they were added; holds
 *     the signing scheme, if any
 * @param retired the retired key algorithms, and how far each is retired
 */
record Setup(
    String sealAlg,
    String cipher,
    Optional<String> signScheme,
    List<String> signKeys,
    Map<String, Retirement> retired) {

  /**
   * Where every session starts: a local key, AES-256-GCM-SHA256, no signatures, nothing retired.
   */
  static final Setup START =
      new Setup(
          KeyAlgs.LOCAL_HKDF_SHA256, Ciphers.AES_256_GCM, Optional.empty(), List.of(), Map.of());

  private static final String SEAL = "seal";
  private static final String CIPHER = "cipher";
  private static final String SIGN = "sign";
  private static final String SIGN_KEYS = "sign.keys";
  private static final String RETIRED = "retired.";

  /** How far a key algorithm is retired. */
  enum Retirement {
    /** Its keys open old envelopes but never seal; what they protect is reported stale. */
    DECRYPT_ONLY,
    /** Nothing opens or seals with it. */
    FORBIDDEN
  }

  /**
   * Copies the keys and the retirements, keeping their order.
   *
   * @throws IllegalArgumentException if a scheme is listed twice, or the signing scheme is not one
   *     of the writer's keys
   */
  Setup {
    signKeys = List.copyOf(signKeys);
    if (signKeys.stream().distinct().count() != signKeys.size()) {
      throw new IllegalArgumentException("a signature scheme is listed twice in " + SIGN_KEYS);
    }
    if (signScheme.isPresent() && !signKeys.contains(signScheme.get())) {
      throw new IllegalArgumentException(signScheme.get() + " signs, but is not in " + SIGN_KEYS);
    }
    retired = Collections.unmodifiableMap(new LinkedHashMap<>(retired));
  }

  Setup withSealAlg(String alg) {
    return new Setup(alg, cipher, signScheme, signKeys, retired);
  }

  Setup withCipher(String id) {
    return new Setup(sealAlg, id, signScheme, signKeys, retired);
  }

  /**
   * Signs with a scheme's key, adding it to the writer's keys if it is new; or, with empty, stops
   * signing and keeps the keys, so what they signed still opens.
   */
  Setup withSignScheme(Optional<String> scheme) {
    var keys = new ArrayList<>(signKeys);
    scheme.filter(chosen -> !keys.contains(chosen)).ifPresent(keys::add);
    return new Setup(sealAlg, cipher, scheme, keys, retired);
  }

  Setup retire(String alg, Retirement how) {
    var next = new LinkedHashMap<>(retired);
    next.put(alg, how);
    return new Setup(sealAlg, cipher, signScheme, signKeys, next);
  }

  Setup enable(String alg) {
    var next = new LinkedHashMap<>(retired);
    next.remove(alg);
    return new Setup(sealAlg, cipher, signScheme, signKeys, next);
  }

  /** The writer's earlier keys: every key but the one that signs. */
  List<String> earlierKeys() {
    return signKeys.stream().filter(scheme -> !signScheme.equals(Optional.of(scheme))).toList();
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
    if (!signKeys.isEmpty()) {
      properties.setProperty(SIGN_KEYS, String.join(",", signKeys));
    }
    retired.forEach((alg, how) -> properties.setProperty(RETIRED + alg, how.name()));
    return properties;
  }

  /**
   * A setup read back from {@link #toProperties()}. What is missing takes the starting value; a
   * setup kept before the writer's keys were listed has only its signing key.
   *
   * @throws IllegalArgumentException if a retirement is neither {@code DECRYPT_ONLY} nor {@code
   *     FORBIDDEN}, or the writer's keys are not as the constructor requires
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
    Optional<String> sign = Optional.ofNullable(properties.getProperty(SIGN));
    String keys = properties.getProperty(SIGN_KEYS);
    List<String> signKeys =
        keys == null ? sign.stream().toList() : Arrays.asList(keys.split(",", -1));
    return new Setup(
        properties.getProperty(SEAL, START.sealAlg()),
        properties.getProperty(CIPHER, START.cipher()),
        sign,
        signKeys,
        retired);
  }
}
