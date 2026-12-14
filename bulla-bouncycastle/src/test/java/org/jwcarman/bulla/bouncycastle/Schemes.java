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
package org.jwcarman.bulla.bouncycastle;

import java.util.List;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.jwcarman.bulla.spi.SignatureScheme;

/** The SLH-DSA schemes and the official key pairs the tests use. */
final class Schemes {

  static final String SIGGEN = "/acvp/slh-dsa-siggen.txt";
  static final String SIGVER = "/acvp/slh-dsa-sigver.txt";

  private static final Map<String, Map<String, String>> SIGGEN_BY_ALG =
      Records.read(SIGGEN).stream()
          .collect(Collectors.toMap(record -> record.get("alg"), Function.identity()));

  private Schemes() {}

  /** Every scheme this module registers, as {@link ServiceLoader} finds them. */
  static List<SignatureScheme> discovered() {
    return ServiceLoader.load(SignatureScheme.class).stream()
        .map(ServiceLoader.Provider::get)
        .filter(SlhDsaScheme.class::isInstance)
        .toList();
  }

  /** The scheme for {@code alg}. */
  static SlhDsaScheme byAlg(String alg) {
    return discovered().stream()
        .filter(scheme -> scheme.alg().equals(alg))
        .map(SlhDsaScheme.class::cast)
        .findFirst()
        .orElseThrow();
  }

  /** The raw public key of the ACVP sigGen case for {@code alg}. */
  static byte[] publicKey(String alg) {
    return Records.hex(SIGGEN_BY_ALG.get(alg).get("pk"));
  }

  /** The raw private key of the ACVP sigGen case for {@code alg}. */
  static byte[] privateKey(String alg) {
    return Records.hex(SIGGEN_BY_ALG.get(alg).get("sk"));
  }
}
