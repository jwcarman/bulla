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

import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jwcarman.bulla.Ciphers;
import org.jwcarman.bulla.KeyAlgs;
import org.jwcarman.bulla.SignatureSchemes;

/**
 * What an inventory needs to know about one algorithm: what kind it is, how strong, and whether a
 * quantum computer threatens it. The names follow the algorithm properties of a CycloneDX 1.6 CBOM.
 *
 * @param id the algorithm id, as Bulla names it
 * @param primitive the CycloneDX primitive: {@code kem}, {@code ae}, {@code signature}, {@code
 *     kdf}, {@code mac} or {@code unknown}
 * @param parameterSet the parameter set or key size, or null
 * @param mode the block cipher mode, or null
 * @param functions what the algorithm does here, in CycloneDX's cryptoFunctions terms
 * @param classicalLevel roughly how many bits of work a classical attacker needs, or null
 * @param quantumLevel the NIST post-quantum security category (0 to 6), or null when it is not
 *     stated
 * @param oid the standard object identifier, or null where there is none
 * @param postQuantum whether this is one of the new post-quantum algorithms (ML-KEM, ML-DSA)
 * @param note a few words for the {@code algorithms} table
 */
record AlgorithmFacts(
    String id,
    String primitive,
    String parameterSet,
    String mode,
    List<String> functions,
    Integer classicalLevel,
    Integer quantumLevel,
    String oid,
    boolean postQuantum,
    String note) {

  /** The key layer's own algorithm, used by every envelope whatever is configured. */
  static final String HKDF_SHA256 = "HKDF-SHA256";

  /** The header MAC's algorithm, used by every envelope whatever is configured. */
  static final String HMAC_SHA256 = "HMAC-SHA256";

  private static final String SYMMETRIC = "symmetric, 256-bit key: quantum-safe";
  private static final String KEYGEN = "keygen";
  private static final String ENCRYPT = "encrypt";
  private static final String DECRYPT = "decrypt";
  private static final String TAG = "tag";
  private static final String SIGNATURE = "signature";

  private static final Map<String, AlgorithmFacts> KNOWN =
      Map.ofEntries(
          entry(
              new AlgorithmFacts(
                  KeyAlgs.LOCAL_HKDF_SHA256,
                  "kdf",
                  "256",
                  null,
                  List.of("keyderive", ENCRYPT, DECRYPT),
                  256,
                  5,
                  null,
                  false,
                  SYMMETRIC)),
          entry(kem(KeyAlgs.ML_KEM_768, "768", 192, 3, "2.16.840.1.101.3.4.4.2")),
          entry(kem(KeyAlgs.ML_KEM_1024, "1024", 256, 5, "2.16.840.1.101.3.4.4.3")),
          entry(
              new AlgorithmFacts(
                  Ciphers.AES_256_GCM,
                  "ae",
                  "256",
                  "gcm",
                  List.of(KEYGEN, ENCRYPT, DECRYPT, TAG),
                  256,
                  5,
                  "2.16.840.1.101.3.4.1.46",
                  false,
                  SYMMETRIC)),
          entry(
              new AlgorithmFacts(
                  Ciphers.CHACHA20_POLY1305,
                  "ae",
                  "256",
                  null,
                  List.of(KEYGEN, ENCRYPT, DECRYPT, TAG),
                  256,
                  5,
                  "1.2.840.113549.1.9.16.3.18",
                  false,
                  SYMMETRIC)),
          entry(dsa(SignatureSchemes.ML_DSA_44, "44", 128, 2, "2.16.840.1.101.3.4.3.17")),
          entry(dsa(SignatureSchemes.ML_DSA_65, "65", 192, 3, "2.16.840.1.101.3.4.3.18")),
          entry(dsa(SignatureSchemes.ML_DSA_87, "87", 256, 5, "2.16.840.1.101.3.4.3.19")),
          entry(
              new AlgorithmFacts(
                  HKDF_SHA256,
                  "kdf",
                  null,
                  null,
                  List.of("keyderive"),
                  null,
                  null,
                  "1.2.840.113549.1.9.16.3.28",
                  false,
                  "part of the format")),
          entry(
              new AlgorithmFacts(
                  HMAC_SHA256,
                  "mac",
                  null,
                  null,
                  List.of(TAG),
                  null,
                  null,
                  "1.2.840.113549.2.9",
                  false,
                  "part of the format")));

  /** Copies the functions. */
  AlgorithmFacts {
    functions = List.copyOf(functions);
  }

  /** The facts for an id; an id nobody here knows (from someone else's header) is "unknown". */
  static AlgorithmFacts of(String id) {
    return Optional.ofNullable(KNOWN.get(id))
        .orElseGet(() ->
            new AlgorithmFacts(
                id, "unknown", null, null, List.of(), null, null, null, false, "unknown"));
  }

  /** The badge {@code show} puts next to a slot or signature. */
  String badge() {
    return postQuantum ? "post-quantum" : "classical";
  }

  private static AlgorithmFacts kem(
      String id, String parameterSet, int classical, int quantum, String oid) {
    return new AlgorithmFacts(
        id,
        "kem",
        parameterSet,
        null,
        List.of(KEYGEN, "encapsulate", "decapsulate"),
        classical,
        quantum,
        oid,
        true,
        "post-quantum, NIST category " + quantum);
  }

  private static AlgorithmFacts dsa(
      String id, String parameterSet, int classical, int quantum, String oid) {
    return new AlgorithmFacts(
        id,
        SIGNATURE,
        parameterSet,
        null,
        List.of(KEYGEN, "sign", "verify"),
        classical,
        quantum,
        oid,
        true,
        "post-quantum, NIST category " + quantum);
  }

  private static Map.Entry<String, AlgorithmFacts> entry(AlgorithmFacts facts) {
    return Map.entry(facts.id(), facts);
  }
}
