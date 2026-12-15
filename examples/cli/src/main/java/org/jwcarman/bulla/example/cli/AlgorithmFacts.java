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

import java.util.Map;
import java.util.Optional;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.SignatureSchemes;

/**
 * What the {@code algorithms} table and the envelope drawing need to know about one algorithm: what
 * kind it is and a few words saying how strong it is. (The CBOM's much fuller description of each
 * algorithm comes from {@code Bulla.cbom()}.)
 *
 * @param id the algorithm id, as Bulla names it
 * @param primitive {@code kem}, {@code ae}, {@code signature}, {@code kdf}, {@code mac} or {@code
 *     unknown}
 * @param postQuantum whether this is one of the new post-quantum algorithms (ML-KEM, ML-DSA)
 * @param note a few words for the {@code algorithms} table
 */
record AlgorithmFacts(String id, String primitive, boolean postQuantum, String note) {

  /** The key layer's own algorithm, used by every envelope whatever is configured. */
  static final String HKDF_SHA256 = "HKDF-SHA256";

  /** The header MAC's algorithm, used by every envelope whatever is configured. */
  static final String HMAC_SHA256 = "HMAC-SHA256";

  private static final String SYMMETRIC = "symmetric: 256-bit key, quantum-safe";
  private static final String FORMAT = "symmetric: part of the format";

  private static final Map<String, AlgorithmFacts> KNOWN =
      Map.ofEntries(
          entry(new AlgorithmFacts(KeyAlgs.LOCAL_HKDF_SHA256, "kdf", false, SYMMETRIC)),
          entry(pq(KeyAlgs.ML_KEM_768, "kem", 3)),
          entry(pq(KeyAlgs.ML_KEM_1024, "kem", 5)),
          entry(new AlgorithmFacts(Ciphers.AES_256_GCM, "ae", false, SYMMETRIC)),
          entry(new AlgorithmFacts(Ciphers.CHACHA20_POLY1305, "ae", false, SYMMETRIC)),
          entry(pq(SignatureSchemes.ML_DSA_44, "signature", 2)),
          entry(pq(SignatureSchemes.ML_DSA_65, "signature", 3)),
          entry(pq(SignatureSchemes.ML_DSA_87, "signature", 5)),
          entry(new AlgorithmFacts(HKDF_SHA256, "kdf", false, FORMAT)),
          entry(new AlgorithmFacts(HMAC_SHA256, "mac", false, "part of the format")));

  /** The facts for an id; an id nobody here knows (from someone else's header) is "unknown". */
  static AlgorithmFacts of(String id) {
    return Optional.ofNullable(KNOWN.get(id))
        .orElseGet(() -> new AlgorithmFacts(id, "unknown", false, "unknown"));
  }

  /**
   * Which of three kinds an algorithm is, for the badge {@code show} draws. Only classical
   * asymmetric algorithms (RSA, elliptic curves) are what a quantum computer breaks; a 256-bit
   * symmetric algorithm is not.
   */
  enum Kind {
    /** A 256-bit symmetric algorithm: not broken by Shor's algorithm, so quantum-safe. */
    SYMMETRIC("symmetric"),
    /** One of the new post-quantum asymmetric algorithms: ML-KEM, ML-DSA. */
    POST_QUANTUM("post-quantum"),
    /**
     * A classical asymmetric algorithm, which a large quantum computer would break. Bulla 0.2.0
     * ships none (X-Wing is a hybrid with a post-quantum part); the badge is kept for them.
     */
    CLASSICAL("classical"),
    /** An algorithm this example knows nothing about, from someone else's header. */
    UNKNOWN("unknown");

    private final String badge;

    Kind(String badge) {
      this.badge = badge;
    }

    /** The word on the badge. */
    String badge() {
      return badge;
    }
  }

  /** What kind of algorithm this is. */
  Kind kind() {
    if (postQuantum) {
      return Kind.POST_QUANTUM;
    }
    return switch (primitive) {
      case "ae", "kdf", "mac" -> Kind.SYMMETRIC;
      default -> Kind.UNKNOWN;
    };
  }

  /** The badge {@code show} puts next to a slot or signature. */
  String badge() {
    return kind().badge();
  }

  private static AlgorithmFacts pq(String id, String primitive, int quantum) {
    return new AlgorithmFacts(id, primitive, true, "post-quantum: NIST category " + quantum);
  }

  private static Map.Entry<String, AlgorithmFacts> entry(AlgorithmFacts facts) {
    return Map.entry(facts.id(), facts);
  }
}
