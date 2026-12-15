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

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.SignatureSchemes;

/**
 * What a cryptography bill of materials needs to know about one algorithm: what kind it is and how
 * strong. The names follow the algorithm properties of a CycloneDX 1.6 CBOM. The table covers every
 * id Bulla ships, in core and in the add-on modules, and the format's own algorithms; an id it does
 * not hold (from an add-on or a third party) has no facts.
 *
 * @param id the algorithm id, as Bulla names it
 * @param primitive the CycloneDX primitive: {@code kem}, {@code ae}, {@code signature}, {@code kdf}
 *     or {@code mac}
 * @param parameterSet the parameter set or key size, or null
 * @param mode the block cipher mode, or null
 * @param functions what the algorithm does here, in CycloneDX's cryptoFunctions terms
 * @param classicalLevel roughly how many bits of work a classical attacker needs, or null
 * @param quantumLevel the NIST post-quantum security category (0 to 6), or null when it is not
 *     stated
 * @param oid the standard object identifier, or null where no standard assigns one
 */
record CbomFacts(
    String id,
    String primitive,
    String parameterSet,
    String mode,
    List<String> functions,
    Integer classicalLevel,
    Integer quantumLevel,
    String oid) {

  private static final String KEM = "kem";
  private static final String AE = "ae";
  private static final String KDF = "kdf";
  private static final String MAC = "mac";
  private static final String SIGNATURE = "signature";
  private static final String GCM = "gcm";
  private static final String KEYGEN = "keygen";
  private static final String ENCRYPT = "encrypt";
  private static final String DECRYPT = "decrypt";
  private static final String TAG = "tag";
  private static final String KEYDERIVE = "keyderive";
  private static final String AES_256 = "256";

  private static final String ML_KEM_768_OID = "2.16.840.1.101.3.4.4.2";
  private static final String ML_KEM_1024_OID = "2.16.840.1.101.3.4.4.3";
  private static final String AES_256_GCM_OID = "2.16.840.1.101.3.4.1.46";
  private static final String CHACHA20_POLY1305_OID = "1.2.840.113549.1.9.16.3.18";
  private static final String HKDF_SHA256_OID = "1.2.840.113549.1.9.16.3.28";
  private static final String HKDF_SHA384_OID = "1.2.840.113549.1.9.16.3.29";
  private static final String HMAC_SHA256_OID = "1.2.840.113549.2.9";
  private static final String HMAC_SHA384_OID = "1.2.840.113549.2.10";

  private static final String AES_256_GCM_FORMAT = "AES-256-GCM";
  private static final String X_WING = "X-WING-DRAFT-11-SHA256";
  private static final String HKDF_SHA256 = "HKDF-SHA256";
  private static final String HKDF_SHA384 = "HKDF-SHA384";
  private static final String HMAC_SHA256 = "HMAC-SHA256";
  private static final String HMAC_SHA384 = "HMAC-SHA384";

  private static final Map<String, CbomFacts> KNOWN = known();

  /** Copies the functions. */
  CbomFacts {
    functions = List.copyOf(functions);
  }

  /** The facts for an id, or empty for an id this table does not hold. */
  static Optional<CbomFacts> of(String id) {
    return Optional.ofNullable(KNOWN.get(id));
  }

  private static Map<String, CbomFacts> known() {
    Map<String, CbomFacts> table = new HashMap<>();
    // The key layer's local wrappers: a fresh KWK per slot by HKDF from a 256-bit master key.
    add(table, kdf256(KeyAlgs.LOCAL_HKDF_SHA256));
    add(table, kdf256(KeyAlgs.LOCAL_HKDF_SHA384));
    // FIPS 203. The OIDs are the NIST CSOR registry's.
    add(table, kem(KeyAlgs.ML_KEM_768, "768", 192, 3, ML_KEM_768_OID));
    add(table, kem(KeyAlgs.ML_KEM_1024, "1024", 256, 5, ML_KEM_1024_OID));
    add(table, kem(KeyAlgs.ML_KEM_1024_SHA384, "1024", 256, 5, ML_KEM_1024_OID));
    // The add-on KEMs are drafts: no OID. X-Wing is ML-KEM-768 with X25519, so its quantum
    // category is ML-KEM-768's and its classical level is X25519's. HQC's categories are those of
    // its three parameter sets.
    add(table, kem(X_WING, "ML-KEM-768+X25519", 128, 3, null));
    add(table, kem("HQC-128-20261012-SHA256", "128", 128, 1, null));
    add(table, kem("HQC-192-20261012-SHA256", "192", 192, 3, null));
    add(table, kem("HQC-256-20261012-SHA256", "256", 256, 5, null));
    // Symmetric ciphers, and the wrappers of the KMS, vault and token modules, which wrap a key
    // with AES-256-GCM (or ChaCha20-Poly1305 on OpenBao) inside the service.
    add(table, cipher(Ciphers.AES_256_GCM, GCM, AES_256_GCM_OID));
    add(table, cipher(Ciphers.AES_256_GCM_SHA384, GCM, AES_256_GCM_OID));
    add(table, cipher(Ciphers.CHACHA20_POLY1305, null, CHACHA20_POLY1305_OID));
    add(table, cipher(AES_256_GCM_FORMAT, GCM, AES_256_GCM_OID));
    add(table, cipher(KeyAlgs.AWS_KMS_AES_256_GCM_SHA256, GCM, AES_256_GCM_OID));
    add(table, cipher(KeyAlgs.AWS_KMS_AES_256_GCM_SHA384, GCM, AES_256_GCM_OID));
    add(table, cipher(KeyAlgs.GCP_KMS_AES_256_GCM_SHA256, GCM, AES_256_GCM_OID));
    add(table, cipher(KeyAlgs.GCP_KMS_AES_256_GCM_SHA384, GCM, AES_256_GCM_OID));
    add(table, cipher(KeyAlgs.AZURE_KV_AES_256_GCM_SHA256, GCM, AES_256_GCM_OID));
    add(table, cipher(KeyAlgs.AZURE_KV_AES_256_GCM_SHA384, GCM, AES_256_GCM_OID));
    add(table, cipher(KeyAlgs.OPENBAO_AES_256_GCM_SHA256, GCM, AES_256_GCM_OID));
    add(table, cipher(KeyAlgs.OPENBAO_AES_256_GCM_SHA384, GCM, AES_256_GCM_OID));
    add(table, cipher(KeyAlgs.OPENBAO_CHACHA20_POLY1305_SHA256, null, CHACHA20_POLY1305_OID));
    // SP 800-108 counter-mode KDF with HMAC, inside the token: a standard with no OID of its own.
    add(table, kdf256(KeyAlgs.PKCS11_SP800_108_HMAC_SHA256));
    add(table, kdf256(KeyAlgs.PKCS11_SP800_108_HMAC_SHA384));
    // FIPS 204.
    add(table, dsa(SignatureSchemes.ML_DSA_44, "44", 128, 2, "2.16.840.1.101.3.4.3.17"));
    add(table, dsa(SignatureSchemes.ML_DSA_65, "65", 192, 3, "2.16.840.1.101.3.4.3.18"));
    add(table, dsa(SignatureSchemes.ML_DSA_87, "87", 256, 5, "2.16.840.1.101.3.4.3.19"));
    addSlhDsa(table);
    // The format's own algorithms, used by every envelope whatever is configured.
    add(table, format(HKDF_SHA256, KDF, KEYDERIVE, HKDF_SHA256_OID));
    add(table, format(HKDF_SHA384, KDF, KEYDERIVE, HKDF_SHA384_OID));
    add(table, format(HMAC_SHA256, MAC, TAG, HMAC_SHA256_OID));
    add(table, format(HMAC_SHA384, MAC, TAG, HMAC_SHA384_OID));
    return Map.copyOf(table);
  }

  /**
   * FIPS 205's twelve parameter sets. The NIST CSOR OIDs run 2.16.840.1.101.3.4.3.20 to .31: the
   * SHA2 sets first, then SHAKE; within each, 128, 192 then 256, each small ("s") then fast ("f").
   */
  private static void addSlhDsa(Map<String, CbomFacts> table) {
    List<String> families = List.of("SHA2", "SHAKE");
    List<Integer> sizes = List.of(128, 192, 256);
    List<Integer> categories = List.of(1, 3, 5);
    List<String> variants = List.of("s", "f");
    int arc = 20;
    for (String family : families) {
      for (int i = 0; i < sizes.size(); i++) {
        for (String variant : variants) {
          String parameterSet = family + "-" + sizes.get(i) + variant;
          add(
              table,
              dsa(
                  "SLH-DSA-" + parameterSet,
                  parameterSet,
                  sizes.get(i),
                  categories.get(i),
                  "2.16.840.1.101.3.4.3." + arc++));
        }
      }
    }
  }

  private static void add(Map<String, CbomFacts> table, CbomFacts facts) {
    table.put(facts.id(), facts);
  }

  private static CbomFacts kdf256(String id) {
    return new CbomFacts(id, KDF, AES_256, null, List.of(KEYDERIVE), 256, 5, null);
  }

  private static CbomFacts cipher(String id, String mode, String oid) {
    return new CbomFacts(
        id, AE, AES_256, mode, List.of(KEYGEN, ENCRYPT, DECRYPT, TAG), 256, 5, oid);
  }

  private static CbomFacts kem(
      String id, String parameterSet, int classical, int quantum, String oid) {
    return new CbomFacts(
        id,
        KEM,
        parameterSet,
        null,
        List.of(KEYGEN, "encapsulate", "decapsulate"),
        classical,
        quantum,
        oid);
  }

  private static CbomFacts dsa(
      String id, String parameterSet, int classical, int quantum, String oid) {
    return new CbomFacts(
        id,
        SIGNATURE,
        parameterSet,
        null,
        List.of(KEYGEN, "sign", "verify"),
        classical,
        quantum,
        oid);
  }

  private static CbomFacts format(String id, String primitive, String function, String oid) {
    return new CbomFacts(id, primitive, null, null, List.of(function), null, null, oid);
  }
}
