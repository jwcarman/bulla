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

/** The ids of the key-wrapping algorithms Bulla ships. */
public final class KeyAlgs {

  /** A local 32-byte master key; a fresh KWK per slot by HKDF-SHA256. In {@code bulla-core}. */
  public static final String LOCAL_HKDF_SHA256 = "LOCAL-HKDF-SHA256";

  /** A local 32-byte master key; a fresh KWK per slot by HKDF-SHA384. In {@code bulla-core}. */
  public static final String LOCAL_HKDF_SHA384 = "LOCAL-HKDF-SHA384";

  /**
   * ML-KEM-768 (FIPS 203) with an HKDF-SHA256 key derivation: 1088-byte ciphertext per slot. In
   * {@code bulla-core}.
   */
  public static final String ML_KEM_768 = "ML-KEM-768-SHA256";

  /**
   * ML-KEM-1024 (FIPS 203) with an HKDF-SHA256 key derivation: 1568-byte ciphertext per slot. In
   * {@code bulla-core}.
   */
  public static final String ML_KEM_1024 = "ML-KEM-1024-SHA256";

  /**
   * ML-KEM-1024 (FIPS 203) with an HKDF-SHA384 key derivation and SHA-384 as the slot hash:
   * 1568-byte ciphertext per slot. The CNSA 2.0 key suite. In {@code bulla-core}.
   */
  public static final String ML_KEM_1024_SHA384 = "ML-KEM-1024-SHA384";

  /** AWS KMS symmetric keys. Needs the {@code bulla-aws-kms} module. */
  public static final String AWS_KMS_SHA256 = "AWS-KMS-SHA256";

  /** OpenBao Transit keys. Needs the {@code bulla-openbao} module. */
  public static final String OPENBAO_TRANSIT_SHA256 = "OPENBAO-TRANSIT-SHA256";

  /**
   * A key held in an HSM through PKCS#11: the HSM derives each slot's KWK with the NIST SP 800-108
   * counter-mode KDF over HMAC-SHA256. Needs the {@code bulla-pkcs11} module.
   */
  public static final String PKCS11_SP800_108_HMAC_SHA256 = "PKCS11-SP800-108-HMAC-SHA256";

  private KeyAlgs() {}
}
