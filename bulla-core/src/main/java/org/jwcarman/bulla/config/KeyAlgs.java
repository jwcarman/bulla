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
package org.jwcarman.bulla.config;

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

  /**
   * AWS KMS symmetric keys, which wrap each slot's KWK with AES-256-GCM. Needs the {@code
   * bulla-aws-kms} module.
   */
  public static final String AWS_KMS_AES_256_GCM_SHA256 = "AWS-KMS-AES-256-GCM-SHA256";

  /**
   * {@link #AWS_KMS_AES_256_GCM_SHA256} with SHA-384 as the slot hash: for CNSA 2.0. Needs the
   * {@code bulla-aws-kms} module.
   */
  public static final String AWS_KMS_AES_256_GCM_SHA384 = "AWS-KMS-AES-256-GCM-SHA384";

  /**
   * Google Cloud KMS symmetric keys, which wrap each slot's KWK with AES-256-GCM. Needs the {@code
   * bulla-gcp-kms} module.
   */
  public static final String GCP_KMS_AES_256_GCM_SHA256 = "GCP-KMS-AES-256-GCM-SHA256";

  /**
   * {@link #GCP_KMS_AES_256_GCM_SHA256} with SHA-384 as the slot hash: for CNSA 2.0. Needs the
   * {@code bulla-gcp-kms} module.
   */
  public static final String GCP_KMS_AES_256_GCM_SHA384 = "GCP-KMS-AES-256-GCM-SHA384";

  /**
   * Azure Key Vault and Managed HSM keys, which wrap each slot's KWK with AES-256-GCM. Needs the
   * {@code bulla-azure-keyvault} module.
   */
  public static final String AZURE_KV_AES_256_GCM_SHA256 = "AZURE-KV-AES-256-GCM-SHA256";

  /**
   * {@link #AZURE_KV_AES_256_GCM_SHA256} with SHA-384 as the slot hash: for CNSA 2.0. Needs the
   * {@code bulla-azure-keyvault} module.
   */
  public static final String AZURE_KV_AES_256_GCM_SHA384 = "AZURE-KV-AES-256-GCM-SHA384";

  /** OpenBao Transit {@code aes256-gcm96} keys. Needs the {@code bulla-openbao} module. */
  public static final String OPENBAO_AES_256_GCM_SHA256 = "OPENBAO-AES-256-GCM-SHA256";

  /**
   * {@link #OPENBAO_AES_256_GCM_SHA256} with SHA-384 as the slot hash: for CNSA 2.0. Needs the
   * {@code bulla-openbao} module.
   */
  public static final String OPENBAO_AES_256_GCM_SHA384 = "OPENBAO-AES-256-GCM-SHA384";

  /** OpenBao Transit {@code chacha20-poly1305} keys. Needs the {@code bulla-openbao} module. */
  public static final String OPENBAO_CHACHA20_POLY1305_SHA256 = "OPENBAO-CHACHA20-POLY1305-SHA256";

  /**
   * A key held in an HSM through PKCS#11: the HSM derives each slot's KWK with the NIST SP 800-108
   * counter-mode KDF over HMAC-SHA256. Needs the {@code bulla-pkcs11} module.
   */
  public static final String PKCS11_SP800_108_HMAC_SHA256 = "PKCS11-SP800-108-HMAC-SHA256";

  /**
   * {@link #PKCS11_SP800_108_HMAC_SHA256} over HMAC-SHA384, with SHA-384 as the slot hash: for CNSA
   * 2.0. Needs the {@code bulla-pkcs11} module.
   */
  public static final String PKCS11_SP800_108_HMAC_SHA384 = "PKCS11-SP800-108-HMAC-SHA384";

  private KeyAlgs() {}
}
