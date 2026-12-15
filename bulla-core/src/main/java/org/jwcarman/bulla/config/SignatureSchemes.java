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

/**
 * The ids of the built-in signature schemes: pure ML-DSA (FIPS 204) with the empty context. Their
 * public keys are the raw FIPS 204 encodings (1312, 1952 and 2592 bytes) and their private keys the
 * 32-byte seed.
 */
public final class SignatureSchemes {

  /** ML-DSA-44: 2420-byte signatures. */
  public static final String ML_DSA_44 = "ML-DSA-44";

  /** ML-DSA-65: 3309-byte signatures. The usual choice. */
  public static final String ML_DSA_65 = "ML-DSA-65";

  /** ML-DSA-87: 4627-byte signatures. */
  public static final String ML_DSA_87 = "ML-DSA-87";

  private SignatureSchemes() {}
}
