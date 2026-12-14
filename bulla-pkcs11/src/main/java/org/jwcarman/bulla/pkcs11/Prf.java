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
package org.jwcarman.bulla.pkcs11;

/** The HMAC a token computes as the SP 800-108 PRF of one key wrapper. */
enum Prf {

  /** HMAC-SHA256, {@code CKM_SHA256_HMAC}. */
  HMAC_SHA256("HmacSHA256", "HMAC-SHA256", "CKM_SHA256_HMAC"),

  /** HMAC-SHA384, {@code CKM_SHA384_HMAC}. */
  HMAC_SHA384("HmacSHA384", "HMAC-SHA384", "CKM_SHA384_HMAC");

  /** The JCA {@code Mac} algorithm. */
  final String jca;

  /** The name in messages. */
  final String label;

  /** The PKCS#11 mechanism the token must offer. */
  final String mechanism;

  Prf(String jca, String label, String mechanism) {
    this.jca = jca;
    this.label = label;
    this.mechanism = mechanism;
  }
}
