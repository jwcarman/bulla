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

import org.jwcarman.bulla.Bulla;

/**
 * A flag for {@link Bulla#cbom}.
 *
 * <p>Without any flag the CBOM identifies keys only by their configuration entry names. It never
 * contains key material, whatever the flags: no secret, private key, seed or credential, and no
 * public key except as a fingerprint.
 */
public enum CbomOption {

  /**
   * Also lists each key's {@code kid} and, where a key or signer has one, its {@code
   * private-key-ref}. They can identify a key in its key service (an AWS KMS key ARN, for example),
   * so share a CBOM made with this flag only where the key ids themselves may go.
   */
  INCLUDE_KEY_REFS
}
