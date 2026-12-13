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

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import org.jwcarman.bulla.spi.KeySettings;

/**
 * One entry of the key allowlist.
 *
 * @param name the configuration entry name, used in messages and to select sealing keys
 * @param alg the algorithm id of the {@code KeyWrapper} that handles the key
 * @param kid the permanent key id written into slots; at most 2048 UTF-8 bytes
 * @param state whether the key may seal
 * @param signatures whether envelopes opened by this key must be signed; empty means the default,
 *     {@code REQUIRED} for ML-KEM keys and {@code OPTIONAL} otherwise
 * @param equivalents other key ids that select this entry; only for {@code AWS-KMS} multi-Region
 *     keys
 * @param settings backend settings, which may hold secrets and are never printed
 */
public record KeyConfig(
    String name,
    String alg,
    String kid,
    KeyState state,
    Optional<SignaturePolicy> signatures,
    List<String> equivalents,
    KeySettings settings) {

  private static final String AWS_ALG = "AWS-KMS";
  private static final String ML_KEM_PREFIX = "ML-KEM-";

  /** Rejects nulls and copies the equivalents. */
  public KeyConfig {
    Objects.requireNonNull(name, "name");
    Objects.requireNonNull(alg, "alg");
    Objects.requireNonNull(kid, "kid");
    Objects.requireNonNull(state, "state");
    Objects.requireNonNull(signatures, "signatures");
    equivalents = List.copyOf(Objects.requireNonNull(equivalents, "equivalents"));
    Objects.requireNonNull(settings, "settings");
  }

  /**
   * Returns whether this key may list {@link #equivalents()}: only {@code AWS-KMS} multi-Region
   * keys may.
   *
   * @return true for an {@code AWS-KMS} key
   */
  public boolean allowsEquivalents() {
    return AWS_ALG.equals(alg);
  }

  /**
   * Returns whether this is an ML-KEM key.
   *
   * @return true for {@code ML-KEM-768} and {@code ML-KEM-1024}
   */
  public boolean isMlKem() {
    return alg.startsWith(ML_KEM_PREFIX);
  }

  /**
   * Returns the signature policy in force: the explicit setting, else {@code REQUIRED} for ML-KEM
   * keys and {@code OPTIONAL} for the rest.
   *
   * @return the signature policy
   */
  public SignaturePolicy effectiveSignatures() {
    return signatures.orElse(isMlKem() ? SignaturePolicy.REQUIRED : SignaturePolicy.OPTIONAL);
  }
}
