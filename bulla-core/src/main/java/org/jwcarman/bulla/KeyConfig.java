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
 *     {@code REQUIRED} when the key's wrapper seals with a public key (ML-KEM) and {@code OPTIONAL}
 *     otherwise (see {@code KeyWrapper.sealsWithPublicKey()})
 * @param equivalents other key ids that select this entry; only for wrappers that allow them, such
 *     as {@code AWS-KMS} multi-Region keys (see {@code KeyWrapper.allowsEquivalents()})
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
}
