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
package org.jwcarman.bulla.spi;

import java.util.Objects;
import java.util.Optional;

/**
 * A configured key, as handed to a {@link KeyWrapper}. It comes from configuration only, never from
 * envelope bytes.
 *
 * <p>For a key with a {@code private-key-ref} setting, core resolves the {@link PrivateKeyHolder}
 * that holds the reference once, at startup, and every {@code KeyRef} it hands a wrapper carries
 * it, so a wrapper that accepts {@code private-key-ref} decapsulates through {@link
 * PrivateKeyHolder#decapsulateHeld} and needs no holders of its own.
 *
 * @param name the configured name of the key
 * @param alg the algorithm id, matching {@link KeyWrapper#alg()}
 * @param kid the configured key id; written into slots and bound by core
 * @param settings backend-specific settings; its {@code toString} shows names only
 * @param privateKeyHolder the holder of the key's {@code private-key-ref}, empty when it has none
 */
public record KeyRef(
    String name,
    String alg,
    String kid,
    KeySettings settings,
    Optional<PrivateKeyHolder> privateKeyHolder) {

  /** Rejects nulls. */
  public KeyRef {
    Objects.requireNonNull(name, "name");
    Objects.requireNonNull(alg, "alg");
    Objects.requireNonNull(kid, "kid");
    Objects.requireNonNull(settings, "settings");
    Objects.requireNonNull(privateKeyHolder, "privateKeyHolder");
  }

  /**
   * A key with no private key holder.
   *
   * @param name the configured name of the key
   * @param alg the algorithm id, matching {@link KeyWrapper#alg()}
   * @param kid the configured key id; written into slots and bound by core
   * @param settings backend-specific settings; its {@code toString} shows names only
   * @throws NullPointerException if any argument is null
   */
  public KeyRef(String name, String alg, String kid, KeySettings settings) {
    this(name, alg, kid, settings, Optional.empty());
  }
}
