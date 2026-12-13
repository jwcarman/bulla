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
 * The result of {@link KeyWrapper#recoverKwk}.
 *
 * @param kwk the recovered 32-byte key-wrapping key; core closes it after use
 * @param kid the {@code kid} of the key that recovered it; informational only. Core ignores it (the
 *     slot's own {@code kid} is what is bound and matched). A wrapper may report the backend's
 *     actual key id here, for diagnostics; otherwise it returns {@code key.kid()}.
 * @param keyVersion the backend's key version, if it has one
 */
public record RecoveredKwk(Kwk kwk, String kid, Optional<String> keyVersion) {

  /** Rejects nulls. */
  public RecoveredKwk {
    Objects.requireNonNull(kwk, "kwk");
    Objects.requireNonNull(kid, "kid");
    Objects.requireNonNull(keyVersion, "keyVersion");
  }
}
