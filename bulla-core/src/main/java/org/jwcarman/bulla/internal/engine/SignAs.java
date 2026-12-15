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
package org.jwcarman.bulla.internal.engine;

import java.util.Objects;

/** Whether, and as whom, a value being sealed is signed. */
public sealed interface SignAs {

  /**
   * Signed by the signing key of a signer identity of this service.
   *
   * @param name the identity's name
   */
  record Identity(String name) implements SignAs {

    /** Rejects a null name. */
    public Identity {
      Objects.requireNonNull(name, "name");
    }
  }

  /** Not signed. */
  record None() implements SignAs {}
}
