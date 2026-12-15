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

import java.util.Objects;
import java.util.Optional;

/**
 * Which configured key opened an envelope.
 *
 * @param keyName the configured name of the key
 * @param keyVersion the key version the backend used to unwrap the data key, if it reports one
 */
public record OpenedBy(String keyName, Optional<String> keyVersion) {

  /** Rejects nulls. */
  public OpenedBy {
    Objects.requireNonNull(keyName, "keyName");
    Objects.requireNonNull(keyVersion, "keyVersion");
  }
}
