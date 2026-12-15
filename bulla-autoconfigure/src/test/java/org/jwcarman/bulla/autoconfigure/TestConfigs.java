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
package org.jwcarman.bulla.autoconfigure;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.spi.KeySettings;

/** Key configurations built directly, for tests that supply their own {@code Bulla} bean. */
final class TestConfigs {

  private TestConfigs() {}

  static KeyConfig local(String name, String secret) {
    return new KeyConfig(
        name,
        "LOCAL-HKDF-SHA256",
        name + "-kid",
        KeyState.ACTIVE,
        Optional.empty(),
        List.of(),
        KeySettings.of(Map.of("secret", secret)));
  }
}
