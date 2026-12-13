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

import java.util.List;
import java.util.Optional;
import org.jwcarman.bulla.Cipher;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.SignerConfig;

/**
 * What new envelopes use.
 *
 * @param cipher the data cipher
 * @param frameSize the frame size in bytes
 * @param keys the keys that each get a slot, in slot order; the first is the primary
 * @param signer the writer signer, if any
 */
public record Seal(
    Cipher cipher, int frameSize, List<KeyConfig> keys, Optional<SignerConfig> signer) {

  /** Copies the keys. */
  public Seal {
    keys = List.copyOf(keys);
  }
}
