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
package org.jwcarman.bulla.internal.wrappers;

import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.spi.KeyWrapper;

/** Built-in key wrappers that draw from a test {@link Entropy}, for other test packages. */
public final class SeededWrappers {

  private SeededWrappers() {}

  public static KeyWrapper local(Entropy entropy) {
    return new LocalHkdfKeyWrapper(entropy);
  }

  public static KeyWrapper localSha384(Entropy entropy) {
    return LocalHkdfKeyWrapper.sha384(entropy);
  }

  /**
   * {@code ML-KEM-768-SHA256}, drawing each encapsulation's 32 random bytes from {@code entropy}.
   */
  public static KeyWrapper kem768(Entropy entropy) {
    return new MlKemKeyWrapper.Kem768(entropy);
  }

  /**
   * {@code ML-KEM-1024-SHA256}, drawing each encapsulation's 32 random bytes from {@code entropy}.
   */
  public static KeyWrapper kem1024(Entropy entropy) {
    return new MlKemKeyWrapper.Kem1024(entropy);
  }

  /**
   * {@code ML-KEM-1024-SHA384}, drawing each encapsulation's 32 random bytes from {@code entropy}.
   */
  public static KeyWrapper kem1024Sha384(Entropy entropy) {
    return new MlKemKeyWrapper.Kem1024Sha384(entropy);
  }
}
