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
package org.jwcarman.bulla.internal.crypto;

import java.security.SecureRandom;

/** A {@link SecureRandom} view of an {@link Entropy}, so JDK primitives draw from our source. */
public final class EntropyRandom extends SecureRandom {

  private static final long serialVersionUID = 1L;

  private final transient Entropy entropy;

  /**
   * @param entropy the source every {@link #nextBytes} call draws from
   */
  public EntropyRandom(Entropy entropy) {
    this.entropy = entropy;
  }

  @Override
  public void nextBytes(byte[] bytes) {
    entropy.nextBytes(bytes);
  }
}
