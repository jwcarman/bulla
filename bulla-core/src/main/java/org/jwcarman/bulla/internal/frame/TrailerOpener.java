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
package org.jwcarman.bulla.internal.frame;

import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;

/** Checks the trailer of a body being opened. */
public interface TrailerOpener extends Trailer {

  /** No trailer: an unsigned body. */
  static TrailerOpener none() {
    return NoTrailer.INSTANCE;
  }

  /** The trailer's length in bytes; 0 when there is none. */
  int length();

  /**
   * Checks {@code trailer}, exactly {@link #length()} bytes, against every byte fed so far.
   *
   * @throws EnvelopeOpenException if it does not authenticate
   * @throws BullaConfigurationException if an algorithm is missing from this runtime
   */
  void verify(byte[] trailer);
}
