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

import java.io.IOException;
import java.io.OutputStream;

/**
 * Writes a value's plaintext into a streamed seal: the lambda of {@link ByteSealer#seal(Object,
 * OutputStream, BodyWriter)} and {@link ByteSealer#sealBody(Object, OutputStream, BodyWriter)}.
 * Bulla seals what it writes frame by frame and finishes the envelope when it returns; if it
 * throws, the envelope is never finished, and what reached the output must be discarded.
 *
 * <pre>{@code
 * Header header = sealer.seal(ref, out, body -> Files.copy(path, body));
 * }</pre>
 *
 * <p>Closing {@code body} is allowed and does nothing: Bulla finishes the body once this returns.
 */
@FunctionalInterface
public interface BodyWriter {

  /**
   * Writes the plaintext.
   *
   * @param body where the plaintext goes; never keep it past this call
   * @throws IOException if reading the source or writing fails; Bulla passes it through as it is
   */
  void write(OutputStream body) throws IOException;
}
