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

import java.util.Optional;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.Writer;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.header.Header;

/**
 * An authenticated envelope header: the slot unwrapped, the header MAC and the commitment verified
 * and signature policy applied. The data key lives in its {@link Selection}, which this owns and
 * wipes on {@link #close()}. No component is an array, so the record's own equality and {@code
 * toString} are safe: {@link Selection} compares its key in constant time and never prints it.
 *
 * @param header the authenticated header
 * @param cipher the header's data cipher, enabled by policy
 * @param selection the slot that opened it, with the data key
 * @param writer the verified writer
 */
record Unwrapped(Header header, CheckedCipher cipher, Selection selection, Writer writer)
    implements AutoCloseable {

  /** The configured key whose slot opened the envelope. */
  KeyConfig openedWith() {
    return selection.key();
  }

  /** The key version the backend reported on recovery. */
  Optional<String> keyVersion() {
    return selection.keyVersion();
  }

  @Override
  public void close() {
    selection.close();
  }
}
