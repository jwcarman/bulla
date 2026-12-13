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

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import org.jwcarman.bulla.internal.crypto.Entropy;

/**
 * Entropy that hands out exactly the given values, in order: each draw must ask for the next
 * value's length, so a vector's random fields are proven to be exactly what sealing consumed.
 */
final class ScriptedEntropy implements Entropy {

  private final Deque<byte[]> script;

  ScriptedEntropy(List<byte[]> values) {
    this.script = new ArrayDeque<>(values);
  }

  @Override
  public void nextBytes(byte[] out) {
    byte[] next = script.poll();
    if (next == null || next.length != out.length) {
      throw new IllegalStateException("unscripted draw of " + out.length + " bytes");
    }
    System.arraycopy(next, 0, out, 0, out.length);
  }

  /** Throws unless every value was drawn. */
  void requireExhausted() {
    if (!script.isEmpty()) {
      throw new IllegalStateException(script.size() + " scripted values were not drawn");
    }
  }
}
