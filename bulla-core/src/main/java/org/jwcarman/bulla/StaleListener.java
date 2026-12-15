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

/**
 * Hears about stale values as they are read, for metrics and alerts. A {@link Bulla} has one,
 * called with a {@link StaleRead} after every successful, accepted open of a stale value, before
 * the value is decoded. It carries no reference: sweeps find stale values by scanning storage.
 *
 * <p>With none configured, Bulla logs stale reads: a count per purpose and reason, at {@code
 * WARNING} on the {@code org.jwcarman.bulla.stale} logger, at most one line a minute. {@link
 * #ignore()} turns reporting off. A listener that throws is logged, naming the purpose, and the
 * open still succeeds. An open-only {@code Bulla} measures nothing, so it never calls one.
 *
 * <p>A listener is called from the thread that opens, so it must be thread-safe and quick.
 */
@FunctionalInterface
public interface StaleListener {

  /**
   * Hears about one stale read.
   *
   * @param read what was read and why it is stale
   */
  void staleRead(StaleRead read);

  /**
   * A listener that does nothing, to turn reporting off explicitly.
   *
   * @return the shared instance
   */
  static StaleListener ignore() {
    return StaleListeners.IGNORE;
  }
}
