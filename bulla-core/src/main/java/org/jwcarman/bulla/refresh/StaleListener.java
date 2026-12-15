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
package org.jwcarman.bulla.refresh;

import org.jwcarman.bulla.Bulla;

/**
 * Hears about stale values as they are read, for metrics and alerts. A {@link Bulla} has one,
 * called with a {@link StaleRead} after every successful, accepted open of a stale value, once the
 * value is decoded (for a streamed open, once the reader has returned and the whole envelope has
 * verified); a value the codec fails on is not reported. It carries no reference: sweeps find stale
 * values by scanning storage.
 *
 * <p>With none configured, Bulla logs stale reads: a count per purpose and reason, at {@code
 * WARNING} on the {@code org.jwcarman.bulla.stale} logger, at most one line a minute. {@link
 * #ignore()} turns reporting off. A listener that throws is logged, naming the purpose, and the
 * open (or refresh) still succeeds; refresh leftovers are logged the same way, counted by purpose,
 * reason and obstacle. An open-only {@code Bulla} measures nothing, so it never calls one.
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
   * Hears about the reasons one refresh left unfixed: after every refresh that replaced a value but
   * couldn't fix everything, and every refresh that was blocked. It carries a purpose and the
   * reasons with their obstacles, never a value or a reference. The default does nothing, so
   * existing listeners keep compiling.
   *
   * <pre>{@code
   * public void refreshLeftover(RefreshLeftover leftover) {
   *   metrics.count(leftover.purpose(), leftover.remaining().size());
   * }
   * }</pre>
   *
   * @param leftover the purpose and what remains
   */
  default void refreshLeftover(RefreshLeftover leftover) {}

  /**
   * A listener that does nothing, to turn reporting off explicitly.
   *
   * @return the shared instance
   */
  static StaleListener ignore() {
    return StaleListeners.IGNORE;
  }
}
