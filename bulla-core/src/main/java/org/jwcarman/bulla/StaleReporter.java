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

import java.lang.System.Logger.Level;
import org.jwcarman.bulla.internal.engine.StaleLog;
import org.jwcarman.bulla.refresh.RefreshLeftover;
import org.jwcarman.bulla.refresh.StaleListener;
import org.jwcarman.bulla.refresh.StaleRead;

/** Hands stale reads to a {@link Bulla}'s listener, which may never fail an open. */
final class StaleReporter {

  private static final System.Logger LOG = System.getLogger(StaleLog.LOGGER);

  private final StaleListener listener;

  StaleReporter(StaleListener listener) {
    this.listener = listener;
  }

  /** Reports a stale read; a listener that throws is logged, naming the purpose only. */
  void report(StaleRead read) {
    try {
      listener.staleRead(read);
    } catch (Exception _) {
      // Exception, not only RuntimeException: a listener may throw an undeclared checked one. Its
      // message may hold anything, so neither it nor the exception is logged.
      LOG.log(
          Level.WARNING,
          "the stale listener failed on a stale read of '"
              + read.purpose()
              + "'; the value was opened anyway");
    }
  }

  /** Reports what a refresh left unfixed; a listener that throws is logged, naming the purpose. */
  void report(RefreshLeftover leftover) {
    try {
      listener.refreshLeftover(leftover);
    } catch (Exception _) {
      // As for stale reads: neither the message nor the exception is logged.
      LOG.log(
          Level.WARNING,
          "the stale listener failed on the leftovers of a refresh of '"
              + leftover.purpose()
              + "'; the refresh result was returned anyway");
    }
  }
}
