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

import java.lang.System.Logger.Level;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import java.util.stream.Collectors;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.refresh.RefreshLeftover;
import org.jwcarman.bulla.refresh.Remaining;
import org.jwcarman.bulla.refresh.StaleListener;
import org.jwcarman.bulla.refresh.StaleRead;

/**
 * The default {@link StaleListener}: counts stale reads per purpose and reason and writes them on
 * the {@value #LOGGER} logger at {@code WARNING}, never a value or reference. The first stale read
 * is written at once; after that, the first stale read a minute or more after the last line writes
 * one line with everything counted since, itself included. There is no background thread, so what
 * is counted after the last line is not written at shutdown.
 *
 * <p>What a refresh leaves unfixed is counted by purpose, reason and obstacle and written the same
 * way, on the same logger and at the same level, with a rate limit of its own.
 */
public final class StaleLog implements StaleListener {

  /** The logger stale reads are written to. */
  public static final String LOGGER = "org.jwcarman.bulla.stale";

  private static final long INTERVAL = TimeUnit.MINUTES.toNanos(1);

  private final System.Logger sink;
  private final LongSupplier nanos;
  private final Map<String, Map<Reason, Long>> counts = new LinkedHashMap<>();
  private final Map<String, Map<String, Long>> leftovers = new LinkedHashMap<>();
  private boolean written;
  private long lastLine;
  private boolean leftoversWritten;
  private long lastLeftoverLine;

  /** Test seam only: a controllable clock must never reach production. */
  StaleLog(System.Logger logger, LongSupplier nanos) {
    this.sink = logger;
    this.nanos = nanos;
  }

  /**
   * The log through the platform's logging, timed by {@link System#nanoTime()}.
   *
   * @return a new log, with nothing counted
   */
  public static StaleLog system() {
    return new StaleLog(System.getLogger(LOGGER), System::nanoTime);
  }

  @Override
  public void staleRead(StaleRead read) {
    String line;
    synchronized (this) {
      Map<Reason, Long> forPurpose =
          counts.computeIfAbsent(read.purpose(), _ -> new EnumMap<>(Reason.class));
      read.stale().reasons().forEach(reason -> forPurpose.merge(reason, 1L, Long::sum));
      long now = nanos.getAsLong();
      if (written && now - lastLine < INTERVAL) {
        return;
      }
      written = true;
      lastLine = now;
      line = line();
      counts.clear();
    }
    if (sink.isLoggable(Level.WARNING)) {
      sink.log(Level.WARNING, line);
    }
  }

  @Override
  public void refreshLeftover(RefreshLeftover leftover) {
    String line;
    synchronized (this) {
      Map<String, Long> forPurpose =
          leftovers.computeIfAbsent(leftover.purpose(), _ -> new LinkedHashMap<>());
      for (Remaining remaining : leftover.remaining()) {
        forPurpose.merge(
            remaining.reason() + "/" + remaining.obstacle().getClass().getSimpleName(),
            1L,
            Long::sum);
      }
      long now = nanos.getAsLong();
      if (leftoversWritten && now - lastLeftoverLine < INTERVAL) {
        return;
      }
      leftoversWritten = true;
      lastLeftoverLine = now;
      line = leftoverLine();
      leftovers.clear();
    }
    if (sink.isLoggable(Level.WARNING)) {
      sink.log(Level.WARNING, line);
    }
  }

  private String leftoverLine() {
    return "refreshes left reasons unfixed, by purpose, reason and obstacle: "
        + leftovers.entrySet().stream()
            .map(entry -> "'" + entry.getKey() + "' " + counts(entry.getValue()))
            .collect(Collectors.joining("; "))
        + "; each obstacle names what resolves it (see Obstacle)";
  }

  private static String counts(Map<String, Long> counts) {
    return counts.entrySet().stream()
        .map(entry -> entry.getKey() + "=" + entry.getValue())
        .collect(Collectors.joining(", "));
  }

  private String line() {
    return "stale values read, by purpose and reason: "
        + counts.entrySet().stream()
            .map(entry -> "'" + entry.getKey() + "' " + reasons(entry.getValue()))
            .collect(Collectors.joining("; "))
        + "; refresh them to bring them onto the current configuration";
  }

  private static String reasons(Map<Reason, Long> reasons) {
    return reasons.entrySet().stream()
        .map(entry -> entry.getKey() + "=" + entry.getValue())
        .collect(Collectors.joining(", "));
  }
}
