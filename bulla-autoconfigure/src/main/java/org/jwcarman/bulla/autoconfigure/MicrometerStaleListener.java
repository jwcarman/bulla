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
package org.jwcarman.bulla.autoconfigure;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import java.util.Locale;
import java.util.Objects;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.refresh.RefreshLeftover;
import org.jwcarman.bulla.refresh.Remaining;
import org.jwcarman.bulla.refresh.StaleListener;
import org.jwcarman.bulla.refresh.StaleRead;

/**
 * Counts stale reads and refresh leftovers in Micrometer: each stale read adds one to the {@value
 * #METER} counter for each of its reasons, tagged {@code purpose} (the kind's purpose, {@code raw}
 * for a raw kind) and {@code reason} (the {@link Reason} in lower case, such as {@code slot_set}).
 *
 * <p>The starter registers it when the application has Micrometer and a {@link MeterRegistry} bean
 * but no {@link StaleListener} bean of its own. The counter carries no value, reference or context:
 * purposes are the application's own constants, so its cardinality is the number of kinds times the
 * five reasons at most.
 */
public final class MicrometerStaleListener implements StaleListener {

  /** The counter's name. */
  public static final String METER = "bulla.stale.reads";

  /**
   * The name of the counter of reasons a refresh left unfixed, tagged {@code purpose}, {@code
   * reason} and {@code obstacle} (the {@code Obstacle} in snake case, such as {@code
   * foreign_slots}).
   */
  public static final String LEFTOVER_METER = "bulla.refresh.leftovers";

  private static final String LEFTOVER_DESCRIPTION =
      "Reasons a Bulla refresh couldn't fix, by purpose, reason and obstacle";

  private static final String DESCRIPTION =
      "Values Bulla opened that are stale under its current policy, by purpose and reason";

  private final MeterRegistry registry;

  /**
   * Counts stale reads in {@code registry}.
   *
   * @param registry where the counter lives
   */
  public MicrometerStaleListener(MeterRegistry registry) {
    this.registry = Objects.requireNonNull(registry, "registry");
  }

  @Override
  public void staleRead(StaleRead read) {
    for (Reason reason : read.stale().reasons()) {
      Counter.builder(METER)
          .description(DESCRIPTION)
          .tag("purpose", read.purpose())
          .tag("reason", reason.name().toLowerCase(Locale.ROOT))
          .register(registry)
          .increment();
    }
  }

  @Override
  public void refreshLeftover(RefreshLeftover leftover) {
    for (Remaining remaining : leftover.remaining()) {
      Counter.builder(LEFTOVER_METER)
          .description(LEFTOVER_DESCRIPTION)
          .tag("purpose", leftover.purpose())
          .tag("reason", remaining.reason().name().toLowerCase(Locale.ROOT))
          .tag("obstacle", snake(remaining.obstacle().getClass().getSimpleName()))
          .register(registry)
          .increment();
    }
  }

  private static String snake(String name) {
    return name.replaceAll("([a-z])([A-Z])", "$1_$2").toLowerCase(Locale.ROOT);
  }
}
