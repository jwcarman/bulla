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
import org.jwcarman.bulla.StaleListener;
import org.jwcarman.bulla.StaleRead;
import org.jwcarman.bulla.Staleness.Reason;

/**
 * Counts stale reads in Micrometer: each stale read adds one to the {@value #METER} counter for
 * each of its reasons, tagged {@code purpose} (the kind's purpose, {@code raw} for a raw kind) and
 * {@code reason} (the {@link Reason} in lower case, such as {@code slot_set}).
 *
 * <p>The starter registers it when the application has Micrometer and a {@link MeterRegistry} bean
 * but no {@link StaleListener} bean of its own. The counter carries no value, reference or context:
 * purposes are the application's own constants, so its cardinality is the number of kinds times the
 * five reasons at most.
 */
public final class MicrometerStaleListener implements StaleListener {

  /** The counter's name. */
  public static final String METER = "bulla.stale.reads";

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
}
