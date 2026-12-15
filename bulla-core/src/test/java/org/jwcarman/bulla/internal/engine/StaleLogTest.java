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

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.ResourceBundle;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.refresh.Obstacle;
import org.jwcarman.bulla.refresh.RefreshLeftover;
import org.jwcarman.bulla.refresh.Remaining;
import org.jwcarman.bulla.refresh.StaleRead;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class StaleLogTest {

  private static final long MINUTE = TimeUnit.MINUTES.toNanos(1);
  private static final Provenance UNSIGNED = new Provenance.Unsigned();

  private final AtomicLong now = new AtomicLong(1_000L);
  private final Recording logger = new Recording(true);
  private final StaleLog log = new StaleLog(logger, now::get);

  private static StaleRead read(String purpose, Reason... reasons) {
    return new StaleRead(purpose, new Staleness.Stale(Set.of(reasons)), UNSIGNED);
  }

  private static RefreshLeftover leftover(String purpose, Remaining... remaining) {
    return new RefreshLeftover(purpose, List.of(remaining));
  }

  @Test
  void the_first_leftover_is_written_at_once_by_purpose_reason_and_obstacle() {
    log.refreshLeftover(
        leftover("api-token", new Remaining(Reason.CIPHER, new Obstacle.ForeignSlots())));

    assertThat(logger.lines)
        .singleElement()
        .asString()
        .contains("'api-token' CIPHER/ForeignSlots=1");
  }

  @Test
  void leftovers_within_a_minute_are_counted_then_written_together_apart_from_stale_reads() {
    var foreign = new Remaining(Reason.CIPHER, new Obstacle.ForeignSlots());
    var limit = new Remaining(Reason.SLOT_SET, new Obstacle.SlotLimit());
    log.refreshLeftover(leftover("api-token", foreign));
    log.staleRead(read("api-token", Reason.SLOT_SET));
    now.addAndGet(MINUTE - 1);
    log.refreshLeftover(leftover("api-token", foreign, limit));
    log.refreshLeftover(leftover("raw", limit));
    assertThat(logger.lines).hasSize(2);

    now.addAndGet(1);
    log.refreshLeftover(leftover("api-token", foreign));

    assertThat(logger.lines).hasSize(3);
    assertThat(logger.lines.get(2))
        .contains("'api-token' CIPHER/ForeignSlots=2, SLOT_SET/SlotLimit=1")
        .contains("'raw' SLOT_SET/SlotLimit=1");
  }

  @Test
  void the_first_stale_read_is_written_at_once() {
    log.staleRead(read("api-token", Reason.SLOT_SET));

    assertThat(logger.lines).singleElement().asString().contains("'api-token' SLOT_SET=1");
  }

  @Test
  void reads_within_a_minute_of_the_last_line_are_counted_then_written_together() {
    log.staleRead(read("api-token", Reason.SLOT_SET));
    now.addAndGet(MINUTE - 1);
    log.staleRead(read("api-token", Reason.SLOT_SET, Reason.CIPHER));
    log.staleRead(read("raw", Reason.CONTEXT));
    assertThat(logger.lines).hasSize(1);

    now.addAndGet(1);
    log.staleRead(read("api-token", Reason.SLOT_SET));

    assertThat(logger.lines).hasSize(2);
    assertThat(logger.lines.get(1))
        .contains("'api-token' CIPHER=1, SLOT_SET=2")
        .contains("'raw' CONTEXT=1");
  }

  @Test
  void counts_start_again_after_each_line() {
    log.staleRead(read("api-token", Reason.SLOT_SET));
    now.addAndGet(MINUTE);
    log.staleRead(read("other", Reason.CIPHER));

    assertThat(logger.lines.get(1)).contains("'other' CIPHER=1").doesNotContain("api-token");
  }

  @Test
  void the_minute_runs_from_the_last_line_not_the_last_read() {
    log.staleRead(read("api-token", Reason.SLOT_SET));
    now.addAndGet(MINUTE / 2);
    log.staleRead(read("api-token", Reason.SLOT_SET));
    now.addAndGet(MINUTE / 2);
    log.staleRead(read("api-token", Reason.SLOT_SET));

    assertThat(logger.lines).hasSize(2);
    assertThat(logger.lines.get(1)).contains("SLOT_SET=2");
  }

  @Test
  void writes_at_warning() {
    log.staleRead(read("api-token", Reason.SLOT_SET));

    assertThat(logger.levels).containsExactly(System.Logger.Level.WARNING);
  }

  @Test
  void a_logger_that_drops_warnings_is_not_written_to() {
    var silent = new Recording(false);
    var quiet = new StaleLog(silent, now::get);

    quiet.staleRead(read("api-token", Reason.SLOT_SET));

    assertThat(silent.lines).isEmpty();
  }

  @Test
  void a_logger_that_drops_warnings_is_not_written_a_leftover() {
    var silent = new Recording(false);
    var quiet = new StaleLog(silent, now::get);

    quiet.refreshLeftover(
        leftover("api-token", new Remaining(Reason.CIPHER, new Obstacle.ForeignSlots())));

    assertThat(silent.lines).isEmpty();
  }

  @Test
  void the_system_log_writes_to_the_stale_logger() {
    assertThat(StaleLog.LOGGER).isEqualTo("org.jwcarman.bulla.stale");
    assertThat(StaleLog.system()).isNotNull();
  }

  /** A logger that records each message and its level. */
  private static final class Recording implements System.Logger {

    private final boolean loggable;
    private final List<String> lines = new CopyOnWriteArrayList<>();
    private final List<Level> levels = new CopyOnWriteArrayList<>();

    Recording(boolean loggable) {
      this.loggable = loggable;
    }

    @Override
    public String getName() {
      return "recording";
    }

    @Override
    public boolean isLoggable(Level level) {
      return loggable;
    }

    @Override
    public void log(Level level, ResourceBundle bundle, String msg, Throwable thrown) {
      levels.add(level);
      lines.add(msg);
    }

    @Override
    public void log(Level level, ResourceBundle bundle, String format, Object... params) {
      levels.add(level);
      lines.add(format);
    }
  }
}
