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
package org.jwcarman.bulla.test;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.refresh.Obstacle;
import org.jwcarman.bulla.refresh.RefreshLeftover;
import org.jwcarman.bulla.refresh.Remaining;
import org.jwcarman.bulla.refresh.StaleRead;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RecordingStaleListenerTest {

  private static final StaleRead FIRST =
      new StaleRead(
          "acme.first", new Staleness.Stale(Set.of(Reason.CIPHER)), new Provenance.Unsigned());
  private static final StaleRead SECOND =
      new StaleRead(
          "acme.second", new Staleness.Stale(Set.of(Reason.SLOT_SET)), new Provenance.Unsigned());
  private static final RefreshLeftover LEFTOVER =
      new RefreshLeftover(
          "acme.first", List.of(new Remaining(Reason.SIGNER, new Obstacle.OutsideIdentity())));

  private final RecordingStaleListener listener = new RecordingStaleListener();

  @Nested
  class When_new {

    @Test
    void starts_empty() {
      assertThat(listener.staleReads()).isEmpty();
      assertThat(listener.refreshLeftovers()).isEmpty();
    }
  }

  @Nested
  class Recording {

    @Test
    void records_stale_reads_in_order() {
      listener.staleRead(FIRST);
      listener.staleRead(SECOND);
      assertThat(listener.staleReads()).containsExactly(FIRST, SECOND);
    }

    @Test
    void records_refresh_leftovers() {
      listener.refreshLeftover(LEFTOVER);
      assertThat(listener.refreshLeftovers()).containsExactly(LEFTOVER);
      assertThat(listener.staleReads()).isEmpty();
    }

    @Test
    void returns_snapshots() {
      listener.staleRead(FIRST);
      List<StaleRead> before = listener.staleReads();
      listener.staleRead(SECOND);
      assertThat(before).containsExactly(FIRST);
    }

    @Test
    void clear_forgets_everything() {
      listener.staleRead(FIRST);
      listener.refreshLeftover(LEFTOVER);
      listener.clear();
      assertThat(listener.staleReads()).isEmpty();
      assertThat(listener.refreshLeftovers()).isEmpty();
    }
  }
}
