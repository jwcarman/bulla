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

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.jwcarman.bulla.BullaBuilder;
import org.jwcarman.bulla.refresh.RefreshLeftover;
import org.jwcarman.bulla.refresh.StaleListener;
import org.jwcarman.bulla.refresh.StaleRead;

/**
 * A {@link StaleListener} that remembers what it hears, so a test can check it. Every {@link
 * TestBulla} has one; it also works on its own, with {@link BullaBuilder#staleListener}.
 *
 * <pre>{@code
 * TestBulla test = TestBulla.create();
 * Envelope old = test.sealStale(KIND, ref, value);
 * test.bulla().opener(KIND).open(ref, old);
 * assertThat(test.staleListener().staleReads()).hasSize(1);
 * }</pre>
 *
 * <p>It is safe to share between threads. What it returns are snapshots: they don't change when
 * more is heard later.
 */
public final class RecordingStaleListener implements StaleListener {

  private final List<StaleRead> staleReads = new CopyOnWriteArrayList<>();
  private final List<RefreshLeftover> refreshLeftovers = new CopyOnWriteArrayList<>();

  /** Creates a listener that has heard nothing yet. */
  public RecordingStaleListener() {
    // Nothing heard yet.
  }

  /**
   * Remembers a stale read.
   *
   * @param read what was read and why it is stale
   */
  @Override
  public void staleRead(StaleRead read) {
    staleReads.add(read);
  }

  /**
   * Remembers what a refresh left unfixed.
   *
   * @param leftover the purpose and what remains
   */
  @Override
  public void refreshLeftover(RefreshLeftover leftover) {
    refreshLeftovers.add(leftover);
  }

  /**
   * The stale reads heard so far, oldest first.
   *
   * @return a snapshot
   */
  public List<StaleRead> staleReads() {
    return List.copyOf(staleReads);
  }

  /**
   * What refreshes have left unfixed so far, oldest first.
   *
   * @return a snapshot
   */
  public List<RefreshLeftover> refreshLeftovers() {
    return List.copyOf(refreshLeftovers);
  }

  /** Forgets everything heard so far, for a fresh start within one test. */
  public void clear() {
    staleReads.clear();
    refreshLeftovers.clear();
  }
}
