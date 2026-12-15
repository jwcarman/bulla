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

import org.jwcarman.bulla.Refresher;
import org.jwcarman.bulla.Staleness;

/** A flag for {@link Refresher#refresh}. */
public enum RefreshOption {

  /**
   * Drops slots for keys not configured here (foreign slots, such as a disaster-recovery key
   * another team holds) whenever a value is rewrapped or re-encrypted. Without it a rewrap keeps
   * them unchanged, since they may be how another service opens the value, and a cipher change,
   * which cannot recreate them, is left undone with {@link Obstacle.ForeignSlots}. It never makes a
   * value stale by itself.
   */
  DROP_FOREIGN_SLOTS,

  /**
   * Treats every value as stale with {@link Staleness.Reason#SLOT_SET}, so even a current value is
   * rewrapped: a fresh slot for each current sealing key, wrapped with that key's current version.
   * For backends whose key versions staleness deliberately ignores, such as OpenBao. A refresh with
   * it never reports {@link RefreshOutcome.Current}.
   */
  ALWAYS_REWRAP
}
