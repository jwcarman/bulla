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
package org.jwcarman.bulla.example.cli;

import java.util.Set;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.Staleness.Reason;

/** The operation this example applies to a stale value, chosen from its staleness reasons. */
enum Fix {
  /** Nothing to do. */
  NONE,
  /** Rewrap onto the current sealing keys. */
  REWRAP,
  /** Re-encrypt under a new data key and the current cipher. */
  REENCRYPT,
  /** Re-sign with the current signer. */
  RESIGN;

  /** The operation a staleness report calls for: the cheapest one that fixes its worst reason. */
  static Fix of(Staleness staleness) {
    return switch (staleness) {
      case Staleness.Stale(var reasons) -> of(reasons);
      case Staleness.Current _, Staleness.Unmeasured _ -> NONE;
    };
  }

  private static Fix of(Set<Reason> reasons) {
    if (reasons.contains(Reason.CIPHER)) {
      return REENCRYPT;
    }
    if (reasons.contains(Reason.SLOT_SET) || reasons.contains(Reason.DECRYPT_ONLY_KEY)) {
      return REWRAP;
    }
    return reasons.contains(Reason.SIGNER) ? RESIGN : NONE;
  }
}
