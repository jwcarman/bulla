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

import java.util.Collections;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * Whether an opened envelope should be migrated, why, and which operation fixes it. Decided from
 * authenticated values only, never from unauthenticated header text.
 *
 * <p>{@link #fix()} is a single operation, the one for the most serious reason. The {@link
 * #reasons()} may need more than one: a rewrap keeps the old signature, for example, so an envelope
 * that is stale for both {@link Reason#SLOT_SET} and {@link Reason#SIGNER} reports {@link
 * Fix#REWRAP} and still needs a resign afterwards. Open the result again to see what is left. A
 * signed envelope reported {@link Fix#REENCRYPT} on a service with no seal signer cannot be
 * re-encrypted there: reencrypt refuses rather than drop the signature, so configure a seal signer
 * first.
 *
 * @param stale whether anything about the envelope differs from current policy
 * @param fix the cheapest operation that addresses the most serious reason; {@link Fix#NONE} when
 *     not stale
 * @param reasons every reason it is stale, unmodifiable and in the order {@link Reason} declares
 *     them; empty when not stale
 */
public record Staleness(boolean stale, Fix fix, Set<Reason> reasons) {

  /** The operation that brings a stale envelope up to date. */
  public enum Fix {
    /** Nothing to do. */
    NONE,
    /** Rewrap onto the current sealing keys; the data layer is untouched. */
    REWRAP,
    /**
     * Re-encrypt under a new data key and the current cipher; fixes every reason. A signed envelope
     * must be re-signed, so on a service with no seal signer reencrypt refuses it: configure a seal
     * signer, or the envelope cannot be re-encrypted.
     */
    REENCRYPT,
    /**
     * Re-sign with the current signer ({@link Bulla#resign}); data and slots are untouched. Only
     * reported when a seal signer is configured, so a resign can always act on it.
     */
    RESIGN
  }

  /** Why an envelope is stale. */
  public enum Reason {
    /** The data cipher is not the current seal cipher. */
    CIPHER,
    /** The slots for keys configured here are not exactly the current sealing keys. */
    SLOT_SET,
    /** A slot is for a decrypt-only or forbidden key. */
    DECRYPT_ONLY_KEY,
    /**
     * The writer signature is not from the current signer. Never reported where no seal signer is
     * configured: there is no re-sign target.
     */
    SIGNER
  }

  /**
   * Copies the reasons and checks they agree with {@code stale} and {@code fix}.
   *
   * @throws IllegalArgumentException if a stale value has no reasons or no fix, or a current value
   *     has either
   */
  public Staleness {
    Objects.requireNonNull(fix, "fix");
    reasons =
        Collections.unmodifiableSet(
            reasons.isEmpty() ? EnumSet.noneOf(Reason.class) : EnumSet.copyOf(reasons));
    if (stale == reasons.isEmpty() || stale == (fix == Fix.NONE)) {
      throw new IllegalArgumentException("stale, fix and reasons disagree");
    }
  }
}
