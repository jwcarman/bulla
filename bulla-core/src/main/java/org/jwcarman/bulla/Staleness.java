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
 * Whether an opened envelope differs from current policy, and why. Decided from authenticated
 * values only, never from unauthenticated header text. It says what is wrong, not what to do.
 *
 * <p>Switch over it exhaustively: {@link Current}, {@link Stale} or {@link Unmeasured}.
 */
public sealed interface Staleness {

  /** Nothing about the envelope differs from current policy. */
  record Current() implements Staleness {}

  /**
   * The envelope differs from current policy.
   *
   * @param reasons every reason it is stale; never empty, unmodifiable and in the order {@link
   *     Reason} declares them
   */
  record Stale(Set<Reason> reasons) implements Staleness {

    /**
     * Copies the reasons.
     *
     * @throws IllegalArgumentException if there are no reasons
     */
    public Stale {
      Objects.requireNonNull(reasons, "reasons");
      if (reasons.isEmpty()) {
        throw new IllegalArgumentException("a stale value needs at least one reason");
      }
      reasons = Collections.unmodifiableSet(EnumSet.copyOf(reasons));
    }
  }

  /**
   * The envelope was opened by an open-only service, which has no seal policy to measure it
   * against.
   */
  record Unmeasured() implements Staleness {}

  /** Why an envelope is stale. */
  enum Reason {
    /** The data cipher is not the current seal cipher. */
    CIPHER,
    /** The slots for keys configured here are not exactly the current sealing keys. */
    SLOT_SET,
    /** A slot is for a decrypt-only or forbidden key. */
    DECRYPT_ONLY_KEY,
    /** The writer's signing key is a non-signing key of a signer identity configured here. */
    SIGNER,
    /** The value authenticated only under one of its kind's previous contexts. */
    CONTEXT
  }
}
