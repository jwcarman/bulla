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

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.refresh.Obstacle;
import org.jwcarman.bulla.refresh.Remaining;

/**
 * Which fixes a refresh applies to an authenticated value, and what remains: the spec's
 * reason-by-obstacle table and precedence, decided from facts about the value alone, before any
 * backend is asked for anything.
 *
 * <p>A re-encrypt fixes every reason in one step, so it is chosen whenever {@code CIPHER} is stale
 * and nothing blocks it. Otherwise each reason gets its own fix or its first obstacle: a context
 * move for {@code CONTEXT} (re-signing a signed value), a rewrap for {@code SLOT_SET} and {@code
 * DECRYPT_ONLY_KEY}, a re-sign for {@code SIGNER}; a blocked {@code CIPHER} stays.
 *
 * <p>For a detached header only fixes confined to the header apply: a rewrap and the move of an
 * unsigned value. Everything that changes the body (a re-encrypt, a re-sign, the move of a signed
 * value) is {@code NeedsBody}. A rewrap that must prove the signature before it writes the slots is
 * {@code NeedsInMemoryRefresh} wherever the body isn't held whole (a header alone or any streamed
 * refresh).
 *
 * @param reencrypt whether to re-encrypt, which fixes everything
 * @param rewrap whether to rewrap the slots onto the current sealing keys
 * @param move whether to move the value to the kind's current context
 * @param resign whether to sign the value again, as its owning identity
 * @param remaining one entry per reason left unfixed, in reason order
 */
record RefreshPlan(
    boolean reencrypt, boolean rewrap, boolean move, boolean resign, List<Remaining> remaining) {

  /**
   * What decides the plan.
   *
   * @param reasons the stale reasons, in reason order
   * @param signed whether the value is signed
   * @param ownedHere whether its writer's sid belongs to a signer identity of this service, which
   *     can re-sign it; always false for an unsigned value
   * @param unsignedOntoRequired whether the value is unsigned and a sealing key requires signatures
   * @param foreignKept whether slots for keys not configured here would be kept
   * @param overSlotLimit whether a rewrap would write more than eight slots
   * @param detached whether the value is a detached header, whose body a refresh can't rewrite
   * @param needsInMemoryRefresh whether a rewrap must verify the body first and can't: a header
   *     refreshed without its body, or a streamed refresh, which writes the new slots before the
   *     body is proven; only the in-memory refresh can make that rewrap
   */
  record Facts(
      Set<Reason> reasons,
      boolean signed,
      boolean ownedHere,
      boolean unsignedOntoRequired,
      boolean foreignKept,
      boolean overSlotLimit,
      boolean detached,
      boolean needsInMemoryRefresh) {}

  private static final Obstacle OUTSIDE_IDENTITY = new Obstacle.OutsideIdentity();
  private static final Obstacle UNSIGNED_VALUE = new Obstacle.UnsignedValue();
  private static final Obstacle NEEDS_BODY = new Obstacle.NeedsBody();
  private static final Obstacle NEEDS_IN_MEMORY_REFRESH = new Obstacle.NeedsInMemoryRefresh();
  private static final Obstacle FOREIGN_SLOTS = new Obstacle.ForeignSlots();
  private static final Obstacle SLOT_LIMIT = new Obstacle.SlotLimit();

  RefreshPlan {
    remaining = List.copyOf(remaining);
  }

  /**
   * Plans a refresh.
   *
   * @throws IllegalStateException if {@code SIGNER} is stale on a value this service can't re-sign,
   *     which staleness rules out
   */
  static RefreshPlan of(Facts facts) {
    if (facts.reasons().contains(Reason.CIPHER) && reencryptObstacle(facts).isEmpty()) {
      return new RefreshPlan(true, false, false, false, List.of());
    }
    boolean rewrap = false;
    boolean move = false;
    boolean resign = false;
    List<Remaining> remaining = new ArrayList<>();
    for (Reason reason : facts.reasons()) {
      Optional<Obstacle> obstacle =
          switch (reason) {
            case CIPHER -> reencryptObstacle(facts);
            case SLOT_SET, DECRYPT_ONLY_KEY -> rewrapObstacle(facts);
            case SIGNER -> resignObstacle(facts);
            case CONTEXT -> moveObstacle(facts);
          };
      if (obstacle.isPresent()) {
        remaining.add(new Remaining(reason, obstacle.get()));
      } else if (reason == Reason.CONTEXT) {
        move = true;
        resign |= facts.signed();
      } else if (reason == Reason.SIGNER) {
        resign = true;
      } else {
        // SLOT_SET or DECRYPT_ONLY_KEY: CIPHER always has an obstacle here, since an unblocked one
        // returned a re-encrypt above.
        rewrap = true;
      }
    }
    return new RefreshPlan(false, rewrap, move, resign, remaining);
  }

  /**
   * Checks that this plan leaves the body alone, as a refresh of a header without its body must.
   *
   * @throws IllegalStateException if it re-encrypts or re-signs (a bug: a detached header's plan
   *     leaves both to a refresh with the body)
   */
  void requireHeaderOnly() {
    if (reencrypt || resign) {
      throw new IllegalStateException("a header refresh never rewrites the body");
    }
  }

  /** Whether any fix is applied. */
  boolean applies() {
    return reencrypt || rewrap || move || resign;
  }

  private static Optional<Obstacle> reencryptObstacle(Facts facts) {
    if (facts.signed() && !facts.ownedHere()) {
      return Optional.of(OUTSIDE_IDENTITY);
    }
    if (facts.unsignedOntoRequired()) {
      return Optional.of(UNSIGNED_VALUE);
    }
    if (facts.detached()) {
      return Optional.of(NEEDS_BODY);
    }
    if (facts.foreignKept()) {
      return Optional.of(FOREIGN_SLOTS);
    }
    return Optional.empty();
  }

  private static Optional<Obstacle> rewrapObstacle(Facts facts) {
    if (facts.unsignedOntoRequired()) {
      return Optional.of(UNSIGNED_VALUE);
    }
    if (facts.needsInMemoryRefresh()) {
      return Optional.of(NEEDS_IN_MEMORY_REFRESH);
    }
    if (facts.overSlotLimit()) {
      return Optional.of(SLOT_LIMIT);
    }
    return Optional.empty();
  }

  /**
   * A signer-stale value's writer is by definition a local signer identity's key. The new signature
   * lives after the frames, so a detached value needs a new body.
   */
  private static Optional<Obstacle> resignObstacle(Facts facts) {
    if (!facts.ownedHere()) {
      throw new IllegalStateException(
          "a value stale with SIGNER must be signed by a signer identity of this service");
    }
    return facts.detached() ? Optional.of(NEEDS_BODY) : Optional.empty();
  }

  /**
   * A move never touches slots, so it never meets UnsignedValue. Moving a signed value re-signs it,
   * which a detached value can't have without a new body; an unsigned one moves by its header MAC.
   */
  private static Optional<Obstacle> moveObstacle(Facts facts) {
    if (!facts.signed()) {
      return Optional.empty();
    }
    if (!facts.ownedHere()) {
      return Optional.of(OUTSIDE_IDENTITY);
    }
    return facts.detached() ? Optional.of(NEEDS_BODY) : Optional.empty();
  }
}
