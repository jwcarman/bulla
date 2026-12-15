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

/**
 * Why a refresh could not fix a stale reason, in the order of who can resolve it: a refresh reports
 * the first one that applies. Switch over it exhaustively.
 */
public sealed interface Obstacle {

  /**
   * The fix must re-sign a value whose writer is not one of this service's signer identities. Only
   * its writer can fix it.
   */
  record OutsideIdentity() implements Obstacle {}

  /**
   * The target sealing keys require signatures and the value is unsigned; a person must decide to
   * vouch for it.
   */
  record UnsignedValue() implements Obstacle {}

  /**
   * The fix changes the body of a detached value, so it can only be done by opening and sealing the
   * value again.
   */
  record NeedsReseal() implements Obstacle {}

  /** The fix is a rewrap that must verify the body first, and the body wasn't passed. */
  record BodyRequired() implements Obstacle {}

  /** A cipher change is needed and slots for keys not configured here are present. */
  record ForeignSlots() implements Obstacle {}

  /** The rewrap would exceed eight slots. */
  record SlotLimit() implements Obstacle {}
}
