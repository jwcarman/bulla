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
   * endorse it.
   */
  record UnsignedValue() implements Obstacle {}

  /**
   * The fix changes the body, which a header-only refresh doesn't have: a cipher change, a re-sign,
   * or moving a signed value. Refresh with the body to resolve it: {@code
   * refresher.refreshBody(ref, header, bodyIn, bodyOut)}, or the whole envelope.
   */
  record NeedsBody() implements Obstacle {}

  /**
   * A signed value opened with a key that requires signatures is moving onto a key that accepts
   * unsigned values. The signature must be proven before the data key is wrapped for that key, or a
   * forger could strip it, and only the in-memory refresh proves it first. Resolve it with {@code
   * refresher.refresh(ref, envelope)}; for a header and body stored apart, {@code
   * refresher.refresh(ref, Envelope.of(header, body))}.
   */
  record NeedsInMemoryRefresh() implements Obstacle {}

  /** A cipher change is needed and slots for keys not configured here are present. */
  record ForeignSlots() implements Obstacle {}

  /**
   * The rewrap would exceed eight slots: the current sealing keys plus the slots kept for keys not
   * configured here. Configure fewer sealing keys ({@code bulla.seal.keys}), or drop the foreign
   * slots with {@link RefreshOption#DROP_FOREIGN_SLOTS}.
   */
  record SlotLimit() implements Obstacle {}
}
