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

import java.util.EnumSet;
import java.util.HashSet;
import java.util.Set;
import java.util.stream.Collectors;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyState;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.Staleness.Fix;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.Writer;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.Slot;

/**
 * Decides whether an opened envelope is stale (spec section 8), from the authenticated header and
 * the verified writer only.
 *
 * <ul>
 *   <li>{@code CIPHER}: the data cipher is not the current seal cipher.
 *   <li>{@code SLOT_SET}: the set of configured keys that have a slot is not the set of sealing
 *       keys. Slots for keys not configured here are ignored.
 *   <li>{@code DECRYPT_ONLY_KEY}: a slot is for a decrypt-only or forbidden key.
 *   <li>{@code SIGNER}: the envelope is signed and a current signer exists whose {@code sid} or
 *       {@code sigAlg} differs. An unsigned envelope (which opened, so its key allows that) is
 *       never stale for its signer, and nor is a signed one where nothing signs new data.
 * </ul>
 *
 * <p>Key versions never count. The fix is {@code REENCRYPT} for a cipher change (it also rebuilds
 * the slots and re-signs), else {@code REWRAP} for a slot problem, else {@code RESIGN}.
 */
final class StaleCheck {

  private StaleCheck() {}

  static Staleness check(Policy policy, Header header, Writer writer) {
    Set<Reason> reasons = EnumSet.noneOf(Reason.class);
    if (!header.data().enc().equals(policy.sealCipher().id())) {
      reasons.add(Reason.CIPHER);
    }
    Set<String> slotted = new HashSet<>();
    for (Slot slot : header.slots()) {
      var match = policy.matchSlot(slot.alg(), slot.kid());
      if (policy.slotForbidden(slot.alg(), slot.kid())
          || match.filter(key -> key.state() == KeyState.DECRYPT_ONLY).isPresent()) {
        reasons.add(Reason.DECRYPT_ONLY_KEY);
      }
      match.ifPresent(key -> slotted.add(key.name()));
    }
    Set<String> sealing =
        policy.sealKeys().stream().map(KeyConfig::name).collect(Collectors.toSet());
    if (!slotted.equals(sealing)) {
      reasons.add(Reason.SLOT_SET);
    }
    if (writer instanceof Writer.Signed signed && signedByOther(policy, signed)) {
      reasons.add(Reason.SIGNER);
    }
    return new Staleness(!reasons.isEmpty(), fix(reasons), reasons);
  }

  private static boolean signedByOther(Policy policy, Writer.Signed signed) {
    return policy
        .sealSigner()
        .map(signer -> new Writer.Signed(signer.sid(), signer.alg()))
        .filter(current -> !current.equals(signed))
        .isPresent();
  }

  private static Fix fix(Set<Reason> reasons) {
    if (reasons.contains(Reason.CIPHER)) {
      return Fix.REENCRYPT;
    }
    if (reasons.contains(Reason.SLOT_SET) || reasons.contains(Reason.DECRYPT_ONLY_KEY)) {
      return Fix.REWRAP;
    }
    return reasons.contains(Reason.SIGNER) ? Fix.RESIGN : Fix.NONE;
  }
}
