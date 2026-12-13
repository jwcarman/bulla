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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.function.Function;
import java.util.stream.Stream;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.BullaException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.internal.crypto.AddOns;
import org.jwcarman.bulla.internal.crypto.JcaHash;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.Slot;
import org.jwcarman.bulla.internal.keylayer.SlotCrypto;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.RecoveredKwk;

/**
 * Chooses the slot that opens an envelope (spec section 6.2, slot selection).
 *
 * <p>Slots are considered in header order. A slot is a candidate only if its ({@code alg}, {@code
 * kid}) selects a configured, non-forbidden key whose algorithm has a wrapper here; every other
 * slot is skipped without a backend call. Each candidate is tried in turn: field shape check,
 * {@code recoverKwk} with the configured key, then unwrap. Any failure falls through to the next
 * candidate. At most {@value #MAX_BACKEND_CALLS} candidates are tried, so at most that many backend
 * calls are made. If none unwraps, the open fails generically when any candidate failed generically
 * (or there was no candidate), otherwise with the unavailable, unusable or configuration failure
 * (an algorithm missing from this runtime) of the last candidate tried.
 *
 * <p>Unwrapping is all this class decides: a slot that unwraps but then fails the header MAC or
 * commitment ends the open in {@link Engine}, with no fall-through.
 */
final class SlotSelector {

  static final int MAX_BACKEND_CALLS = 8;

  private final Policy policy;
  private final Algorithms algorithms;

  SlotSelector(Policy policy, Algorithms algorithms) {
    this.policy = policy;
    this.algorithms = algorithms;
  }

  /**
   * Unwraps the data key through the first candidate slot that succeeds.
   *
   * @throws EnvelopeOpenException if no candidate unwraps and any failed generically, or there is
   *     no candidate
   * @throws KeyServiceUnavailableException if every candidate failed and the last tried was
   *     unavailable
   * @throws KeyUnusableException if every candidate failed and the last tried was unusable
   * @throws BullaConfigurationException if every candidate failed and the last tried lacked an
   *     algorithm in this runtime
   */
  Selection select(Header header) {
    List<Candidate> candidates =
        header.slots().stream().flatMap(this::candidate).limit(MAX_BACKEND_CALLS).toList();
    boolean generic = false;
    BullaException last = null;
    for (Candidate candidate : candidates) {
      try {
        return candidate.unwrap(header);
      } catch (KeyServiceUnavailableException
          | KeyUnusableException
          | BullaConfigurationException e) {
        // A configuration error reports an algorithm missing from this runtime (spec section 10):
        // core's own, or the wrapper's as its argument-free check confirms it (Candidate.recover).
        last = e;
      } catch (Exception _) {
        // Exception, not only RuntimeException: a backend reads attacker-supplied fields and may
        // throw an undeclared checked exception, whose type must not escape.
        generic = true;
      }
    }
    if (generic || last == null) {
      throw new EnvelopeOpenException();
    }
    throw last;
  }

  private Stream<Candidate> candidate(Slot slot) {
    return policy
        .matchSlot(slot.alg(), slot.kid())
        .flatMap(key ->
            algorithms
                .wrapper(key.alg())
                .map(wrapper ->
                    new Candidate(slot, key, wrapper, algorithms.wrapperHash(key.alg()))))
        .stream();
  }

  /** Builds the reference a backend is called with: configuration only, never header text. */
  static KeyRef keyRef(KeyConfig key) {
    return new KeyRef(key.name(), key.alg(), key.kid(), key.settings());
  }

  private record Candidate(Slot slot, KeyConfig key, KeyWrapper wrapper, JcaHash hash) {

    Selection unwrap(Header header) {
      byte[] slotId =
          SlotCrypto.slotId(header.headerVersion(), header.data(), slot.alg(), slot.kid());
      RecoveredKwk recovered = recover(slotId);
      try (Kwk kwk = recovered.kwk()) {
        byte[] aad = SlotCrypto.slotAad(slotId, slot.keyVersion(), slot.fieldBytes());
        byte[] dek = SlotCrypto.unwrap(hash, kwk, slotId, aad, slot.ek());
        return new Selection(key, recovered.keyVersion(), dek);
      }
    }

    /**
     * Calls the wrapper. A configuration error it throws, having read attacker-supplied fields,
     * escapes only as the report of its own argument-free {@code checkAvailable()}, and only when
     * that check fails too; otherwise it is the generic failure. Only wrapper code runs inside the
     * try: core's own crypto (the bind hash) runs before it, so a missing algorithm of core's
     * surfaces directly instead of being judged by the wrapper's check.
     */
    private RecoveredKwk recover(byte[] slotId) {
      BindHash bind = SlotCrypto.bindHash(hash, slotId);
      Fields fields = fields(slot);
      KeyRef ref = keyRef(key);
      try {
        wrapper.validateFields(fields);
        return wrapper.recoverKwk(ref, fields, bind);
      } catch (BullaConfigurationException _) {
        throw AddOns.confirmedUnavailable(wrapper::checkAvailable)
            .<BullaException>map(Function.identity())
            .orElseGet(EnvelopeOpenException::new);
      }
    }

    private static Fields fields(Slot slot) {
      var values = new LinkedHashMap<String, byte[]>();
      slot.fields().forEach(field -> values.put(field.name(), field.value()));
      return Fields.of(values);
    }
  }
}
