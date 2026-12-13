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

import java.util.Set;

/**
 * The forbid lists of a policy: key ids, algorithm ids, cipher ids and signer ids that are refused
 * whatever else is configured. Algorithm ids cover key algorithms and signature schemes in one
 * namespace, since ids are unique across kinds.
 *
 * @param kids forbidden key ids
 * @param algs forbidden key and signature algorithm ids
 * @param ciphers forbidden data cipher ids
 * @param sids forbidden signer ids
 */
public record Forbidden(Set<String> kids, Set<String> algs, Set<String> ciphers, Set<String> sids) {

  /** Copies the sets. */
  public Forbidden {
    kids = Set.copyOf(kids);
    algs = Set.copyOf(algs);
    ciphers = Set.copyOf(ciphers);
    sids = Set.copyOf(sids);
  }
}
