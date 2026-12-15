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

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.jwcarman.bulla.HeaderView;
import org.jwcarman.bulla.HeaderView.SignerView;
import org.jwcarman.bulla.HeaderView.SlotView;
import org.jwcarman.bulla.example.cli.RecordStore.Stored;

/**
 * What the stored envelopes' headers say they use, counted in records: key algorithms, keys,
 * ciphers, signature schemes and signers. Headers are read with {@code Envelope.header()}, without
 * any key, so this is unauthenticated: right for an inventory and for planning a migration, never
 * for deciding whether to trust a record.
 *
 * @param records how many records there are
 * @param unreadable how many of them do not have a well-formed header
 * @param keyAlgs records per key algorithm
 * @param ciphers records per data cipher
 * @param schemes records per signature scheme
 * @param kids records per key id
 * @param sids records per signer id
 */
record Inventory(
    int records,
    int unreadable,
    Map<String, Integer> keyAlgs,
    Map<String, Integer> ciphers,
    Map<String, Integer> schemes,
    Map<String, Integer> kids,
    Map<String, Integer> sids) {

  /** Copies the maps, sorted by name. */
  Inventory {
    keyAlgs = sorted(keyAlgs);
    ciphers = sorted(ciphers);
    schemes = sorted(schemes);
    kids = sorted(kids);
    sids = sorted(sids);
  }

  /** Reads every stored header. */
  static Inventory of(List<Stored> stored) {
    var headers = stored.stream().flatMap(entry -> entry.header().stream()).toList();
    return new Inventory(
        stored.size(),
        stored.size() - headers.size(),
        count(headers, header -> header.slots().stream().map(SlotView::alg)),
        count(headers, header -> Stream.of(header.cipher())),
        count(headers, header -> header.signer().map(SignerView::sigAlg).stream()),
        count(headers, header -> header.slots().stream().map(SlotView::kid)),
        count(headers, header -> header.signer().map(SignerView::sid).stream()));
  }

  /** The records whose headers could be read, and so are counted. */
  int readable() {
    return records - unreadable;
  }

  /**
   * A line saying how many records could not be counted, or nothing when every one could. The
   * {@code algorithms} and {@code cbom} commands print it under their counts.
   */
  Optional<String> uncounted() {
    if (unreadable == 0) {
      return Optional.empty();
    }
    return Optional.of(
        unreadable == 1
            ? "1 record has no readable header and is not counted"
            : unreadable + " records have no readable header and are not counted");
  }

  /** Records that use an algorithm of any kind. */
  int using(String alg) {
    return keyAlgs.getOrDefault(alg, 0)
        + ciphers.getOrDefault(alg, 0)
        + schemes.getOrDefault(alg, 0);
  }

  /** Records with a slot for a key. */
  int withKey(String kid) {
    return kids.getOrDefault(kid, 0);
  }

  /** Records signed by a signer. */
  int signedBy(String sid) {
    return sids.getOrDefault(sid, 0);
  }

  /** For each name, how many headers name it at least once. */
  private static Map<String, Integer> count(
      List<HeaderView> headers, Function<HeaderView, Stream<String>> names) {
    Map<String, Integer> counts = new TreeMap<>();
    for (HeaderView header : headers) {
      names
          .apply(header)
          .collect(Collectors.toSet())
          .forEach(name -> counts.merge(name, 1, Integer::sum));
    }
    return counts;
  }

  private static Map<String, Integer> sorted(Map<String, Integer> counts) {
    return Collections.unmodifiableMap(new TreeMap<>(counts));
  }
}
