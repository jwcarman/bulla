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
package org.jwcarman.bulla.example.agility;

import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaException;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.HeaderView.SlotView;
import org.jwcarman.bulla.Opener;
import org.jwcarman.bulla.Sealer;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.autoconfigure.BullaProperties;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** Writes and reads records, and runs the migration. */
@RestController
class RecordController {

  private final Sealer<String, String> sealer;
  private final Opener<String, String> opener;
  private final RecordStore store;
  private final Migration migration;

  /** Each configured key's entry name, by the kid its slots carry. */
  private final Map<String, String> entryNames = new HashMap<>();

  RecordController(
      Bulla bulla, RecordStore store, Migration migration, BullaProperties properties) {
    this.sealer = bulla.sealer(RecordStore.RECORD);
    this.opener = bulla.opener(RecordStore.RECORD);
    this.store = store;
    this.migration = migration;
    properties.keys().forEach((name, key) -> entryNames.put(key.kid(), name));
  }

  /** A record just written. */
  record Created(String id) {}

  /**
   * One record, opened.
   *
   * @param keys the entry names of the keys its slots are for, in slot order; a kid this service
   *     doesn't configure is shown as is
   * @param stale whether Bulla reports it stale: a migration would move it
   */
  record RecordView(String id, String text, List<String> keys, boolean stale) {}

  /**
   * One record in the list: as {@link RecordView}, without its text; or, for a record this service
   * can't open, only its id and the error, so one such record doesn't fail the list.
   */
  record RecordSummary(String id, List<String> keys, Boolean stale, String error) {

    static RecordSummary unopenable(String id, String error) {
      return new RecordSummary(id, null, null, error);
    }
  }

  @PostMapping(path = "/records", consumes = MediaType.TEXT_PLAIN_VALUE)
  ResponseEntity<Created> create(@RequestBody String text) throws IOException {
    var id = store.add(newId -> sealer.seal(newId, text).text());
    return ResponseEntity.created(URI.create("/records/" + id)).body(new Created(id));
  }

  @GetMapping("/records/{id}")
  RecordView read(@PathVariable String id) throws IOException {
    var envelope =
        Envelope.fromText(
            store.read(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND)));
    var opened = opener.openDetailed(id, envelope);
    return new RecordView(
        id, opened.value(), keys(envelope), opened.staleness() instanceof Staleness.Stale);
  }

  @GetMapping("/records")
  List<RecordSummary> list() throws IOException {
    List<RecordSummary> records = new ArrayList<>();
    for (var id : store.ids()) {
      records.add(summary(id, store.read(id).orElseThrow()));
    }
    return records;
  }

  /** A record's summary; Bulla's exceptions carry no detail an attacker could use. */
  private RecordSummary summary(String id, String text) {
    try {
      var envelope = Envelope.fromText(text);
      var stale = opener.openDetailed(id, envelope).staleness() instanceof Staleness.Stale;
      return new RecordSummary(id, keys(envelope), stale, null);
    } catch (BullaException e) {
      return RecordSummary.unopenable(id, e.getMessage());
    }
  }

  @PostMapping("/migrate")
  Migration.Report migrate() throws IOException {
    return migration.run();
  }

  /**
   * The entry names of the keys an envelope's slots are for. The header is unauthenticated, so this
   * is for display only; the envelope has just been opened, which authenticates it.
   */
  private List<String> keys(Envelope envelope) {
    return envelope.header().slots().stream()
        .map(SlotView::kid)
        .map(kid -> entryNames.getOrDefault(kid, kid))
        .toList();
  }
}
