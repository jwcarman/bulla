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

import static org.jwcarman.bulla.RewrapOption.DROP_FOREIGN;
import static org.jwcarman.bulla.RewrapOption.VERIFY_BODY;

import java.io.IOException;
import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaException;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Staleness;
import org.springframework.stereotype.Component;

/**
 * Moves every stale record onto the current sealing keys. Stale is Bulla's own measure: in the
 * moving stage, a record with a slot for the decrypt-only OpenBao key. Each one is rewrapped: its
 * slots are rebuilt for the sealing keys and the data key, body and signature are kept byte for
 * byte, so no data is re-encrypted. A single-user example: records written during a run are not a
 * concern.
 */
@Component
class Migration {

  private static final Logger LOG = System.getLogger(Migration.class.getName());

  private final Bulla bulla;
  private final RecordStore store;

  Migration(Bulla bulla, RecordStore store) {
    this.bulla = bulla;
    this.store = store;
  }

  /**
   * What a run did.
   *
   * @param moved the stale records rewrapped
   * @param current the records that were not stale and were left alone
   * @param failed the records that could not be opened or rewrapped, left as they were
   */
  record Report(int moved, int current, int failed) {}

  /**
   * Walks every record, rewrapping the stale ones. Safe to run again: it moves only what is stale.
   */
  Report run() throws IOException {
    int moved = 0;
    int current = 0;
    int failed = 0;
    for (var id : store.ids()) {
      try {
        if (migrate(id)) {
          moved++;
        } else {
          current++;
        }
      } catch (BullaException e) {
        LOG.log(
            Level.WARNING, "Record {0} was not migrated: {1}", id, e.getClass().getSimpleName());
        failed++;
      }
    }
    return new Report(moved, current, failed);
  }

  /**
   * Rewraps one record if it is stale. {@code VERIFY_BODY} proves the whole record opens before it
   * moves; {@code DROP_FOREIGN} leaves no slot for a key this service doesn't know, so after a run
   * nothing needs the old key.
   */
  private boolean migrate(String id) throws IOException {
    var ctx = RecordStore.context(id);
    var envelope = Envelope.fromText(store.read(id).orElseThrow());
    if (!(bulla.open(envelope, ctx).staleness() instanceof Staleness.Stale)) {
      return false;
    }
    store.replace(id, Envelope.toText(bulla.rewrap(envelope, ctx, VERIFY_BODY, DROP_FOREIGN)));
    return true;
  }
}
