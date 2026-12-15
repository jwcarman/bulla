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

import static org.jwcarman.bulla.RefreshOption.DROP_FOREIGN_SLOTS;

import java.io.IOException;
import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.util.List;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaException;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Refreshed;
import org.jwcarman.bulla.Refresher;
import org.jwcarman.bulla.Remaining;
import org.springframework.stereotype.Component;

/**
 * Moves every stale record onto the current sealing keys with a {@link Refresher}. Stale is Bulla's
 * own measure: in the moving stage, a record with a slot for the decrypt-only OpenBao key. Each one
 * is rewrapped: its slots are rebuilt for the sealing keys and the data key, body and signature are
 * kept byte for byte, so no data is re-encrypted. A single-user example: records written during a
 * run are not a concern.
 */
@Component
class Migration {

  private static final Logger LOG = System.getLogger(Migration.class.getName());

  private final Refresher<String> refresher;
  private final RecordStore store;

  Migration(Bulla bulla, RecordStore store) {
    this.refresher = bulla.refresher(RecordStore.RECORD);
    this.store = store;
  }

  /**
   * What a run did.
   *
   * @param moved the stale records refreshed and written back
   * @param current the records that were not stale and were left alone
   * @param failed the records that could not be opened or refreshed, left as they were
   */
  record Report(int moved, int current, int failed) {}

  /** What one record's refresh came to. */
  private enum Outcome {
    MOVED,
    CURRENT,
    FAILED
  }

  /**
   * Walks every record, refreshing the stale ones. Safe to run again: it moves only what is stale.
   */
  Report run() throws IOException {
    int moved = 0;
    int current = 0;
    int failed = 0;
    for (var id : store.ids()) {
      switch (migrate(id)) {
        case MOVED -> moved++;
        case CURRENT -> current++;
        case FAILED -> failed++;
      }
    }
    return new Report(moved, current, failed);
  }

  /**
   * Refreshes one record. Refreshing proves the whole record opens before anything moves; {@code
   * DROP_FOREIGN_SLOTS} leaves no slot for a key this service doesn't know, so after a run nothing
   * needs the old key. A record that doesn't open at all is refused, and left as it is.
   */
  private Outcome migrate(String id) throws IOException {
    try {
      var envelope = Envelope.fromText(store.read(id).orElseThrow());
      return switch (refresher.refresh(id, envelope, DROP_FOREIGN_SLOTS)) {
        case Refreshed.Unchanged<Envelope>() -> Outcome.CURRENT;
        case Refreshed.Updated<Envelope>(var fresh) -> {
          // Real sweeps compare-and-set the write: see spring-boot's ConnectionService.replace.
          store.replace(id, fresh.text());
          yield Outcome.MOVED;
        }
        case Refreshed.Partial<Envelope>(var fresh, var left) -> {
          store.replace(id, fresh.text());
          warn(id, left);
          yield Outcome.MOVED;
        }
        case Refreshed.Blocked<Envelope>(var left) -> {
          warn(id, left);
          yield Outcome.FAILED;
        }
        case Refreshed.Rejected<Envelope>(var writer) -> {
          LOG.log(
              Level.WARNING, "Record {0} has a writer this kind does not accept: {1}", id, writer);
          yield Outcome.FAILED;
        }
      };
    } catch (BullaException e) {
      LOG.log(Level.WARNING, "Record {0} was not migrated: {1}", id, e.getClass().getSimpleName());
      return Outcome.FAILED;
    }
  }

  /** Logs what this service could not fix in a record, and what stood in the way. */
  private static void warn(String id, List<Remaining> left) {
    for (Remaining remaining : left) {
      LOG.log(
          Level.WARNING,
          "Record {0} is still stale ({1}): {2}",
          id,
          remaining.reason(),
          remaining.obstacle().getClass().getSimpleName());
    }
  }
}
