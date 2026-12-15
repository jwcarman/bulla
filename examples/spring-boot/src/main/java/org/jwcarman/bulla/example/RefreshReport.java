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
package org.jwcarman.bulla.example;

import java.util.ArrayList;
import java.util.List;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.example.ConnectionService.Swept;
import org.jwcarman.bulla.refresh.RefreshOutcome;
import org.jwcarman.bulla.refresh.Remaining;

/**
 * What a refresh pass did, one count per {@link RefreshOutcome} outcome.
 *
 * @param checked the connections looked at
 * @param unchanged the ones that were current, and left alone
 * @param updated the ones refreshed and now current
 * @param partial the ones refreshed as far as this service can, with reasons left
 * @param blocked the ones stale with nothing this service could fix
 * @param rejected the ones written by a writer the kind doesn't accept: never refreshed or endorsed
 *     for automatically, for a person to look at
 * @param refused the ones that don't open at all
 * @param changedMeanwhile the ones replaced while the pass ran: not written, for the next pass
 * @param remaining what is left on the partial and blocked ones: one entry per reason, with what
 *     stood in the way
 */
public record RefreshReport(
    int checked,
    int unchanged,
    int updated,
    int partial,
    int blocked,
    int rejected,
    int refused,
    int changedMeanwhile,
    List<Left> remaining) {

  /** Copies the remaining reasons. */
  public RefreshReport {
    remaining = List.copyOf(remaining);
  }

  /**
   * One stale reason a refresh couldn't fix.
   *
   * @param id the connection
   * @param reason why it is still stale
   * @param obstacle what stood in the way, such as {@code OutsideIdentity}: only the value's writer
   *     can fix it
   */
  public record Left(long id, Staleness.Reason reason, String obstacle) {

    static Left of(long id, Remaining remaining) {
      return new Left(id, remaining.reason(), remaining.obstacle().getClass().getSimpleName());
    }
  }

  /** Counts a pass row by row. */
  static final class Tally {

    private int checked;
    private int unchanged;
    private int updated;
    private int partial;
    private int blocked;
    private int rejected;
    private int refused;
    private int changedMeanwhile;
    private final List<Left> remaining = new ArrayList<>();

    void add(long id, Swept swept) {
      checked++;
      switch (swept) {
        case Swept.Done(var outcome) -> add(id, outcome);
        case Swept.ChangedMeanwhile() -> changedMeanwhile++;
        case Swept.Rejected() -> rejected++;
        case Swept.Refused() -> refused++;
      }
    }

    private void add(long id, RefreshOutcome<Envelope> outcome) {
      switch (outcome) {
        case RefreshOutcome.Current<Envelope>() -> unchanged++;
        case RefreshOutcome.Replaced<Envelope>(_, var left) -> {
          if (left.isEmpty()) {
            updated++;
          } else {
            partial++;
            left.forEach(each -> remaining.add(Left.of(id, each)));
          }
        }
        case RefreshOutcome.Blocked<Envelope>(var left) -> {
          blocked++;
          left.forEach(each -> remaining.add(Left.of(id, each)));
        }
      }
    }

    RefreshReport report() {
      return new RefreshReport(
          checked,
          unchanged,
          updated,
          partial,
          blocked,
          rejected,
          refused,
          changedMeanwhile,
          remaining);
    }
  }
}
