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

import java.io.IOException;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.Refresher;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.error.BullaException;
import org.jwcarman.bulla.error.RejectedWriterException;
import org.jwcarman.bulla.example.cli.RecordStore.Stored;
import org.jwcarman.bulla.refresh.Obstacle;
import org.jwcarman.bulla.refresh.RefreshOption;
import org.jwcarman.bulla.refresh.RefreshOutcome;
import org.jwcarman.bulla.refresh.Remaining;

/**
 * {@code refresh}: brings every stale record onto the current setup as far as this setup can, with
 * Bulla's {@code Refresher}, which chooses the fixes itself (move, rewrap, re-encrypt, re-sign) and
 * applies them in one pass. Each record is opened first, only to say which of its stale reasons
 * were fixed; then refreshed, and the outcome reported: {@code Current}, {@code Replaced} (with
 * what remains and why, if anything does) or {@code Blocked} with what remains and why; a record
 * from a writer the kind doesn't accept throws {@code RejectedWriterException} and is reported as
 * rejected. What remains is left for a person: Bulla never endorses a record, and never re-signs
 * one outside its writer's identity.
 *
 * <p>{@code refresh --drop-foreign} drops slots for keys this setup does not configure, which a
 * cipher change otherwise refuses to lose.
 */
final class RefreshCommand {

  static final String DROP_FOREIGN = "--drop-foreign";

  private static final String RECORD = "record";

  private final Workspace ws;
  private final PrintWriter out;
  private final Paint paint;

  RefreshCommand(Workspace ws, PrintWriter out, Paint paint) {
    this.ws = ws;
    this.out = out;
    this.paint = paint;
  }

  /** How many records ended each way, and why the stale ones are still stale. */
  private static final class Tally {
    private int updated;
    private int partial;
    private int blocked;
    private int rejected;
    private int unchanged;
    private int unreadable;
    private final Map<Obstacle, Integer> obstacles = new LinkedHashMap<>();

    void left(List<Remaining> remaining) {
      remaining.stream()
          .map(Remaining::obstacle)
          .distinct()
          .forEach(obstacle -> obstacles.merge(obstacle, 1, Integer::sum));
    }
  }

  void run(String argument) throws IOException {
    RefreshOption[] options = options(argument);
    List<Stored> all = ws.records().all();
    if (all.isEmpty()) {
      out.println(StoreCommands.NOTHING_STORED);
      return;
    }
    Refresher<Context> refresher = ws.refresher();
    var tally = new Tally();
    for (Stored stored : all) {
      try {
        out.println("  " + stored.id() + "  " + refresh(refresher, stored, options, tally));
      } catch (RejectedWriterException e) {
        tally.rejected++;
        out.println("  " + stored.id() + "  " + paint.red(rejected(e.provenance())));
      } catch (BullaException e) {
        tally.unreadable++;
        out.println(paint.red("  " + stored.id() + "  does not open; left as it is"));
      }
    }
    out.println(
        "  checked "
            + Text.count(all.size(), RECORD)
            + ": "
            + tally.updated
            + " updated, "
            + tally.partial
            + " partly updated, "
            + tally.blocked
            + " blocked, "
            + tally.unchanged
            + " already current"
            + (tally.rejected == 0 ? "" : ", " + tally.rejected + " rejected"));
    tally.obstacles.forEach((obstacle, count) ->
        out.println(paint.yellow("  " + stillStale(count) + advice(obstacle))));
    if (tally.rejected > 0) {
      out.println(
          paint.red(
              "  "
                  + Text.count(tally.rejected, RECORD)
                  + " written by a writer this kind does not accept: a person decides"
                  + " whether to endorse or delete "
                  + Text.them(tally.rejected)));
    }
    if (tally.unreadable > 0) {
      out.println(paint.red("  " + Text.count(tally.unreadable, RECORD) + " did not open"));
    }
  }

  /** The options {@code refresh} takes: none, or {@value #DROP_FOREIGN}. */
  private static RefreshOption[] options(String argument) {
    String option = argument.strip();
    if (option.isEmpty()) {
      return new RefreshOption[0];
    }
    if (option.equals(DROP_FOREIGN)) {
      return new RefreshOption[] {RefreshOption.DROP_FOREIGN_SLOTS};
    }
    throw new UsageException("usage: refresh [" + DROP_FOREIGN + "]");
  }

  /** Refreshes one record, stores the result if there is one, and says what happened. */
  private String refresh(
      Refresher<Context> refresher, Stored stored, RefreshOption[] options, Tally tally)
      throws IOException {
    Context ctx = Workspace.context(stored.id());
    Envelope envelope = stored.envelope();
    Set<Reason> stale =
        switch (ws.opener().open(ctx, envelope).staleness()) {
          case Staleness.Stale(var reasons) -> reasons;
          case Staleness.Current _, Staleness.Unmeasured _ -> Set.of();
        };
    return switch (refresher.refresh(ctx, envelope, options)) {
      case RefreshOutcome.Current<Envelope> _ -> {
        tally.unchanged++;
        yield paint.faint("current");
      }
      case RefreshOutcome.Replaced<Envelope>(var fresh, var remaining) -> {
        ws.records().put(stored.id(), fresh);
        if (remaining.isEmpty()) {
          tally.updated++;
          yield paint.green(done(stale));
        }
        tally.partial++;
        tally.left(remaining);
        yield paint.green(done(fixed(stale, remaining))) + paint.yellow("; " + left(remaining));
      }
      case RefreshOutcome.Blocked<Envelope>(var remaining) -> {
        tally.blocked++;
        tally.left(remaining);
        yield paint.yellow(left(remaining));
      }
    };
  }

  /** The stale reasons a refresh fixed: all of them but those that remain. */
  private static Set<Reason> fixed(Set<Reason> stale, List<Remaining> remaining) {
    Set<Reason> fixed = stale.isEmpty() ? EnumSet.noneOf(Reason.class) : EnumSet.copyOf(stale);
    remaining.forEach(left -> fixed.remove(left.reason()));
    return fixed;
  }

  /**
   * What a refresh did, from the reasons it fixed, by the fix each reason takes: {@code
   * re-encrypted (cipher, slot set)} or {@code rewrapped and re-signed (slot set, signer)}. A
   * re-encrypt fixes every reason at once.
   */
  private static String done(Set<Reason> fixed) {
    if (fixed.isEmpty()) {
      return "refreshed";
    }
    Set<String> verbs = new LinkedHashSet<>();
    if (fixed.contains(Reason.CIPHER)) {
      verbs.add("re-encrypted");
    } else {
      for (Reason reason : fixed) {
        verbs.add(
            switch (reason) {
              case SLOT_SET, DECRYPT_ONLY_KEY -> "rewrapped";
              case SIGNER -> "re-signed";
              case CONTEXT -> "moved to its context";
              case CIPHER -> "re-encrypted";
            });
      }
    }
    return String.join(" and ", verbs) + " (" + StoreCommands.reasons(fixed) + ")";
  }

  /**
   * What is left, the reasons each obstacle holds back and why: {@code still stale (slot set):
   * unsigned, and its new key requires signatures: endorse it first}.
   */
  private static String left(List<Remaining> remaining) {
    Map<Obstacle, Set<Reason>> byObstacle = new LinkedHashMap<>();
    remaining.forEach(left ->
        byObstacle
            .computeIfAbsent(left.obstacle(), _ -> EnumSet.noneOf(Reason.class))
            .add(left.reason()));
    var parts = new ArrayList<String>();
    byObstacle.forEach((obstacle, reasons) ->
        parts.add("still stale (" + StoreCommands.reasons(reasons) + "): " + explain(obstacle)));
    return String.join("; ", parts);
  }

  /** Why one stale reason could not be fixed here. */
  static String explain(Obstacle obstacle) {
    return switch (obstacle) {
      case Obstacle.OutsideIdentity _ ->
          "its writer is an identity this setup does not sign as, so it cannot be re-signed here";
      case Obstacle.UnsignedValue _ ->
          "unsigned, and its new key requires signatures: endorse it first";
      case Obstacle.NeedsBody _ -> "the fix needs the body, which was not passed";
      case Obstacle.NeedsInMemoryRefresh _ ->
          "its signature must be proven before its slots move, which only a whole record can do";
      case Obstacle.ForeignSlots _ ->
          "it has slots for keys this setup does not configure, which a re-encrypt would drop";
      case Obstacle.SlotLimit _ -> "a rewrap would give it more than eight slots";
    };
  }

  /** What the summary says to do about the records one obstacle holds back. */
  static String advice(Obstacle obstacle) {
    return switch (obstacle) {
      case Obstacle.OutsideIdentity _ ->
          "only their writer can re-sign them. Try: sign <scheme>, to sign as the writer again";
      case Obstacle.UnsignedValue _ ->
          "Bulla never endorses a record's writer on its own. Try: endorse <record> <reason>";
      case Obstacle.NeedsBody _ -> "refresh them with their bodies";
      case Obstacle.NeedsInMemoryRefresh _ -> "refresh them whole, in memory, not streamed";
      case Obstacle.ForeignSlots _ ->
          "Bulla keeps slots for keys it does not know, since someone else may open with them."
              + " If no one does, try: refresh "
              + DROP_FOREIGN;
      case Obstacle.SlotLimit _ -> "they hold too many keys' slots; drop some first";
    };
  }

  /** A record from a writer the kind does not accept: authenticated, and left as it is. */
  static String rejected(Provenance writer) {
    String who =
        switch (writer) {
          case Provenance.Signed(String identity, String sid, String _) ->
              Text.safe(identity) + " (" + Text.safe(sid) + ")";
          case Provenance.Unsigned() -> "nobody (unsigned)";
        };
    return "written by " + who + ", which this kind does not accept; left as it is";
  }

  /** {@code 1 record is still stale: } or {@code 2 records are still stale: }. */
  private static String stillStale(int count) {
    return Text.count(count, RECORD) + (count == 1 ? " is still stale: " : " are still stale: ");
  }
}
