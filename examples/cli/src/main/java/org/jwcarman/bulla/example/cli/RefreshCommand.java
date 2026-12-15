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
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaException;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.HeaderView;
import org.jwcarman.bulla.HeaderView.SignerView;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.example.cli.RecordStore.Stored;

/**
 * {@code refresh}: brings every stale record up to date with the fix its staleness report names, as
 * the Spring Boot example's refresh does. Each record is opened (authenticated), its {@code Fix}
 * chosen from its staleness reasons applied ({@code rewrap}, {@code reencrypt} or {@code resign}),
 * and the result opened again to see whether anything is left: a rewrap keeps the old signature, so
 * a record can need a resign on the next pass. Run it until nothing is still stale; only then is an
 * old key no longer needed.
 */
final class RefreshCommand {

  private static final String RECORD = "record";

  private final Workspace ws;
  private final PrintWriter out;
  private final Paint paint;

  RefreshCommand(Workspace ws, PrintWriter out, Paint paint) {
    this.ws = ws;
    this.out = out;
    this.paint = paint;
  }

  /** What refreshing one record did. */
  private record Refreshed(Staleness staleness, Fix fix, boolean stillStale) {}

  /**
   * Why Bulla refused to move a record. Re-encrypting or rewrapping changes what a signature
   * covers, so Bulla re-signs with the current signer: it refuses a signed record when nothing
   * signs, and refuses to move an unsigned record onto a key that requires signatures.
   */
  enum Blocked {
    /** A signed record, and no signer: Bulla will not drop the signature. */
    NEEDS_SIGNER,
    /** An unsigned record, and its new key requires signatures: someone must vouch for it. */
    NEEDS_ATTEST,
    /** Anything else; Bulla's own message says what. */
    REFUSED
  }

  /** Which refusal it was, from whether the record is signed and whether anything signs now. */
  static Blocked blocked(boolean signedRecord, boolean signing) {
    if (!signedRecord) {
      return Blocked.NEEDS_ATTEST;
    }
    return signing ? Blocked.REFUSED : Blocked.NEEDS_SIGNER;
  }

  void run() throws IOException {
    List<Stored> all = ws.records().all();
    if (all.isEmpty()) {
      out.println(StoreCommands.NOTHING_STORED);
      return;
    }
    Map<Fix, Integer> applied = new EnumMap<>(Fix.class);
    Map<Blocked, Integer> blocked = new EnumMap<>(Blocked.class);
    int stillStale = 0;
    int unreadable = 0;
    for (Stored stored : all) {
      try {
        Refreshed refreshed = refresh(stored);
        applied.merge(refreshed.fix(), 1, Integer::sum);
        stillStale += refreshed.stillStale() ? 1 : 0;
        out.println("  " + stored.id() + "  " + outcome(refreshed));
      } catch (BullaException e) {
        unreadable++;
        out.println(paint.red("  " + stored.id() + "  does not open; left as it is"));
      } catch (IllegalStateException e) {
        Optional<SignerView> signer = stored.header().flatMap(HeaderView::signer);
        Blocked why = blocked(signer.isPresent(), ws.setup().signScheme().isPresent());
        blocked.merge(why, 1, Integer::sum);
        out.println(paint.yellow("  " + stored.id() + "  " + explain(why, signer, e)));
      }
    }
    out.println(
        "  checked "
            + Text.count(all.size(), RECORD)
            + ": "
            + applied.getOrDefault(Fix.REWRAP, 0)
            + " rewrapped, "
            + applied.getOrDefault(Fix.REENCRYPT, 0)
            + " re-encrypted, "
            + applied.getOrDefault(Fix.RESIGN, 0)
            + " re-signed, "
            + applied.getOrDefault(Fix.NONE, 0)
            + " already current");
    if (stillStale > 0) {
      out.println(
          paint.yellow(
              "  "
                  + Text.count(stillStale, RECORD)
                  + " still stale: run refresh again (a rewrap keeps the old signature)"));
    }
    blocked.forEach((why, count) -> out.println(paint.yellow("  " + left(count) + advice(why))));
    if (unreadable > 0) {
      out.println(paint.red("  " + Text.count(unreadable, RECORD) + " did not open"));
    }
  }

  /** {@code 1 record is left as it is: } or {@code 2 records are left as they are: }. */
  private static String left(int count) {
    return Text.count(count, RECORD)
        + (count == 1 ? " is left as it is: " : " are left as they are: ");
  }

  /** What one blocked record's line says. */
  static String explain(Blocked why, Optional<SignerView> signer, RuntimeException e) {
    return switch (why) {
      case NEEDS_SIGNER ->
          "signed by "
              + Text.safe(signer.orElseThrow().sid())
              + ", and nothing signs new envelopes: Bulla will not drop its signature."
              + " sign "
              + Text.safe(signer.orElseThrow().sigAlg())
              + " first";
      case NEEDS_ATTEST -> "unsigned, and its new key requires signatures: attest it first";
      case REFUSED -> "refused by Bulla: " + Text.safe(e.getMessage());
    };
  }

  /** What the summary says to do about the records blocked one way. */
  static String advice(Blocked why) {
    return switch (why) {
      case NEEDS_SIGNER -> "Bulla re-signs what it moves, and nothing signs. Try: sign <scheme>";
      case NEEDS_ATTEST ->
          "Bulla never vouches for who wrote a record on its own. Try: attest <record> <reason>";
      case REFUSED -> "see Bulla's reasons above";
    };
  }

  /** Applies the fix one record's staleness names, and opens the result to see what is left. */
  private Refreshed refresh(Stored stored) throws IOException {
    Bulla bulla = ws.bulla();
    Envelope envelope = stored.envelope();
    Context ctx = Workspace.context(stored.id());
    Staleness staleness = bulla.open(envelope, ctx).staleness();
    Fix fix = Fix.of(staleness);
    Envelope updated =
        switch (fix) {
          case NONE -> envelope;
          case REWRAP -> bulla.rewrap(envelope, ctx);
          case REENCRYPT -> bulla.reencrypt(envelope, ctx);
          case RESIGN -> bulla.resign(envelope, ctx);
        };
    if (fix == Fix.NONE) {
      return new Refreshed(staleness, fix, false);
    }
    ws.records().put(stored.id(), updated);
    return new Refreshed(
        staleness, fix, bulla.open(updated, ctx).staleness() instanceof Staleness.Stale);
  }

  private String outcome(Refreshed refreshed) {
    if (!(refreshed.staleness() instanceof Staleness.Stale stale)) {
      return paint.faint("current");
    }
    String done = paint.green(verb(refreshed.fix()) + " (" + StoreCommands.reasons(stale) + ")");
    return refreshed.stillStale() ? done + paint.yellow(", still stale") : done;
  }

  private static String verb(Fix fix) {
    return switch (fix) {
      case REWRAP -> "rewrapped";
      case REENCRYPT -> "re-encrypted";
      default -> "re-signed";
    };
  }
}
