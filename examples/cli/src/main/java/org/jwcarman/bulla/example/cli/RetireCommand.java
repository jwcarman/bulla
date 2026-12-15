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
import java.util.List;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.error.BullaException;
import org.jwcarman.bulla.example.cli.RecordStore.Stored;
import org.jwcarman.bulla.example.cli.Setup.Retirement;

/**
 * {@code retire} and {@code enable}: take a key algorithm out of service, or put it back.
 *
 * <p>Retiring forbids the algorithm (nothing opens or seals with it) when no stored record still
 * needs it. When some do, forbidding it would strand them, so instead its keys become decrypt-only:
 * they still open those records but never seal, and the records show as stale until {@code refresh}
 * moves them. {@code --force} forbids it anyway and names what it strands. Which records would
 * strand is found by opening each one under the configuration that forbids it.
 */
final class RetireCommand {

  static final String FORCE = "--force";

  private final Workspace ws;
  private final PrintWriter out;
  private final Paint paint;

  RetireCommand(Workspace ws, PrintWriter out, Paint paint) {
    this.ws = ws;
    this.out = out;
    this.paint = paint;
  }

  void retire(String argument) throws IOException {
    String[] words = argument.isBlank() ? new String[0] : argument.strip().split("\\s+");
    boolean force = words.length == 2 && words[1].equals(FORCE);
    if (words.length == 0 || words.length > 2 || words.length == 2 && !force) {
      throw new UsageException("usage: retire <key algorithm> [" + FORCE + "]");
    }
    String alg = keyAlg(words[0]);
    Setup setup = ws.setup();
    if (alg.equals(setup.sealAlg())) {
      throw new UsageException(
          alg + " seals new envelopes; use another key algorithm first, then retire it");
    }
    if (setup.retirement(alg).orElse(null) == Retirement.FORBIDDEN) {
      out.println("  " + alg + " is already forbidden; enable " + alg + " to bring it back");
      return;
    }
    Setup forbidden = setup.retire(alg, Retirement.FORBIDDEN);
    List<String> stranded = strandedBy(forbidden);
    if (stranded.isEmpty()) {
      ws.apply(forbidden);
      out.println(
          paint.green("  " + alg + " is forbidden: nothing opens or seals with it any more."));
      out.println("  No stored record needed it.");
    } else if (force) {
      ws.apply(forbidden);
      out.println(paint.red("  " + alg + " is forbidden, and that strands " + names(stranded)));
      out.println(
          (stranded.size() == 1 ? "  It no longer opens. " : "  They no longer open. ")
              + "enable "
              + alg
              + " brings "
              + Text.them(stranded.size())
              + " back.");
    } else {
      ws.apply(setup.retire(alg, Retirement.DECRYPT_ONLY));
      out.println(
          paint.yellow(
              "  "
                  + names(stranded)
                  + (stranded.size() == 1 ? " still needs " : " still need ")
                  + alg
                  + ", so forbidding it would strand "
                  + Text.them(stranded.size())
                  + "."));
      out.println(
          "  Its keys are decrypt-only instead: they open what they protect, and seal nothing.");
      out.println(
          "  Run refresh to move "
              + Text.them(stranded.size())
              + ", then retire "
              + alg
              + " again (or retire "
              + alg
              + " "
              + FORCE
              + " to strand "
              + Text.them(stranded.size())
              + ").");
    }
  }

  void enable(String argument) throws IOException {
    if (argument.isBlank()) {
      throw new UsageException("usage: enable <key algorithm>");
    }
    String alg = keyAlg(argument.strip());
    Setup setup = ws.setup();
    if (setup.retirement(alg).isEmpty()) {
      throw new UsageException(alg + " is not retired");
    }
    ws.apply(setup.enable(alg));
    out.println(
        paint.green("  " + alg + " is back: its keys open envelopes again")
            + ", and seal them once you use "
            + alg
            + ".");
  }

  private String keyAlg(String name) {
    var algs = ws.keys().keyAlgs();
    if (!algs.contains(name)) {
      throw new UsageException(
          "no key algorithm " + Text.safe(name) + "; retire one of " + String.join(", ", algs));
    }
    return name;
  }

  /** The records that open now but would not open under the candidate configuration. */
  private List<String> strandedBy(Setup candidate) throws IOException {
    Bulla now = ws.bulla();
    Bulla then = ws.build(candidate);
    var stranded = new ArrayList<String>();
    for (Stored stored : ws.records().all()) {
      if (opens(now, stored) && !opens(then, stored)) {
        stranded.add(stored.id());
      }
    }
    return stranded;
  }

  private static boolean opens(Bulla bulla, Stored stored) {
    try {
      bulla.opener(Workspace.RAW).open(Workspace.context(stored.id()), stored.envelope()).value();
      return true;
    } catch (BullaException _) {
      return false;
    }
  }

  private static String names(List<String> ids) {
    return Text.count(ids.size(), "record") + " (" + String.join(", ", ids) + ")";
  }
}
