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
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Header;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.example.cli.RecordStore.Stored;

/**
 * {@code endorse <record> <reason>}: signs an unsigned record with the current signer, on your
 * word, through {@code Sealer.endorse}.
 *
 * <p>An ML-KEM key requires signatures, because anyone holding its public key could seal an
 * envelope to it. So a record written before signing was turned on cannot simply be moved onto one:
 * {@code refresh} refuses, and Bulla never endorses a record's origin by itself. Someone has to,
 * deliberately and with a reason, which goes to Bulla's audit log. This command shows that audit
 * record. Then {@code refresh} can move the record.
 */
final class EndorseCommand {

  private final Workspace ws;
  private final PrintWriter out;
  private final Paint paint;

  EndorseCommand(Workspace ws, PrintWriter out, Paint paint) {
    this.ws = ws;
    this.out = out;
    this.paint = paint;
  }

  /** Collects the audit records written while it is attached. */
  private static final class Collector extends Handler {

    private final List<String> lines = new ArrayList<>();
    private final SimpleFormatter formatter = new SimpleFormatter();

    @Override
    public void publish(LogRecord entry) {
      lines.add(formatter.formatMessage(entry));
    }

    @Override
    public void flush() {
      // nothing is buffered
    }

    @Override
    public void close() {
      // nothing to release
    }
  }

  void endorse(String argument) throws IOException {
    String[] words = argument.strip().split("\\s+", 2);
    if (words.length < 2) {
      throw new UsageException(
          "usage: endorse <record> <reason>, for example: endorse record-0001 checked against"
              + " the paper chart");
    }
    Stored stored =
        ws.records()
            .find(words[0])
            .orElseThrow(() -> new UsageException("no record " + Text.safe(words[0])));
    var signer = stored.header().flatMap(Header::signer);
    if (signer.isPresent()) {
      throw new UsageException(
          stored.id()
              + " is already signed by "
              + Text.safe(signer.get().sid())
              + "; there is nothing to endorse (refresh re-signs it if its signer changed)");
    }
    var collector = new Collector();
    Logger.getLogger(Workspace.AUDIT_LOGGER).addHandler(collector);
    Context ctx = Workspace.context(stored.id());
    Envelope endorsed;
    try {
      endorsed = ws.sealer().endorse(ctx, stored.envelope(), words[1]);
    } finally {
      Logger.getLogger(Workspace.AUDIT_LOGGER).removeHandler(collector);
      collector.flush();
      collector.close();
    }
    ws.records().put(stored.id(), endorsed);
    String endorsedBy =
        switch (ws.opener().open(ctx, endorsed).provenance()) {
          case Provenance.Signed(String identity, String sid, String alg) ->
              sid + " (" + identity + ", " + alg + ")";
          case Provenance.Unsigned() ->
              throw new IllegalStateException("an endorsed record is signed");
        };
    out.println(
        paint.green("  " + stored.id() + " is signed by " + endorsedBy)
            + ", on your word. Bulla's audit log:");
    collector.lines.forEach(line -> out.println(paint.faint("  " + Text.safe(line))));
  }
}
