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

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;
import org.jwcarman.bulla.BullaException;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.HeaderView;
import org.jwcarman.bulla.HeaderView.SignerView;
import org.jwcarman.bulla.HeaderView.SlotView;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.Opened;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.Writer;
import org.jwcarman.bulla.example.cli.RecordStore.Stored;

/** {@code write}, {@code read}, {@code list} and {@code show}: the stored records. */
final class StoreCommands {

  static final String NOTHING_STORED = "  nothing stored yet; try: write <text>";

  private static final String UNSIGNED = "unsigned";
  private static final String DOES_NOT_OPEN = "does not open";

  private final Workspace ws;
  private final PrintWriter out;
  private final Paint paint;

  StoreCommands(Workspace ws, PrintWriter out, Paint paint) {
    this.ws = ws;
    this.out = out;
    this.paint = paint;
  }

  /** Seals the text under a context naming its new record id, and stores the envelope. */
  void write(String text) throws IOException {
    if (text.isBlank()) {
      throw new UsageException("write needs some text, for example: write Patient MRN-4471");
    }
    var records = ws.records();
    String id = records.nextId();
    Envelope envelope = ws.sealer().seal(Workspace.context(id), text.getBytes(UTF_8));
    records.put(id, envelope);
    out.println(
        "  sealed "
            + paint.cyan(id)
            + ": "
            + describe(envelope.header())
            + ", "
            + Text.count(envelope.bytes().length, "byte"));
  }

  /** Opens every record under its own context, and says which key opened it and who wrote it. */
  void read() throws IOException {
    List<Stored> all = ws.records().all();
    if (all.isEmpty()) {
      out.println(NOTHING_STORED);
      return;
    }
    int failed = 0;
    for (Stored stored : all) {
      try {
        Opened<byte[]> opened =
            ws.opener().openDetailed(Workspace.context(stored.id()), stored.envelope());
        out.println(
            "  "
                + paint.cyan(stored.id())
                + "  "
                + opener(opened)
                + paint.faint("  -> ")
                + Text.safe(new String(opened.value(), UTF_8)));
      } catch (BullaException e) {
        failed++;
        out.println(paint.red("  " + stored.id() + "  " + DOES_NOT_OPEN + ": " + e.getMessage()));
      }
    }
    out.println(
        paint.faint(
            "  "
                + Text.count(all.size() - (long) failed, "record")
                + " opened"
                + (failed == 0 ? "" : ", " + failed + " did not")));
  }

  /**
   * One line per record: what its header says, and whether it is current. The header is read
   * without a key; the status comes from opening the record, which is authenticated.
   */
  void list() throws IOException {
    List<Stored> all = ws.records().all();
    if (all.isEmpty()) {
      out.println(NOTHING_STORED);
      return;
    }
    var rows = new ArrayList<List<String>>();
    rows.add(List.of("record", "cipher", "key slots", "signature", "size", "status"));
    for (Stored stored : all) {
      rows.add(row(stored));
    }
    var lines = Text.table(rows);
    out.println(paint.faint("  " + lines.getFirst()));
    for (int i = 1; i < lines.size(); i++) {
      String line = "  " + lines.get(i);
      out.println(rows.get(i).getLast().equals("current") ? line : paint.yellow(line));
    }
  }

  /** Draws one record's header, or every record's. Nothing is decrypted. */
  void show(String id) throws IOException {
    List<Stored> chosen;
    if (id.isEmpty()) {
      chosen = ws.records().all();
    } else {
      chosen =
          List.of(
              ws.records()
                  .find(id)
                  .orElseThrow(
                      () -> new UsageException("no record " + Text.safe(id) + "; try: list")));
    }
    if (chosen.isEmpty()) {
      out.println(NOTHING_STORED);
      return;
    }
    var drawing = new EnvelopeDrawing(paint);
    for (Stored stored : chosen) {
      if (stored.header().isPresent()) {
        drawing.draw(stored.id(), stored.text()).forEach(out::println);
      } else {
        out.println(
            paint.red("  " + stored.id() + "  " + DOES_NOT_OPEN + ": not a well-formed envelope"));
      }
    }
  }

  private List<String> row(Stored stored) {
    var header = stored.header();
    if (header.isEmpty()) {
      return List.of(stored.id(), "?", "?", "?", "?", DOES_NOT_OPEN);
    }
    HeaderView view = header.get();
    return List.of(
        stored.id(),
        Text.safe(view.cipher()),
        slots(view),
        signature(view),
        Text.number(stored.envelope().bytes().length),
        status(stored));
  }

  private String status(Stored stored) {
    try {
      return switch (ws.opener()
          .openDetailed(Workspace.context(stored.id()), stored.envelope())
          .staleness()) {
        case Staleness.Stale stale -> "stale: " + reasons(stale);
        case Staleness.Current _, Staleness.Unmeasured _ -> "current";
      };
    } catch (BullaException _) {
      return DOES_NOT_OPEN;
    }
  }

  /** {@code ML-KEM-768-SHA256 slot, AES-256-GCM-SHA256, signed ML-DSA-65}. */
  static String describe(HeaderView header) {
    return slots(header)
        + " slot, "
        + Text.safe(header.cipher())
        + ", "
        + header.signer().map(signer -> "signed " + Text.safe(signer.sigAlg())).orElse(UNSIGNED);
  }

  /**
   * Why it is stale: {@code cipher, slot set}. Staleness says what is wrong, not what to do; {@code
   * refresh} decides that.
   */
  static String reasons(Staleness.Stale staleness) {
    return reasons(staleness.reasons());
  }

  /** The reasons, in Bulla's order: {@code cipher, slot set}. */
  static String reasons(Collection<Staleness.Reason> reasons) {
    return reasons.stream().map(reason -> words(reason.name())).collect(Collectors.joining(", "));
  }

  private static String words(String constant) {
    return constant.toLowerCase(Locale.ROOT).replace('_', ' ');
  }

  private static String slots(HeaderView header) {
    return header.slots().stream()
        .map(SlotView::alg)
        .map(Text::safe)
        .collect(Collectors.joining(" + "));
  }

  private static String signature(HeaderView header) {
    return header.signer().map(SignerView::sigAlg).map(Text::safe).orElse(UNSIGNED);
  }

  private String opener(Opened<byte[]> opened) {
    String key =
        ws.keys().keys().stream()
            .filter(config -> config.name().equals(opened.openedBy().keyName()))
            .map(KeyConfig::alg)
            .findFirst()
            .orElse(opened.openedBy().keyName());
    String writer =
        switch (opened.writer()) {
          case Writer.Signed(_, var sid, var sigAlg) -> "signed by " + sid + " (" + sigAlg + ")";
          case Writer.Unsigned() -> UNSIGNED;
        };
    return "opened with " + key + ", " + writer;
  }
}
