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

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.function.UnaryOperator;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.HeaderView;
import org.jwcarman.bulla.HeaderView.FieldView;
import org.jwcarman.bulla.HeaderView.SignerView;
import org.jwcarman.bulla.HeaderView.SlotView;

/**
 * Draws a stored envelope's header field by field: what {@code Envelope.header} reads without any
 * key. Nothing is decrypted. Every field is unauthenticated until the envelope is opened, and every
 * string in it is printed through {@link Text#safe}. Below each slot, the signature and the data, a
 * bar shows how many bytes each part takes, at one block per 128 bytes so that envelopes compare: a
 * slot's fields and wrapped key, the encrypted signature, and the data (the envelope less its
 * header and signature).
 */
final class EnvelopeDrawing {

  private static final int LABEL_WIDTH = 11;
  private static final int NAME_WIDTH = 14;
  private static final int BYTES_PER_BLOCK = 128;
  private static final int MAX_BLOCKS = 60;
  // An attached envelope starts with a six-byte prefix and a u32 header length.
  private static final int PREFIX_LENGTH = 6;
  private static final String TITLE = " header: read without a key, unauthenticated until opened ";

  private final Paint paint;

  EnvelopeDrawing(Paint paint) {
    this.paint = paint;
  }

  /** One field: a label, a value, and an optional badge drawn at the right. */
  private record Row(String label, String value, String badge) {}

  /** The drawing, one string per line, each indented two spaces. */
  List<String> draw(String id, String text) {
    Envelope envelope = Envelope.fromText(text);
    HeaderView header = envelope.header();
    List<Row> rows = rows(header, envelope.bytes(), text.length());
    int valueWidth = rows.stream().mapToInt(row -> row.value().length()).max().orElse(0);
    int badgeWidth = rows.stream().mapToInt(row -> row.badge().length()).max().orElse(0);
    int inner = Math.max(LABEL_WIDTH + valueWidth + 2 + badgeWidth, TITLE.length() + 2);
    var lines = new ArrayList<String>();
    lines.add("  " + paint.bold(id));
    lines.add("  ╭─" + TITLE + "─".repeat(inner - TITLE.length() + 1) + "╮");
    for (Row row : rows) {
      String left = pad(row.label(), LABEL_WIDTH) + pad(row.value(), valueWidth) + "  ";
      String right = pad(row.badge(), inner - left.length());
      lines.add("  │ " + left + badgePaint(paint, row.badge()).apply(right) + " │");
    }
    lines.add("  ╰" + "─".repeat(inner + 2) + "╯");
    return lines;
  }

  private List<Row> rows(HeaderView header, byte[] envelope, int chars) {
    long signature = header.signer().map(SignerView::encSigLength).orElse(0);
    long headerEnd =
        PREFIX_LENGTH + Integer.BYTES + Integer.toUnsignedLong(ByteBuffer.wrap(envelope).getInt(6));
    long data = Math.max(0, envelope.length - headerEnd - signature);
    var rows = new ArrayList<Row>();
    rows.add(
        new Row(
            "format", "header v" + header.headerVersion() + ", data v" + header.dataVersion(), ""));
    rows.add(
        new Row(
            "cipher",
            Text.safe(header.cipher()) + ", " + Text.number(header.frameSize()) + "-byte frames",
            ""));
    List<SlotView> slots = header.slots();
    for (int i = 0; i < slots.size(); i++) {
      SlotView slot = slots.get(i);
      rows.add(
          new Row(
              "slot " + (i + 1),
              Text.safe(slot.alg()) + "  kid " + Text.safe(slot.kid()),
              AlgorithmFacts.of(slot.alg()).badge()));
      for (FieldView field : slot.fields()) {
        rows.add(bar("", Text.safe(field.name()), field.length()));
      }
      rows.add(bar("", "wrapped key", slot.wrappedKeyLength()));
    }
    rows.add(
        header
            .signer()
            .map(signer ->
                new Row(
                    "signature",
                    Text.safe(signer.sigAlg()) + "  by " + Text.safe(signer.sid()),
                    AlgorithmFacts.of(signer.sigAlg()).badge()))
            .orElseGet(() -> new Row("signature", "none (unsigned)", "")));
    if (signature > 0) {
      rows.add(bar("", "signature", signature));
    }
    rows.add(bar("data", "frames", data));
    rows.add(
        new Row(
            "size",
            Text.number(envelope.length) + " bytes, " + Text.number(chars) + " characters as text",
            ""));
    return rows;
  }

  /** One part's bar: a block per 128 bytes, at least one, and at most 60 with a mark past that. */
  private static Row bar(String label, String name, long length) {
    long blocks = Math.max(1, (length + BYTES_PER_BLOCK - 1) / BYTES_PER_BLOCK);
    String drawn =
        blocks > MAX_BLOCKS
            ? "\u2587".repeat(MAX_BLOCKS) + "\u2026"
            : "\u2587".repeat((int) blocks);
    String value = "  " + pad(name, NAME_WIDTH) + " " + drawn + " " + Text.number(length);
    return new Row(label, value, "");
  }

  /** Quantum-safe badges in green, a classical one in yellow, anything else as it is. */
  static UnaryOperator<String> badgePaint(Paint paint, String badge) {
    return switch (badge) {
      case "post-quantum", "symmetric" -> paint::green;
      case "classical" -> paint::yellow;
      default -> UnaryOperator.identity();
    };
  }

  private static String pad(String text, int width) {
    return text + " ".repeat(Math.max(0, width - text.length()));
  }
}
