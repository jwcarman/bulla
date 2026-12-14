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
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.jwcarman.bulla.ConfigurationSummary;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code cbom}: answers the question every migration starts with, what is actually protecting the
 * stored data, and writes the answer as a CycloneDX 1.6 cryptographic bill of materials to {@code
 * cbom.json} in the data directory.
 */
final class CbomCommand {

  static final String FILE = "cbom.json";

  private static final JsonMapper JSON = JsonMapper.builder().build();

  private final Workspace ws;
  private final PrintWriter out;
  private final Paint paint;

  CbomCommand(Workspace ws, PrintWriter out, Paint paint) {
    this.ws = ws;
    this.out = out;
    this.paint = paint;
  }

  void run() throws IOException {
    ConfigurationSummary summary = ws.bulla().configurationSummary();
    Inventory inventory = Inventory.of(ws.records().all());
    ObjectNode bom = Cbom.build(ws.bulla().cbom(), summary, inventory, ws.keys());
    Path file = ws.dir().resolve(FILE);
    Files.writeString(
        file,
        JSON.writerWithDefaultPrettyPrinter().writeValueAsString(bom) + System.lineSeparator(),
        UTF_8);

    long assets =
        bom.get("components")
            .valueStream()
            .filter(component -> "cryptographic-asset".equals(component.get("type").asString()))
            .count();
    out.println(
        paint.green("  wrote " + ws.dir().getFileName().resolve(FILE))
            + " (CycloneDX "
            + bom.get("specVersion").asString()
            + "): "
            + Text.count(assets, "cryptographic asset"));
    out.println("  protecting " + Text.count(inventory.readable(), "stored record") + ":");
    inventory.uncounted().ifPresent(line -> out.println(paint.yellow("  " + line)));
    var rows = new ArrayList<List<String>>();
    Stream.of(inventory.keyAlgs(), inventory.ciphers(), inventory.schemes())
        .flatMap(counts -> counts.entrySet().stream())
        .forEach(entry -> rows.add(row(entry)));
    if (rows.isEmpty()) {
      out.println("    nothing yet");
      return;
    }
    Text.table(rows).forEach(line -> out.println("    " + line));
  }

  private static List<String> row(Map.Entry<String, Integer> entry) {
    AlgorithmFacts facts = AlgorithmFacts.of(entry.getKey());
    return List.of(Text.safe(entry.getKey()), Text.count(entry.getValue(), "record"), facts.note());
  }
}
