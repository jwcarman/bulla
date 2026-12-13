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
import java.util.List;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.BullaException;

/**
 * Runs one command line at a time against a {@link Workspace}, writing to the given writer. The
 * interactive prompt, the scripted player and a single command from the shell all go through here,
 * so they behave the same.
 */
final class Shell {

  /** The commands, for help and tab completion. */
  static final List<String> COMMANDS =
      List.of(
          "use",
          "sign",
          "write",
          "read",
          "list",
          "show",
          "refresh",
          "attest",
          "retire",
          "enable",
          "keys",
          "algorithms",
          "cbom",
          "seal-file",
          "open-file",
          "help",
          "exit");

  static final String HELP =
      """
        use [alg|cipher]        seal new envelopes with a key algorithm or data cipher; alone, show the choices
        sign [scheme|off]       sign new envelopes with an ML-DSA writer signature, or stop
        write <text>            seal the text, bound to a new record id, and store it
        read                    open every record, and say which key opened it and who wrote it
        list                    one line per record: what its header says, and whether it is stale
        show [record]           draw a record's header field by field; nothing is decrypted
        refresh                 rewrap, re-encrypt or re-sign each stale record, as its staleness says
        attest <record> <why>   vouch for an unsigned record so it can move to a signed-only key
        retire <alg> [--force]  stop using a key algorithm, without stranding any record
        enable <alg>            bring a retired key algorithm back
        keys                    the keys and signers, their roles, and the records using each
        algorithms              every algorithm in use, and whether it is quantum-safe
        cbom                    write a CycloneDX 1.6 CBOM of what protects the stored data
        seal-file <in> <out>    seal a file of any size, streaming in constant memory
        open-file <in> <out>    open a sealed file, streaming, every frame verified
        help                    this list
        exit                    leave
      """;

  private final PrintWriter out;
  private final Paint paint;
  private final SetupCommands setup;
  private final StoreCommands store;
  private final RefreshCommand refresh;
  private final RetireCommand retire;
  private final AttestCommand attest;
  private final InventoryCommands inventory;
  private final CbomCommand cbom;
  private final FileCommands files;
  private final RecordStore records;
  private final List<String> keyAlgs;

  Shell(Workspace ws, PrintWriter out, Paint paint) {
    this.out = out;
    this.paint = paint;
    this.setup = new SetupCommands(ws, out, paint);
    this.store = new StoreCommands(ws, out, paint);
    this.refresh = new RefreshCommand(ws, out, paint);
    this.retire = new RetireCommand(ws, out, paint);
    this.attest = new AttestCommand(ws, out, paint);
    this.inventory = new InventoryCommands(ws, out, paint);
    this.cbom = new CbomCommand(ws, out, paint);
    this.files = new FileCommands(ws, out, paint);
    this.records = ws.records();
    this.keyAlgs = ws.keys().keyAlgs();
  }

  /** What the prompt shows: the seal algorithm, and the cipher and signer when chosen. */
  String promptLabel() {
    return setup.promptLabel();
  }

  /** What {@code use} accepts, for completion. */
  List<String> useChoices() {
    return setup.useChoices();
  }

  /** What {@code sign} accepts, for completion. */
  List<String> signChoices() {
    return setup.signChoices();
  }

  /** The key algorithms, for completing {@code retire} and {@code enable}. */
  List<String> keyAlgs() {
    return keyAlgs;
  }

  /** The stored record ids, for completion. */
  List<String> recordIds() {
    return records.ids();
  }

  /**
   * Runs one line.
   *
   * @return false when the line asks to leave
   */
  boolean execute(String line) {
    String[] parts = line.strip().split("\\s+", 2);
    String command = parts[0];
    String argument = parts.length > 1 ? parts[1] : "";
    if (command.equals("exit") || command.equals("quit")) {
      return false;
    }
    try {
      dispatch(command, argument);
    } catch (UsageException e) {
      out.println(paint.red("  " + e.getMessage()));
    } catch (BullaConfigurationException e) {
      out.println(paint.red("  refused by Bulla: " + e.getMessage()));
    } catch (IllegalStateException | IllegalArgumentException e) {
      out.println(paint.red("  refused by Bulla: " + e.getMessage()));
    } catch (BullaException | IOException e) {
      out.println(paint.red("  " + e.getClass().getSimpleName() + ": " + e.getMessage()));
    }
    out.flush();
    return true;
  }

  private void dispatch(String command, String argument) throws IOException {
    switch (command) {
      case "" -> {
        // a blank line does nothing
      }
      case "use" -> setup.use(argument);
      case "sign" -> setup.sign(argument);
      case "write" -> store.write(argument);
      case "read" -> store.read();
      case "list", "ls" -> store.list();
      case "show" -> store.show(argument);
      case "refresh" -> refresh.run();
      case "attest" -> attest.attest(argument);
      case "retire" -> retire.retire(argument);
      case "enable" -> retire.enable(argument);
      case "keys" -> inventory.keys();
      case "algorithms", "algs" -> inventory.algorithms();
      case "cbom" -> cbom.run();
      case "seal-file" -> files.seal(argument);
      case "open-file" -> files.open(argument);
      case "help", "?" -> out.print(HELP);
      default -> throw new UsageException("no command " + Text.safe(command) + "; try: help");
    }
  }
}
