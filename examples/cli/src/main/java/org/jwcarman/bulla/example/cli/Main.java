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
import java.io.OutputStreamWriter;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Map;
import org.jline.terminal.Terminal;
import org.jline.terminal.TerminalBuilder;

/**
 * The entry point. With no arguments it starts the interactive prompt; with {@code --script <file>}
 * it plays a script; with anything else it runs that one command and exits, for example {@code
 * cbom} or {@code seal-file big.bin big.bin.bulla}.
 *
 * <p>The data directory (keys and envelopes) is {@code data}, or the {@code bulla.cli.data} system
 * property, which {@code ./mvnw -pl examples/cli exec:java} sets to this module's {@code data}.
 */
public final class Main {

  static final String DATA_PROPERTY = "bulla.cli.data";

  private static final String SCRIPT = "--script";

  private Main() {}

  /** Opens a terminal: the real one, or a dumb one where there is none. */
  @FunctionalInterface
  interface Terminals {
    Terminal open() throws IOException;
  }

  /**
   * Runs the demo.
   *
   * @param args nothing, {@code --script <file>}, or one command and its arguments
   * @throws IOException if the data directory or a script can't be read
   * @throws GeneralSecurityException if this JDK can't generate ML-KEM or ML-DSA keys
   */
  public static void main(String[] args) throws IOException, GeneralSecurityException {
    run(
        args,
        Path.of(System.getProperty(DATA_PROPERTY, "data")),
        Main::systemTerminal,
        System.getenv(),
        System.out);
  }

  static void run(
      String[] args, Path data, Terminals terminals, Map<String, String> env, PrintStream stdout)
      throws IOException, GeneralSecurityException {
    Workspace ws = Workspace.open(data);
    if (args.length == 0) {
      try (Terminal terminal = terminals.open()) {
        Paint paint = paint(terminal);
        Repl.run(new Shell(ws, terminal.writer(), paint), terminal, paint);
      }
    } else if (args[0].equals(SCRIPT)) {
      if (args.length != 2) {
        throw new IllegalArgumentException("usage: " + SCRIPT + " <file>");
      }
      var commands = ScriptedRepl.commands(Path.of(args[1]));
      try (Terminal terminal = terminals.open()) {
        Paint paint = paint(terminal);
        ScriptedRepl.run(
            new Shell(ws, terminal.writer(), paint),
            commands,
            terminal,
            paint,
            ScriptedRepl.Pacing.from(env));
      }
    } else {
      var out = new PrintWriter(new OutputStreamWriter(stdout, UTF_8), true);
      new Shell(ws, out, Paint.PLAIN).execute(String.join(" ", Arrays.asList(args)));
      out.flush();
    }
  }

  /** Colour on any terminal but a dumb one. */
  static Paint paint(Terminal terminal) {
    return terminal.getType().startsWith(Terminal.TYPE_DUMB) ? Paint.PLAIN : Paint.COLOR;
  }

  /** The real terminal, or a dumb one (without a warning) when there is none, as in an IDE. */
  static Terminal systemTerminal() throws IOException {
    return TerminalBuilder.builder().name("bulla").dumb(true).build();
  }
}
