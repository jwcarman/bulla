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
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.IntConsumer;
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

  /** Every command ran. */
  static final int OK = 0;

  /** The single command given failed. */
  static final int FAILED = 1;

  /** The arguments were wrong. */
  static final int USAGE = 2;

  private static final String SCRIPT = "--script";

  private Main() {}

  /** Opens a terminal: the real one, or a dumb one where there is none. */
  @FunctionalInterface
  interface Terminals {
    Terminal open() throws IOException;
  }

  /**
   * Runs the demo, and exits with {@link #FAILED} if a single command fails, or {@link #USAGE} if
   * the arguments are wrong.
   *
   * @param args nothing, {@code --script <file>}, or one command and its arguments
   * @throws IOException if the data directory can't be read
   * @throws GeneralSecurityException if this JDK can't generate ML-KEM or ML-DSA keys
   */
  public static void main(String[] args) throws IOException, GeneralSecurityException {
    main(args, System::exit);
  }

  /** As {@link #main(String[])}, handing a non-zero status to {@code exit}. */
  static void main(String[] args, IntConsumer exit) throws IOException, GeneralSecurityException {
    int status =
        run(
            args,
            Path.of(System.getProperty(DATA_PROPERTY, "data")),
            Main::systemTerminal,
            System.getenv(),
            System.out,
            System.err);
    if (status != OK) {
      exit.accept(status);
    }
  }

  /**
   * Runs the demo in the mode the arguments ask for.
   *
   * @return {@link #OK}, {@link #FAILED} when a single command fails, or {@link #USAGE} when the
   *     arguments are wrong; a script is checked before the data directory is touched
   */
  static int run(
      String[] args,
      Path data,
      Terminals terminals,
      Map<String, String> env,
      PrintStream stdout,
      PrintStream stderr)
      throws IOException, GeneralSecurityException {
    if (args.length == 0) {
      Workspace ws = Workspace.open(data);
      try (Terminal terminal = terminals.open()) {
        Paint paint = paint(terminal);
        Repl.run(new Shell(ws, terminal.writer(), paint), terminal, paint);
      }
      return OK;
    }
    if (args[0].equals(SCRIPT)) {
      return script(args, data, terminals, env, stderr);
    }
    Workspace ws = Workspace.open(data);
    var out = new PrintWriter(new OutputStreamWriter(stdout, UTF_8), true);
    var shell = new Shell(ws, out, Paint.PLAIN);
    shell.notice().ifPresent(notice -> out.println("  " + notice));
    shell.execute(String.join(" ", Arrays.asList(args)));
    out.flush();
    return shell.failed() ? FAILED : OK;
  }

  private static int script(
      String[] args, Path data, Terminals terminals, Map<String, String> env, PrintStream stderr)
      throws IOException, GeneralSecurityException {
    if (args.length != 2) {
      stderr.println("usage: " + SCRIPT + " <file>");
      return USAGE;
    }
    Path script = Path.of(args[1]);
    if (!Files.isRegularFile(script)) {
      stderr.println("no script at " + script.toAbsolutePath());
      return USAGE;
    }
    List<String> commands;
    try {
      commands = ScriptedRepl.commands(script);
    } catch (IOException e) {
      stderr.println("cannot read the script at " + script.toAbsolutePath() + ": " + e);
      return USAGE;
    }
    Workspace ws = Workspace.open(data);
    try (Terminal terminal = terminals.open()) {
      Paint paint = paint(terminal);
      ScriptedRepl.run(
          new Shell(ws, terminal.writer(), paint),
          commands,
          terminal,
          paint,
          ScriptedRepl.Pacing.from(env));
    }
    return OK;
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
