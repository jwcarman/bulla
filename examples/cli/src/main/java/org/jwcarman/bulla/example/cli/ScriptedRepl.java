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
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import org.jline.reader.EndOfFileException;
import org.jline.reader.LineReader;
import org.jline.reader.LineReaderBuilder;
import org.jline.reader.UserInterruptException;
import org.jline.terminal.Attributes;
import org.jline.terminal.Terminal;
import org.jline.utils.NonBlockingReader;

/**
 * Plays a script through the same {@link Shell} as the prompt, for a talk or a recording: the
 * prompt shows, a key is pressed, and the next command types itself out and runs. State carries
 * from command to command exactly as if each had been typed.
 *
 * <p>On a real terminal one keypress (read in raw mode, not echoed) advances one command, so the
 * command types itself on the prompt's own line. On a dumb terminal, such as an IDE's run window,
 * Enter advances instead and the command appears on the next line. Ctrl-C or Ctrl-D stops.
 *
 * <p>A script has one command per line; blank lines and lines starting with {@code #} are skipped,
 * so comments can explain each step. {@code DEMO_TYPING=0} turns the typing effect off, and {@code
 * DEMO_CPS} sets its speed in characters per second.
 */
final class ScriptedRepl {

  static final String BANNER = "Scripted demo: press a key to run each command, Ctrl-D to stop.";

  private static final int CTRL_C = 3;
  private static final int CTRL_D = 4;

  /**
   * How long to listen before the first prompt. A terminal answers the queries JLine sends when it
   * opens some time later, and the answer must not be taken for the key that starts the demo.
   */
  private static final Duration SETTLE = Duration.ofMillis(150);

  /** How long to listen between commands, for keys pressed while the last one ran. */
  private static final Duration BETWEEN = Duration.ofMillis(1);

  /**
   * How long the rest of one key (an arrow key is ESC [ A) takes to arrive after its first byte.
   */
  private static final Duration REST_OF_KEY = Duration.ofMillis(5);

  private ScriptedRepl() {}

  /**
   * How the commands type themselves.
   *
   * @param typing whether to type each command a character at a time
   * @param charsPerSecond how fast
   */
  record Pacing(boolean typing, int charsPerSecond) {

    static final int DEFAULT_CPS = 28;

    /** From {@code DEMO_TYPING} and {@code DEMO_CPS}; anything unparsable gets the default. */
    static Pacing from(Map<String, String> env) {
      return new Pacing(!"0".equals(env.get("DEMO_TYPING")), cps(env.get("DEMO_CPS")));
    }

    private static int cps(String value) {
      try {
        int cps = Integer.parseInt(String.valueOf(value).strip());
        return cps > 0 ? cps : DEFAULT_CPS;
      } catch (NumberFormatException _) {
        return DEFAULT_CPS;
      }
    }
  }

  /** The commands in a script, without blank lines and comments. */
  static List<String> commands(Path script) throws IOException {
    return Files.readAllLines(script, UTF_8).stream()
        .map(String::strip)
        .filter(line -> !line.isEmpty() && !line.startsWith("#"))
        .toList();
  }

  /** Plays the commands until the last one, {@code exit}, or a stop key. */
  static void run(Shell shell, List<String> commands, Terminal terminal, Paint paint, Pacing pacing)
      throws IOException {
    PrintWriter out = terminal.writer();
    boolean dumb = terminal.getType().startsWith(Terminal.TYPE_DUMB);
    LineReader reader = LineReaderBuilder.builder().terminal(terminal).build();
    Repl.greet(out, shell, BANNER);
    Duration listen = SETTLE;
    for (String command : commands) {
      String prompt = Repl.prompt(shell, paint);
      boolean go = dumb ? awaitEnter(reader, prompt) : awaitKey(terminal, prompt, listen);
      listen = BETWEEN;
      if (!go) {
        out.println();
        out.flush();
        return;
      }
      type(out, command, pacing);
      if (!shell.execute(command)) {
        return;
      }
      out.println();
      out.flush();
    }
  }

  private static boolean awaitEnter(LineReader reader, String prompt) {
    try {
      reader.readLine(prompt);
      return true;
    } catch (UserInterruptException | EndOfFileException _) {
      return false;
    }
  }

  /**
   * Shows the prompt and waits for one key, not echoed, so the prompt keeps its line. Whatever
   * arrives in the {@code listen} period first is thrown away: keys pressed while the last command
   * ran, or a terminal's late answer to a query, so neither ever skips a step. A key that arrives
   * as several bytes advances one command, not several.
   */
  private static boolean awaitKey(Terminal terminal, String prompt, Duration listen)
      throws IOException {
    Attributes saved = terminal.enterRawMode();
    try {
      NonBlockingReader keys = terminal.reader();
      discardFor(keys, listen);
      terminal.writer().print(prompt);
      terminal.writer().flush();
      int key = keys.read();
      boolean stop = key == NonBlockingReader.EOF || key == CTRL_C || key == CTRL_D;
      discardFor(keys, REST_OF_KEY);
      return !stop;
    } finally {
      terminal.setAttributes(saved);
    }
  }

  /**
   * Reads and drops what arrives until the period is over and the input has gone quiet for a
   * millisecond, or has ended.
   */
  private static void discardFor(NonBlockingReader keys, Duration period) throws IOException {
    long deadline = System.nanoTime() + period.toNanos();
    while (keys.read(millisUntil(deadline)) >= 0) {
      // dropped
    }
  }

  private static long millisUntil(long deadline) {
    return Math.max(1, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()));
  }

  private static void type(PrintWriter out, String command, Pacing pacing) {
    if (!pacing.typing()) {
      out.println(command);
      out.flush();
      return;
    }
    long pause = TimeUnit.SECONDS.toNanos(1) / pacing.charsPerSecond();
    for (char c : command.toCharArray()) {
      out.print(c);
      out.flush();
      LockSupport.parkNanos(pause);
    }
    out.println();
    out.flush();
  }
}
