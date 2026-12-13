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
  private static final long DRAIN_MILLIS = 1;
  private static final long REST_OF_KEY_MILLIS = 5;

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
    out.println(BANNER);
    out.println();
    out.flush();
    for (String command : commands) {
      String prompt = Repl.prompt(shell, paint);
      boolean go = dumb ? awaitEnter(reader, prompt) : awaitKey(terminal, prompt);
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
   * Shows the prompt and waits for one key, not echoed, so the prompt keeps its line. Keys pressed
   * while the last command ran are thrown away first, so a stray press never skips a step; and a
   * key that arrives as several bytes (an arrow key is ESC [ A) advances one command, not three.
   */
  private static boolean awaitKey(Terminal terminal, String prompt) throws IOException {
    Attributes saved = terminal.enterRawMode();
    try {
      NonBlockingReader keys = terminal.reader();
      drain(keys, DRAIN_MILLIS);
      terminal.writer().print(prompt);
      terminal.writer().flush();
      int key = keys.read();
      if (key < 0 || key == CTRL_C || key == CTRL_D) {
        return false;
      }
      drain(keys, REST_OF_KEY_MILLIS);
      return true;
    } finally {
      terminal.setAttributes(saved);
    }
  }

  private static void drain(NonBlockingReader keys, long millis) throws IOException {
    int read = keys.read(millis);
    while (read >= 0) {
      read = keys.read(millis);
    }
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
