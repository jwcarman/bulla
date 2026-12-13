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

import java.io.PrintWriter;
import org.jline.reader.Completer;
import org.jline.reader.EndOfFileException;
import org.jline.reader.LineReader;
import org.jline.reader.LineReaderBuilder;
import org.jline.reader.UserInterruptException;
import org.jline.reader.impl.DefaultParser;
import org.jline.reader.impl.completer.AggregateCompleter;
import org.jline.reader.impl.completer.ArgumentCompleter;
import org.jline.reader.impl.completer.NullCompleter;
import org.jline.reader.impl.completer.StringsCompleter;
import org.jline.terminal.Terminal;

/**
 * The interactive prompt: line editing, history and tab completion around a {@link Shell}. The
 * prompt always names what new envelopes are sealed with.
 */
final class Repl {

  static final String BANNER =
      "Bulla crypto-agility demo. Type help for the commands, tab to complete, exit to leave.";

  private Repl() {}

  /** Runs until {@code exit} or end of input (Ctrl-D). Ctrl-C abandons the line being typed. */
  static void run(Shell shell, Terminal terminal, Paint paint) {
    PrintWriter out = terminal.writer();
    LineReader reader = reader(shell, terminal);
    out.println(BANNER);
    out.println();
    while (true) {
      String line;
      try {
        line = reader.readLine(prompt(shell, paint));
      } catch (UserInterruptException _) {
        continue;
      } catch (EndOfFileException _) {
        return;
      }
      if (!shell.execute(line)) {
        return;
      }
      out.println();
    }
  }

  /** {@code [ML-KEM-768 + ML-DSA-65] > }, the label in bold. */
  static String prompt(Shell shell, Paint paint) {
    return "[" + paint.bold(shell.promptLabel()) + "] > ";
  }

  static LineReader reader(Shell shell, Terminal terminal) {
    return LineReaderBuilder.builder()
        .terminal(terminal)
        .completer(completer(shell))
        // What follows write is taken as typed: quotes, backslashes and ! mean nothing special.
        .parser(new DefaultParser().quoteChars(new char[0]).escapeChars(new char[0]))
        .option(LineReader.Option.DISABLE_EVENT_EXPANSION, true)
        .build();
  }

  private static Completer completer(Shell shell) {
    return new AggregateCompleter(
        new ArgumentCompleter(new StringsCompleter(Shell.COMMANDS), NullCompleter.INSTANCE),
        argument("use", new StringsCompleter(shell::useChoices)),
        argument("sign", new StringsCompleter(shell::signChoices)),
        argument("show", new StringsCompleter(shell::recordIds)),
        argument("attest", new StringsCompleter(shell::recordIds)),
        new ArgumentCompleter(
            new StringsCompleter("retire"),
            new StringsCompleter(shell::keyAlgs),
            new StringsCompleter(RetireCommand.FORCE),
            NullCompleter.INSTANCE),
        argument("enable", new StringsCompleter(shell::keyAlgs)));
  }

  private static Completer argument(String command, Completer completer) {
    return new ArgumentCompleter(new StringsCompleter(command), completer, NullCompleter.INSTANCE);
  }
}
