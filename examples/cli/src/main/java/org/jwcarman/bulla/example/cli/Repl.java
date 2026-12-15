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
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;
import org.jline.reader.Candidate;
import org.jline.reader.Completer;
import org.jline.reader.EndOfFileException;
import org.jline.reader.LineReader;
import org.jline.reader.LineReaderBuilder;
import org.jline.reader.ParsedLine;
import org.jline.reader.UserInterruptException;
import org.jline.reader.impl.DefaultParser;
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
    greet(out, shell, BANNER);
    Optional<String> line = next(reader, prompt(shell, paint));
    while (line.isPresent() && shell.execute(line.get())) {
      out.println();
      line = next(reader, prompt(shell, paint));
    }
  }

  /** The banner, the greeting, the workspace's notice if it has one, and a blank line. */
  static void greet(PrintWriter out, Shell shell, String banner) {
    shell.banner().forEach(out::println);
    out.println(banner);
    shell.notice().ifPresent(notice -> out.println("  " + notice));
    out.println();
    out.flush();
  }

  /** The next line typed; blank if Ctrl-C abandoned it, empty at the end of input. */
  private static Optional<String> next(LineReader reader, String prompt) {
    try {
      return Optional.of(reader.readLine(prompt));
    } catch (UserInterruptException _) {
      return Optional.of("");
    } catch (EndOfFileException _) {
      return Optional.empty();
    }
  }

  /** {@code [ML-KEM-768-SHA256 + ML-DSA-65] > }, the label in bold. */
  static String prompt(Shell shell, Paint paint) {
    return "[" + paint.bold(shell.promptLabel()) + "] > ";
  }

  /**
   * What follows a command is taken as typed: no quotes, escapes or history expansion, so text
   * given to {@code write} is sealed exactly.
   */
  private static LineReader reader(Shell shell, Terminal terminal) {
    var parser = new DefaultParser();
    parser.setQuoteChars(new char[0]);
    parser.setEscapeChars(new char[0]);
    LineReader reader =
        LineReaderBuilder.builder()
            .appName("bulla")
            .terminal(terminal)
            .parser(parser)
            .completer(new Completion(shell))
            .build();
    reader.setOpt(LineReader.Option.DISABLE_EVENT_EXPANSION);
    return reader;
  }

  /**
   * Completes the command in the first word, and in the second what that command takes: an
   * algorithm, a cipher, a scheme or a record id. {@code retire} also takes {@code --force} third.
   */
  private record Completion(Shell shell) implements Completer {

    @Override
    public void complete(LineReader reader, ParsedLine line, List<Candidate> candidates) {
      Map<String, Supplier<List<String>>> second =
          Map.of(
              "use", shell::useChoices,
              "sign", shell::signChoices,
              "show", shell::recordIds,
              "endorse", shell::recordIds,
              "retire", shell::keyAlgs,
              "enable", shell::keyAlgs);
      List<String> words = line.words();
      List<String> offered =
          switch (line.wordIndex()) {
            case 0 -> Shell.COMMANDS;
            case 1 -> second.getOrDefault(words.getFirst(), List::of).get();
            case 2 -> words.getFirst().equals("retire") ? List.of(RetireCommand.FORCE) : List.of();
            default -> List.of();
          };
      offered.forEach(word -> candidates.add(new Candidate(word)));
    }
  }
}
