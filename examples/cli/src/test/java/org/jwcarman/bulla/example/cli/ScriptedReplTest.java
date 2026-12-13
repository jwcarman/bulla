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
import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.jwcarman.bulla.example.cli.ScriptedRepl.Pacing;

/** The scripted player: pacing, stop keys, dumb terminals and the script format. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ScriptedReplTest {

  private static final List<String> COMMANDS = List.of("write one", "list", "exit", "read");
  private static final Pacing INSTANT = new Pacing(false, Pacing.DEFAULT_CPS);

  @TempDir Path dir;
  private Workspace ws;

  @BeforeEach
  void start() throws IOException, GeneralSecurityException {
    ws = Workspace.open(dir);
  }

  private String play(TestTerminal terminal, List<String> commands, Pacing pacing)
      throws IOException {
    try (terminal) {
      ScriptedRepl.run(
          new Shell(ws, terminal.terminal().writer(), Paint.PLAIN),
          commands,
          terminal.terminal(),
          Paint.PLAIN,
          pacing);
      return terminal.text();
    }
  }

  @Nested
  class OnARealTerminal {

    @Test
    void a_late_reply_from_the_terminal_is_not_taken_for_a_key() throws IOException {
      var terminal = TestTerminal.xterm(List.of(" "));
      terminal.replyLater("\u001b[?2026;2$y", 60);

      String screen = play(terminal, List.of("write one", "list"), INSTANT);

      assertThat(screen).contains("> write one").doesNotContain("> list");
    }

    @Test
    void a_key_runs_the_next_command_on_the_prompt_line_until_exit() throws IOException {
      String screen = play(TestTerminal.xterm(List.of(" ", "\u001b[A", " ")), COMMANDS, INSTANT);

      assertThat(screen)
          .contains(ScriptedRepl.BANNER)
          .contains("[LOCAL-HKDF-SHA256] > write one\n  sealed record-0001")
          .contains("[LOCAL-HKDF-SHA256] > list")
          .doesNotContain("> read");
    }

    @Test
    void ctrl_d_stops() throws IOException {
      String screen = play(TestTerminal.xterm(List.of(" ", "\u0004")), COMMANDS, INSTANT);

      assertThat(screen).contains("> write one").doesNotContain("> list");
    }

    @Test
    void ctrl_c_stops() throws IOException {
      String screen = play(TestTerminal.xterm(List.of("\u0003")), COMMANDS, INSTANT);

      assertThat(screen).doesNotContain("> write one");
    }

    @Test
    void the_end_of_input_stops() throws IOException {
      String screen = play(TestTerminal.xterm(List.of()), COMMANDS, INSTANT);

      assertThat(screen).doesNotContain("> write one");
    }

    @Test
    void stops_after_the_last_command() throws IOException {
      String screen = play(TestTerminal.xterm(List.of(" ")), List.of("list"), INSTANT);

      assertThat(screen).contains(StoreCommands.NOTHING_STORED.strip());
    }

    @Test
    void types_each_command_out_when_typing_is_on() throws IOException {
      String screen =
          play(TestTerminal.xterm(List.of(" ")), List.of("list"), new Pacing(true, 1000));

      assertThat(screen).contains("> list\n");
    }
  }

  @Nested
  class OnADumbTerminal {

    @Test
    void enter_runs_the_next_command() throws IOException {
      String screen = play(TestTerminal.dumb(List.of("\n", "\n", "\n")), COMMANDS, INSTANT);

      assertThat(screen).contains("sealed record-0001").contains("record-0001  AES-256-GCM-SHA256");
    }

    @Test
    void the_end_of_input_stops() throws IOException {
      String screen = play(TestTerminal.dumb(List.of()), COMMANDS, INSTANT);

      assertThat(screen).doesNotContain("sealed");
    }
  }

  @Nested
  class Scripts {

    @Test
    void skip_blank_lines_and_comments() throws IOException {
      Path script = dir.resolve("demo");
      Files.writeString(
          script,
          """
          # a comment

            write one\s\s
             # indented comment
          list
          """,
          UTF_8);

      assertThat(ScriptedRepl.commands(script)).containsExactly("write one", "list");
    }

    @Test
    void the_walkthrough_ends_with_exit() throws IOException {
      assertThat(ScriptedRepl.commands(WalkthroughTest.SCRIPT)).last().isEqualTo("exit");
    }
  }

  @Nested
  class PacingFromTheEnvironment {

    @Test
    void types_at_the_default_speed_unless_told_otherwise() {
      assertThat(Pacing.from(Map.of())).isEqualTo(new Pacing(true, Pacing.DEFAULT_CPS));
    }

    @ParameterizedTest
    @CsvSource({
      "0, 40, false, 40",
      "1, 12, true, 12",
      "1, ' 50 ', true, 50",
      "1, 0, true, 28",
      "1, -3, true, 28",
      "1, fast, true, 28"
    })
    void reads_demo_typing_and_demo_cps(String typing, String cps, boolean on, int speed) {
      assertThat(Pacing.from(Map.of("DEMO_TYPING", typing, "DEMO_CPS", cps)))
          .isEqualTo(new Pacing(on, speed));
    }
  }
}
