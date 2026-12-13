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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.Map;
import org.jline.terminal.Terminal;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The entry point's three modes, and where it keeps its data. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class MainTest {

  private static final Map<String, String> NO_TYPING = Map.of("DEMO_TYPING", "0");

  @TempDir Path dir;

  private String single(String... args) throws IOException, GeneralSecurityException {
    var stdout = new ByteArrayOutputStream();
    Main.run(args, dir, () -> null, Map.of(), new PrintStream(stdout, true, UTF_8));
    return stdout.toString(UTF_8);
  }

  @Nested
  class WithArguments {

    @Test
    void runs_one_command_in_plain_text() throws IOException, GeneralSecurityException {
      String out = single("write", "hello", "world");

      assertThat(out).contains("sealed record-0001").doesNotContain("\u001b[");
    }

    @Test
    void keeps_keys_and_records_from_one_run_to_the_next()
        throws IOException, GeneralSecurityException {
      single("write", "hello");

      assertThat(single("read")).contains("-> hello");
    }
  }

  @Nested
  class WithAScript {

    @Test
    void plays_it_in_colour_on_a_real_terminal() throws IOException, GeneralSecurityException {
      Path script = dir.resolve("short.demo");
      Files.writeString(
          script,
          """
          # one record
          write one
          exit
          """,
          UTF_8);
      String[] args = {"--script", script.toString()};

      try (var terminal = TestTerminal.xterm(List.of(" ", " "))) {
        Main.run(args, dir.resolve("data"), terminal::terminal, NO_TYPING, System.out);

        assertThat(terminal.text()).contains("> write one").contains("sealed record-0001");
        assertThat(terminal.screen()).contains("\u001b[1mLOCAL-HKDF-SHA256");
      }
    }

    @Test
    void needs_the_script_file() {
      String[] args = {"--script"};

      assertThatThrownBy(() -> Main.run(args, dir, () -> null, NO_TYPING, System.out))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage("usage: --script <file>");
    }

    @Test
    void takes_only_the_script_file() {
      String[] args = {"--script", "a", "b"};

      assertThatThrownBy(() -> Main.run(args, dir, () -> null, NO_TYPING, System.out))
          .isInstanceOf(IllegalArgumentException.class);
    }
  }

  @Nested
  class WithoutArguments {

    @Test
    void starts_the_prompt() throws IOException, GeneralSecurityException {
      try (var terminal = TestTerminal.xterm(List.of("write hi\n", "exit\n"))) {
        Main.run(new String[0], dir, terminal::terminal, Map.of(), System.out);

        assertThat(terminal.text()).contains(Repl.BANNER).contains("sealed record-0001");
      }
    }
  }

  @Nested
  class Terminals {

    @Test
    void colour_is_off_on_a_dumb_terminal() throws IOException {
      try (var dumb = TestTerminal.dumb(List.of());
          var xterm = TestTerminal.xterm(List.of())) {
        assertThat(Main.paint(dumb.terminal())).isSameAs(Paint.PLAIN);
        assertThat(Main.paint(xterm.terminal())).isSameAs(Paint.COLOR);
      }
    }

    @Test
    void the_system_terminal_falls_back_to_a_dumb_one_without_a_console() throws IOException {
      try (Terminal terminal = Main.systemTerminal()) {
        assertThat(terminal.getName()).isEqualTo("bulla");
      }
    }
  }

  @Nested
  class TheDataDirectory {

    @Test
    void is_the_bulla_cli_data_system_property() throws IOException, GeneralSecurityException {
      Path data = dir.resolve("from-property");
      String before = System.getProperty(Main.DATA_PROPERTY);
      System.setProperty(Main.DATA_PROPERTY, data.toString());
      try {
        Main.main(new String[] {"write", "x"});
      } finally {
        restore(before);
      }

      assertThat(data.resolve("envelopes/record-0001.bulla")).isRegularFile();
      assertThat(data.resolve(DemoKeys.FILE)).isRegularFile();
    }

    private void restore(String before) {
      if (before == null) {
        System.clearProperty(Main.DATA_PROPERTY);
      } else {
        System.setProperty(Main.DATA_PROPERTY, before);
      }
    }
  }
}
