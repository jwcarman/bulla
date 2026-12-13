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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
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
  private final ByteArrayOutputStream stdout = new ByteArrayOutputStream();
  private final ByteArrayOutputStream stderr = new ByteArrayOutputStream();
  private int status;

  private int run(Path data, String... args) throws IOException, GeneralSecurityException {
    stdout.reset();
    stderr.reset();
    return Main.run(
        args,
        data,
        () -> null,
        NO_TYPING,
        new PrintStream(stdout, true, UTF_8),
        new PrintStream(stderr, true, UTF_8));
  }

  private String single(String... args) throws IOException, GeneralSecurityException {
    status = run(dir, args);
    return stdout.toString(UTF_8);
  }

  @Nested
  class WithArguments {

    @Test
    void runs_one_command_in_plain_text() throws IOException, GeneralSecurityException {
      String out = single("write", "hello", "world");

      assertThat(out).contains("sealed record-0001").doesNotContain("\u001b[");
      assertThat(status).isZero();
    }

    @Test
    void exits_non_zero_when_the_command_fails() throws IOException, GeneralSecurityException {
      String out = single("show", "record-0042");

      assertThat(out).contains("no record record-0042");
      assertThat(status).isEqualTo(Main.FAILED);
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
        Main.run(args, dir.resolve("data"), terminal::terminal, NO_TYPING, System.out, System.err);

        assertThat(terminal.text()).contains("> write one").contains("sealed record-0001");
        assertThat(terminal.screen()).contains("\u001b[1mLOCAL-HKDF-SHA256");
      }
    }

    @Test
    void needs_exactly_one_script_file_and_stops_before_making_any_keys()
        throws IOException, GeneralSecurityException {
      Path data = dir.resolve("data");

      assertThat(run(data, "--script")).isEqualTo(Main.USAGE);
      assertThat(stderr.toString(UTF_8)).contains("usage: --script <file>");
      assertThat(run(data, "--script", "a", "b")).isEqualTo(Main.USAGE);
      assertThat(data).doesNotExist();
    }

    @Test
    void refuses_a_script_that_is_not_there_before_making_any_keys()
        throws IOException, GeneralSecurityException {
      Path data = dir.resolve("data");

      assertThat(run(data, "--script", dir.resolve("missing.demo").toString()))
          .isEqualTo(Main.USAGE);
      assertThat(stderr.toString(UTF_8)).contains("no script at ").contains("missing.demo");
      assertThat(data).doesNotExist();
    }

    @Test
    void refuses_a_script_it_cannot_read_before_making_any_keys()
        throws IOException, GeneralSecurityException {
      Path data = dir.resolve("data");
      Path script = dir.resolve("broken.demo");
      Files.write(script, new byte[] {'w', 'r', 'i', 't', 'e', ' ', (byte) 0xC3, (byte) 0x28});

      assertThat(run(data, "--script", script.toString())).isEqualTo(Main.USAGE);
      assertThat(stderr.toString(UTF_8))
          .contains("cannot read the script at ")
          .contains("broken.demo");
      assertThat(data).doesNotExist();
    }
  }

  @Nested
  class WithoutArguments {

    @Test
    void starts_the_prompt() throws IOException, GeneralSecurityException {
      try (var terminal = TestTerminal.xterm(List.of("write hi\n", "exit\n"))) {
        Main.run(new String[0], dir, terminal::terminal, Map.of(), System.out, System.err);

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
  class Sessions {

    @Test
    void pick_up_the_setup_the_last_one_left() throws IOException, GeneralSecurityException {
      single("sign", "ML-DSA-65");
      single("use", "ML-KEM-768-SHA256");

      try (var terminal = TestTerminal.xterm(List.of("write hi\n", "exit\n"))) {
        Main.run(new String[0], dir, terminal::terminal, Map.of(), System.out, System.err);

        assertThat(terminal.text())
            .contains("resuming from setup.properties: new envelopes are sealed as")
            .contains("[ML-KEM-768-SHA256 + ML-DSA-65] > write hi")
            .contains("sealed record-0001: ML-KEM-768-SHA256 slot");
      }
    }

    @Test
    void say_nothing_about_a_fresh_start() throws IOException, GeneralSecurityException {
      try (var terminal = TestTerminal.xterm(List.of("exit\n"))) {
        Main.run(new String[0], dir, terminal::terminal, Map.of(), System.out, System.err);

        assertThat(terminal.text()).doesNotContain("resuming");
      }
    }

    @Test
    void start_over_on_a_setup_file_they_cannot_use() throws IOException, GeneralSecurityException {
      single("write", "x");
      Files.writeString(dir.resolve(Workspace.SETUP_FILE), "seal=RSA-2048\n", UTF_8);

      String out = single("use");

      assertThat(out)
          .contains("setup.properties could not be used")
          .contains("starting on LOCAL-HKDF-SHA256 with AES-256-GCM-SHA256, unsigned")
          .contains("sealing with      LOCAL-HKDF-SHA256");
    }
  }

  @Nested
  class TheDataDirectory {

    @Test
    void is_the_bulla_cli_data_system_property() throws IOException, GeneralSecurityException {
      Path data = dir.resolve("from-property");
      String before = System.getProperty(Main.DATA_PROPERTY);
      System.setProperty(Main.DATA_PROPERTY, data.toString());
      var exits = new ArrayList<Integer>();
      try {
        Main.main(new String[] {"write", "x"});
        Main.main(new String[] {"show", "record-0042"}, exits::add);
        Main.main(new String[] {"show", "record-0001"}, exits::add);
      } finally {
        restore(before);
      }

      assertThat(data.resolve("envelopes/record-0001.bulla")).isRegularFile();
      assertThat(data.resolve(DemoKeys.FILE)).isRegularFile();
      assertThat(exits).containsExactly(Main.FAILED);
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
