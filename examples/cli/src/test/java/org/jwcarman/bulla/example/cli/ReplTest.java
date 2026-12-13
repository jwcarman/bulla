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

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The interactive prompt, typed at through a virtual terminal. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ReplTest {

  private static final String TAB = "\t";

  @TempDir Path dir;
  private Workspace ws;

  @BeforeEach
  void start() throws IOException, GeneralSecurityException {
    ws = Workspace.open(dir);
  }

  private String type(String... lines) throws IOException {
    try (var terminal = TestTerminal.xterm(List.of(lines))) {
      Repl.run(
          new Shell(ws, terminal.terminal().writer(), Paint.PLAIN),
          terminal.terminal(),
          Paint.PLAIN);
      return terminal.text();
    }
  }

  @Test
  void shows_a_banner_and_a_prompt_naming_what_new_envelopes_are_sealed_with() throws IOException {
    String screen = type("exit\n");

    assertThat(screen).contains(Repl.BANNER).contains("[LOCAL-HKDF-SHA256] > ");
  }

  @Test
  void runs_each_line_and_follows_the_setup_in_the_prompt() throws IOException {
    String screen = type("sign ML-DSA-65\n", "use ML-KEM-768-SHA256\n", "exit\n");

    assertThat(screen)
        .contains("new envelopes get a slot for ML-KEM-768-SHA256")
        .contains("[ML-KEM-768-SHA256 + ML-DSA-65] > ");
  }

  @Test
  void completes_commands_and_their_arguments() throws IOException {
    String screen = type("wri" + TAB + "hello\n", "sh" + TAB + "rec" + TAB + "\n", "exit\n");

    assertThat(screen)
        .contains("sealed record-0001")
        .contains("show record-0001")
        .contains("header v1, data v1");
  }

  @Test
  void completes_the_choices_of_use_sign_retire_and_enable() throws IOException {
    String screen =
        type(
            "use Cha" + TAB + "\n",
            "sign ML-DSA-8" + TAB + "\n",
            "retire ML-KEM-10" + TAB + "--f" + TAB + "\n",
            "enable ML-KEM-10" + TAB + "\n",
            "exit\n");

    assertThat(screen)
        .contains("encrypted with ChaCha20-Poly1305-SHA256")
        .contains("signed with ML-DSA-87")
        .contains("ML-KEM-1024-SHA256 is forbidden")
        .contains("ML-KEM-1024-SHA256 is back");
  }

  @Test
  void offers_nothing_past_what_a_command_takes() throws IOException {
    String screen =
        type(
            "write x" + TAB + "\n",
            "enable ML-KEM-1024-SHA256 x" + TAB + "\n",
            "retire ML-KEM-1024-SHA256 --force x" + TAB + "\n",
            "exit\n");

    assertThat(screen)
        .contains("sealed record-0001")
        .contains("no key algorithm ML-KEM-1024-SHA256 x")
        .contains("usage: retire <key algorithm> [--force]");
  }

  @Test
  void ctrl_c_abandons_the_line_and_keeps_going() throws IOException {
    String screen = type("write never\u0003", "write kept\n", "exit\n");

    assertThat(screen).contains("sealed record-0001").doesNotContain("record-0002");
  }

  @Test
  void end_of_input_leaves() throws IOException {
    String screen = type("list\n");

    assertThat(screen).contains(StoreCommands.NOTHING_STORED.strip());
  }
}
