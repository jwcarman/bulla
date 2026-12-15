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
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Plays docs/walkthrough.demo from start to finish on a virtual terminal, a key per command, and
 * checks the story it tells.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class WalkthroughTest {

  static final Path SCRIPT = Path.of("docs/walkthrough.demo");

  @TempDir static Path dir;
  private static String screen;

  @BeforeAll
  static void playTheWalkthrough() throws IOException, GeneralSecurityException {
    List<String> commands = ScriptedRepl.commands(SCRIPT);
    try (var terminal = TestTerminal.xterm(Collections.nCopies(commands.size(), " "))) {
      int status =
          Main.run(
              new String[] {"--script", SCRIPT.toString()},
              dir,
              terminal::terminal,
              Map.of("DEMO_TYPING", "0"),
              System.out,
              System.err);
      assertThat(status).isZero();
      screen = terminal.text();
    }
  }

  @Test
  void starts_on_a_local_key() {
    assertThat(screen)
        .contains("[LOCAL-HKDF-SHA256] > use")
        .contains("sealed record-0001: LOCAL-HKDF-SHA256 slot, AES-256-GCM-SHA256, unsigned");
  }

  @Test
  void is_refused_ml_kem_until_it_signs_then_moves() {
    assertThat(screen)
        .contains("[LOCAL-HKDF-SHA256] > use ML-KEM-768-SHA256")
        .contains("refused by Bulla: ", "requires signatures")
        .contains("[LOCAL-HKDF-SHA256 + ML-DSA-65] > use ML-KEM-768-SHA256")
        .contains("new envelopes get a slot for ML-KEM-768-SHA256");
  }

  @Test
  void keeps_reading_old_records_after_each_change() {
    assertThat(screen)
        .contains("record-0001  opened with LOCAL-HKDF-SHA256, unsigned")
        .contains("record-0002  opened with ML-KEM-768-SHA256, signed by writer-65-");
  }

  @Test
  void changes_the_cipher_and_reports_what_is_stale() {
    assertThat(screen)
        .contains("[ML-KEM-768-SHA256 + ChaCha20-Poly1305-SHA256 + ML-DSA-65] > write")
        .contains("stale: cipher, slot set")
        .contains("stale: cipher");
  }

  @Test
  void refreshes_endorses_the_unsigned_record_and_refreshes_again() {
    assertThat(screen)
        .contains(
            "record-0001  still stale (cipher, slot set): unsigned, and its new key requires"
                + " signatures: endorse it first")
        .contains("record-0001 is signed by writer-65-")
        .contains("reason=\"written before signing; checked against the source chart\"")
        .contains("record-0001  re-encrypted (cipher, slot set)");
  }

  @Test
  void rotates_the_writers_signing_key_and_re_signs_what_the_old_one_signed() {
    assertThat(screen)
        .contains("[ML-KEM-768-SHA256 + ChaCha20-Poly1305-SHA256 + ML-DSA-65] > sign ML-DSA-87")
        .containsPattern(DemoKeys.WRITER + " keeps writer-65-[0-9a-f]{6} as an earlier key")
        .contains("stale: signer")
        .contains("record-0003  re-signed (signer)")
        .contains("checked 3 records: 3 updated, 0 partly updated, 0 blocked, 0 already current");
  }

  @Test
  void retires_the_local_key_without_stranding_anything() {
    assertThat(screen)
        .contains("LOCAL-HKDF-SHA256 is forbidden")
        .contains("No stored record needed it")
        .contains("3 records opened");
  }

  @Test
  void ends_with_a_cbom_of_post_quantum_protection() {
    assertThat(screen)
        .contains("wrote " + dir.getFileName().resolve(CbomCommand.FILE) + " (CycloneDX 1.6)")
        .containsPattern("ML-KEM-768-SHA256 +3 records +post-quantum")
        .containsPattern("ChaCha20-Poly1305-SHA256 +3 records +symmetric")
        .containsPattern("ML-DSA-87 +3 records +post-quantum");
    assertThat(dir.resolve(CbomCommand.FILE)).isRegularFile();
  }

  @Test
  void never_shows_a_byte_of_any_key() throws IOException {
    assertThat(KeyFile.leaks(dir, screen)).isEmpty();
  }

  @Test
  void runs_every_command_in_the_script_without_an_error() {
    assertThat(screen)
        .doesNotContain("no command")
        .doesNotContain("usage:")
        .doesNotContain("Exception");
  }
}
