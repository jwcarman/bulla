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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.example.cli.Setup.Retirement;

/**
 * The session setup, kept in the data directory so the next session starts where this one ended.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class WorkspaceTest {

  @TempDir Path dir;

  @Test
  void a_fresh_directory_starts_on_the_local_key_and_says_nothing()
      throws IOException, GeneralSecurityException {
    Workspace ws = Workspace.open(dir);

    assertThat(ws.setup()).isEqualTo(Setup.START);
    assertThat(ws.notice()).isEmpty();
    assertThat(dir.resolve(Workspace.SETUP_FILE)).doesNotExist();
  }

  @Test
  void every_change_is_kept_for_the_next_session() throws IOException, GeneralSecurityException {
    Setup changed =
        Setup.START
            .withSignScheme(Optional.of("ML-DSA-44"))
            .withSignScheme(Optional.of("ML-DSA-65"))
            .withSealAlg("ML-KEM-768-SHA256")
            .withCipher("ChaCha20-Poly1305-SHA256")
            .retire("LOCAL-HKDF-SHA256", Retirement.DECRYPT_ONLY)
            .retire("ML-KEM-1024-SHA256", Retirement.FORBIDDEN);
    Workspace.open(dir).apply(changed);

    Workspace next = Workspace.open(dir);

    assertThat(next.setup()).isEqualTo(changed);
    assertThat(next.setup().signKeys()).containsExactly("ML-DSA-44", "ML-DSA-65");
    assertThat(next.notice())
        .hasValueSatisfying(notice ->
            assertThat(notice)
                .contains("resuming from setup.properties")
                .contains("ML-KEM-768-SHA256 + ChaCha20-Poly1305-SHA256 + ML-DSA-65"));
    assertThat(Files.readString(dir.resolve(Workspace.SETUP_FILE), UTF_8))
        .doesNotContain("secret")
        .doesNotContain("private");
  }

  @Test
  void a_setup_kept_before_the_writer_had_a_key_list_signs_with_its_one_key()
      throws IOException, GeneralSecurityException {
    Workspace.open(dir);
    Files.writeString(dir.resolve(Workspace.SETUP_FILE), "sign=ML-DSA-87\n", UTF_8);

    Workspace ws = Workspace.open(dir);

    assertThat(ws.setup().signScheme()).hasValue("ML-DSA-87");
    assertThat(ws.setup().signKeys()).containsExactly("ML-DSA-87");
  }

  @Test
  void signing_off_keeps_the_writers_keys_for_the_next_session()
      throws IOException, GeneralSecurityException {
    Setup off =
        Setup.START.withSignScheme(Optional.of("ML-DSA-65")).withSignScheme(Optional.empty());
    Workspace.open(dir).apply(off);

    Workspace next = Workspace.open(dir);

    assertThat(next.setup().signScheme()).isEmpty();
    assertThat(next.setup().signKeys()).containsExactly("ML-DSA-65");
  }

  @Test
  void the_starting_setup_needs_no_notice() throws IOException, GeneralSecurityException {
    Workspace ws = Workspace.open(dir);
    ws.apply(Setup.START.withCipher("ChaCha20-Poly1305-SHA256"));
    ws.apply(Setup.START);

    assertThat(Workspace.open(dir).notice()).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "seal=RSA-2048",
        "cipher=DES",
        "sign=Ed25519",
        "retired.ML-KEM-1024-SHA256=GONE",
        "retired.RSA-2048=FORBIDDEN",
        "seal=ML-KEM-768-SHA256",
        "seal=ML-KEM-1024-SHA256\\nsign=ML-DSA-65\\nretired.ML-KEM-1024-SHA256=FORBIDDEN",
        "sign.keys=Ed25519",
        "sign=ML-DSA-87\\nsign.keys=ML-DSA-65",
        "sign.keys=ML-DSA-65,ML-DSA-65"
      })
  void a_setup_that_cannot_be_used_is_set_aside_for_the_start(String entries)
      throws IOException, GeneralSecurityException {
    Workspace.open(dir);
    Files.writeString(dir.resolve(Workspace.SETUP_FILE), entries.replace("\\n", "\n"), UTF_8);

    Workspace ws = Workspace.open(dir);

    assertThat(ws.setup()).isEqualTo(Setup.START);
    assertThat(ws.notice())
        .hasValueSatisfying(notice ->
            assertThat(notice)
                .contains("setup.properties could not be used")
                .contains("starting on LOCAL-HKDF-SHA256 with AES-256-GCM-SHA256, unsigned"));
  }

  @Test
  void a_malformed_escape_is_set_aside_for_the_start()
      throws IOException, GeneralSecurityException {
    Workspace.open(dir);
    Files.writeString(dir.resolve(Workspace.SETUP_FILE), "seal=\\uZZ\n", UTF_8);

    Workspace ws = Workspace.open(dir);

    assertThat(ws.setup()).isEqualTo(Setup.START);
    assertThat(ws.notice())
        .hasValueSatisfying(notice ->
            assertThat(notice)
                .contains("setup.properties could not be used")
                .contains("starting on LOCAL-HKDF-SHA256 with AES-256-GCM-SHA256, unsigned"));
  }

  @Test
  void bytes_that_are_not_utf_8_are_set_aside_for_the_start()
      throws IOException, GeneralSecurityException {
    Workspace.open(dir);
    byte[] invalid = {'s', 'e', 'a', 'l', '=', (byte) 0xC3, (byte) 0x28, '\n'};
    Files.write(dir.resolve(Workspace.SETUP_FILE), invalid);

    Workspace ws = Workspace.open(dir);

    assertThat(ws.setup()).isEqualTo(Setup.START);
    assertThat(ws.notice())
        .hasValueSatisfying(notice ->
            assertThat(notice)
                .contains("setup.properties could not be used")
                .contains("starting on LOCAL-HKDF-SHA256 with AES-256-GCM-SHA256, unsigned"));
  }

  @Test
  void a_setup_that_cannot_be_written_changes_neither_memory_nor_disk()
      throws IOException, GeneralSecurityException {
    Workspace ws = Workspace.open(dir);
    Bulla before = ws.bulla();
    Path blocked = Files.createDirectory(dir.resolve(Workspace.SETUP_FILE));
    Files.writeString(blocked.resolve("file"), "x", UTF_8);
    Setup changed = Setup.START.withCipher("ChaCha20-Poly1305-SHA256");

    assertThatThrownBy(() -> ws.apply(changed)).isInstanceOf(IOException.class);

    assertThat(ws.setup()).isEqualTo(Setup.START);
    assertThat(ws.bulla()).isSameAs(before);
    assertThat(blocked).isDirectory();
    try (Stream<Path> files = Files.list(dir)) {
      assertThat(files.map(file -> file.getFileName().toString()))
          .noneMatch(name -> name.endsWith(".part"));
    }
  }

  @Test
  void a_setup_that_bulla_refuses_is_not_written() throws IOException, GeneralSecurityException {
    Workspace ws = Workspace.open(dir);
    Setup refused = Setup.START.retire("LOCAL-HKDF-SHA256", Retirement.FORBIDDEN);

    assertThatThrownBy(() -> ws.apply(refused)).isInstanceOf(ConfigurationException.class);

    assertThat(ws.setup()).isEqualTo(Setup.START);
    assertThat(dir.resolve(Workspace.SETUP_FILE)).doesNotExist();
  }
}
