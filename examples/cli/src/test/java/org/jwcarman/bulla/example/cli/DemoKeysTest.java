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
import java.nio.file.attribute.PosixFilePermission;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyConfig;

/** The demo's DEV ONLY keys: generated once, read back the same, and never shown. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class DemoKeysTest {

  @TempDir Path dir;

  @Test
  void are_generated_on_the_first_run_into_a_file_marked_dev_only()
      throws IOException, GeneralSecurityException {
    var keys = DemoKeys.loadOrGenerate(dir);

    String file = Files.readString(dir.resolve(DemoKeys.FILE), UTF_8);
    assertThat(file).startsWith("# DEV ONLY").contains("docs/secrets.md");
    assertThat(keys.keyAlgs())
        .containsExactly("LOCAL-HKDF-SHA256", "ML-KEM-768-SHA256", "ML-KEM-1024-SHA256");
    assertThat(keys.schemes()).containsExactly("ML-DSA-44", "ML-DSA-65", "ML-DSA-87");
  }

  @Test
  void live_in_a_directory_that_git_ignores_whole() throws IOException, GeneralSecurityException {
    DemoKeys.loadOrGenerate(dir.resolve("data"));

    assertThat(dir.resolve("data/.gitignore")).hasContent("*");
  }

  @Test
  void keep_a_gitignore_someone_changed() throws IOException, GeneralSecurityException {
    Files.writeString(dir.resolve(".gitignore"), "keys.properties\n", UTF_8);

    DemoKeys.loadOrGenerate(dir);

    assertThat(dir.resolve(".gitignore")).hasContent("keys.properties");
  }

  @Test
  void take_the_ml_dsa_seed_only_from_the_seed_form_of_pkcs8() throws GeneralSecurityException {
    byte[] pkcs8 =
        KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair().getPrivate().getEncoded();

    assertThat(DemoKeys.seed(pkcs8, "ML-DSA-65"))
        .hasSize(32)
        .containsExactly(Arrays.copyOfRange(pkcs8, pkcs8.length - 32, pkcs8.length));
  }

  @Test
  void refuse_any_other_private_key_layout() throws GeneralSecurityException {
    byte[] pkcs8 =
        KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair().getPrivate().getEncoded();
    byte[] longer = Arrays.copyOf(pkcs8, pkcs8.length + 1);
    byte[] otherScheme = pkcs8.clone();
    otherScheme[17] = 0x11;

    assertThatThrownBy(() -> DemoKeys.seed(longer, "ML-DSA-65"))
        .isInstanceOf(GeneralSecurityException.class)
        .hasMessageContaining("not the seed-only PKCS#8 form");
    assertThatThrownBy(() -> DemoKeys.seed(otherScheme, "ML-DSA-65"))
        .isInstanceOf(GeneralSecurityException.class);
  }

  @Test
  void are_readable_by_their_owner_only() throws IOException, GeneralSecurityException {
    DemoKeys.loadOrGenerate(dir);

    assertThat(Files.getPosixFilePermissions(dir.resolve(DemoKeys.FILE)))
        .containsExactlyInAnyOrder(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
  }

  @Test
  void get_no_permissions_on_a_file_system_without_posix_ones() {
    assertThat(DemoKeys.ownerOnly(Set.of("basic", "dos"))).isEmpty();
    assertThat(DemoKeys.ownerOnly(Set.of("basic", "posix"))).hasSize(1);
  }

  @Test
  void are_read_back_unchanged_on_the_next_run() throws IOException, GeneralSecurityException {
    var first = DemoKeys.loadOrGenerate(dir);
    var second = DemoKeys.loadOrGenerate(dir);

    assertThat(second.keys()).isEqualTo(first.keys());
    assertThat(second.signingKeys()).isEqualTo(first.signingKeys());
  }

  @Test
  void differ_from_one_data_directory_to_the_next() throws IOException, GeneralSecurityException {
    var one = DemoKeys.loadOrGenerate(dir.resolve("one"));
    var two = DemoKeys.loadOrGenerate(dir.resolve("two"));

    assertThat(one.keys().getFirst().kid()).isNotEqualTo(two.keys().getFirst().kid());
  }

  @Test
  void are_found_by_algorithm_and_scheme() throws IOException, GeneralSecurityException {
    var keys = DemoKeys.loadOrGenerate(dir);

    assertThat(keys.keyFor("ML-KEM-1024-SHA256")).map(KeyConfig::name).hasValue("kem1024");
    assertThat(keys.keyFor("RSA")).isEmpty();
    assertThat(keys.signingKeyFor("ML-DSA-65"))
        .map(IdentityKey::sid)
        .get()
        .asString()
        .startsWith("writer-65-");
    assertThat(keys.signingKeyFor("Ed25519")).isEmpty();
  }

  @Test
  void make_one_writer_whose_chosen_key_alone_signs() throws IOException, GeneralSecurityException {
    var keys = DemoKeys.loadOrGenerate(dir);

    Identity writer = keys.writer(List.of("ML-DSA-65", "ML-DSA-87"), Optional.of("ML-DSA-87"));

    assertThat(writer.name()).isEqualTo(DemoKeys.WRITER);
    assertThat(writer.keys())
        .extracting(IdentityKey::alg)
        .containsExactly("ML-DSA-65", "ML-DSA-87");
    assertThat(writer.keys())
        .extracting(IdentityKey::hasPrivateMaterial)
        .containsExactly(false, true);
  }

  @Test
  void make_a_writer_with_no_private_key_when_nothing_signs()
      throws IOException, GeneralSecurityException {
    var keys = DemoKeys.loadOrGenerate(dir);

    Identity writer = keys.writer(List.of("ML-DSA-44"), Optional.empty());

    assertThat(writer.keys()).noneMatch(IdentityKey::hasPrivateMaterial);
  }

  @Test
  void refuse_a_writer_key_for_a_scheme_they_do_not_have()
      throws IOException, GeneralSecurityException {
    var keys = DemoKeys.loadOrGenerate(dir);
    List<String> schemes = List.of("Ed25519");
    Optional<String> signing = Optional.empty();

    assertThatThrownBy(() -> keys.writer(schemes, signing))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("no key for Ed25519");
  }

  @Test
  void a_file_with_an_entry_missing_is_refused_without_showing_a_value()
      throws IOException, GeneralSecurityException {
    DemoKeys.loadOrGenerate(dir);
    Path file = dir.resolve(DemoKeys.FILE);
    Files.writeString(
        file,
        Files.readString(file, UTF_8).replaceAll("(?m)^kem768\\.private-key=.*\\n", ""),
        UTF_8);

    assertThatThrownBy(() -> DemoKeys.loadOrGenerate(dir))
        .isInstanceOf(IllegalStateException.class)
        .hasMessage(
            "keys.properties has no kem768.private-key; delete the data directory to start over");
  }

  @Test
  void a_file_with_a_signer_entry_missing_is_refused()
      throws IOException, GeneralSecurityException {
    DemoKeys.loadOrGenerate(dir);
    Path file = dir.resolve(DemoKeys.FILE);
    Files.writeString(
        file, Files.readString(file, UTF_8).replaceAll("(?m)^dsa87\\.sid=.*\\n", ""), UTF_8);

    assertThatThrownBy(() -> DemoKeys.loadOrGenerate(dir))
        .hasMessageStartingWith("keys.properties has no dsa87.sid");
  }
}
