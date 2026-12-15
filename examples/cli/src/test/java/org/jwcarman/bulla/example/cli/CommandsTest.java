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
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.refresh.Obstacle;
import org.jwcarman.bulla.refresh.StaleListener;

/** Every command, driven a line at a time through the shell the prompt uses. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class CommandsTest {

  private static final String KEM_768 = "ML-KEM-768-SHA256";
  private static final String LOCAL = "LOCAL-HKDF-SHA256";
  private static final String CHACHA = "ChaCha20-Poly1305-SHA256";

  @TempDir Path dir;
  private Driver driver;

  @BeforeEach
  void start() throws IOException, GeneralSecurityException {
    driver = Driver.in(dir);
  }

  @Nested
  class Use {

    @Test
    void on_its_own_shows_what_new_envelopes_are_sealed_with_and_the_choices() {
      String out = driver.run("use");

      assertThat(out)
          .contains("sealing with      " + LOCAL)
          .contains("encrypting with   AES-256-GCM-SHA256")
          .contains("signing           off")
          .contains("ML-KEM-1024-SHA256")
          .contains(CHACHA);
    }

    @Test
    void an_ml_kem_key_is_refused_until_envelopes_are_signed() {
      String out = driver.run("use " + KEM_768);

      assertThat(out)
          .contains("refused by Bulla: ", "requires signatures")
          .contains("Try: sign ML-DSA-65");
      assertThat(driver.shell().promptLabel()).isEqualTo(LOCAL);
    }

    @Test
    void an_ml_kem_key_is_taken_once_envelopes_are_signed() {
      String out = driver.run("sign ML-DSA-65", "use " + KEM_768);

      assertThat(out).contains("new envelopes get a slot for ML-KEM-768-SHA256");
      assertThat(driver.shell().promptLabel()).isEqualTo(KEM_768 + " + ML-DSA-65");
    }

    @Test
    void a_cipher_changes_only_how_data_is_encrypted() {
      String out = driver.run("use " + CHACHA);

      assertThat(out).contains("new envelopes are encrypted with " + CHACHA);
      assertThat(driver.shell().promptLabel()).isEqualTo(LOCAL + " + " + CHACHA);
    }

    @Test
    void a_retired_key_is_refused_without_the_signature_hint() {
      String out = driver.run("retire ML-KEM-1024-SHA256", "use ML-KEM-1024-SHA256");

      assertThat(out)
          .contains("refused by Bulla: seal.keys: key 'kem1024' is forbidden")
          .doesNotContain("Try: sign");
    }

    @Test
    void an_unknown_name_is_a_usage_error() {
      assertThat(driver.run("use RSA-OAEP-3072"))
          .contains("no key algorithm or cipher RSA-OAEP-3072");
    }
  }

  @Nested
  class Sign {

    @Test
    void on_its_own_says_whether_new_envelopes_are_signed() {
      assertThat(driver.run("sign")).contains("not signing").contains("ML-DSA-87");
      assertThat(driver.run("sign ML-DSA-44", "sign"))
          .contains("signed with ML-DSA-44 by writer-44-");
    }

    @Test
    void turns_signatures_on_and_off() {
      assertThat(driver.run("sign ML-DSA-87")).contains("signed with ML-DSA-87");
      assertThat(driver.run("write signed")).contains("signed ML-DSA-87");
      assertThat(driver.run("sign off")).contains("not signed");
      assertThat(driver.run("write unsigned")).contains("unsigned");
    }

    @Test
    void cannot_stop_while_an_ml_kem_key_seals() {
      String out = driver.run("sign ML-DSA-65", "use " + KEM_768, "sign off");

      assertThat(out).contains("refused by Bulla: ", "requires signatures");
    }

    @Test
    void an_unknown_scheme_is_a_usage_error() {
      assertThat(driver.run("sign Ed25519")).contains("no signature scheme Ed25519");
    }

    @Test
    void another_scheme_adds_a_key_to_the_one_writer_and_keeps_the_last_as_an_earlier_key() {
      driver.run("sign ML-DSA-65");

      String out = driver.run("sign ML-DSA-87");

      assertThat(out)
          .contains("signed with ML-DSA-87 by writer-87-")
          .containsPattern(DemoKeys.WRITER + " keeps writer-65-[0-9a-f]{6} as an earlier key")
          .contains("signer-stale until refresh re-signs them with writer-87-");
      assertThat(driver.run("sign ML-DSA-44"))
          .containsPattern("keeps writer-65-[0-9a-f]{6}, writer-87-[0-9a-f]{6} as earlier keys");
      assertThat(driver.workspace().setup().signKeys())
          .containsExactly("ML-DSA-65", "ML-DSA-87", "ML-DSA-44");
    }

    @Test
    void off_leaves_the_writer_only_verified() {
      String out = driver.run("sign ML-DSA-65", "sign off");

      assertThat(out)
          .contains("new envelopes are not signed")
          .contains(DemoKeys.WRITER + " is only verified now")
          .contains("a cipher change cannot re-encrypt them until you sign again");
      assertThat(driver.run("keys")).containsPattern(DemoKeys.WRITER + " +ML-DSA-65 +verify ");
    }

    @Test
    void off_before_anything_signed_says_nothing_of_a_writer() {
      assertThat(driver.run("sign off")).doesNotContain(DemoKeys.WRITER);
    }
  }

  @Nested
  class WriteAndRead {

    @Test
    void write_seals_the_text_under_a_new_record_id() {
      assertThat(driver.run("write Patient MRN-4471"))
          .contains("sealed record-0001: " + LOCAL + " slot, AES-256-GCM-SHA256, unsigned");
      assertThat(driver.run("write Patient MRN-4472")).contains("sealed record-0002");
    }

    @Test
    void write_needs_some_text() {
      assertThat(driver.run("write")).contains("write needs some text");
    }

    @Test
    void read_opens_every_record_and_names_the_key_and_the_writer() {
      String out =
          driver.run(
              "write first", "sign ML-DSA-65", "use " + KEM_768, "write \"second\" \\ !", "read");

      assertThat(out)
          .contains("record-0001  opened with " + LOCAL + ", unsigned  -> first")
          .contains("record-0002  opened with " + KEM_768 + ", signed by writer-65-")
          .contains("-> \"second\" \\\\ !")
          .contains("2 records opened");
    }

    @Test
    void read_says_which_records_do_not_open() throws IOException {
      driver.run("write first", "write second");
      Path second = dir.resolve("envelopes").resolve("record-0002.bulla");
      Files.writeString(second, Files.readString(dir.resolve("envelopes/record-0001.bulla")));

      String out = driver.run("read");

      assertThat(out)
          .contains("record-0001  opened")
          .contains("record-0002  does not open: envelope could not be opened")
          .contains("1 record opened, 1 did not");
    }

    @Test
    void read_and_list_and_show_and_refresh_say_when_nothing_is_stored() {
      for (String command : new String[] {"read", "list", "show", "refresh"}) {
        assertThat(driver.run(command)).isEqualTo(StoreCommands.NOTHING_STORED + "\n");
      }
    }
  }

  @Nested
  class ListAndShow {

    @Test
    void list_says_what_each_header_names_and_whether_it_is_stale() {
      String out = driver.run("write one", "use " + CHACHA, "write two", "list");

      assertThat(out)
          .contains("record       cipher")
          .contains("record-0001  AES-256-GCM-SHA256        " + LOCAL + "  unsigned")
          .contains("stale: cipher")
          .containsPattern("record-0002  " + CHACHA + ".*current");
    }

    @Test
    void list_marks_a_record_that_does_not_parse() throws IOException {
      driver.run("write one");
      Files.writeString(dir.resolve("envelopes/record-0001.bulla"), "bulla1.AAAA");

      assertThat(driver.run("list")).contains("record-0001  ?").contains("does not open");
    }

    @Test
    void list_marks_a_record_that_parses_but_does_not_open() throws IOException {
      driver.run("write one", "write two");
      Files.copy(
          dir.resolve("envelopes/record-0001.bulla"),
          dir.resolve("envelopes/record-0002.bulla"),
          StandardCopyOption.REPLACE_EXISTING);

      assertThat(driver.run("list"))
          .containsPattern("record-0002  AES-256-GCM-SHA256.*does not open");
    }

    @Test
    void show_draws_the_header_with_a_badge_per_slot_and_signature() {
      String out =
          driver.run("sign ML-DSA-65", "use " + KEM_768, "write hello", "show record-0001");

      assertThat(out)
          .contains("record-0001")
          .contains("header v1, data v1")
          .contains("AES-256-GCM-SHA256, 65,536-byte frames")
          .containsPattern("slot 1 +" + KEM_768 + "  kid kem768-[0-9a-f]{6} +post-quantum")
          .containsPattern("signature +ML-DSA-65  by writer-65-[0-9a-f]{6} +post-quantum")
          .containsPattern("kemct +\u2587{9} 1,088")
          .containsPattern("wrapped key +\u2587 48")
          .containsPattern("signature +\u2587{26} 3,327")
          .containsPattern("data +frames +\u2587 21")
          .doesNotContain("hello");
    }

    @Test
    void show_without_an_id_draws_every_record() {
      String out = driver.run("write one", "write two", "show");

      assertThat(out)
          .contains("record-0001")
          .contains("record-0002")
          .containsPattern("slot 1 +" + LOCAL + "  kid local-[0-9a-f]{6} +symmetric")
          .containsPattern("salt +\u2587 32")
          .containsPattern("wrapped key +\u2587 48")
          .containsPattern("data +frames +\u2587 19")
          .doesNotContain("classical")
          .contains("none (unsigned)");
    }

    @Test
    void show_caps_a_long_bar_at_sixty_blocks() {
      String out = driver.run("write " + "x".repeat(8000), "show record-0001");

      assertThat(out).containsPattern("frames +\u2587{60}\u2026 8,0[0-9]{2}");
    }

    @ParameterizedTest
    @ValueSource(strings = {"record-0009", "../keys.properties", "record-1"})
    void show_refuses_a_record_that_is_not_stored(String id) {
      assertThat(driver.run("write one", "show " + id)).contains("no record " + id);
    }

    @Test
    void show_reports_a_record_that_does_not_parse() throws IOException {
      driver.run("write one");
      Files.writeString(dir.resolve("envelopes/record-0001.bulla"), "not an envelope");

      assertThat(driver.run("show record-0001"))
          .contains("record-0001  does not open: not a well-formed envelope");
    }

    @Test
    void show_without_an_id_draws_the_rest_when_one_record_does_not_parse() throws IOException {
      driver.run("write one", "write two");
      Files.writeString(dir.resolve("envelopes/record-0001.bulla"), "not an envelope");

      assertThat(driver.run("show"))
          .contains("record-0001  does not open: not a well-formed envelope")
          .contains("record-0002")
          .contains("none (unsigned)");
    }

    @Test
    void show_neutralises_an_id_it_does_not_know() {
      assertThat(driver.run("show record-\u001b[31m"))
          .contains("no record record-\\u001B[31m")
          .doesNotContain("\u001b");
    }
  }

  @Nested
  class Refresh {

    @Test
    void reencrypts_a_record_under_an_old_cipher() {
      String out = driver.run("write one", "use " + CHACHA, "refresh");

      assertThat(out)
          .contains("record-0001  re-encrypted (cipher)")
          .contains("checked 1 record: 1 updated, 0 partly updated, 0 blocked, 0 already current");
      assertThat(driver.run("list")).contains("current");
    }

    @Test
    void rewraps_a_signed_record_onto_the_new_key() {
      String out = driver.run("sign ML-DSA-65", "write one", "use " + KEM_768, "refresh");

      assertThat(out).contains("record-0001  rewrapped (slot set)").contains("1 updated");
    }

    @Test
    void re_signs_a_record_signed_with_the_writers_earlier_key() {
      driver.run("sign ML-DSA-44", "write one", "sign ML-DSA-65");
      assertThat(driver.run("list")).contains("stale: signer");

      String out = driver.run("refresh");

      assertThat(out).contains("record-0001  re-signed (signer)").contains("1 updated");
      assertThat(driver.run("read")).contains("signed by writer-65-");
      assertThat(driver.run("refresh")).contains("record-0001  current");
    }

    @Test
    void rewraps_and_re_signs_in_one_pass() {
      String out =
          driver.run("sign ML-DSA-44", "write one", "sign ML-DSA-65", "use " + KEM_768, "refresh");

      assertThat(out).contains("record-0001  rewrapped and re-signed (slot set, signer)");
      assertThat(driver.run("refresh")).contains("record-0001  current");
    }

    @Test
    void leaves_an_unsigned_record_for_a_person_to_endorse() {
      String out = driver.run("write one", "sign ML-DSA-65", "use " + KEM_768, "refresh");

      assertThat(out)
          .contains(
              "record-0001  still stale (slot set): unsigned, and its new key requires signatures:"
                  + " endorse it first")
          .contains("0 updated, 0 partly updated, 1 blocked")
          .contains("1 record is still stale: Bulla never endorses");
    }

    @Test
    void says_which_records_are_left_in_the_plural() {
      String out =
          driver.run("write one", "write two", "sign ML-DSA-65", "use " + KEM_768, "refresh");

      assertThat(out).contains("2 records are still stale: Bulla never endorses");
    }

    @Test
    void cannot_re_encrypt_a_record_whose_writer_it_only_verifies() {
      String out =
          driver.run(
              "sign ML-DSA-65", "write one", "write two", "sign off", "use " + CHACHA, "refresh");

      assertThat(out)
          .contains(
              "record-0001  still stale (cipher): its writer is an identity this setup does not"
                  + " sign as")
          .contains("0 updated, 0 partly updated, 2 blocked")
          .contains("2 records are still stale: only their writer can re-sign them");
      assertThat(driver.run("sign ML-DSA-65", "refresh"))
          .contains("record-0001  re-encrypted (cipher)")
          .contains("2 updated");
    }

    @Test
    void rewraps_a_record_whose_writer_it_only_verifies_keeping_its_signature() {
      String out =
          driver.run(
              "sign ML-DSA-65",
              "use " + KEM_768,
              "write one",
              "use " + LOCAL,
              "sign off",
              "refresh");

      assertThat(out).contains("record-0001  rewrapped (slot set)");
      assertThat(driver.run("read")).contains("opened with " + LOCAL + ", signed by writer-65-");
    }

    @Test
    void applies_what_it_can_and_says_what_is_left() {
      String out =
          driver.run(
              "sign ML-DSA-65",
              "use " + KEM_768,
              "write one",
              "use " + LOCAL,
              "use " + CHACHA,
              "sign off",
              "refresh");

      assertThat(out)
          .contains(
              "record-0001  rewrapped (slot set); still stale (cipher): its writer is an identity"
                  + " this setup does not sign as")
          .contains("0 updated, 1 partly updated, 0 blocked")
          .contains("1 record is still stale: only their writer can re-sign them");
      assertThat(driver.run("list")).contains("stale: cipher").doesNotContain("slot set");
    }

    @Test
    void keeps_slots_for_keys_it_does_not_know_unless_told_to_drop_them() throws IOException {
      plantWithAForeignSlot("record-0001");
      driver.run("use " + CHACHA);

      String out = driver.run("refresh");

      assertThat(out)
          .contains(
              "record-0001  still stale (cipher): it has slots for keys this setup does not"
                  + " configure")
          .contains("If no one does, try: refresh --drop-foreign");
      assertThat(driver.run("refresh --drop-foreign"))
          .contains("record-0001  re-encrypted (cipher)");
      assertThat(driver.run("list")).containsPattern(CHACHA + " +" + LOCAL + " +unsigned");
      assertThat(driver.run("read")).contains("-> planted");
    }

    @Test
    void takes_no_other_option() {
      assertThat(driver.run("write one", "refresh --now"))
          .contains("usage: refresh [--drop-foreign]");
    }

    @Test
    void explains_every_obstacle_even_those_this_cli_never_meets() {
      // Header-only or streamed refreshes and over eight slots never occur here; each has its
      // words.
      assertThat(RefreshCommand.explain(new Obstacle.NeedsBody())).contains("needs the body");
      assertThat(RefreshCommand.advice(new Obstacle.NeedsBody())).contains("with their bodies");
      assertThat(RefreshCommand.explain(new Obstacle.NeedsInMemoryRefresh()))
          .contains("signature must be proven");
      assertThat(RefreshCommand.advice(new Obstacle.NeedsInMemoryRefresh())).contains("in memory");
      assertThat(RefreshCommand.explain(new Obstacle.SlotLimit()))
          .contains("more than eight slots");
      assertThat(RefreshCommand.advice(new Obstacle.SlotLimit())).contains("too many");
    }

    @Test
    void says_who_wrote_a_record_the_kind_rejects_in_safe_words() {
      // The CLI's records name no writer, so nothing is rejected here.
      assertThat(
              RefreshCommand.rejected(new Provenance.Signed("other\u001b", "sid-1", "ML-DSA-65")))
          .isEqualTo(
              "written by other\\u001B (sid-1), which this kind does not accept; left as it is");
      assertThat(RefreshCommand.rejected(new Provenance.Unsigned())).contains("nobody (unsigned)");
    }

    @Test
    void leaves_a_record_that_does_not_open() throws IOException {
      driver.run("write one");
      Files.writeString(dir.resolve("envelopes/record-0001.bulla"), "bulla1.AAAA");

      assertThat(driver.run("refresh"))
          .contains("record-0001  does not open; left as it is")
          .contains("1 record did not open");
    }

    /** Stores a record sealed elsewhere, with a slot for a key this CLI has never had. */
    private void plantWithAForeignSlot(String id) throws IOException {
      KeyConfig local = driver.workspace().keys().keyFor(LOCAL).orElseThrow();
      byte[] secret = new byte[32];
      new SecureRandom().nextBytes(secret);
      KeyConfig foreign =
          KeyConfig.local("elsewhere", "elsewhere-1", Base64.getEncoder().encodeToString(secret));
      Bulla elsewhere =
          Bulla.builder()
              .deployment(Workspace.DEPLOYMENT)
              .staleListener(StaleListener.ignore())
              .key(local)
              .key(foreign)
              .sealKeys(local.name(), foreign.name())
              .build();
      Envelope planted =
          elsewhere.sealer(Workspace.RAW).seal(Workspace.context(id), "planted".getBytes(UTF_8));
      driver.workspace().records().put(id, planted);
    }
  }

  @Nested
  class Endorse {

    @Test
    void signs_an_unsigned_record_on_your_word_and_shows_the_audit_record() {
      driver.run("write one", "sign ML-DSA-65", "use " + KEM_768);

      String out = driver.run("endorse record-0001 checked against the source");

      assertThat(out)
          .contains("record-0001 is signed by writer-65-")
          .contains("(" + DemoKeys.WRITER + ", ML-DSA-65)")
          .containsPattern(
              "endorse kind=\"raw\" sid=writer-65-[0-9a-f]{6} previous=unsigned"
                  + " header=[0-9a-f]{64} out=[0-9a-f]{64}")
          .contains("reason=\"checked against the source\"");
      assertThat(driver.run("refresh")).contains("record-0001  rewrapped (slot set)");
    }

    @Test
    void needs_a_record_and_a_reason() {
      assertThat(driver.run("endorse record-0001")).contains("usage: endorse <record> <reason>");
      assertThat(driver.run("endorse record-0042 why")).contains("no record record-0042");
    }

    @Test
    void refuses_a_record_that_is_already_signed() {
      String out = driver.run("sign ML-DSA-65", "write one", "endorse record-0001 because");

      assertThat(out)
          .containsPattern("record-0001 is already signed by writer-65-[0-9a-f]{6}")
          .contains("nothing to endorse");
    }

    @Test
    void says_in_help_that_it_is_for_unsigned_records_and_is_audited() {
      assertThat(driver.run("help"))
          .contains("endorse <record> <why>  sign an unsigned record, on your word and audited");
    }

    @Test
    void is_refused_without_a_signer() {
      assertThat(driver.run("write one", "endorse record-0001 because"))
          .contains("refused by Bulla: kind 'raw': this sealer has no signing key to endorse with");
    }

    @Test
    void is_refused_for_a_reason_on_more_than_one_line() {
      assertThat(driver.run("write one", "sign ML-DSA-65", "endorse record-0001 a\u0007b"))
          .contains("refused by Bulla: reason must be one line");
    }
  }

  @Nested
  class RetireAndEnable {

    @Test
    void retiring_what_no_record_needs_forbids_it() {
      String out = driver.run("retire ML-KEM-1024-SHA256");

      assertThat(out)
          .contains("ML-KEM-1024-SHA256 is forbidden")
          .contains("No stored record needed it");
      assertThat(driver.run("retire ML-KEM-1024-SHA256")).contains("already forbidden");
      assertThat(driver.run("algorithms")).contains("forbidden: algorithms ML-KEM-1024-SHA256");
    }

    @Test
    void retiring_what_records_still_need_makes_it_decrypt_only_instead() {
      String out =
          driver.run(
              "write one", "write two", "sign ML-DSA-65", "use " + KEM_768, "retire " + LOCAL);

      assertThat(out)
          .contains("2 records (record-0001, record-0002) still need " + LOCAL)
          .contains("would strand them.")
          .contains("decrypt-only instead")
          .contains(
              "Run refresh to move them, then retire "
                  + LOCAL
                  + " again (or retire "
                  + LOCAL
                  + " --force to strand them).");
      assertThat(driver.run("read")).contains("2 records opened");
      assertThat(driver.run("list")).contains("decrypt only key");
    }

    @Test
    void a_record_that_opens_under_nothing_is_not_counted_as_stranded() throws IOException {
      driver.run("write one", "sign ML-DSA-65", "use " + KEM_768, "write two");
      Files.writeString(dir.resolve("envelopes/record-0001.bulla"), "bulla1.AAAA");

      assertThat(driver.run("retire " + LOCAL))
          .contains(LOCAL + " is forbidden")
          .contains("No stored record needed it");
    }

    @Test
    void names_a_single_stranded_record_as_it() {
      String out = driver.run("write one", "sign ML-DSA-65", "use " + KEM_768, "retire " + LOCAL);

      assertThat(out)
          .contains("1 record (record-0001)")
          .contains("would strand it.")
          .contains("Run refresh to move it, then retire")
          .contains("--force to strand it).");
    }

    @Test
    void force_forbids_it_and_strands_what_needed_it() {
      String out =
          driver.run(
              "write one", "sign ML-DSA-65", "use " + KEM_768, "retire " + LOCAL + " --force");

      assertThat(out)
          .contains(LOCAL + " is forbidden, and that strands 1 record (record-0001)")
          .contains("It no longer opens. enable " + LOCAL + " brings it back.");
      assertThat(driver.run("read")).contains("record-0001  does not open");
    }

    @Test
    void force_names_several_stranded_records_in_the_plural() {
      String out =
          driver.run(
              "write one",
              "write two",
              "sign ML-DSA-65",
              "use " + KEM_768,
              "retire " + LOCAL + " --force");

      assertThat(out).contains("They no longer open. enable " + LOCAL + " brings them back.");
    }

    @Test
    void enable_brings_a_retired_algorithm_back() {
      driver.run("write one", "sign ML-DSA-65", "use " + KEM_768, "retire " + LOCAL + " --force");

      assertThat(driver.run("enable " + LOCAL)).contains(LOCAL + " is back");
      assertThat(driver.run("read")).contains("1 record opened");
      assertThat(driver.run("enable " + LOCAL)).contains(LOCAL + " is not retired");
    }

    @Test
    void the_algorithm_that_seals_cannot_be_retired() {
      assertThat(driver.run("retire " + LOCAL)).contains(LOCAL + " seals new envelopes");
    }

    @ParameterizedTest
    @ValueSource(strings = {"retire", "retire a b c", "retire ML-KEM-1024-SHA256 --now", "enable"})
    void bad_arguments_are_usage_errors(String line) {
      assertThat(driver.run(line)).contains("usage: ");
    }

    @Test
    void an_unknown_algorithm_is_a_usage_error() {
      assertThat(driver.run("retire RSA")).contains("no key algorithm RSA");
      assertThat(driver.run("enable RSA")).contains("no key algorithm RSA");
    }
  }

  @Nested
  class Inventory {

    @Test
    void keys_lists_keys_and_signers_with_fingerprints_only() {
      String out = driver.run("sign ML-DSA-44", "write one", "sign ML-DSA-65", "keys");

      assertThat(out)
          .contains("secrets are never shown")
          .containsPattern("local +" + LOCAL + " +seal +1 +kid local-")
          .containsPattern(
              "kem768 +" + KEM_768 + " +open +0 +kid kem768-[0-9a-f]{6}, public-key sha256:")
          .containsPattern(
              DemoKeys.WRITER + " +ML-DSA-44 +earlier +1 +writer-44-[0-9a-f]{6} +sha256:")
          .containsPattern(DemoKeys.WRITER + " +ML-DSA-65 +seal +0 +writer-65-[0-9a-f]{6} +sha256:")
          .doesNotContain("ML-DSA-87");
    }

    @Test
    void algorithms_says_what_each_algorithm_is_and_how_many_records_use_it() {
      String out = driver.run("sign ML-DSA-87", "write one", "use " + CHACHA, "algorithms");

      assertThat(out)
          .contains("deployment bulla-cli-demo, mode sealing, cipher " + CHACHA)
          .containsPattern("key algorithm +role +signatures +records +kind")
          .containsPattern(LOCAL + " +seal +optional +1 +symmetric: 256-bit key, quantum-safe")
          .containsPattern(KEM_768 + " +open +required +0 +post-quantum: NIST category 3")
          .containsPattern("AES-256-GCM-SHA256 +open +1 +symmetric: 256-bit key, quantum-safe")
          .containsPattern(CHACHA + " +seal +0")
          .containsPattern("ML-DSA-87 +seal +1 +post-quantum: NIST category 5")
          .contains("forbidden: algorithms none")
          .doesNotContain("ciphers none")
          .doesNotContain("classical")
          .doesNotContain("no readable header");
    }

    @Test
    void algorithms_says_how_many_records_it_could_not_count() throws IOException {
      driver.run("write one", "write two", "write three");
      Files.writeString(dir.resolve("envelopes/record-0001.bulla"), "not an envelope");

      assertThat(driver.run("algorithms"))
          .containsPattern(LOCAL + " +seal +optional +2 ")
          .contains("1 record has no readable header and is not counted");
      Files.writeString(dir.resolve("envelopes/record-0002.bulla"), "not an envelope");
      assertThat(driver.run("algorithms"))
          .contains("2 records have no readable header and are not counted");
    }

    @Test
    void algs_is_short_for_algorithms() {
      assertThat(driver.run("algs")).isEqualTo(driver.run("algorithms"));
    }
  }

  @Nested
  class Cbom {

    @Test
    void writes_the_cbom_and_says_what_protects_the_stored_data() {
      String out = driver.run("sign ML-DSA-65", "use " + KEM_768, "write one", "cbom");

      assertThat(out)
          .contains("wrote " + dir.getFileName().resolve(CbomCommand.FILE) + " (CycloneDX 1.6)")
          .contains("cryptographic assets")
          .contains("protecting 1 stored record:")
          .containsPattern(KEM_768 + " +1 record +post-quantum: NIST category 3")
          .containsPattern("ML-DSA-65 +1 record +post-quantum");
      assertThat(dir.resolve(CbomCommand.FILE)).isRegularFile();
    }

    @Test
    void counts_only_the_records_it_can_read() throws IOException {
      driver.run("write one", "write two");
      Files.writeString(dir.resolve("envelopes/record-0001.bulla"), "not an envelope");

      assertThat(driver.run("cbom"))
          .contains("protecting 1 stored record:")
          .contains("1 record has no readable header and is not counted");
    }

    @Test
    void says_when_nothing_is_stored_yet() {
      assertThat(driver.run("cbom"))
          .contains("protecting 0 stored records:")
          .contains("nothing yet");
    }
  }

  @Nested
  class HelpAndExit {

    @Test
    void help_lists_every_command() {
      String out = driver.run("help");

      for (String command : Shell.COMMANDS) {
        assertThat(out).contains("  " + command);
      }
      assertThat(driver.run("?")).isEqualTo(out);
    }

    @ParameterizedTest
    @ValueSource(strings = {"exit", "quit", "  exit  "})
    void exit_leaves(String line) {
      assertThat(driver.shell().execute(line)).isFalse();
    }

    @Test
    void a_blank_line_does_nothing() {
      assertThat(driver.shell().execute("   ")).isTrue();
      assertThat(driver.transcript()).isEmpty();
    }

    @Test
    void a_failure_that_is_not_bullas_is_not_called_a_refusal_by_bulla() {
      String out = driver.run("seal-file in\u0000valid out");

      assertThat(out).contains("InvalidPathException").doesNotContain("refused by Bulla");
      assertThat(driver.shell().failed()).isTrue();
      driver.run("help");
      assertThat(driver.shell().failed()).isFalse();
    }

    @Test
    void a_usage_error_counts_as_a_failure() {
      driver.run("write");

      assertThat(driver.shell().failed()).isTrue();
    }

    @Test
    void an_unknown_command_points_at_help() {
      assertThat(driver.run("rewrap")).contains("no command rewrap; try: help");
    }

    @Test
    void ls_is_short_for_list() {
      driver.run("write one");

      assertThat(driver.run("ls")).isEqualTo(driver.run("list"));
    }

    @Test
    void completion_offers_what_each_command_accepts() {
      driver.run("write one");
      Shell shell = driver.shell();

      assertThat(shell.useChoices())
          .containsExactly(LOCAL, KEM_768, "ML-KEM-1024-SHA256", "AES-256-GCM-SHA256", CHACHA);
      assertThat(shell.signChoices()).containsExactly("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "off");
      assertThat(shell.keyAlgs()).containsExactly(LOCAL, KEM_768, "ML-KEM-1024-SHA256");
      assertThat(shell.recordIds()).containsExactly("record-0001");
    }
  }
}
