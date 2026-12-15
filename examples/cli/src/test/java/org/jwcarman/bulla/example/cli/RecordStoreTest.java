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
import java.nio.file.attribute.PosixFilePermissions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.example.cli.RecordStore.Stored;

/** Stored envelopes, one text file per record. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RecordStoreTest {

  private static final Envelope ENVELOPE =
      Bulla.builder()
          .key(KeyConfig.local("main", "main-2026", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="))
          .build()
          .sealer(Kind.raw())
          .seal(Context.none(), new byte[] {1, 2, 3});

  @TempDir Path dir;
  private RecordStore store;

  @BeforeEach
  void start() {
    store = new RecordStore(dir.resolve("envelopes"));
  }

  @Test
  void is_empty_before_anything_is_stored() throws IOException {
    assertThat(store.all()).isEmpty();
    assertThat(store.nextId()).isEqualTo("record-0001");
  }

  @Test
  void lists_records_in_number_order_past_four_digits() throws IOException {
    store.put("record-10000", ENVELOPE);
    store.put("record-0002", ENVELOPE);
    store.put("record-0010", ENVELOPE);

    assertThat(store.all())
        .extracting(Stored::id)
        .containsExactly("record-0002", "record-0010", "record-10000");
    assertThat(store.nextId()).isEqualTo("record-10001");
  }

  @Test
  void ignores_an_id_too_long_to_be_a_record_number() throws IOException {
    store.put("record-0001", ENVELOPE);
    Files.writeString(dir.resolve("envelopes/record-99999999999999999999.bulla"), "x", UTF_8);
    Files.writeString(dir.resolve("envelopes/record-12x4.bulla"), "x", UTF_8);

    assertThat(store.ids()).containsExactly("record-0001");
    assertThat(store.nextId()).isEqualTo("record-0002");
    assertThat(store.find("record-99999999999999999999")).isEmpty();
  }

  @Test
  void ignores_files_that_are_not_records() throws IOException {
    store.put("record-0001", ENVELOPE);
    Files.writeString(dir.resolve("envelopes/notes.txt"), "x", UTF_8);
    Files.writeString(dir.resolve("envelopes/backup.bulla"), "x", UTF_8);

    assertThat(store.ids()).containsExactly("record-0001");
  }

  @Test
  void stores_the_text_form_and_reads_back_the_envelope() throws IOException {
    store.put("record-0001", ENVELOPE);

    Stored stored = store.find("record-0001").orElseThrow();
    assertThat(stored.text()).startsWith("bulla1.");
    assertThat(stored.envelope()).isEqualTo(ENVELOPE);
    assertThat(stored.header()).contains(ENVELOPE.header());
  }

  @Test
  void a_stored_text_that_is_not_an_envelope_has_no_header() throws IOException {
    Files.createDirectories(dir.resolve("envelopes"));
    Files.writeString(dir.resolve("envelopes/record-0001.bulla"), "bulla1.AQID\n", UTF_8);

    Stored stored = store.find("record-0001").orElseThrow();

    assertThat(stored.header()).isEmpty();
    assertThatThrownBy(stored::envelope).isExactlyInstanceOf(RefusedException.class);
  }

  @Test
  void finds_nothing_for_an_id_that_is_not_a_record_id() throws IOException {
    store.put("record-0001", ENVELOPE);

    assertThat(store.find("../keys")).isEmpty();
    assertThat(store.find("record-0002")).isEmpty();
  }

  @Test
  void completes_no_ids_when_the_directory_cannot_be_read() throws IOException {
    store.put("record-0001", ENVELOPE);
    Path envelopes = dir.resolve("envelopes");
    Files.setPosixFilePermissions(envelopes, PosixFilePermissions.fromString("---------"));
    try {
      assertThat(store.ids()).isEmpty();
    } finally {
      Files.setPosixFilePermissions(envelopes, PosixFilePermissions.fromString("rwx------"));
    }
  }
}
