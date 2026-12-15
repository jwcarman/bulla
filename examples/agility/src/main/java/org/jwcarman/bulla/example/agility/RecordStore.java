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
package org.jwcarman.bulla.example.agility;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.jwcarman.bulla.Kind;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * The records: a directory with one file per record, named by its id ({@code record-0001}), holding
 * its envelope in Bulla's text form. One instance writes it, which suits an example; a real store
 * is a database table with its own ids.
 */
@Component
class RecordStore {

  private static final Pattern ID = Pattern.compile("record-\\d{4,9}");

  private final Path directory;

  RecordStore(@Value("${agility.data:data}") Path directory) {
    this.directory = directory;
  }

  /**
   * What a record is: text, referred to by its id, and sealed under a context naming that id, so an
   * envelope moved to another id doesn't open there. Declared once, as a constant, and used by
   * every sealer, opener and refresher.
   */
  static final Kind<String, String> RECORD =
      Kind.ofString("agility.record", String.class).context("record", id -> id);

  /**
   * Stores a new record: picks its id, asks {@code seal} for the envelope (in text form) bound to
   * that id, and writes it. Returns the id.
   */
  synchronized String add(Function<String, String> seal) throws IOException {
    Files.createDirectories(directory);
    var id = "record-%04d".formatted(lastNumber() + 1);
    write(id, seal.apply(id));
    return id;
  }

  /** Replaces a record's envelope, such as with its rewrapped form. */
  synchronized void replace(String id, String envelope) throws IOException {
    write(id, envelope);
  }

  /** A record's envelope, in text form, if there is one. */
  Optional<String> read(String id) throws IOException {
    if (!ID.matcher(id).matches()) {
      return Optional.empty();
    }
    try {
      return Optional.of(Files.readString(file(id), UTF_8));
    } catch (NoSuchFileException _) {
      return Optional.empty();
    }
  }

  /** Every record's id, in number order. */
  List<String> ids() throws IOException {
    if (!Files.isDirectory(directory)) {
      return List.of();
    }
    try (Stream<Path> files = Files.list(directory)) {
      return files
          .map(file -> file.getFileName().toString())
          .filter(ID.asMatchPredicate())
          .sorted(Comparator.comparingInt(String::length).thenComparing(Comparator.naturalOrder()))
          .toList();
    }
  }

  private int lastNumber() throws IOException {
    return ids().stream()
        .mapToInt(id -> Integer.parseInt(id.substring(id.indexOf('-') + 1)))
        .max()
        .orElse(0);
  }

  /**
   * A record's file, which must sit directly in the record directory. The id pattern already
   * ensures that; this keeps it true if the pattern ever changes.
   */
  private Path file(String id) {
    var base = directory.toAbsolutePath().normalize();
    var file = base.resolve(id).normalize();
    if (!file.startsWith(base) || !base.equals(file.getParent())) {
      throw new IllegalArgumentException("not a record id: " + id);
    }
    return file;
  }

  /** Writes through a temporary file and a rename, so no reader sees a half-written record. */
  private void write(String id, String envelope) throws IOException {
    Path partial = Files.createTempFile(directory, "." + id + "-", ".tmp");
    try {
      Files.writeString(partial, envelope, UTF_8);
      Files.move(partial, file(id), ATOMIC_MOVE, REPLACE_EXISTING);
    } finally {
      // Gone already after the move; a failed seal or move must not leave it behind.
      Files.deleteIfExists(partial);
    }
  }
}
