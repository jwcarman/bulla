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

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.regex.Pattern;
import org.jwcarman.bulla.BullaException;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.HeaderView;

/**
 * Stored envelopes, one small text file per record ({@code record-0001.bulla}) holding the
 * envelope's text form. This stands in for a database column: the envelope is all that is stored,
 * and the record id it is bound to is the file's name.
 */
final class RecordStore {

  private static final String SUFFIX = ".bulla";
  private static final String PREFIX = "record-";

  /** Four to nine digits: a longer number is not one of these records, and is passed over. */
  private static final Pattern ID = Pattern.compile(PREFIX + "\\d{4,9}");

  private final Path dir;

  RecordStore(Path dir) {
    this.dir = dir;
  }

  /** One stored envelope. */
  record Stored(String id, String text) {

    /** The envelope; refused if the stored text is not a well-formed envelope. */
    Envelope envelope() {
      return Envelope.fromText(text);
    }

    /**
     * The envelope's header, read without a key: unauthenticated, for inventory only. Empty if the
     * stored text is not a well-formed envelope.
     */
    Optional<HeaderView> header() {
      try {
        return Optional.of(envelope().header());
      } catch (BullaException _) {
        return Optional.empty();
      }
    }
  }

  /** Every stored envelope, in id order. Files that are not records are passed over. */
  List<Stored> all() throws IOException {
    if (!Files.isDirectory(dir)) {
      return List.of();
    }
    SortedMap<Long, String> byNumber = new TreeMap<>();
    try (DirectoryStream<Path> files = Files.newDirectoryStream(dir, PREFIX + "*" + SUFFIX)) {
      for (Path file : files) {
        String name = file.getFileName().toString();
        String id = name.substring(0, name.length() - SUFFIX.length());
        if (ID.matcher(id).matches()) {
          byNumber.put(number(id), id);
        }
      }
    }
    var stored = new ArrayList<Stored>(byNumber.size());
    for (String id : byNumber.values()) {
      stored.add(new Stored(id, Files.readString(file(id), UTF_8).strip()));
    }
    return stored;
  }

  /** The ids alone, for tab completion: empty if the directory can't be read. */
  List<String> ids() {
    try {
      return all().stream().map(Stored::id).toList();
    } catch (IOException _) {
      return List.of();
    }
  }

  /** One stored envelope. */
  Optional<Stored> find(String id) throws IOException {
    if (!ID.matcher(id).matches() || !Files.isRegularFile(file(id))) {
      return Optional.empty();
    }
    return Optional.of(new Stored(id, Files.readString(file(id), UTF_8).strip()));
  }

  /** The id the next record will get. */
  String nextId() throws IOException {
    long last = all().stream().mapToLong(stored -> number(stored.id())).max().orElse(0);
    return String.format(Locale.ROOT, PREFIX + "%04d", last + 1);
  }

  /** Stores an envelope under an id, replacing what was there. */
  void put(String id, Envelope envelope) throws IOException {
    Files.createDirectories(dir);
    Files.writeString(file(id), envelope.text() + "\n", UTF_8);
  }

  private Path file(String id) {
    return dir.resolve(id + SUFFIX);
  }

  /** The number in an id that matches {@link #ID}. */
  private static long number(String id) {
    return Long.parseLong(id.substring(PREFIX.length()));
  }
}
