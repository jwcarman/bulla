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
package org.jwcarman.bulla.example.pqintake;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Optional;
import java.util.function.LongFunction;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.jwcarman.bulla.Kind;

/**
 * The store the intake writes and the reader reads: a directory with one file per submission,
 * {@code <id>.bulla}, holding its envelope in Bulla's text form. Anyone who can read the directory
 * sees only envelopes; anyone who can write it can copy, replace or plant one, which is what
 * context binding and required signatures are for. One intake writes it: ids are numbered in this
 * process, which suits an example; a real store is a database table with its own ids.
 */
public final class SubmissionStore {

  private static final String SUFFIX = ".bulla";
  private static final Pattern NAME = Pattern.compile("\\d+\\.bulla");

  private final Path directory;

  public SubmissionStore(Path directory) {
    this.directory = directory;
  }

  /**
   * What a submission is, shared by the intake and the reader: text, referred to by its id, and
   * sealed under a context naming that id, so an envelope moved to another id doesn't open there.
   * It is written by the {@code intake} identity: the intake signs as it, and the reader opens
   * nothing anyone else signed, and nothing unsigned.
   */
  public static final Kind<Long, String> SUBMISSION =
      Kind.ofString("pq-intake.submission", Long.class)
          .contextLong("submission", Long::longValue)
          .writtenBy("intake");

  /**
   * Stores a new submission: picks its id, asks {@code seal} for the envelope (in text form) bound
   * to that id, and writes it. Returns the id.
   */
  public synchronized long add(LongFunction<String> seal) throws IOException {
    Files.createDirectories(directory);
    long id = nextId();
    Path partial = Files.createTempFile(directory, "." + id + "-", ".tmp");
    try {
      Files.writeString(partial, seal.apply(id), UTF_8);
      // A rename, so the reader never sees a half-written file; it fails if the id is taken.
      Files.move(partial, file(id));
    } finally {
      // Gone already after a move; a failed seal or move must not leave it behind.
      Files.deleteIfExists(partial);
    }
    return id;
  }

  /** The stored envelope of a submission, in text form, if there is one. */
  public Optional<String> read(long id) throws IOException {
    try {
      return Optional.of(Files.readString(file(id), UTF_8));
    } catch (NoSuchFileException e) {
      return Optional.empty();
    }
  }

  private Path file(long id) {
    return directory.resolve(id + SUFFIX);
  }

  private long nextId() throws IOException {
    try (Stream<Path> files = Files.list(directory)) {
      return files
              .map(file -> file.getFileName().toString())
              .filter(NAME.asMatchPredicate())
              .mapToLong(name -> Long.parseLong(name.substring(0, name.length() - SUFFIX.length())))
              .max()
              .orElse(0)
          + 1;
    }
  }
}
