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

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.CopyOption;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Set;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.SealingStream;
import org.jwcarman.bulla.StreamSealer;

/**
 * {@code seal-file} and {@code open-file}: files of any size, sealed and opened as streams in
 * constant memory, one frame at a time. A sealed file is bound to its own file name, the way a
 * record is bound to its id: rename it and it no longer opens.
 */
final class FileCommands {

  private final Workspace ws;
  private final PrintWriter out;
  private final Paint paint;

  FileCommands(Workspace ws, PrintWriter out, Paint paint) {
    this.ws = ws;
    this.out = out;
    this.paint = paint;
  }

  /** The source and target named on the command line. */
  private record Paths(Path source, Path target) {}

  void seal(String argument) throws IOException {
    Paths paths = paths(argument, "seal-file <file> <sealed file>");
    Bulla bulla = ws.bulla();
    StreamSealer<Context> sealer = ws.streamSealer();
    Context ctx = context(paths.target());
    try (InputStream source = Files.newInputStream(paths.source())) {
      replace(
          paths.target(),
          file -> {
            try (SealingStream sealing = sealer.sealing(ctx, file)) {
              source.transferTo(sealing);
              sealing.finish();
            }
          });
    }
    out.println(
        paint.green("  sealed " + paths.source() + " into " + paths.target())
            + " ("
            + Text.count(Files.size(paths.source()), "byte")
            + " in, "
            + Text.count(Files.size(paths.target()), "byte")
            + " out, "
            + Text.number(bulla.summary().header().frameSize())
            + "-byte frames)");
  }

  void open(String argument) throws IOException {
    Paths paths = paths(argument, "open-file <sealed file> <file>");
    try (InputStream file = Files.newInputStream(paths.source());
        InputStream opening = ws.streamOpener().opening(context(paths.source()), file)) {
      replace(paths.target(), opening::transferTo);
    }
    out.println(
        paint.green("  opened " + paths.source() + " into " + paths.target())
            + " ("
            + Text.count(Files.size(paths.target()), "byte")
            + ", every frame verified)");
  }

  /** Writes a whole file's content to a stream. */
  @FunctionalInterface
  interface Content {
    void writeTo(OutputStream file) throws IOException;
  }

  /**
   * Writes the content to a temporary file beside the target, then moves it into place in one step.
   * Until then the target is untouched: a file already there survives a failure, and a failure part
   * way (an input that cannot be read to the end, a cut or altered sealed file caught at its last
   * frame) leaves nothing behind, never a shorter file that looks complete.
   *
   * <p>A file that is replaced keeps its permissions. A new file is readable by its owner only, as
   * the temporary file is created: sealed files and, above all, opened plaintext are not for
   * others.
   */
  static void replace(Path target, Content content) throws IOException {
    replace(target, content, Files::move);
  }

  /** Moves a file, as {@link Files#move} does; a test supplies one that refuses atomic moves. */
  @FunctionalInterface
  interface Mover {
    void move(Path from, Path to, CopyOption... options) throws IOException;
  }

  static void replace(Path target, Content content, Mover mover) throws IOException {
    Path absolute = target.toAbsolutePath();
    Path temp = Files.createTempFile(absolute.getParent(), "." + absolute.getFileName(), ".part");
    try {
      try (OutputStream file = Files.newOutputStream(temp)) {
        content.writeTo(file);
      }
      if (Files.exists(absolute)) {
        keepPermissions(absolute, temp, absolute.getFileSystem().supportedFileAttributeViews());
      }
      try {
        mover.move(
            temp, absolute, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
      } catch (AtomicMoveNotSupportedException _) {
        mover.move(temp, absolute, StandardCopyOption.REPLACE_EXISTING);
      }
    } finally {
      Files.deleteIfExists(temp);
    }
  }

  /** Gives the temporary file the permissions of the file it replaces, where there are any. */
  static void keepPermissions(Path existing, Path temp, Set<String> views) throws IOException {
    if (views.contains("posix")) {
      Files.setPosixFilePermissions(temp, Files.getPosixFilePermissions(existing));
    }
  }

  private static Context context(Path file) {
    return Context.of("file", String.valueOf(file.getFileName()));
  }

  private static Paths paths(String argument, String usage) throws IOException {
    String[] words = argument.isBlank() ? new String[0] : argument.strip().split("\\s+");
    if (words.length != 2) {
      throw new UsageException("usage: " + usage);
    }
    Path source = Path.of(words[0]);
    Path target = Path.of(words[1]);
    // Through a link, a case-insensitive name or another spelling, the target may be the source:
    // writing it would destroy the input. Only a file that exists can be the same file.
    if (Files.exists(target) && Files.isSameFile(source, target)) {
      throw new UsageException("the output must be a different file from the input");
    }
    return new Paths(source, target);
  }
}
