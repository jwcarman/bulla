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
import java.nio.file.Files;
import java.nio.file.Path;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaException;
import org.jwcarman.bulla.Context;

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
    try (InputStream source = Files.newInputStream(paths.source());
        OutputStream file = Files.newOutputStream(paths.target());
        OutputStream sealing = bulla.sealing(file, context(paths.target()))) {
      source.transferTo(sealing);
    }
    out.println(
        paint.green("  sealed " + paths.source() + " into " + paths.target())
            + " ("
            + Text.count(Files.size(paths.source()), "byte")
            + " in, "
            + Text.count(Files.size(paths.target()), "byte")
            + " out, "
            + Text.number(bulla.configurationSummary().header().frameSize())
            + "-byte frames)");
  }

  void open(String argument) throws IOException {
    Paths paths = paths(argument, "open-file <sealed file> <file>");
    try (InputStream file = Files.newInputStream(paths.source());
        InputStream opening = ws.bulla().opening(file, context(paths.source()))) {
      write(opening, paths.target());
    }
    out.println(
        paint.green("  opened " + paths.source() + " into " + paths.target())
            + " ("
            + Text.count(Files.size(paths.target()), "byte")
            + ", every frame verified)");
  }

  /**
   * Frames are verified as they stream, but a cut or altered file is only caught at the frame that
   * shows it: never leave behind the part written before that.
   */
  private static void write(InputStream opening, Path target) throws IOException {
    OutputStream sink = Files.newOutputStream(target);
    try (sink) {
      opening.transferTo(sink);
    } catch (BullaException | IOException e) {
      Files.deleteIfExists(target);
      throw e;
    }
  }

  private static Context context(Path sealed) {
    return Context.of("file", String.valueOf(sealed.getFileName()));
  }

  private static Paths paths(String argument, String usage) {
    String[] words = argument.isBlank() ? new String[0] : argument.strip().split("\\s+");
    if (words.length != 2) {
      throw new UsageException("usage: " + usage);
    }
    Path source = Path.of(words[0]);
    Path target = Path.of(words[1]);
    if (source.toAbsolutePath().normalize().equals(target.toAbsolutePath().normalize())) {
      throw new UsageException("the output must be a different file from the input");
    }
    return new Paths(source, target);
  }
}
