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
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code seal-file} and {@code open-file} stream in constant memory. A file of 112 MiB, generated
 * on the fly, is sealed and opened again by the CLI in a separate JVM whose heap is capped at 32
 * MiB: if either command held the file (or the envelope) in memory, that JVM would run out of heap
 * and fail.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class StreamingMemoryTest {

  private static final long SIZE = 112L * 1024 * 1024;
  private static final String HEAP = "-Xmx32m";

  @TempDir Path dir;

  @Test
  void a_file_three_times_the_heap_seals_and_opens_with_the_heap_capped()
      throws IOException, InterruptedException, NoSuchAlgorithmException {
    Path plain = dir.resolve("big.bin");
    Path sealedFile = dir.resolve("big.bin.bulla");
    Path opened = dir.resolve("big.out");
    byte[] written = generate(plain);

    String sealing = cli("seal-file", plain.toString(), sealedFile.toString());
    String opening = cli("open-file", sealedFile.toString(), opened.toString());

    assertThat(sealing).contains("sealed " + plain).contains(Text.number(SIZE) + " bytes in");
    assertThat(opening).contains("opened " + sealedFile).contains("every frame verified");
    assertThat(Files.size(sealedFile)).isGreaterThan(SIZE);
    assertThat(digest(opened)).isEqualTo(written);
  }

  /** Runs one CLI command in a fresh JVM with a 32 MiB heap, and returns what it printed. */
  private String cli(String... command) throws IOException, InterruptedException {
    List<String> line = new ArrayList<>();
    line.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
    line.add(HEAP);
    line.add("-D" + Main.DATA_PROPERTY + "=" + dir.resolve("data"));
    line.add("-cp");
    line.add(System.getProperty("java.class.path"));
    line.add(Main.class.getName());
    line.addAll(List.of(command));
    Process process = new ProcessBuilder(line).redirectErrorStream(true).start();
    String output;
    try (InputStream in = process.getInputStream()) {
      output = new String(in.readAllBytes(), UTF_8);
    }
    assertThat(process.waitFor(5, TimeUnit.MINUTES)).isTrue();
    assertThat(process.exitValue()).as(output).isZero();
    assertThat(output).doesNotContain("OutOfMemoryError").doesNotContain("Exception");
    return output;
  }

  /** Writes SIZE bytes of a repeating, non-trivial pattern; returns their SHA-256. */
  private static byte[] generate(Path file) throws IOException, NoSuchAlgorithmException {
    MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
    byte[] chunk = new byte[1 << 20];
    try (OutputStream out = Files.newOutputStream(file)) {
      for (long done = 0; done < SIZE; done += chunk.length) {
        for (int i = 0; i < chunk.length; i++) {
          chunk[i] = (byte) ((done + i) * 31 >>> 7);
        }
        sha256.update(chunk);
        out.write(chunk);
      }
    }
    return sha256.digest();
  }

  private static byte[] digest(Path file) throws IOException, NoSuchAlgorithmException {
    MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
    try (InputStream in = new DigestInputStream(Files.newInputStream(file), sha256)) {
      in.transferTo(OutputStream.nullOutputStream());
    }
    return sha256.digest();
  }
}
