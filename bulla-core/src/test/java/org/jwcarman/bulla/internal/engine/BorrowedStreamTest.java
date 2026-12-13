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
package org.jwcarman.bulla.internal.engine;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class BorrowedStreamTest {

  /** Gives at most {@code step} bytes per bulk read, counts bulk reads, and records a close. */
  private static final class Source extends InputStream {
    private final ByteArrayInputStream bytes;
    private final int step;
    private int bulkReads;
    private boolean closed;

    Source(byte[] data, int step) {
      this.bytes = new ByteArrayInputStream(data);
      this.step = step;
    }

    @Override
    public int read() {
      return bytes.read();
    }

    @Override
    public int read(byte[] b, int off, int len) {
      bulkReads++;
      return bytes.read(b, off, Math.min(len, step));
    }

    @Override
    public void close() {
      closed = true;
    }
  }

  @Nested
  class Bulk_reads {

    @Test
    void go_straight_to_the_callers_stream_at_the_given_offset() throws IOException {
      var source = new Source(new byte[] {1, 2, 3, 4, 5}, 100);
      var target = new byte[8];

      try (var borrowed = new BorrowedStream(source)) {
        assertThat(borrowed.read(target, 2, 4)).isEqualTo(4);
      }

      assertThat(target).containsExactly(0, 0, 1, 2, 3, 4, 0, 0);
      assertThat(source.bulkReads).isEqualTo(1);
    }

    @Test
    void return_what_one_read_of_the_callers_stream_gives() throws IOException {
      var source = new Source(new byte[] {1, 2, 3, 4, 5}, 2);
      var target = new byte[5];

      try (var borrowed = new BorrowedStream(source)) {
        assertThat(borrowed.read(target)).isEqualTo(2);
      }

      assertThat(target).containsExactly(1, 2, 0, 0, 0);
    }

    @Test
    void return_minus_one_at_the_end() throws IOException {
      var source = new Source(new byte[] {7}, 100);
      var target = new byte[4];

      try (var borrowed = new BorrowedStream(source)) {
        assertThat(borrowed.read(target, 0, 4)).isEqualTo(1);
        assertThat(borrowed.read(target, 0, 4)).isEqualTo(-1);
      }
    }

    @Test
    void of_zero_bytes_return_zero() throws IOException {
      var source = new Source(new byte[] {7}, 100);

      try (var borrowed = new BorrowedStream(source)) {
        assertThat(borrowed.read(new byte[4], 1, 0)).isZero();
        assertThat(borrowed.read()).isEqualTo(7);
      }
    }
  }

  @Nested
  class Closing {

    @Test
    void leaves_the_callers_stream_open() {
      var source = new Source(new byte[0], 1);

      new BorrowedStream(source).close();

      assertThat(source.closed).isFalse();
    }
  }
}
