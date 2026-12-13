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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import org.jline.terminal.Size;
import org.jline.terminal.Terminal;
import org.jline.terminal.impl.ExternalTerminal;

/**
 * A virtual terminal that types like a person watching the screen: each time a prompt ({@code "] >
 * "}) appears, it sends the next piece of input, and after the last one it closes the input.
 * Nothing is sent before the prompt it answers, so the scripted player's "throw away keys pressed
 * too early" step never swallows it.
 */
final class TestTerminal implements AutoCloseable {

  private static final String PROMPT = "] > ";
  private static final int END = -1;

  private final Deque<String> answers;
  private final BlockingQueue<Integer> input = new LinkedBlockingQueue<>();
  private final ByteArrayOutputStream screen = new ByteArrayOutputStream();
  private final Terminal terminal;

  private TestTerminal(String type, List<String> answers) throws IOException {
    this.answers = new ArrayDeque<>(answers);
    // An external terminal (JLine's own line discipline, no native pty), so that the end of this
    // input is the end of the terminal's input too.
    this.terminal = new ExternalTerminal("test", type, new Keys(), new Screen(), UTF_8);
    terminal.setSize(Size.of(200, 50));
  }

  /** An xterm that answers each prompt with the next string. */
  static TestTerminal xterm(List<String> answers) throws IOException {
    return new TestTerminal("xterm-256color", answers);
  }

  /** A dumb terminal that answers each prompt with the next string. */
  static TestTerminal dumb(List<String> answers) throws IOException {
    return new TestTerminal(Terminal.TYPE_DUMB, answers);
  }

  Terminal terminal() {
    return terminal;
  }

  /** Everything written to the terminal, escape sequences included. */
  String screen() {
    synchronized (screen) {
      return screen.toString(UTF_8);
    }
  }

  /** The screen without ANSI escape sequences and carriage returns. */
  String text() {
    return screen().replaceAll("\u001b\\[[0-9;?$]*[A-Za-z]", "").replace("\r", "");
  }

  @Override
  public void close() throws IOException {
    terminal.close();
  }

  /**
   * Sends bytes the program did not prompt for, after a delay, as a terminal's reply to a query
   * arrives some time after the query.
   */
  void replyLater(String reply, long millis) {
    Thread.ofVirtual()
        .start(() -> {
          LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(millis));
          for (byte b : reply.getBytes(UTF_8)) {
            input.add(b & 0xFF);
          }
        });
  }

  private void answer() {
    String next = answers.poll();
    if (next == null) {
      input.add(END);
      return;
    }
    for (byte b : next.getBytes(UTF_8)) {
      input.add(b & 0xFF);
    }
  }

  /** Watches for prompts. */
  private final class Screen extends OutputStream {
    private final StringBuilder tail = new StringBuilder();

    @Override
    public void write(int b) {
      synchronized (screen) {
        screen.write(b);
      }
      tail.append((char) (b & 0xFF));
      if (tail.length() > PROMPT.length()) {
        tail.deleteCharAt(0);
      }
      if (tail.toString().equals(PROMPT)) {
        answer();
      }
    }
  }

  /** Blocks until the next prompt is answered; ends the input after the last answer. */
  private final class Keys extends InputStream {
    @Override
    public int read() throws IOException {
      try {
        Integer next = input.poll(10, TimeUnit.SECONDS);
        return next == null ? END : next;
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new IOException(e);
      }
    }

    @Override
    public int read(byte[] buffer, int offset, int length) throws IOException {
      int b = read();
      if (b == END) {
        return END;
      }
      buffer[offset] = (byte) b;
      return 1;
    }
  }
}
