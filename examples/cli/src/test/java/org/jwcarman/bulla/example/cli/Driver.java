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
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.security.GeneralSecurityException;

/**
 * Drives a {@link Shell} a line at a time, as the prompt does, and returns what each line printed.
 */
final class Driver {

  private final Workspace ws;
  private final StringWriter buffer = new StringWriter();
  private final Shell shell;

  private Driver(Workspace ws) {
    this.ws = ws;
    this.shell = new Shell(ws, new PrintWriter(buffer, true), Paint.PLAIN);
  }

  static Driver in(Path dir) throws IOException, GeneralSecurityException {
    return new Driver(Workspace.open(dir));
  }

  /** Runs every line, and returns what the last one printed. */
  String run(String... lines) {
    String printed = "";
    for (String line : lines) {
      int start = buffer.getBuffer().length();
      shell.execute(line);
      printed = buffer.getBuffer().substring(start);
    }
    return printed;
  }

  /** Everything printed so far. */
  String transcript() {
    return buffer.toString();
  }

  Shell shell() {
    return shell;
  }

  Workspace workspace() {
    return ws;
  }
}
