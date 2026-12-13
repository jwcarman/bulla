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
package org.jwcarman.bulla.openbao;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/** Captures the startup summary records core logs on {@code org.jwcarman.bulla.config}. */
final class SummaryCapture extends Handler implements AutoCloseable {

  private final Logger logger = Logger.getLogger("org.jwcarman.bulla.config");
  private final Level saved = logger.getLevel();
  private final List<String> messages = new CopyOnWriteArrayList<>();

  private SummaryCapture() {
    logger.setLevel(Level.INFO);
    logger.addHandler(this);
  }

  /** Starts capturing at INFO; close to restore the logger. */
  static SummaryCapture start() {
    return new SummaryCapture();
  }

  /** The messages captured so far. */
  List<String> messages() {
    return List.copyOf(messages);
  }

  @Override
  public void publish(LogRecord logRecord) {
    messages.add(logRecord.getMessage());
  }

  @Override
  public void flush() {
    // Nothing is buffered.
  }

  @Override
  public void close() {
    logger.removeHandler(this);
    logger.setLevel(saved);
  }
}
