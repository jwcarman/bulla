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

import java.io.IOException;
import java.io.UncheckedIOException;

/**
 * Runs a streamed operation over in-memory streams, for the in-memory forms of the engine's
 * operations. Byte-array streams never fail, but the streamed operations declare {@link
 * IOException}; one that does occur is passed on as an {@link UncheckedIOException} wrapping it.
 */
final class InMemory {

  /** An operation over streams that returns a value. */
  @FunctionalInterface
  interface IoCall<T> {
    T call() throws IOException;
  }

  private InMemory() {}

  /**
   * Runs {@code operation}.
   *
   * @param operation the operation
   * @param <T> what it returns
   * @return what it returned
   * @throws UncheckedIOException wrapping an {@link IOException} it threw
   */
  static <T> T call(IoCall<T> operation) {
    try {
      return operation.call();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /**
   * Runs {@code operation}, discarding what it returns.
   *
   * @param operation the operation
   * @throws UncheckedIOException wrapping an {@link IOException} it threw
   */
  static void run(IoCall<?> operation) {
    call(operation);
  }
}
