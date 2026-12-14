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

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.URI;
import java.time.Duration;
import java.util.Map;

/**
 * Sends a request a second time, after a short pause, when the first answer is 429 or 5xx or no
 * answer came (a network error or a timeout); never after another 4xx or an interruption. Over the
 * default transport's 10-second deadline that bounds a call at about 20 seconds.
 */
final class RetryingTransport implements HttpTransport {

  static final Duration DEFAULT_DELAY = Duration.ofMillis(250);

  private final HttpTransport transport;
  private final Duration delay;

  RetryingTransport(HttpTransport transport, Duration delay) {
    this.transport = transport;
    this.delay = delay;
  }

  /** {@code transport} with retries, unless it already retries (as tests' fast ones do). */
  static HttpTransport of(HttpTransport transport) {
    return transport instanceof RetryingTransport
        ? transport
        : new RetryingTransport(transport, DEFAULT_DELAY);
  }

  @Override
  public Response send(String method, URI uri, Map<String, String> headers, byte[] body)
      throws IOException {
    try {
      var response = transport.send(method, uri, headers, body);
      if (response.status() != 429 && response.status() < 500) {
        return response;
      }
    } catch (IOException e) {
      if (Thread.currentThread().isInterrupted()) {
        throw e;
      }
    }
    try {
      Thread.sleep(delay);
    } catch (InterruptedException _) {
      Thread.currentThread().interrupt();
      throw new InterruptedIOException("interrupted while waiting to retry OpenBao");
    }
    return transport.send(method, uri, headers, body);
  }
}
