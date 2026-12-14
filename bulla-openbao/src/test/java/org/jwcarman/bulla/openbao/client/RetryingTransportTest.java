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
package org.jwcarman.bulla.openbao.client;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.URI;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RetryingTransportTest {

  private static final URI TARGET = URI.create("https://bao.example.com/v1/transit/decrypt/k");
  private static final Map<String, String> HEADERS = Map.of("X-Vault-Token", "t");
  private static final byte[] BODY = "{}".getBytes(UTF_8);

  /** Answers each send with the next scripted outcome: a status or an exception to throw. */
  private static final class Scripted implements HttpTransport {
    final Deque<Object> outcomes = new ArrayDeque<>();
    final List<String> sent = new ArrayList<>();
    boolean interruptOnSend;

    Scripted(Object... outcomes) {
      this.outcomes.addAll(List.of(outcomes));
    }

    @Override
    public Response send(String method, URI uri, Map<String, String> headers, byte[] body)
        throws IOException {
      sent.add(method + " " + uri + " " + new String(body, UTF_8));
      if (interruptOnSend) {
        Thread.currentThread().interrupt();
      }
      var outcome = outcomes.removeFirst();
      if (outcome instanceof IOException e) {
        throw e;
      }
      return new Response((Integer) outcome, new byte[0]);
    }
  }

  private static RetryingTransport retrying(HttpTransport transport) {
    return new RetryingTransport(transport, Duration.ofMillis(1));
  }

  @AfterEach
  void clear_the_interrupt() {
    Thread.interrupted();
  }

  @Test
  void a_success_is_sent_once() throws IOException {
    var transport = new Scripted(200);

    var response = retrying(transport).send("POST", TARGET, HEADERS, BODY);

    assertThat(response.status()).isEqualTo(200);
    assertThat(transport.sent).hasSize(1);
  }

  @ParameterizedTest
  @ValueSource(ints = {429, 500, 502, 503, 599})
  void throttling_and_server_errors_are_retried_once_with_the_same_request(int status)
      throws IOException {
    var transport = new Scripted(status, 200);

    var response = retrying(transport).send("POST", TARGET, HEADERS, BODY);

    assertThat(response.status()).isEqualTo(200);
    assertThat(transport.sent).hasSize(2).containsOnly("POST " + TARGET + " {}");
  }

  @Test
  void a_second_failure_is_returned_as_is() throws IOException {
    var transport = new Scripted(503, 503, 200);

    var response = retrying(transport).send("POST", TARGET, HEADERS, BODY);

    assertThat(response.status()).isEqualTo(503);
    assertThat(transport.sent).hasSize(2);
  }

  @ParameterizedTest
  @ValueSource(ints = {400, 403, 404, 412, 499})
  void other_client_errors_are_not_retried(int status) throws IOException {
    var transport = new Scripted(status, 200);

    var response = retrying(transport).send("POST", TARGET, HEADERS, BODY);

    assertThat(response.status()).isEqualTo(status);
    assertThat(transport.sent).hasSize(1);
  }

  @Test
  void a_network_or_timeout_error_is_retried_once() throws IOException {
    var transport = new Scripted(new HttpTimeoutException("timed out"), 200);

    var response = retrying(transport).send("GET", TARGET, HEADERS, BODY);

    assertThat(response.status()).isEqualTo(200);
    assertThat(transport.sent).hasSize(2);
  }

  @Test
  void a_second_network_error_is_thrown() {
    var second = new IOException("connection refused");
    var transport = retrying(new Scripted(new IOException("connection refused"), second));

    assertThatThrownBy(() -> transport.send("POST", TARGET, HEADERS, BODY)).isSameAs(second);
  }

  @Test
  void an_interrupted_request_is_not_retried() {
    var interrupted = new InterruptedIOException("interrupted");
    var scripted = new Scripted(interrupted, 200);
    scripted.interruptOnSend = true;
    var transport = retrying(scripted);

    assertThatThrownBy(() -> transport.send("POST", TARGET, HEADERS, BODY)).isSameAs(interrupted);
    assertThat(scripted.sent).hasSize(1);
    assertThat(Thread.currentThread().isInterrupted()).isTrue();
  }

  @Test
  void an_interrupt_during_the_pause_stops_the_retry() {
    var scripted = new Scripted(503, 200);
    scripted.interruptOnSend = true;
    var transport = retrying(scripted);

    assertThatThrownBy(() -> transport.send("POST", TARGET, HEADERS, BODY))
        .isExactlyInstanceOf(InterruptedIOException.class);
    assertThat(scripted.sent).hasSize(1);
    assertThat(Thread.currentThread().isInterrupted()).isTrue();
  }
}
