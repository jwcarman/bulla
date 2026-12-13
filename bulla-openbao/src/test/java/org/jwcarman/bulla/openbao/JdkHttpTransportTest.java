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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpTimeoutException;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;

/** The JDK transport against a real HTTP server on the loopback interface. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class JdkHttpTransportTest {

  /** One request as the server saw it. */
  record Seen(String method, String path, String token, String contentType, String body) {}

  private final List<Seen> seen = new CopyOnWriteArrayList<>();
  private final CountDownLatch release = new CountDownLatch(1);
  private HttpServer server;
  private URI base;

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/echo", exchange -> respond(exchange, 200, "{\"ok\":true}"));
    server.createContext("/sealed", exchange -> respond(exchange, 503, "sealed"));
    server.createContext(
        "/redirect",
        exchange -> {
          exchange.getResponseHeaders().add("Location", base + "/echo");
          respond(exchange, 307, "");
        });
    server.createContext(
        "/large",
        exchange -> respond(exchange, 200, "x".repeat(JdkHttpTransport.MAX_RESPONSE_BYTES + 1)));
    server.createContext(
        "/limit",
        exchange -> respond(exchange, 200, "x".repeat(JdkHttpTransport.MAX_RESPONSE_BYTES)));
    server.createContext(
        "/slow",
        exchange -> {
          try {
            Thread.sleep(2000);
          } catch (InterruptedException _) {
            Thread.currentThread().interrupt();
          }
          respond(exchange, 200, "late");
        });
    server.createContext(
        "/v1/transit",
        exchange -> {
          try (exchange) {
            exchange.getRequestBody().readAllBytes();
            exchange.sendResponseHeaders(200, 1000);
            exchange.getResponseBody().write("{\"data\":".getBytes(UTF_8));
            exchange.getResponseBody().flush();
            awaitQuietly(release);
          }
        });
    server.start();
    base = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
  }

  @AfterEach
  void stop() {
    release.countDown();
    server.stop(0);
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await(20, TimeUnit.SECONDS);
    } catch (InterruptedException _) {
      Thread.currentThread().interrupt();
    }
  }

  private void respond(HttpExchange exchange, int status, String body) throws IOException {
    try (exchange) {
      var request = new String(exchange.getRequestBody().readAllBytes(), UTF_8);
      seen.add(
          new Seen(
              exchange.getRequestMethod(),
              exchange.getRequestURI().getPath(),
              exchange.getRequestHeaders().getFirst("X-Vault-Token"),
              exchange.getRequestHeaders().getFirst("Content-Type"),
              request));
      var bytes = body.getBytes(UTF_8);
      exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
      if (bytes.length > 0) {
        exchange.getResponseBody().write(bytes);
      }
    }
  }

  private static HttpClient client() {
    return JdkHttpTransport.defaultClient();
  }

  @Nested
  class Send {

    @Test
    void sends_the_method_headers_and_body_and_returns_status_and_body() throws IOException {
      try (var client = client()) {
        var transport = new JdkHttpTransport(client);
        var uri = base.resolve("/echo");
        var headers = Map.of("X-Vault-Token", "t", "Content-Type", "application/json");
        var response = transport.send("POST", uri, headers, "{\"a\":1}".getBytes(UTF_8));

        assertThat(response.status()).isEqualTo(200);
        assertThat(new String(response.body(), UTF_8)).isEqualTo("{\"ok\":true}");
        assertThat(seen)
            .containsExactly(new Seen("POST", "/echo", "t", "application/json", "{\"a\":1}"));
      }
    }

    @Test
    void an_error_status_is_returned_not_thrown() throws IOException {
      try (var client = client()) {
        var response =
            new JdkHttpTransport(client)
                .send("POST", base.resolve("/sealed"), Map.of(), new byte[0]);

        assertThat(response.status()).isEqualTo(503);
        assertThat(response.body()).isEqualTo("sealed".getBytes(UTF_8));
      }
    }

    @Test
    void redirects_are_not_followed() throws IOException {
      try (var client = client()) {
        var response =
            new JdkHttpTransport(client)
                .send("POST", base.resolve("/redirect"), Map.of(), new byte[0]);

        assertThat(response.status()).isEqualTo(307);
        assertThat(seen).extracting(Seen::path).containsExactly("/redirect");
      }
    }

    @Test
    void a_response_of_exactly_the_limit_is_read() throws IOException {
      try (var client = client()) {
        var response =
            new JdkHttpTransport(client)
                .send("POST", base.resolve("/limit"), Map.of(), new byte[0]);

        assertThat(response.body()).hasSize(JdkHttpTransport.MAX_RESPONSE_BYTES);
      }
    }

    @Test
    void a_response_over_the_limit_is_refused() {
      try (var client = client()) {
        var transport = new JdkHttpTransport(client);
        var uri = base.resolve("/large");
        var body = new byte[0];
        var headers = Map.<String, String>of();

        assertThatThrownBy(() -> transport.send("POST", uri, headers, body))
            .isInstanceOf(IOException.class)
            .hasCauseInstanceOf(IOException.class);
      }
    }

    @Test
    void the_request_timeout_is_applied() {
      try (var client = client()) {
        var transport = new JdkHttpTransport(client, Duration.ofMillis(200));
        var uri = base.resolve("/slow");
        var body = new byte[0];
        var headers = Map.<String, String>of();

        assertThatThrownBy(() -> transport.send("POST", uri, headers, body))
            .isInstanceOf(HttpTimeoutException.class);
      }
    }

    @Test
    void the_deadline_covers_a_body_that_stalls_after_the_headers() {
      try (var client = client()) {
        var transport = new JdkHttpTransport(client, Duration.ofMillis(500));
        var uri = base.resolve("/v1/transit/datakey/plaintext/bulla");
        var body = new byte[0];
        var headers = Map.<String, String>of();
        var started = System.nanoTime();

        assertThatThrownBy(() -> transport.send("POST", uri, headers, body))
            .isInstanceOf(HttpTimeoutException.class);
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(5));
      }
    }

    @Test
    void a_stalled_body_makes_the_wrapper_report_the_service_unavailable() {
      try (var client = client()) {
        var transport = new JdkHttpTransport(client, Duration.ofMillis(500));
        var wrapper = new OpenBaoTransitKeyWrapper(transport, Clock.systemUTC());
        var settings =
            Map.of("address", base.toString(), "key", "bulla", "auth", "token", "token", "t");
        var ref = new KeyRef("bao", "OPENBAO-TRANSIT", "kid", KeySettings.of(settings));
        var bind = BindHash.of(new byte[BindHash.LENGTH]);
        var started = System.nanoTime();

        assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
            .isInstanceOf(KeyServiceUnavailableException.class)
            .hasCauseInstanceOf(HttpTimeoutException.class);
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(5));
      }
    }

    @Test
    void a_refused_connection_is_an_io_exception() {
      server.stop(0);
      try (var client = client()) {
        var transport = new JdkHttpTransport(client);
        var uri = base.resolve("/echo");
        var body = new byte[0];
        var headers = Map.<String, String>of();

        assertThatThrownBy(() -> transport.send("POST", uri, headers, body))
            .isInstanceOf(IOException.class)
            .hasCauseInstanceOf(ConnectException.class);
      }
    }

    @Test
    void an_interrupted_call_is_an_interrupted_io_exception_and_keeps_the_flag() {
      try (var client = client()) {
        var transport = new JdkHttpTransport(client);
        var uri = base.resolve("/slow");
        var body = new byte[0];
        var headers = Map.<String, String>of();
        Thread.currentThread().interrupt();
        try {
          assertThatThrownBy(() -> transport.send("POST", uri, headers, body))
              .isInstanceOf(InterruptedIOException.class);
          assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
          Thread.interrupted();
        }
      }
    }
  }

  @Nested
  class Clients {

    @Test
    void the_default_client_never_follows_redirects_and_has_a_connect_timeout() {
      try (var client = client()) {
        assertThat(client.followRedirects()).isEqualTo(HttpClient.Redirect.NEVER);
        assertThat(client.connectTimeout()).contains(Duration.ofSeconds(10));
      }
    }

    @Test
    void the_default_request_timeout_is_30_seconds() {
      assertThat(JdkHttpTransport.REQUEST_TIMEOUT).isEqualTo(Duration.ofSeconds(30));
    }

    @Test
    void jdk_builds_the_default_client_only_on_first_use() throws IOException {
      var transport = (JdkHttpTransport) HttpTransport.jdk();
      var before = transport.started();
      var response = transport.send("POST", base.resolve("/echo"), Map.of(), new byte[0]);
      var reused = transport.send("POST", base.resolve("/echo"), Map.of(), new byte[0]);

      assertThat(before).isFalse();
      assertThat(transport.started()).isTrue();
      assertThat(response.status()).isEqualTo(200);
      assertThat(reused.status()).isEqualTo(200);
    }

    @Test
    void a_caller_supplied_client_is_used() throws IOException {
      try (var client = HttpClient.newBuilder().build()) {
        var response =
            HttpTransport.of(client).send("POST", base.resolve("/redirect"), Map.of(), new byte[0]);

        assertThat(response.status()).isEqualTo(307);
      }
    }

    @Test
    void a_client_that_follows_redirects_is_refused() {
      try (var client =
          HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build()) {
        assertThatThrownBy(() -> HttpTransport.of(client))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("redirects");
      }
    }
  }

  @Nested
  class Responses {

    @Test
    void equality_compares_status_and_body_contents() {
      var a = new HttpTransport.Response(200, new byte[] {1, 2});
      var b = new HttpTransport.Response(200, new byte[] {1, 2});

      assertThat(a).isEqualTo(b).hasSameHashCodeAs(b);
      assertThat(a)
          .isNotEqualTo(new HttpTransport.Response(201, new byte[] {1, 2}))
          .isNotEqualTo(new HttpTransport.Response(200, new byte[] {1, 3}))
          .isNotEqualTo("200");
    }

    @Test
    void the_body_is_not_copied_so_the_caller_can_wipe_it() {
      var body = new byte[] {1, 2};
      var response = new HttpTransport.Response(200, body);

      assertThat(response.body()).isSameAs(body);
    }

    @Test
    void to_string_shows_the_status_and_size_only() {
      var response = new HttpTransport.Response(200, "secret".getBytes(UTF_8));

      assertThat(response).hasToString("Response[status=200, body=6 bytes]");
    }

    @Test
    void a_null_body_is_refused() {
      assertThatThrownBy(() -> new HttpTransport.Response(200, null))
          .isInstanceOf(NullPointerException.class);
    }
  }
}
