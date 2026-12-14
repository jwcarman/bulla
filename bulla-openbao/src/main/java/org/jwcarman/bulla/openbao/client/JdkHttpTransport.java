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

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javax.net.ssl.SSLContext;

/**
 * {@link HttpTransport} over the JDK {@link HttpClient}. Redirects are never followed, a response
 * body larger than {@link #MAX_RESPONSE_BYTES} is refused, and each exchange has one deadline
 * covering everything from connecting to the last byte of the body: {@code HttpRequest.timeout}
 * alone stops at the response headers, so a server that sends headers and then stalls the body
 * would otherwise hold the caller indefinitely. On the deadline the exchange is cancelled and
 * {@link HttpTimeoutException} thrown.
 *
 * <p>The default client is built on first use, so a client that is constructed but never called
 * starts no HTTP client.
 */
final class JdkHttpTransport implements HttpTransport {

  static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
  static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);

  /**
   * Far above any Transit or login response (about 1 KiB); bounds what a server can make us hold.
   */
  static final int MAX_RESPONSE_BYTES = 1 << 20;

  private final Duration requestTimeout;
  private final SSLContext tls;
  private HttpClient client;

  /**
   * A transport over the default client, built on first use.
   *
   * @param tls the TLS context, or null for the JDK's default
   */
  JdkHttpTransport(Duration requestTimeout, SSLContext tls) {
    this.requestTimeout = requestTimeout;
    this.tls = tls;
  }

  JdkHttpTransport(HttpClient client) {
    this(client, REQUEST_TIMEOUT);
  }

  JdkHttpTransport(HttpClient client, Duration requestTimeout) {
    Objects.requireNonNull(client, "client");
    if (client.followRedirects() != HttpClient.Redirect.NEVER) {
      throw new IllegalArgumentException("the HttpClient must not follow redirects");
    }
    this(requestTimeout, null);
    this.client = client;
  }

  /**
   * A client with a 10-second connect timeout that never follows redirects; lives for the JVM.
   *
   * @param tls the TLS context, or null for the JDK's default
   */
  static HttpClient defaultClient(SSLContext tls) {
    var builder =
        HttpClient.newBuilder()
            .connectTimeout(CONNECT_TIMEOUT)
            .followRedirects(HttpClient.Redirect.NEVER);
    if (tls != null) {
      builder.sslContext(tls);
    }
    return builder.build();
  }

  /** Whether the client exists yet; for tests. */
  synchronized boolean started() {
    return client != null;
  }

  private synchronized HttpClient client() {
    if (client == null) {
      client = defaultClient(tls);
    }
    return client;
  }

  @Override
  public Response send(String method, URI uri, Map<String, String> headers, byte[] body)
      throws IOException {
    var request =
        HttpRequest.newBuilder(uri).method(method, HttpRequest.BodyPublishers.ofByteArray(body));
    headers.forEach(request::header);
    var exchange =
        client()
            .sendAsync(
                request.build(),
                HttpResponse.BodyHandlers.limiting(
                    HttpResponse.BodyHandlers.ofByteArray(), MAX_RESPONSE_BYTES));
    try {
      var response = exchange.get(requestTimeout.toMillis(), TimeUnit.MILLISECONDS);
      return new Response(response.statusCode(), response.body());
    } catch (TimeoutException _) {
      exchange.cancel(true);
      throw new HttpTimeoutException("no complete response within " + requestTimeout);
    } catch (InterruptedException _) {
      exchange.cancel(true);
      Thread.currentThread().interrupt();
      throw new InterruptedIOException("interrupted while waiting for OpenBao");
    } catch (ExecutionException e) {
      throw new IOException("request to OpenBao failed", e.getCause());
    }
  }
}
