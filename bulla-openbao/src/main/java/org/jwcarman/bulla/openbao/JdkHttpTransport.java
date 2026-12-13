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
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;

/**
 * {@link HttpTransport} over the JDK {@link HttpClient}. Redirects are never followed, each request
 * has a timeout, and a response body larger than {@link #MAX_RESPONSE_BYTES} is refused unread.
 */
final class JdkHttpTransport implements HttpTransport {

  static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
  static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(30);

  /**
   * Far above any Transit or login response (about 1 KiB); bounds what a server can make us hold.
   */
  static final int MAX_RESPONSE_BYTES = 1 << 20;

  private final HttpClient client;
  private final Duration requestTimeout;

  JdkHttpTransport(HttpClient client) {
    this(client, REQUEST_TIMEOUT);
  }

  JdkHttpTransport(HttpClient client, Duration requestTimeout) {
    this.client = Objects.requireNonNull(client, "client");
    this.requestTimeout = requestTimeout;
    if (client.followRedirects() != HttpClient.Redirect.NEVER) {
      throw new IllegalArgumentException("the HttpClient must not follow redirects");
    }
  }

  /** A client with a 10-second connect timeout that never follows redirects; lives for the JVM. */
  static HttpClient defaultClient() {
    return HttpClient.newBuilder()
        .connectTimeout(CONNECT_TIMEOUT)
        .followRedirects(HttpClient.Redirect.NEVER)
        .build();
  }

  @Override
  public Response send(String method, URI uri, Map<String, String> headers, byte[] body)
      throws IOException {
    var request =
        HttpRequest.newBuilder(uri)
            .timeout(requestTimeout)
            .method(method, HttpRequest.BodyPublishers.ofByteArray(body));
    headers.forEach(request::header);
    try {
      var response = client.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
      try (var in = response.body()) {
        var bytes = in.readNBytes(MAX_RESPONSE_BYTES + 1);
        if (bytes.length > MAX_RESPONSE_BYTES) {
          throw new IOException("response larger than " + MAX_RESPONSE_BYTES + " bytes");
        }
        return new Response(response.statusCode(), bytes);
      }
    } catch (InterruptedException _) {
      Thread.currentThread().interrupt();
      throw new InterruptedIOException("interrupted while waiting for OpenBao");
    }
  }
}
