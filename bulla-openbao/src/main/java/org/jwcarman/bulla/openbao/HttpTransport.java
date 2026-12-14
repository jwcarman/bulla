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
import java.net.URI;
import java.net.http.HttpClient;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;

/**
 * The OpenBao module's only I/O seam: one HTTP request, one response. The wrapper sends one {@code
 * GET} with no body for the Transit key's metadata, and {@code POST} requests with a JSON body to
 * the other Transit and login endpoints, and never follows redirects. The wrapper sends a request
 * once more after 250 milliseconds when it is answered with 429 or 5xx or not answered at all, over
 * any transport, so a call over a transport you supply can take about twice its own timeout.
 *
 * <p>{@link #jdk()} is the default: the JDK {@link HttpClient} with a 10-second connect timeout, a
 * 10-second deadline per request (up to the last byte of the body), redirects off and the JDK's
 * default TLS (which on JDK 25 offers the hybrid post-quantum key exchange {@code X25519MLKEM768}).
 * {@link #of(HttpClient)} wraps a client you configure yourself, for example with an {@code
 * SSLContext} that trusts a private CA. Implementations must be thread-safe.
 */
@FunctionalInterface
public interface HttpTransport {

  /**
   * Sends one request.
   *
   * @param method the HTTP method: {@code GET} or {@code POST} from this module
   * @param uri the absolute request URI
   * @param headers the request headers; they may hold an OpenBao token, so never log them
   * @param body the request body; it may hold credentials, so never log it
   * @return the response, whatever its status
   * @throws IOException if no response was received (connection error, timeout, interruption)
   */
  Response send(String method, URI uri, Map<String, String> headers, byte[] body)
      throws IOException;

  /**
   * The default transport: a JDK {@link HttpClient} that never follows redirects, with a 10-second
   * connect timeout and a 10-second deadline per request covering the whole response body. The
   * client is built on first use.
   *
   * @return a new transport
   */
  static HttpTransport jdk() {
    return new JdkHttpTransport(JdkHttpTransport.REQUEST_TIMEOUT);
  }

  /**
   * A transport over a caller-configured {@link HttpClient}. Each request still gets a 10-second
   * deadline covering the whole response. The caller owns the client and closes it.
   *
   * @param client the client; it must not follow redirects
   * @return a transport over {@code client}
   * @throws IllegalArgumentException if the client follows redirects
   */
  static HttpTransport of(HttpClient client) {
    return new JdkHttpTransport(client);
  }

  /**
   * One HTTP response. The body array is not copied, so its holder can wipe it: it may contain a
   * key-wrapping key or a token. {@code toString} shows the status and the body's size only.
   *
   * @param status the HTTP status code
   * @param body the response body, empty if there was none
   */
  record Response(int status, byte[] body) {

    /** Rejects a null body. */
    public Response {
      Objects.requireNonNull(body, "body");
    }

    @Override
    public boolean equals(Object other) {
      return other instanceof Response that && sameContents(that);
    }

    /**
     * Compares status and body contents. Kept apart from {@link #equals} rather than written as a
     * record pattern: javac compiles the {@code int} component of a record pattern to a constant
     * branch that can never be taken, which no test can cover.
     */
    private boolean sameContents(Response that) {
      return status == that.status && Arrays.equals(body, that.body);
    }

    @Override
    public int hashCode() {
      return 31 * status + Arrays.hashCode(body);
    }

    @Override
    public String toString() {
      return "Response[status=" + status + ", body=" + body.length + " bytes]";
    }
  }
}
