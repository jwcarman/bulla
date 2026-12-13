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
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Map;
import java.util.OptionalLong;
import org.jwcarman.bulla.KeyServiceUnavailableException;

/**
 * One auth method's login, with the token it issued cached until {@link #RENEW_BEFORE} before its
 * lease ends, then renewed by logging in again. A lease of 0 (a token that never expires) is kept
 * until {@link #invalidate}. A failed login caches nothing. Thread-safe: concurrent callers share
 * one login.
 *
 * <p>Responses: a 2xx must be {@code {"auth": {"client_token": <printable ASCII>, "lease_duration":
 * <0..2^31-1>}}}; anything else is {@link KeyServiceUnavailableException}. Errors map per {@link
 * OpenBaoErrors#onLogin}. Request and response bodies are wiped after use; the token itself is a
 * {@link String}, as every HTTP header value is.
 */
final class Login {

  static final Duration RENEW_BEFORE = Duration.ofSeconds(30);

  /** A 403 drops the login token only once it is at least this old. */
  static final Duration MIN_AGE_TO_INVALIDATE = Duration.ofSeconds(30);

  /** Builds a login request body; may read a credential file. */
  @FunctionalInterface
  interface Body {
    Map<String, Object> fields() throws IOException;
  }

  private final String keyName;
  private final URI uri;
  private final Map<String, String> headers;
  private String token;
  private Instant renewAt = Instant.MIN;
  private Instant issuedAt = Instant.MIN;

  Login(String keyName, URI uri, Map<String, String> headers) {
    this.keyName = keyName;
    this.uri = uri;
    this.headers = headers;
  }

  synchronized String token(HttpTransport transport, Clock clock, Body body) {
    var now = clock.instant();
    if (token != null && now.isBefore(renewAt)) {
      return token;
    }
    token = null;
    Map<String, Object> fields;
    try {
      fields = body.fields();
    } catch (IOException e) {
      throw OpenBaoErrors.unavailable(keyName, e);
    }
    var request = Json.write(fields);
    HttpTransport.Response response;
    try {
      response = transport.send("POST", uri, headers, request);
    } catch (IOException e) {
      throw OpenBaoErrors.unavailable(keyName, e);
    } finally {
      Arrays.fill(request, (byte) 0);
    }
    try {
      if (response.status() / 100 != 2) {
        var secrets = fields.values().stream().map(String::valueOf).toList();
        throw OpenBaoErrors.onLogin(
            keyName,
            response.status(),
            OpenBaoErrors.redact(Json.errors(response.body()), secrets));
      }
      if (!accept(response.body(), now)) {
        throw new KeyServiceUnavailableException(
            keyName, new IOException("malformed login response from " + uri.getPath()));
      }
      return token;
    } finally {
      Arrays.fill(response.body(), (byte) 0);
    }
  }

  /** Caches the token of a well-formed login response; false if it is malformed. */
  private boolean accept(byte[] body, Instant now) {
    var auth = Json.parse(body).flatMap(root -> root.object("auth"));
    var issued = auth.flatMap(a -> a.string("client_token")).filter(Credential::printable);
    var lease = auth.map(a -> a.integer("lease_duration")).orElse(OptionalLong.empty());
    if (issued.isEmpty()
        || lease.isEmpty()
        || lease.getAsLong() < 0
        || lease.getAsLong() > Integer.MAX_VALUE) {
      return false;
    }
    token = issued.get();
    issuedAt = now;
    renewAt =
        lease.getAsLong() == 0
            ? Instant.MAX
            : now.plusSeconds(lease.getAsLong()).minus(RENEW_BEFORE);
    return true;
  }

  /**
   * Drops the cached token if it is {@code rejected} and at least {@link #MIN_AGE_TO_INVALIDATE}
   * old, so the next call logs in again. A younger token is kept: a 403 for a fresh token is a
   * policy denial that a new login would not fix, and each login can use up an AppRole secret id.
   */
  synchronized void invalidate(String rejected, Clock clock) {
    if (rejected.equals(token) && !clock.instant().isBefore(issuedAt.plus(MIN_AGE_TO_INVALIDATE))) {
      token = null;
    }
  }

  @Override
  public String toString() {
    return "Login[" + uri.getPath() + "]";
  }
}
