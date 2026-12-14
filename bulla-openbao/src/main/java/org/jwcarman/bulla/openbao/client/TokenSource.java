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

import java.time.Clock;

/**
 * Where a client's token comes from: one per client, made from its {@link Auth}. Instances are
 * thread-safe. No token, secret id or JWT ever appears in {@code toString} or in an exception
 * message.
 *
 * <p>Login responses (verified against the OpenBao AppRole and Kubernetes auth API docs via
 * Context7, and against an OpenBao 2.7.3 dev server, 2026-12-13): {@code {"auth": {"client_token":
 * "...", "lease_duration": <seconds>, "renewable": true, ...}}}. Only {@code client_token} and
 * {@code lease_duration} are used; the client renews by logging in again, never with {@code
 * renew-self}.
 */
sealed interface TokenSource permits TokenAuth, AppRoleAuth, KubernetesAuth {

  /**
   * The token to send now.
   *
   * @param transport the transport for a login request
   * @param clock the clock that decides when a cached login token is renewed
   * @return a token of printable ASCII
   * @throws OpenBaoAuthException if there is no token, a credential cannot be read or the login
   *     fails
   */
  String token(HttpTransport transport, Clock clock);

  /**
   * Tells the source that OpenBao refused {@code token} (403), so the next {@link #token} gets a
   * fresh one: a re-read of the token file, or a new login if the login token is at least {@link
   * Login#MIN_AGE_TO_INVALIDATE} old (so a policy denial costs at most one login per 30 seconds,
   * not one per call).
   *
   * @param token the refused token
   * @param clock the clock that measures the token's age
   */
  void invalidate(String token, Clock clock);
}
