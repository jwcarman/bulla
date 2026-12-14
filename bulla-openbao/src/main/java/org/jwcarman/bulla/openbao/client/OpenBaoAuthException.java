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

import java.util.List;

/**
 * Getting a token failed: no token is configured, a credential file cannot be read, or the auth
 * method's login failed. Retryable as {@link OpenBaoException} says, except that a credential file
 * that cannot be read and a login response this client cannot read are retryable too (the file or
 * the server may recover), and a missing token is not.
 */
public class OpenBaoAuthException extends OpenBaoException {

  private static final long serialVersionUID = 1L;

  OpenBaoAuthException(
      String message, int status, List<String> errors, boolean retryable, Throwable cause) {
    super(message, status, errors, retryable, cause);
  }

  @Override
  OpenBaoAuthException at(String where) {
    return new OpenBaoAuthException(
        where + ": " + getMessage(), status(), errors(), retryable(), getCause());
  }

  /** A failed login, as {@link OpenBaoException#status} says. */
  static OpenBaoAuthException login(OpenBaoException failure) {
    return new OpenBaoAuthException(
        "login failed: " + failure.getMessage(),
        failure.status(),
        failure.errors(),
        failure.retryable(),
        failure.getCause());
  }

  /** A login answered with a success this client cannot read. */
  static OpenBaoAuthException malformedLogin(int status) {
    return new OpenBaoAuthException(
        "OpenBao returned a login response this client cannot read", status, List.of(), true, null);
  }

  /** A credential that cannot be read; the message names the file, never its contents. */
  static OpenBaoAuthException unreadable(Throwable cause) {
    return new OpenBaoAuthException(
        "cannot read an OpenBao credential: " + cause.getMessage(),
        NO_RESPONSE,
        List.of(),
        true,
        cause);
  }

  /** No token configured at all. */
  static OpenBaoAuthException noToken() {
    return new OpenBaoAuthException(
        "no OpenBao token: set BAO_TOKEN (or VAULT_TOKEN), or configure an auth method",
        NO_RESPONSE,
        List.of(),
        false,
        null);
  }
}
