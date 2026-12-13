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
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Clock;
import java.util.LinkedHashMap;

/**
 * How the wrapper gets the OpenBao token it sends as {@code X-Vault-Token}. One instance serves one
 * configured key; instances are thread-safe. No token, secret id or JWT ever appears in {@code
 * toString} or in an exception message.
 *
 * <p>Failures: a credential that cannot be read (missing or unreadable file, empty or not printable
 * ASCII), a login that gets no response, a login answered with a status that is not 4xx, and a
 * malformed login response are all {@code KeyServiceUnavailableException}; a login refused with a
 * 4xx is {@code KeyUnusableException} (spec section 7.3).
 *
 * <p>Login responses (verified against the OpenBao AppRole and Kubernetes auth API docs via
 * Context7, and against an OpenBao 2.7.3 dev server, 2026-12-13): {@code {"auth": {"client_token":
 * "...", "lease_duration": <seconds>, "renewable": true, ...}}}. Only {@code client_token} and
 * {@code lease_duration} are used; Bulla renews by logging in again, never with {@code renew-self}.
 */
sealed interface OpenBaoAuth
    permits OpenBaoAuth.Token, OpenBaoAuth.AppRole, OpenBaoAuth.Kubernetes {

  /**
   * The token to send now.
   *
   * @param transport the transport for a login request
   * @param clock the clock that decides when a cached login token is renewed
   * @return a token of printable ASCII
   */
  String token(HttpTransport transport, Clock clock);

  /**
   * Tells the auth that OpenBao refused {@code token} (403), so the next {@link #token} gets a
   * fresh one: a re-read of the token file, or a new login if the login token is at least {@link
   * Login#MIN_AGE_TO_INVALIDATE} old (so a policy denial costs at most one login per 30 seconds,
   * not one per call).
   *
   * @param token the refused token
   * @param clock the clock that measures the token's age
   */
  void invalidate(String token, Clock clock);

  /**
   * A fixed token: inline, or read from a file that is re-read whenever its modification time
   * changes (a token rotated by an agent or a mounted secret is picked up without a restart).
   */
  final class Token implements OpenBaoAuth {

    private final String keyName;
    private final Credential credential;
    private FileTime readAt;
    private String current;

    Token(String keyName, Credential credential) {
      this.keyName = keyName;
      this.credential = credential;
    }

    @Override
    public synchronized String token(HttpTransport transport, Clock clock) {
      if (credential.file() == null) {
        return credential.value();
      }
      try {
        var modified = Files.getLastModifiedTime(credential.file());
        if (!modified.equals(readAt)) {
          current = credential.read();
          readAt = modified;
        }
        return current;
      } catch (IOException e) {
        throw OpenBaoErrors.unavailable(keyName, e);
      }
    }

    @Override
    public synchronized void invalidate(String token, Clock clock) {
      readAt = null;
    }

    @Override
    public String toString() {
      return "Token[" + credential + "]";
    }
  }

  /** AppRole: {@code role_id} and {@code secret_id}; the secret-id file is read at each login. */
  final class AppRole implements OpenBaoAuth {

    private final Login login;
    private final String roleId;
    private final Credential secretId;

    AppRole(Login login, String roleId, Credential secretId) {
      this.login = login;
      this.roleId = roleId;
      this.secretId = secretId;
    }

    @Override
    public String token(HttpTransport transport, Clock clock) {
      return login.token(
          transport,
          clock,
          () -> {
            var fields = new LinkedHashMap<String, Object>();
            fields.put("role_id", roleId);
            fields.put("secret_id", secretId.read());
            return fields;
          });
    }

    @Override
    public void invalidate(String token, Clock clock) {
      login.invalidate(token, clock);
    }

    @Override
    public String toString() {
      return "AppRole[" + login + ", secret-id=" + secretId + "]";
    }
  }

  /** Kubernetes: the role and the pod's service-account JWT, read from its file at each login. */
  final class Kubernetes implements OpenBaoAuth {

    /** Where Kubernetes mounts a pod's service-account token. */
    static final Path DEFAULT_TOKEN_FILE =
        Path.of("/var/run/secrets/kubernetes.io/serviceaccount/token");

    private final Login login;
    private final String role;
    private final Path jwtFile;

    Kubernetes(Login login, String role, Path jwtFile) {
      this.login = login;
      this.role = role;
      this.jwtFile = jwtFile;
    }

    Path jwtFile() {
      return jwtFile;
    }

    @Override
    public String token(HttpTransport transport, Clock clock) {
      return login.token(
          transport,
          clock,
          () -> {
            var fields = new LinkedHashMap<String, Object>();
            fields.put("role", role);
            fields.put("jwt", Credential.fromFile(jwtFile).read());
            return fields;
          });
    }

    @Override
    public void invalidate(String token, Clock clock) {
      login.invalidate(token, clock);
    }

    @Override
    public String toString() {
      return "Kubernetes[" + login + ", role=" + role + ", jwt-file=" + jwtFile + "]";
    }
  }
}
