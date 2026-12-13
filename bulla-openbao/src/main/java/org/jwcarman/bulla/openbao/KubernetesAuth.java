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

import java.nio.file.Path;
import java.time.Clock;
import java.util.LinkedHashMap;

/** Kubernetes: the role and the pod's service-account JWT, read from its file at each login. */
final class KubernetesAuth implements OpenBaoAuth {

  /** Where Kubernetes mounts a pod's service-account token. */
  static final Path DEFAULT_TOKEN_FILE =
      Path.of("/var/run/secrets/kubernetes.io/serviceaccount/token");

  private final Login login;
  private final String role;
  private final Path jwtFile;

  KubernetesAuth(Login login, String role, Path jwtFile) {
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
    return "KubernetesAuth[" + login + ", role=" + role + ", jwt-file=" + jwtFile + "]";
  }
}
