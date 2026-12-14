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
import java.util.LinkedHashMap;

/** AppRole: {@code role_id} and {@code secret_id}; the secret-id file is read at each login. */
final class AppRoleAuth implements TokenSource {

  private final Login login;
  private final String roleId;
  private final Credential secretId;

  AppRoleAuth(Login login, String roleId, Credential secretId) {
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
    return "AppRoleAuth[" + login + ", secret-id=" + secretId + "]";
  }
}
