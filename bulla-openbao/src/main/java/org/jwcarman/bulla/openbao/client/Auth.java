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

import java.net.URI;
import java.nio.file.Path;
import java.util.Map;
import java.util.Objects;

/**
 * How a client gets its OpenBao token: a fixed token (inline or from a file), an AppRole login or a
 * Kubernetes login. Immutable; each {@link OpenBaoClient} built with it keeps its own token cache.
 * {@code toString} names the method and mount, never a credential.
 *
 * <p>A token file is re-read whenever its modification time changes. An AppRole secret-id file and
 * the Kubernetes service-account JWT file are read at each login. Login tokens are cached until 30
 * seconds before their lease ends, then renewed by logging in again.
 */
public final class Auth {

  /** The default AppRole auth mount. */
  public static final String APPROLE_MOUNT = "approle";

  /** The default Kubernetes auth mount. */
  public static final String KUBERNETES_MOUNT = "kubernetes";

  /** Where Kubernetes mounts a pod's service-account token. */
  public static final Path KUBERNETES_JWT_FILE =
      Path.of("/var/run/secrets/kubernetes.io/serviceaccount/token");

  static final String TOKEN = "token";
  static final String APPROLE = "approle";
  static final String KUBERNETES = "kubernetes";

  private final String method;
  private final String mount;
  private final String role;
  private final Credential credential;

  private Auth(String method, String mount, String role, Credential credential) {
    this.method = method;
    this.mount = mount;
    this.role = role;
    this.credential = credential;
  }

  /**
   * A fixed token.
   *
   * @param token the token
   * @return the auth
   * @throws IllegalArgumentException if the token is not printable ASCII without spaces
   */
  public static Auth token(String token) {
    return new Auth(TOKEN, "", "", printable("token", token));
  }

  /**
   * A token read from a file, re-read whenever the file's modification time changes.
   *
   * @param file the file; surrounding whitespace in it is ignored
   * @return the auth
   */
  public static Auth tokenFile(Path file) {
    return new Auth(TOKEN, "", "", Credential.fromFile(Objects.requireNonNull(file, "file")));
  }

  /**
   * An AppRole login with an inline secret id.
   *
   * @param mount the auth mount path, usually {@link #APPROLE_MOUNT}
   * @param roleId the role id
   * @param secretId the secret id
   * @return the auth
   * @throws IllegalArgumentException if the mount is not a plain path, the role id is empty, or the
   *     secret id is not printable ASCII without spaces
   */
  public static Auth appRole(String mount, String roleId, String secretId) {
    return new Auth(
        APPROLE, path(mount), required("roleId", roleId), printable("secretId", secretId));
  }

  /**
   * An AppRole login with the secret id read from a file at each login.
   *
   * @param mount the auth mount path, usually {@link #APPROLE_MOUNT}
   * @param roleId the role id
   * @param secretIdFile the file holding the secret id
   * @return the auth
   * @throws IllegalArgumentException if the mount is not a plain path or the role id is empty
   */
  public static Auth appRoleSecretIdFile(String mount, String roleId, Path secretIdFile) {
    return new Auth(
        APPROLE,
        path(mount),
        required("roleId", roleId),
        Credential.fromFile(Objects.requireNonNull(secretIdFile, "secretIdFile")));
  }

  /**
   * A Kubernetes login with the pod's service-account JWT, read from its file at each login.
   *
   * @param mount the auth mount path, usually {@link #KUBERNETES_MOUNT}
   * @param role the role
   * @param jwtFile the service-account token file, usually {@link #KUBERNETES_JWT_FILE}
   * @return the auth
   * @throws IllegalArgumentException if the mount is not a plain path or the role is empty
   */
  public static Auth kubernetes(String mount, String role, Path jwtFile) {
    return new Auth(
        KUBERNETES,
        path(mount),
        required("role", role),
        Credential.fromFile(Objects.requireNonNull(jwtFile, "jwtFile")));
  }

  /** No token at all: every call fails with "no OpenBao token". */
  static Auth none() {
    return new Auth(TOKEN, "", "", null);
  }

  /**
   * The auth method.
   *
   * @return {@code token}, {@code approle} or {@code kubernetes}
   */
  public String method() {
    return method;
  }

  /** A new token source for a client of {@code address}, sending {@code headers} to log in. */
  TokenSource source(URI address, Map<String, String> headers) {
    return switch (method) {
      case APPROLE -> new AppRoleAuth(login(address, headers), role, credential);
      case KUBERNETES -> new KubernetesAuth(login(address, headers), role, credential.file());
      default -> new TokenAuth(credential);
    };
  }

  private Login login(URI address, Map<String, String> headers) {
    return new Login(URI.create(address + "/v1/auth/" + mount + "/login"), headers);
  }

  private static String path(String mount) {
    return OpenBaoClient.checked(
        "mount", Objects.requireNonNull(mount, "mount"), OpenBaoClient.PATH);
  }

  private static String required(String name, String value) {
    if (Objects.requireNonNull(value, name).isEmpty()) {
      throw new IllegalArgumentException(name + " must not be empty");
    }
    return value;
  }

  private static Credential printable(String name, String value) {
    if (!Credential.printable(Objects.requireNonNull(value, name))) {
      throw new IllegalArgumentException(name + " must be printable ASCII with no spaces");
    }
    return Credential.inline(value);
  }

  /** The method and mount; never a credential, role or file. */
  @Override
  public String toString() {
    return "Auth[" + method + (mount.isEmpty() ? "" : ", mount " + mount) + "]";
  }
}
