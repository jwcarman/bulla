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
 *
 * <p>A value the client cannot use (an empty role, a token with spaces, a mount that is not a plain
 * path) is not refused here: a client built with it fails every call, naming the setting.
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
  private final String problem;

  private Auth(String method, String mount, String role, Credential credential, String problem) {
    this.method = method;
    this.mount = mount;
    this.role = role;
    this.credential = credential;
    this.problem = problem;
  }

  private static Auth of(String method, String mount, String role, Credential credential) {
    return new Auth(method, mount, role, credential, null);
  }

  /** An auth whose settings can't be used: a client with it fails every call with the problem. */
  private static Auth invalid(String method, String problem) {
    return new Auth(method, "", "", null, problem);
  }

  /**
   * A fixed token.
   *
   * @param token the token
   * @return the auth
   */
  public static Auth token(String token) {
    var problem = printable(TOKEN, token);
    return problem != null ? invalid(TOKEN, problem) : of(TOKEN, "", "", Credential.inline(token));
  }

  /**
   * A token read from a file, re-read whenever the file's modification time changes.
   *
   * @param file the file; surrounding whitespace in it is ignored
   * @return the auth
   */
  public static Auth tokenFile(Path file) {
    return of(TOKEN, "", "", Credential.fromFile(Objects.requireNonNull(file, "file")));
  }

  /**
   * An AppRole login with an inline secret id.
   *
   * @param mount the auth mount path, usually {@link #APPROLE_MOUNT}
   * @param roleId the role id
   * @param secretId the secret id
   * @return the auth
   */
  public static Auth appRole(String mount, String roleId, String secretId) {
    var problem = first(path(mount), required("roleId", roleId), printable("secretId", secretId));
    return problem != null
        ? invalid(APPROLE, problem)
        : of(APPROLE, mount, roleId, Credential.inline(secretId));
  }

  /**
   * An AppRole login with the secret id read from a file at each login.
   *
   * @param mount the auth mount path, usually {@link #APPROLE_MOUNT}
   * @param roleId the role id
   * @param secretIdFile the file holding the secret id
   * @return the auth
   */
  public static Auth appRoleSecretIdFile(String mount, String roleId, Path secretIdFile) {
    var credential = Credential.fromFile(Objects.requireNonNull(secretIdFile, "secretIdFile"));
    var problem = first(path(mount), required("roleId", roleId), null);
    return problem != null ? invalid(APPROLE, problem) : of(APPROLE, mount, roleId, credential);
  }

  /**
   * A Kubernetes login with the pod's service-account JWT, read from its file at each login.
   *
   * @param mount the auth mount path, usually {@link #KUBERNETES_MOUNT}
   * @param role the role
   * @param jwtFile the service-account token file, usually {@link #KUBERNETES_JWT_FILE}
   * @return the auth
   */
  public static Auth kubernetes(String mount, String role, Path jwtFile) {
    var credential = Credential.fromFile(Objects.requireNonNull(jwtFile, "jwtFile"));
    var problem = first(path(mount), required("role", role), null);
    return problem != null ? invalid(KUBERNETES, problem) : of(KUBERNETES, mount, role, credential);
  }

  /** No token at all: every call fails with "no OpenBao token". */
  static Auth none() {
    return of(TOKEN, "", "", null);
  }

  /** What makes this auth unusable, naming the setting; null if it is usable. */
  String problem() {
    return problem;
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

  /** The first problem, or null for none. */
  private static String first(String mount, String id, String secret) {
    if (mount != null) {
      return mount;
    }
    return id != null ? id : secret;
  }

  private static String path(String mount) {
    return OpenBaoClient.PATH.matcher(Objects.requireNonNull(mount, "mount")).matches()
        ? null
        : "mount " + OpenBaoClient.PLAIN_PATH;
  }

  private static String required(String name, String value) {
    return Objects.requireNonNull(value, name).isEmpty() ? name + " must not be empty" : null;
  }

  private static String printable(String name, String value) {
    return Credential.printable(Objects.requireNonNull(value, name))
        ? null
        : name + " must be printable ASCII with no spaces";
  }

  /** The method and mount; never a credential, role or file. */
  @Override
  public String toString() {
    return "Auth[" + method + (mount.isEmpty() ? "" : ", mount " + mount) + "]";
  }
}
