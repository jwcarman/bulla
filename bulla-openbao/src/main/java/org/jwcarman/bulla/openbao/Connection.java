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

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;

/**
 * One configured OpenBao Transit key: where it is, and how to authenticate. Parsed from a key's
 * settings, which are validated in full; {@code toString} never shows a credential.
 *
 * @param address the server, {@code scheme://host[:port]} with no path or trailing slash
 * @param mount the Transit mount path, such as {@code transit} or {@code team/transit}
 * @param key the Transit key name
 * @param namespace the {@code X-Vault-Namespace} value, or empty for none
 * @param auth how to get the token
 */
record Connection(URI address, String mount, String key, String namespace, OpenBaoAuth auth) {

  static final String TOKEN_HEADER = "X-Vault-Token";
  static final String NAMESPACE_HEADER = "X-Vault-Namespace";

  private static final String ADDRESS_SETTING = "address";
  private static final String MOUNT_SETTING = "mount";
  private static final String KEY_SETTING = "key";
  private static final String NAMESPACE_SETTING = "namespace";
  private static final String AUTH_SETTING = "auth";
  private static final String TOKEN = "token";
  private static final String TOKEN_FILE = "token-file";
  private static final String ROLE_ID = "role-id";
  private static final String SECRET_ID = "secret-id";
  private static final String SECRET_ID_FILE = "secret-id-file";
  private static final String ROLE = "role";
  private static final String SERVICE_ACCOUNT_TOKEN_FILE = "service-account-token-file";
  private static final String AUTH_MOUNT = "auth-mount";
  private static final String APPROLE = "approle";
  private static final String KUBERNETES = "kubernetes";

  private static final Set<String> COMMON =
      Set.of(ADDRESS_SETTING, MOUNT_SETTING, KEY_SETTING, NAMESPACE_SETTING, AUTH_SETTING);
  private static final Set<String> SERVER =
      Set.of(ADDRESS_SETTING, NAMESPACE_SETTING, AUTH_SETTING);
  private static final Set<String> TOKEN_SETTINGS = Set.of(TOKEN, TOKEN_FILE);
  private static final Set<String> APPROLE_SETTINGS =
      Set.of(ROLE_ID, SECRET_ID, SECRET_ID_FILE, AUTH_MOUNT);
  private static final Set<String> KUBERNETES_SETTINGS =
      Set.of(ROLE, SERVICE_ACCOUNT_TOKEN_FILE, AUTH_MOUNT);

  /** A path segment: no slashes, and no leading dot, so never {@code .} or {@code ..}. */
  private static final String SEGMENT = "[A-Za-z0-9_-][A-Za-z0-9._-]*+";

  /**
   * Segments joined by single slashes. The quantifiers are possessive: a segment never contains a
   * slash, so giving characters back can never help a match, and a possessive group repeats without
   * recursing, so a very long path cannot overflow the stack.
   */
  private static final String SEGMENTS = SEGMENT + "(?:/" + SEGMENT + ")*+";

  static final Pattern NAME = Pattern.compile(SEGMENT);
  static final Pattern PATH = Pattern.compile(SEGMENTS);
  private static final Pattern NAMESPACE_PATH = Pattern.compile(SEGMENTS + "/?");

  /**
   * Parses and validates a key's settings.
   *
   * @param key the configured key
   * @return the connection
   * @throws BullaConfigurationException naming the first bad setting, never its value
   */
  static Connection parse(KeyRef key) {
    return parse(key.name(), "key " + key.name(), key.settings(), COMMON);
  }

  /**
   * Parses and validates the settings of an OpenBao server, with no Transit mount or key: those of
   * an {@link OpenBaoKeyHolder}, whose references name the mount and key. Use {@link #at} for a
   * key.
   *
   * @param name the name its exceptions use in place of a key name
   * @param settings {@code address}, optional {@code namespace}, and {@code auth} with its settings
   * @return the connection, with an empty mount and key
   * @throws BullaConfigurationException naming the first bad setting, never its value
   */
  static Connection server(String name, KeySettings settings) {
    return parse(name, "the OpenBao key holder", settings, SERVER);
  }

  /**
   * This server's Transit key.
   *
   * @param mount the Transit mount path, already validated
   * @param key the Transit key name, already validated
   * @return the connection, sharing this one's auth
   */
  Connection at(String mount, String key) {
    return new Connection(address, mount, key, namespace, auth);
  }

  private static Connection parse(
      String name, String label, KeySettings settings, Set<String> common) {
    var kind = settings.require(AUTH_SETTING);
    var allowed =
        switch (kind) {
          case TOKEN -> TOKEN_SETTINGS;
          case APPROLE -> APPROLE_SETTINGS;
          case KUBERNETES -> KUBERNETES_SETTINGS;
          default ->
              throw new BullaConfigurationException("auth must be token, approle or kubernetes");
        };
    for (var setting : settings.names()) {
      if (!common.contains(setting) && !allowed.contains(setting)) {
        throw new BullaConfigurationException(
            "unknown setting for " + label + " (auth " + kind + "): " + setting);
      }
    }
    var address = address(settings.require(ADDRESS_SETTING));
    var forKey = common.contains(KEY_SETTING);
    var mount =
        forKey
            ? checked(MOUNT_SETTING, settings.optional(MOUNT_SETTING).orElse("transit"), PATH)
            : "";
    var transitKey = forKey ? checked(KEY_SETTING, settings.require(KEY_SETTING), NAME) : "";
    var namespace =
        settings
            .optional(NAMESPACE_SETTING)
            .map(v -> checked(NAMESPACE_SETTING, v, NAMESPACE_PATH))
            .orElse("");
    var auth =
        switch (kind) {
          case TOKEN -> new TokenAuth(name, credential(settings, TOKEN, TOKEN_FILE));
          case APPROLE ->
              new AppRoleAuth(
                  login(name, address, namespace, settings, APPROLE),
                  settings.require(ROLE_ID),
                  credential(settings, SECRET_ID, SECRET_ID_FILE));
          default ->
              new KubernetesAuth(
                  login(name, address, namespace, settings, KUBERNETES),
                  settings.require(ROLE),
                  settings
                      .optional(SERVICE_ACCOUNT_TOKEN_FILE)
                      .map(v -> path(SERVICE_ACCOUNT_TOKEN_FILE, v))
                      .orElse(KubernetesAuth.DEFAULT_TOKEN_FILE));
        };
    return new Connection(address, mount, transitKey, namespace, auth);
  }

  /**
   * The URI of a Transit operation on this key.
   *
   * @param operation {@code keys}, {@code datakey/plaintext}, {@code decrypt} or {@code sign}
   * @return {@code {address}/v1/{mount}/{operation}/{key}}
   */
  URI uri(String operation) {
    return URI.create(address + "/v1/" + mount + "/" + operation + "/" + key);
  }

  /**
   * Where this key lives, for the startup summary: no credential, role or file path.
   *
   * @return the address, mount, key, namespace if any and auth method
   */
  String describe() {
    var method =
        switch (auth) {
          case TokenAuth _ -> TOKEN;
          case AppRoleAuth _ -> APPROLE;
          case KubernetesAuth _ -> KUBERNETES;
        };
    return "address "
        + address
        + ", mount "
        + mount
        + ", key "
        + key
        + (namespace.isEmpty() ? "" : ", namespace " + namespace)
        + ", auth "
        + method;
  }

  /**
   * The headers of a Transit request.
   *
   * @param token the token to send
   * @return the token, the namespace if any, and the JSON content type
   */
  Map<String, String> headers(String token) {
    return headers(token, namespace);
  }

  private static Map<String, String> headers(String token, String namespace) {
    var headers = new LinkedHashMap<String, String>();
    if (token != null) {
      headers.put(TOKEN_HEADER, token);
    }
    if (!namespace.isEmpty()) {
      headers.put(NAMESPACE_HEADER, namespace);
    }
    headers.put("Content-Type", "application/json");
    return Collections.unmodifiableMap(headers);
  }

  private static Login login(
      String keyName, URI address, String namespace, KeySettings settings, String defaultMount) {
    var mount = checked(AUTH_MOUNT, settings.optional(AUTH_MOUNT).orElse(defaultMount), PATH);
    return new Login(
        keyName, URI.create(address + "/v1/auth/" + mount + "/login"), headers(null, namespace));
  }

  private static Credential credential(KeySettings settings, String inline, String file) {
    var value = settings.optional(inline);
    var path = settings.optional(file);
    if (value.isPresent() == path.isPresent()) {
      throw new BullaConfigurationException("set exactly one of " + inline + " or " + file);
    }
    if (path.isPresent()) {
      return Credential.fromFile(path(file, path.get()));
    }
    if (!Credential.printable(value.get())) {
      throw new BullaConfigurationException(inline + " must be printable ASCII with no spaces");
    }
    return Credential.inline(value.get());
  }

  private static Path path(String setting, String value) {
    try {
      if (!value.isEmpty()) {
        return Path.of(value);
      }
    } catch (InvalidPathException _) {
      // Refused below, without the value.
    }
    throw new BullaConfigurationException(setting + " must be a file path");
  }

  private static String checked(String setting, String value, Pattern pattern) {
    if (!pattern.matcher(value).matches()) {
      throw new BullaConfigurationException(
          setting
              + " must be a plain OpenBao path ([A-Za-z0-9._-] segments, none starting"
              + " with a dot)");
    }
    return value;
  }

  /**
   * Validates the address: https, or http to a loopback host; no credentials, path, query or
   * fragment. Loopback means {@code localhost} or a loopback IP literal; no name is resolved.
   */
  private static URI address(String value) {
    URI uri;
    try {
      uri = new URI(value);
    } catch (URISyntaxException _) {
      throw badAddress();
    }
    var scheme = String.valueOf(uri.getScheme()).toLowerCase(Locale.ROOT);
    var host = uri.getHost();
    if (host == null
        || uri.getRawUserInfo() != null
        || uri.getRawQuery() != null
        || uri.getRawFragment() != null
        || !(uri.getRawPath().isEmpty() || "/".equals(uri.getRawPath()))
        || !("https".equals(scheme) || ("http".equals(scheme) && loopback(host)))) {
      throw badAddress();
    }
    return URI.create(scheme + "://" + host + (uri.getPort() < 0 ? "" : ":" + uri.getPort()));
  }

  private static boolean loopback(String host) {
    if ("localhost".equalsIgnoreCase(host)) {
      return true;
    }
    var literal = host.startsWith("[") ? host.substring(1, host.length() - 1) : host;
    try {
      return InetAddress.ofLiteral(literal).isLoopbackAddress();
    } catch (IllegalArgumentException _) {
      return false;
    }
  }

  private static BullaConfigurationException badAddress() {
    return new BullaConfigurationException(
        "address must be an https URL with no credentials, path, query or fragment (plain http"
            + " only for a loopback host)");
  }
}
