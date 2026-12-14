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
package org.jwcarman.bulla.autoconfigure;

import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.openbao.OpenBaoKeyHolder;
import org.jwcarman.bulla.openbao.OpenBaoTransitKeyWrapper;
import org.jwcarman.bulla.openbao.client.Auth;
import org.jwcarman.bulla.openbao.client.OpenBaoClient;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.PropertyMapper;
import org.springframework.context.annotation.Bean;

/**
 * Contributes one {@link OpenBaoClient}, the {@code OPENBAO-AES-256-GCM-SHA256}, {@code
 * OPENBAO-AES-256-GCM-SHA384} and {@code OPENBAO-CHACHA20-POLY1305-SHA256} key wrappers over it,
 * and the holder of ML-DSA signing keys in Transit ({@code private-key-ref: openbao:...}), when
 * {@code bulla-openbao} is on the classpath.
 *
 * <p>The client starts from the environment ({@code BAO_ADDR}, {@code BAO_TOKEN}, {@code
 * BAO_NAMESPACE} and {@code BAO_CACERT}, each falling back to its {@code VAULT_*} name), then
 * applies each {@code bulla.openbao.*} property that is set; anything still unset takes the
 * client's default. Setting {@code bulla.openbao.token}, {@code token-file} or {@code auth.method}
 * replaces the environment's token. For client certificates or any other HTTP setup, define your
 * own {@link OpenBaoClient} bean: it replaces this one, and the wrappers and the holder use it.
 *
 * <p>Nothing here depends on a property or variable being set: with none, the client uses the
 * default address and no token, building it makes no request, and the first call fails naming the
 * server, where its address came from and the missing token.
 */
@AutoConfiguration(before = BullaAutoConfiguration.class)
@ConditionalOnClass(OpenBaoTransitKeyWrapper.class)
@EnableConfigurationProperties(BullaProperties.class)
public class OpenBaoAutoConfiguration {

  private static final String PREFIX = "bulla.openbao.";
  private static final String TOKEN = "token";
  private static final String TOKEN_FILE = "token-file";
  private static final String MOUNT = "auth.mount";
  private static final String ROLE_ID = "auth.role-id";
  private static final String SECRET_ID = "auth.secret-id";
  private static final String SECRET_ID_FILE = "auth.secret-id-file";
  private static final String ROLE = "auth.role";
  private static final String JWT_FILE = "auth.service-account-token-file";

  /** The login settings each auth.method takes. */
  private static final Map<String, Set<String>> METHODS =
      Map.of(
          TOKEN,
          Set.of(TOKEN, TOKEN_FILE),
          "approle",
          Set.of(MOUNT, ROLE_ID, SECRET_ID, SECRET_ID_FILE),
          "kubernetes",
          Set.of(MOUNT, ROLE, JWT_FILE));

  private final Map<String, String> environment;

  /** Created by Spring Boot when the auto-configuration applies: reads the process environment. */
  public OpenBaoAutoConfiguration() {
    this(System.getenv());
  }

  /** Reads {@code environment} in place of the process environment; for tests. */
  OpenBaoAutoConfiguration(Map<String, String> environment) {
    this.environment = environment;
  }

  /**
   * The client every OpenBao key wrapper and the holder share.
   *
   * @param properties the {@code bulla.*} properties
   * @return the client, from the environment and then {@code bulla.openbao.*}
   * @throws BullaConfigurationException if a setting or variable holds a value the client cannot
   *     use; the message names the setting, never the value
   */
  @Bean
  @ConditionalOnMissingBean
  public OpenBaoClient openBaoClient(BullaProperties properties) {
    return client(properties.openbao(), environment);
  }

  /**
   * The client from {@code environment}, then every property that is set (an empty one counts as
   * unset, as an empty variable does). A value the client cannot use doesn't fail here: every call
   * then fails naming it, so only an application that uses OpenBao fails to start.
   *
   * @throws BullaConfigurationException if a {@code bulla.openbao.*} setting can't be read (not a
   *     path, an unresolved placeholder) or the {@code bulla.openbao.auth} settings don't fit
   *     together, naming the setting, never a value; values from the environment never throw
   */
  static OpenBaoClient client(BullaProperties.OpenBao properties, Map<String, String> environment) {
    var builder = OpenBaoClient.builder().settingPrefix(PREFIX).fromEnvironment(environment);
    var map = PropertyMapper.get();
    map.from(setting("address", properties.address())).to(builder::address);
    map.from(setting("namespace", properties.namespace())).to(builder::namespace);
    map.from(setting("ca-cert", properties.caCert()))
        .as(value -> path("ca-cert", value))
        .to(builder::caCertificate);
    auth(properties).ifPresent(builder::auth);
    return builder.build();
  }

  /** {@code value} as a path; refused naming the setting, never the value. */
  private static Path path(String setting, String value) {
    try {
      return Path.of(value);
    } catch (InvalidPathException _) {
      throw new BullaConfigurationException(PREFIX + setting + " is not a file path");
    }
  }

  /** The login the properties configure; empty to keep the environment's token. */
  private static Optional<Auth> auth(BullaProperties.OpenBao properties) {
    var login = properties.auth();
    var settings = new TreeMap<String, String>();
    put(settings, TOKEN, properties.token());
    put(settings, TOKEN_FILE, properties.tokenFile());
    put(settings, MOUNT, login.mount());
    put(settings, ROLE_ID, login.roleId());
    put(settings, SECRET_ID, login.secretId());
    put(settings, SECRET_ID_FILE, login.secretIdFile());
    put(settings, ROLE, login.role());
    put(settings, JWT_FILE, login.serviceAccountTokenFile());
    var method = setting("auth.method", login.method());
    if (method == null && settings.isEmpty()) {
      return Optional.empty();
    }
    var named = method == null ? TOKEN : method;
    var allowed = METHODS.get(named);
    if (allowed == null) {
      throw new BullaConfigurationException(
          PREFIX + "auth.method must be token, approle or kubernetes");
    }
    settings.keySet().stream()
        .filter(setting -> !allowed.contains(setting))
        .findFirst()
        .ifPresent(setting -> {
          throw new BullaConfigurationException(
              PREFIX + setting + " does not apply to auth.method " + named);
        });
    return Optional.of(
        switch (named) {
          case "approle" -> appRole(settings);
          case "kubernetes" -> kubernetes(settings);
          default -> token(settings);
        });
  }

  private static Auth token(Map<String, String> settings) {
    var file = settings.get(TOKEN_FILE);
    return file == null
        ? Auth.token(one(settings, TOKEN, TOKEN_FILE))
        : Auth.tokenFile(path(TOKEN_FILE, one(settings, TOKEN_FILE, TOKEN)));
  }

  private static Auth appRole(Map<String, String> settings) {
    var mount = settings.getOrDefault(MOUNT, Auth.APPROLE_MOUNT);
    var roleId = required(settings, ROLE_ID);
    var file = settings.get(SECRET_ID_FILE);
    return file == null
        ? Auth.appRole(mount, roleId, one(settings, SECRET_ID, SECRET_ID_FILE))
        : Auth.appRoleSecretIdFile(
            mount, roleId, path(SECRET_ID_FILE, one(settings, SECRET_ID_FILE, SECRET_ID)));
  }

  private static Auth kubernetes(Map<String, String> settings) {
    return Auth.kubernetes(
        settings.getOrDefault(MOUNT, Auth.KUBERNETES_MOUNT),
        required(settings, ROLE),
        Optional.ofNullable(settings.get(JWT_FILE))
            .map(file -> path(JWT_FILE, file))
            .orElse(Auth.KUBERNETES_JWT_FILE));
  }

  /** {@code setting}, which must be set when {@code other} is not, and must not be when it is. */
  private static String one(Map<String, String> settings, String setting, String other) {
    if (settings.containsKey(other)) {
      throw new BullaConfigurationException(
          "set " + PREFIX + setting + " or " + PREFIX + other + ", not both");
    }
    if (!settings.containsKey(setting)) {
      throw new BullaConfigurationException(
          PREFIX + setting + " or " + PREFIX + other + " is required");
    }
    return settings.get(setting);
  }

  private static String required(Map<String, String> settings, String setting) {
    var value = settings.get(setting);
    if (value == null) {
      throw new BullaConfigurationException(PREFIX + setting + " is required");
    }
    return value;
  }

  private static void put(Map<String, String> settings, String name, String value) {
    Optional.ofNullable(setting(name, value)).ifPresent(set -> settings.put(name, set));
  }

  /** {@code value} after the unresolved-placeholder check; null if unset or empty. */
  private static String setting(String name, String value) {
    return value == null || value.isEmpty() ? null : BullaProperties.resolved(PREFIX, name, value);
  }

  /**
   * The {@code OPENBAO-AES-256-GCM-SHA256} key wrapper.
   *
   * @param client the shared client
   * @return a wrapper over it
   */
  @Bean
  @ConditionalOnMissingBean
  public OpenBaoTransitKeyWrapper.Aes256GcmSha256 openBaoTransitKeyWrapper(OpenBaoClient client) {
    return new OpenBaoTransitKeyWrapper.Aes256GcmSha256(client);
  }

  /**
   * The {@code OPENBAO-AES-256-GCM-SHA384} key wrapper.
   *
   * @param client the shared client
   * @return a wrapper over it
   */
  @Bean
  @ConditionalOnMissingBean
  public OpenBaoTransitKeyWrapper.Aes256GcmSha384 openBaoAes256GcmSha384KeyWrapper(
      OpenBaoClient client) {
    return new OpenBaoTransitKeyWrapper.Aes256GcmSha384(client);
  }

  /**
   * The {@code OPENBAO-CHACHA20-POLY1305-SHA256} key wrapper.
   *
   * @param client the shared client
   * @return a wrapper over it
   */
  @Bean
  @ConditionalOnMissingBean
  public OpenBaoTransitKeyWrapper.ChaCha20Poly1305Sha256 openBaoChaCha20Poly1305KeyWrapper(
      OpenBaoClient client) {
    return new OpenBaoTransitKeyWrapper.ChaCha20Poly1305Sha256(client);
  }

  /**
   * The holder of ML-DSA signing keys in Transit.
   *
   * @param client the shared client
   * @return a holder over it
   */
  @Bean
  @ConditionalOnMissingBean
  public OpenBaoKeyHolder openBaoKeyHolder(OpenBaoClient client) {
    return new OpenBaoKeyHolder(client);
  }
}
