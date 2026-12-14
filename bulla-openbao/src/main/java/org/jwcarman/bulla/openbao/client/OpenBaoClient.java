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

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * A client of one OpenBao server: its address, namespace and auth, configured once and shared by
 * everything that talks to that server. Immutable and thread-safe; it caches its login token.
 * {@code toString} never shows a credential.
 *
 * <p><b>Configuration</b> follows OpenBao's own Go client ({@code github.com/openbao/openbao/api},
 * {@code DefaultConfig} and {@code ReadEnvironment}). {@link #builder()} starts from the defaults
 * only; {@link Builder#fromEnvironment()} fills every value not set on the builder from the
 * environment, so explicit values win over environment variables, which win over the defaults. Each
 * variable is read as {@code BAO_*}, and only if that is not set at all as {@code VAULT_*}; an
 * empty value counts as unset.
 *
 * <ul>
 *   <li>{@code BAO_ADDR}: the server, default {@value OpenBaoClient#DEFAULT_ADDRESS}. Must be
 *       {@code https}, or plain {@code http} to {@code localhost} or a loopback IP literal, with no
 *       credentials, path, query or fragment.
 *   <li>{@code BAO_TOKEN}: the token, when no auth is set. With no token at all, every request
 *       fails with an {@link OpenBaoAuthException}; building the client does not.
 *   <li>{@code BAO_NAMESPACE}: the namespace, sent as {@code X-Vault-Namespace}.
 *   <li>{@code BAO_CACERT}: a PEM file of the CA certificates to trust instead of the JDK's, for
 *       the default transport.
 * </ul>
 *
 * <p>The Go client's other variables ({@code BAO_CLIENT_CERT}, {@code BAO_CLIENT_KEY}, {@code
 * BAO_TLS_SERVER_NAME}, {@code BAO_SKIP_VERIFY}, {@code BAO_CAPATH}, {@code BAO_MAX_RETRIES},
 * {@code BAO_CLIENT_TIMEOUT} and the rest) are not read. For client certificates or any other HTTP
 * setup, pass {@link HttpTransport#of} a JDK {@code HttpClient} you configure.
 *
 * <p><b>Requests</b> go through {@link HttpTransport}, by default the JDK {@code HttpClient} with a
 * 10-second deadline per request covering the whole response body (built on first use), redirects
 * off and the JDK's default TLS. A request answered with 429 or 5xx, or not answered at all, is
 * sent once more after 250 milliseconds; so a hung OpenBao fails a call within about 20 seconds. A
 * 403 makes the next request re-read a token file, or log in again if the login token is at least
 * 30 seconds old. Failures are {@link OpenBaoException}s.
 */
public final class OpenBaoClient {

  /** The default address, as in OpenBao's Go client. */
  public static final String DEFAULT_ADDRESS = "https://127.0.0.1:8200";

  private static final URI DEFAULT_URI = URI.create(DEFAULT_ADDRESS);

  static final String TOKEN_HEADER = "X-Vault-Token";
  static final String NAMESPACE_HEADER = "X-Vault-Namespace";

  /** A path segment: no slashes, and no leading dot, so never {@code .} or {@code ..}. */
  private static final String SEGMENT = "[A-Za-z0-9_-][A-Za-z0-9._-]*+";

  /**
   * Segments joined by single slashes. The quantifiers are possessive: a segment never contains a
   * slash, so giving characters back can never help a match, and a possessive group repeats without
   * recursing, so a very long path cannot overflow the stack.
   */
  private static final String SEGMENTS = SEGMENT + "(?:/" + SEGMENT + ")*+";

  /** The rule for a mount, key or namespace path. */
  static final String PLAIN_PATH =
      "must be a plain OpenBao path ([A-Za-z0-9._-] segments, none starting with a dot)";

  private static final String ADDRESS_RULE =
      "must be an https URL with no credentials, path, query or fragment (plain http only for a"
          + " loopback host)";

  static final Pattern NAME = Pattern.compile(SEGMENT);
  static final Pattern PATH = Pattern.compile(SEGMENTS);
  private static final Pattern NAMESPACE_PATH = Pattern.compile(SEGMENTS + "/?");

  private final URI address;
  private final String where;

  /** Every setting the client cannot use, joined; empty if none. */
  private final String problem;

  private final String namespace;
  private final String authMethod;
  private final TokenSource tokens;
  private final HttpTransport transport;
  private final Clock clock;

  /**
   * Never throws for configuration: a setting it cannot use is kept as {@link #problem}, and every
   * call then fails with it, so a client nobody calls never stops an application.
   */
  private OpenBaoClient(Builder builder) {
    var problems = new ArrayList<String>();
    this.address = resolveAddress(builder, problems);
    this.where = where(address, builder);
    this.namespace = resolveNamespace(builder, problems);
    var auth = resolveAuth(builder, problems);
    this.authMethod = auth.method();
    this.tokens = auth.source(Objects.requireNonNullElse(address, DEFAULT_URI), headers(null));
    var tls = resolveTls(builder, problems);
    problems.addAll(builder.problems);
    this.problem = String.join("; ", problems);
    var base =
        Objects.requireNonNullElseGet(
            builder.transport, () -> new JdkHttpTransport(JdkHttpTransport.REQUEST_TIMEOUT, tls));
    this.transport = new RetryingTransport(base, builder.retryDelay);
    this.clock = builder.clock;
  }

  /** The builder's address, or the default; null (with a problem) if the client cannot use it. */
  private static URI resolveAddress(Builder builder, List<String> problems) {
    var address = address(builder.address == null ? DEFAULT_ADDRESS : builder.address);
    if (address == null) {
      problems.add(builder.label(Builder.ADDRESS_SETTING) + " " + ADDRESS_RULE);
    }
    return address;
  }

  /** How failures name the server: its address and where that came from. */
  private static String where(URI address, Builder builder) {
    return "OpenBao at "
        + (address == null ? "an unusable address" : address)
        + " ("
        + builder.origin()
        + ")";
  }

  /** The builder's namespace, or none (with a problem) if the client cannot send it. */
  private static String resolveNamespace(Builder builder, List<String> problems) {
    var namespace = builder.namespace == null ? "" : builder.namespace;
    if (namespace.isEmpty() || NAMESPACE_PATH.matcher(namespace).matches()) {
      return namespace;
    }
    problems.add(builder.label(Builder.NAMESPACE_SETTING) + " " + PLAIN_PATH);
    return "";
  }

  /** The builder's login, or none; none (with a problem) if a value can't be sent. */
  private static Auth resolveAuth(Builder builder, List<String> problems) {
    var auth = builder.auth == null ? Auth.none() : builder.auth;
    if (auth.problem() == null) {
      return auth;
    }
    problems.add(
        (builder.tokenVariable == null ? "" : builder.tokenVariable + ": ") + auth.problem());
    return Auth.none();
  }

  /**
   * TLS trusting the builder's CA certificates, when it has some and no transport of its own;
   * otherwise null for the JDK's default. Null (with a problem) if the file is unreadable.
   */
  private static SSLContext resolveTls(Builder builder, List<String> problems) {
    if (builder.transport != null || builder.caCertificate == null) {
      return null;
    }
    var tls = trusting(builder.caCertificate);
    if (tls == null) {
      problems.add(
          builder.label(Builder.CA_CERTIFICATE_SETTING)
              + " must be a readable PEM file of certificates: "
              + builder.caCertificate);
    }
    return tls;
  }

  /**
   * A builder with nothing set: {@link Builder#build} then uses the defaults only.
   *
   * @return a new builder
   */
  public static Builder builder() {
    return new Builder();
  }

  /**
   * A client configured from the environment alone: {@code builder().fromEnvironment().build()}.
   *
   * @return the client; as {@link Builder#build} says, it fails on use, not here, for a value it
   *     cannot use
   */
  public static OpenBaoClient fromEnvironment() {
    return builder().fromEnvironment().build();
  }

  /**
   * The Transit secrets engine at a mount.
   *
   * @param mount the mount path, such as {@code transit} or {@code team/transit}
   * @return a view of this client on that mount
   * @throws IllegalArgumentException if the mount is not a plain path ({@code [A-Za-z0-9._-]}
   *     segments, none starting with a dot)
   */
  public Transit transit(String mount) {
    return new Transit(this, checked("mount", Objects.requireNonNull(mount, "mount"), PATH));
  }

  /**
   * The server.
   *
   * @return {@code scheme://host[:port]}
   */
  public URI address() {
    return address;
  }

  /**
   * The namespace.
   *
   * @return the namespace, or empty for none
   */
  public String namespace() {
    return namespace;
  }

  /**
   * The auth method.
   *
   * @return {@code token}, {@code approle} or {@code kubernetes}
   */
  public String authMethod() {
    return authMethod;
  }

  /**
   * Sends one request and returns the response's {@code data} object.
   *
   * @param method {@code GET} or {@code POST}
   * @param path the path after {@code /v1/}
   * @param fields the JSON body, or null for none
   * @param parser {@link Json#parse} or {@link Json#parseKeyInfo}
   * @param what what the response holds, for the malformed-response message
   * @throws OpenBaoException if there is no answer, an error status or no {@code data} object
   */
  Json.JsonObject data(
      String method,
      String path,
      Map<String, Object> fields,
      Function<byte[], Optional<Json.JsonObject>> parser,
      String what) {
    if (!problem.isEmpty()) {
      throw OpenBaoException.configuration(where + ": " + problem);
    }
    try {
      return exchange(method, path, fields, parser, what);
    } catch (OpenBaoException e) {
      throw e.at(where);
    }
  }

  /** A success holding {@code what} in a form this client cannot use, naming the server. */
  OpenBaoException malformed(String what) {
    return OpenBaoException.malformed(200, what).at(where);
  }

  private Json.JsonObject exchange(
      String method,
      String path,
      Map<String, Object> fields,
      Function<byte[], Optional<Json.JsonObject>> parser,
      String what) {
    var token = tokens.token(transport, clock);
    var request = fields == null ? new byte[0] : Json.write(fields);
    HttpTransport.Response response;
    try {
      response =
          transport.send(method, URI.create(address + "/v1/" + path), headers(token), request);
    } catch (IOException e) {
      throw OpenBaoException.noResponse(e);
    } finally {
      Arrays.fill(request, (byte) 0);
    }
    var body = response.body();
    try {
      if (response.status() / 100 != 2) {
        if (response.status() == 403) {
          tokens.invalidate(token, clock);
        }
        throw OpenBaoException.status(
            response.status(), OpenBaoException.redact(Json.errors(body), List.of(token)));
      }
      return parser
          .apply(body)
          .flatMap(root -> root.object("data"))
          .orElseThrow(() -> OpenBaoException.malformed(response.status(), what));
    } finally {
      Arrays.fill(body, (byte) 0);
    }
  }

  private Map<String, String> headers(String token) {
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

  static String checked(String setting, String value, Pattern pattern) {
    if (!pattern.matcher(value).matches()) {
      throw new IllegalArgumentException(setting + " " + PLAIN_PATH);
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
      return null;
    }
    var scheme = String.valueOf(uri.getScheme()).toLowerCase(Locale.ROOT);
    var host = uri.getHost();
    if (host == null
        || uri.getRawUserInfo() != null
        || uri.getRawQuery() != null
        || uri.getRawFragment() != null
        || !(uri.getRawPath().isEmpty() || "/".equals(uri.getRawPath()))
        || !("https".equals(scheme) || ("http".equals(scheme) && loopback(host)))) {
      return null;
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

  /**
   * A TLS context trusting only the PEM file's certificates, as the Go client's CA file does; null
   * if the file cannot be read or holds no certificate.
   */
  private static SSLContext trusting(Path pem) {
    try (var in = Files.newInputStream(pem)) {
      var certificates = CertificateFactory.getInstance("X.509").generateCertificates(in);
      if (certificates.isEmpty()) {
        throw new GeneralSecurityException("no certificate");
      }
      var store = KeyStore.getInstance(KeyStore.getDefaultType());
      store.load(null, null);
      var index = 0;
      for (var certificate : certificates) {
        store.setCertificateEntry("ca-" + index++, certificate);
      }
      var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      trust.init(store);
      var context = SSLContext.getInstance("TLSv1.3");
      context.init(null, trust.getTrustManagers(), null);
      return context;
    } catch (IOException | GeneralSecurityException _) {
      return null;
    }
  }

  /** The address, namespace if any and auth method; never a credential. */
  @Override
  public String toString() {
    return "OpenBaoClient["
        + (address == null ? "unusable address" : address)
        + (namespace.isEmpty() ? "" : ", namespace " + namespace)
        + ", auth "
        + authMethod
        + "]";
  }

  /**
   * Builds an {@link OpenBaoClient}. Not thread-safe; each {@link #build} makes an independent
   * client.
   */
  public static final class Builder {

    static final String ADDRESS_SETTING = "address";
    static final String NAMESPACE_SETTING = "namespace";
    static final String CA_CERTIFICATE_SETTING = "caCertificate";

    private String address;
    private String addressVariable;
    private String namespace;
    private String namespaceVariable;
    private String tokenVariable;
    private String caVariable;
    private String settingPrefix;
    private final List<String> problems = new ArrayList<>();
    private Auth auth;
    private Path caCertificate;
    private HttpTransport transport;
    private Clock clock = Clock.systemUTC();
    private Duration retryDelay = RetryingTransport.DEFAULT_DELAY;

    private Builder() {}

    /**
     * The server, {@code https://host[:port]}; plain {@code http} only to {@code localhost} or a
     * loopback IP literal. Unset: {@value OpenBaoClient#DEFAULT_ADDRESS}.
     *
     * @param address the address
     * @return this builder
     */
    public Builder address(String address) {
      this.address = address;
      this.addressVariable = null;
      return this;
    }

    /**
     * The prefix of the settings that configure this builder, such as {@code bulla.openbao.}, for
     * error messages: a failure names the setting or environment variable that gave the value at
     * fault ({@code bulla.openbao.address}, {@code bulla.openbao.namespace}, {@code
     * bulla.openbao.ca-cert}). Unset, messages name the builder's own methods.
     *
     * @param prefix the prefix, ending in a dot
     * @return this builder
     */
    public Builder settingPrefix(String prefix) {
      this.settingPrefix = Objects.requireNonNull(prefix, "prefix");
      return this;
    }

    /** The name of {@code setting} as the user set it. */
    private String setting(String setting) {
      if (settingPrefix == null) {
        return "the builder's " + setting;
      }
      return settingPrefix + (CA_CERTIFICATE_SETTING.equals(setting) ? "ca-cert" : setting);
    }

    /** {@code setting} and where its value came from, for a message about that value. */
    private String label(String setting) {
      var variable =
          switch (setting) {
            case ADDRESS_SETTING -> addressVariable;
            case NAMESPACE_SETTING -> namespaceVariable;
            default -> caVariable;
          };
      return variable == null ? setting(setting) : setting + " from " + variable;
    }

    /** Where the address came from, for error messages. */
    private String origin() {
      if (address == null) {
        return "the default; set " + setting(ADDRESS_SETTING) + " or BAO_ADDR";
      }
      return "from " + (addressVariable == null ? setting(ADDRESS_SETTING) : addressVariable);
    }

    /**
     * The namespace, sent as {@code X-Vault-Namespace}. Unset: none.
     *
     * @param namespace the namespace path
     * @return this builder
     */
    public Builder namespace(String namespace) {
      this.namespace = namespace;
      this.namespaceVariable = null;
      return this;
    }

    /**
     * How to get a token. Unset: no token, and every request fails.
     *
     * @param auth the auth
     * @return this builder
     */
    public Builder auth(Auth auth) {
      this.auth = auth;
      this.tokenVariable = null;
      return this;
    }

    /**
     * A PEM file of the CA certificates the default transport trusts, in place of the JDK's.
     * Ignored when {@link #transport} is set. Read when the client is built.
     *
     * @param pemFile the file
     * @return this builder
     */
    public Builder caCertificate(Path pemFile) {
      this.caCertificate = pemFile;
      this.caVariable = null;
      return this;
    }

    /**
     * The transport, in place of the default JDK {@code HttpClient}: for client certificates,
     * proxies or any other HTTP setup, {@code HttpTransport.of(client)}.
     *
     * @param transport the transport
     * @return this builder
     */
    public Builder transport(HttpTransport transport) {
      this.transport = transport;
      return this;
    }

    /** The clock that decides when login tokens are renewed; for tests. */
    Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /** The pause before a retry; for tests. */
    Builder retryDelay(Duration delay) {
      this.retryDelay = Objects.requireNonNull(delay, "delay");
      return this;
    }

    /**
     * Fills every value not yet set from {@code BAO_ADDR}, {@code BAO_TOKEN}, {@code BAO_NAMESPACE}
     * and {@code BAO_CACERT} (each falling back to its {@code VAULT_*} name), as {@link
     * OpenBaoClient} describes.
     *
     * @return this builder
     */
    public Builder fromEnvironment() {
      return fromEnvironment(System.getenv());
    }

    /**
     * {@link #fromEnvironment()} over a given map of variables in place of the process environment.
     *
     * @param environment variable names to values
     * @return this builder
     */
    public Builder fromEnvironment(Map<String, String> environment) {
      var env = new Environment(environment);
      if (address == null) {
        address = env.get("BAO_ADDR");
        addressVariable = address == null ? null : env.name("BAO_ADDR");
      }
      if (namespace == null) {
        namespace = env.get("BAO_NAMESPACE");
        namespaceVariable = namespace == null ? null : env.name("BAO_NAMESPACE");
      }
      if (auth == null) {
        auth = Optional.ofNullable(env.get("BAO_TOKEN")).map(Auth::token).orElse(null);
        tokenVariable = auth == null ? null : env.name("BAO_TOKEN");
      }
      var ca = env.get("BAO_CACERT");
      if (caCertificate == null && ca != null) {
        caVariable = env.name("BAO_CACERT");
        try {
          caCertificate = Path.of(ca);
        } catch (InvalidPathException _) {
          problems.add(CA_CERTIFICATE_SETTING + " from " + caVariable + " is not a file path");
        }
      }
      return this;
    }

    /**
     * Builds the client. Reads the CA certificate file, if any; makes no request, and never fails
     * for configuration: a value the client cannot use (an address, namespace, credential or CA
     * file) makes every call fail with an {@link OpenBaoException} naming the setting or
     * environment variable at fault, never a credential.
     *
     * @return the client
     */
    public OpenBaoClient build() {
      return new OpenBaoClient(this);
    }
  }

  /** OpenBao's environment lookup: {@code BAO_*} if set at all, else {@code VAULT_*}. */
  private record Environment(Map<String, String> variables) {

    /** The value, or null when unset or empty. */
    String get(String name) {
      var value = variables.get(name(name));
      return value == null || value.isEmpty() ? null : value;
    }

    /** The variable read for {@code name}: itself if set at all, else its VAULT_ name. */
    String name(String name) {
      return variables.containsKey(name) ? name : "VAULT_" + name.substring("BAO_".length());
    }
  }
}
