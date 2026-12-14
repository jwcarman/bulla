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

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.net.URI;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonToken;
import tools.jackson.core.ObjectReadContext;
import tools.jackson.core.json.JsonFactory;

/**
 * An in-memory OpenBao for tests: the Transit {@code keys} (read), {@code datakey/plaintext} and
 * {@code decrypt} endpoints and the AppRole and Kubernetes logins, failing with the statuses and
 * error bodies a real OpenBao 2.7 dev server returns (checked against one). Each Transit key
 * version has its own AES-256 secret and the request's {@code associated_data} is the AEAD's AAD,
 * so a ciphertext decrypted under another key, with other associated data or after damage fails
 * like Transit. Tokens expire on the given clock. Any path can be scripted to return a canned
 * response or throw. Requests are recorded. Thread-safe. Parses requests with jackson-core
 * directly, not with the module's own {@code Json}.
 */
public final class FakeTransit implements HttpTransport {

  public static final String ADDRESS = "https://bao.test:8200";

  /** How a failure through a client on {@link #ADDRESS} names the server. */
  public static final String AT = "OpenBao at " + ADDRESS + " (from the builder's address): ";

  public static final String ROOT_TOKEN = "root-token";

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final JsonFactory JSON = JsonFactory.builder().build();
  private static final Pattern LOGIN = Pattern.compile("/v1/auth/(.+)/login");
  private static final Pattern DATA_KEY = Pattern.compile("/v1/(.+)/datakey/plaintext/([^/]+)");
  private static final Pattern DECRYPT = Pattern.compile("/v1/(.+)/decrypt/([^/]+)");
  private static final Pattern KEYS = Pattern.compile("/v1/(.+)/keys/([^/]+)");
  private static final Pattern CIPHERTEXT = Pattern.compile("vault:v(\\d+):(.*)");
  private static final int NONCE_LENGTH = 12;

  /** One recorded request; the body as UTF-8 text. */
  public record Request(String method, URI uri, Map<String, String> headers, String body) {}

  private final Clock clock;
  private final Map<String, String> types = new HashMap<>();
  private final Map<String, String> flags = new HashMap<>();
  private final Map<String, List<byte[]>> versions = new HashMap<>();
  private final Map<String, Instant> tokens = new HashMap<>();
  private final Map<String, String> appRoles = new HashMap<>();
  private final Map<String, String> kubernetesRoles = new HashMap<>();
  private final Map<String, Response> scripted = new HashMap<>();
  private final Map<String, IOException> broken = new HashMap<>();
  private final List<Request> requests = new ArrayList<>();
  private String namespace;
  private boolean sealed;
  private long leaseSeconds = 3600;
  private int issued;

  public FakeTransit(Clock clock) {
    this.clock = clock;
    tokens.put(ROOT_TOKEN, Instant.MAX);
  }

  /** Adds an {@code aes256-gcm96} key on the {@code transit} mount. */
  public FakeTransit key(String name) {
    return key("transit", name, "aes256-gcm96");
  }

  public synchronized FakeTransit key(String mount, String name, String type) {
    types.put(mount + "/" + name, type);
    versions.put(mount + "/" + name, new ArrayList<>());
    return rotate(mount, name);
  }

  /** Sets a boolean of a {@code transit} key's metadata, such as {@code derived}, to true. */
  public synchronized FakeTransit flag(String name, String flag) {
    flags.put("transit/" + name, flag);
    return this;
  }

  /** Adds a new latest version to a key. */
  public synchronized FakeTransit rotate(String mount, String name) {
    var secret = new byte[32];
    RANDOM.nextBytes(secret);
    versions.get(mount + "/" + name).add(secret);
    return this;
  }

  public synchronized FakeTransit appRole(String roleId, String secretId) {
    appRoles.put(roleId, secretId);
    return this;
  }

  public synchronized FakeTransit kubernetesRole(String role, String jwt) {
    kubernetesRoles.put(role, jwt);
    return this;
  }

  /** Lease of the tokens later logins issue; 0 means they never expire. */
  public synchronized FakeTransit leaseSeconds(long seconds) {
    this.leaseSeconds = seconds;
    return this;
  }

  /** Requires every request to carry this {@code X-Vault-Namespace}. */
  public synchronized FakeTransit namespace(String namespace) {
    this.namespace = namespace;
    return this;
  }

  public synchronized FakeTransit seal() {
    sealed = true;
    return this;
  }

  public synchronized FakeTransit revoke(String token) {
    tokens.remove(token);
    return this;
  }

  /** Every later request to {@code path} gets this response. */
  public synchronized FakeTransit script(String path, int status, String body) {
    scripted.put(path, new Response(status, body.getBytes(UTF_8)));
    return this;
  }

  /** Every later request to {@code path} throws this. */
  public synchronized FakeTransit fail(String path, IOException failure) {
    broken.put(path, failure);
    return this;
  }

  public synchronized FakeTransit heal(String path) {
    scripted.remove(path);
    broken.remove(path);
    return this;
  }

  public synchronized List<Request> requests() {
    return List.copyOf(requests);
  }

  public synchronized long logins() {
    return requests.stream().filter(r -> LOGIN.matcher(r.uri().getPath()).matches()).count();
  }

  public synchronized List<String> issuedTokens() {
    return tokens.keySet().stream().filter(t -> !ROOT_TOKEN.equals(t)).sorted().toList();
  }

  @Override
  public synchronized Response send(
      String method, URI uri, Map<String, String> headers, byte[] body) throws IOException {
    requests.add(new Request(method, uri, Map.copyOf(headers), new String(body, UTF_8)));
    var path = uri.getPath();
    if (broken.containsKey(path)) {
      throw broken.get(path);
    }
    if (scripted.containsKey(path)) {
      var canned = scripted.get(path);
      return new Response(canned.status(), canned.body().clone());
    }
    if (sealed) {
      return error(503, "Vault is sealed");
    }
    if (!Objects.equals(namespace, headers.get("X-Vault-Namespace"))) {
      return error(404, "namespace not found");
    }
    var keys = KEYS.matcher(path);
    if ("GET".equals(method) && keys.matches()) {
      return authorized(headers.get("X-Vault-Token"))
          ? keyInfo(keys.group(1) + "/" + keys.group(2))
          : error(403, "permission denied");
    }
    if (!"POST".equals(method)) {
      return error(405, "unsupported operation");
    }
    Map<String, Object> fields;
    try {
      fields = parse(body);
    } catch (JacksonException _) {
      return error(400, "failed to parse JSON input");
    }
    var login = LOGIN.matcher(path);
    if (login.matches()) {
      return login(login.group(1), fields);
    }
    if (!authorized(headers.get("X-Vault-Token"))) {
      return error(403, "permission denied");
    }
    var dataKey = DATA_KEY.matcher(path);
    if (dataKey.matches()) {
      return dataKey(dataKey.group(1) + "/" + dataKey.group(2), fields);
    }
    var decrypt = DECRYPT.matcher(path);
    if (decrypt.matches()) {
      return decrypt(decrypt.group(1) + "/" + decrypt.group(2), fields);
    }
    return error(404, "no handler for route");
  }

  private boolean authorized(String token) {
    var expiry = token == null ? null : tokens.get(token);
    return expiry != null && clock.instant().isBefore(expiry);
  }

  private Response login(String mount, Map<String, Object> fields) {
    switch (mount) {
      case "approle" -> {
        var secret = appRoles.get(String.valueOf(fields.get("role_id")));
        if (secret == null || !secret.equals(fields.get("secret_id"))) {
          return error(400, "invalid role or secret ID");
        }
      }
      case "kubernetes" -> {
        var jwt = kubernetesRoles.get(String.valueOf(fields.get("role")));
        if (jwt == null || !jwt.equals(fields.get("jwt"))) {
          return error(403, "permission denied");
        }
      }
      default -> {
        return error(403, "permission denied");
      }
    }
    var token = "s.fake-" + (++issued);
    tokens.put(token, leaseSeconds == 0 ? Instant.MAX : clock.instant().plusSeconds(leaseSeconds));
    return ok(
        "{\"auth\":{\"client_token\":\""
            + token
            + "\",\"accessor\":\"a\",\"policies\":[\"bulla\",\"default\"],\"metadata\":null,"
            + "\"lease_duration\":"
            + leaseSeconds
            + ",\"renewable\":true},\"data\":null,\"lease_duration\":0}");
  }

  /** As OpenBao 2.7 answers: 404 with no errors for a missing key. */
  private Response keyInfo(String key) {
    var type = types.get(key);
    if (type == null) {
      return new Response(404, "{\"errors\":[]}".getBytes(UTF_8));
    }
    var flag = flags.get(key);
    return ok(
        "{\"data\":{\"type\":\""
            + type
            + "\",\"derived\":"
            + "derived".equals(flag)
            + ",\"convergent_encryption\":"
            + "convergent_encryption".equals(flag)
            + ",\"latest_version\":"
            + versions.get(key).size()
            + "}}");
  }

  private Response dataKey(String key, Map<String, Object> fields) {
    var type = types.get(key);
    if (type == null) {
      return error(400, "encryption key not found");
    }
    if (!type.equals("aes256-gcm96") && !type.equals("chacha20-poly1305")) {
      return error(400, "message encryption not supported for key type " + type);
    }
    if (!Integer.valueOf(256).equals(fields.get("bits"))) {
      return error(400, "invalid bits");
    }
    var plaintext = new byte[32];
    RANDOM.nextBytes(plaintext);
    var nonce = new byte[NONCE_LENGTH];
    RANDOM.nextBytes(nonce);
    var keyVersions = versions.get(key);
    var version = keyVersions.size();
    var sealedKey =
        gcm(Cipher.ENCRYPT_MODE, keyVersions.get(version - 1), nonce, plaintext, aad(fields));
    var blob = new byte[NONCE_LENGTH + sealedKey.length];
    System.arraycopy(nonce, 0, blob, 0, NONCE_LENGTH);
    System.arraycopy(sealedKey, 0, blob, NONCE_LENGTH, sealedKey.length);
    var ciphertext = "vault:v" + version + ":" + Base64.getEncoder().encodeToString(blob);
    return ok(
        "{\"request_id\":\"r\",\"data\":{\"ciphertext\":\""
            + ciphertext
            + "\",\"key_version\":"
            + version
            + ",\"plaintext\":\""
            + Base64.getEncoder().encodeToString(plaintext)
            + "\"},\"auth\":null}");
  }

  private Response decrypt(String key, Map<String, Object> fields) {
    var keyVersions = versions.get(key);
    if (keyVersions == null) {
      return error(400, "encryption key not found");
    }
    var matcher = CIPHERTEXT.matcher(String.valueOf(fields.get("ciphertext")));
    if (!matcher.matches()) {
      return error(400, "invalid ciphertext: no prefix");
    }
    var version = Integer.parseInt(matcher.group(1));
    if (version > keyVersions.size()) {
      return error(400, "invalid ciphertext: version is too new");
    }
    byte[] blob;
    try {
      blob = Base64.getDecoder().decode(matcher.group(2));
    } catch (IllegalArgumentException _) {
      return error(400, "invalid ciphertext: could not decode base64");
    }
    if (blob.length < NONCE_LENGTH + 16) {
      return error(400, "invalid ciphertext length");
    }
    var nonce = new byte[NONCE_LENGTH];
    System.arraycopy(blob, 0, nonce, 0, NONCE_LENGTH);
    var sealedKey = new byte[blob.length - NONCE_LENGTH];
    System.arraycopy(blob, NONCE_LENGTH, sealedKey, 0, sealedKey.length);
    byte[] plaintext;
    try {
      plaintext =
          gcm(Cipher.DECRYPT_MODE, keyVersions.get(version - 1), nonce, sealedKey, aad(fields));
    } catch (IllegalStateException _) {
      return error(400, "cipher: message authentication failed");
    }
    return ok(
        "{\"data\":{\"plaintext\":\"" + Base64.getEncoder().encodeToString(plaintext) + "\"}}");
  }

  private static byte[] aad(Map<String, Object> fields) {
    var encoded = fields.get("associated_data");
    return encoded == null ? new byte[0] : Base64.getDecoder().decode((String) encoded);
  }

  private static byte[] gcm(int mode, byte[] secret, byte[] nonce, byte[] input, byte[] aad) {
    try {
      var cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(mode, new SecretKeySpec(secret, "AES"), new GCMParameterSpec(128, nonce));
      cipher.updateAAD(aad);
      return cipher.doFinal(input);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("fake Transit cipher failure", e);
    }
  }

  /** A flat JSON object of string and integer values. */
  private static Map<String, Object> parse(byte[] body) {
    var fields = new HashMap<String, Object>();
    try (var parser = JSON.createParser(ObjectReadContext.empty(), body)) {
      if (parser.nextToken() != JsonToken.START_OBJECT) {
        throw new IllegalArgumentException("not an object");
      }
      while (parser.nextToken() == JsonToken.PROPERTY_NAME) {
        var name = parser.currentName();
        var token = parser.nextToken();
        fields.put(
            name, token == JsonToken.VALUE_NUMBER_INT ? parser.getIntValue() : parser.getString());
      }
    }
    return fields;
  }

  public static Response ok(String body) {
    return new Response(200, body.getBytes(UTF_8));
  }

  public static Response error(int status, String message) {
    return new Response(status, ("{\"errors\":[\"" + message + "\"]}").getBytes(UTF_8));
  }
}
