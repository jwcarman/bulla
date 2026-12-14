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
package org.jwcarman.bulla.azure;

import static java.nio.charset.StandardCharsets.UTF_8;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.http.HttpClient;
import com.azure.core.http.HttpHeaderName;
import com.azure.core.http.HttpRequest;
import com.azure.core.http.HttpResponse;
import com.azure.core.http.jdk.httpclient.JdkHttpClientBuilder;
import com.azure.core.util.Context;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import reactor.core.publisher.Mono;

/**
 * An in-memory Azure Key Vault, for tests: a local HTTP server, reached through the SDK's own JDK
 * HTTP client by an {@link HttpClient} that sends each {@code https://<vault>.vault.azure.net}
 * request there instead, so requests and responses cross a real HTTP connection. It answers as the
 * real service did on 2026-12-13 (api-version 2026-04-01, the SDK's default), recorded against a
 * Premium vault:
 *
 * <ul>
 *   <li>a request without a bearer token (the SDK's first request to a vault): HTTP 401 with the
 *       {@code WWW-Authenticate} challenge, whose resource is the host's service domain;
 *   <li>{@code POST /keys/<name>//encrypt} (the SDK's path for the current version) and {@code POST
 *       /keys/<name>/<version>/encrypt} with {@code alg: A256GCM}, {@code value} and {@code aad}:
 *       {@code kid} (with the version), a random 12-byte {@code iv}, a 16-byte {@code tag}, {@code
 *       value} and {@code aad}. A request carrying an {@code iv} is refused with HTTP 400 {@code
 *       BadParameter}, as the HSM generates the IV;
 *   <li>{@code decrypt} with {@code alg}, {@code value}, {@code iv}, {@code tag} and {@code aad}:
 *       {@code kid} and {@code value} only. A wrong {@code aad}, tag or ciphertext: HTTP 400 {@code
 *       BadParameter}, "Unable to decrypt specified value with this key.";
 *   <li>a missing key or version: HTTP 404 {@code KeyNotFound};
 *   <li>a disabled key: HTTP 403 {@code Forbidden}, inner error {@code KeyDisabled}, on encrypt and
 *       decrypt alike; an operation the key does not allow: HTTP 403, {@code
 *       KeyOperationForbidden};
 *   <li>A256GCM with a key that is not 256 bits: HTTP 400 {@code BadParameter}.
 * </ul>
 *
 * Every base64 value is base64url without padding. Keys can be rotated (a new current version),
 * disabled, restricted to some operations or given another size; any key can be scripted to fail
 * with a status and body, the next encrypt or decrypt to answer with another body, and the
 * connection to be refused, as for an unreachable host. Every error answer carries {@code
 * retry-after-ms: 1}, so the SDK retries without its real backoff. Request bodies are recorded.
 * Close it to stop the server. Thread-safe.
 */
final class FakeKeyVault implements HttpClient, AutoCloseable {

  static final String VAULT = "https://acme-kv.vault.azure.net";
  static final String CHALLENGE =
      "Bearer authorization=\"https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000\","
          + " resource=\"https://vault.azure.net\"";

  /** The header that carries the host a request was meant for. */
  private static final String HOST = "x-fake-vault-host";

  private static final Pattern FIELD = Pattern.compile("\"(\\w+)\":\"([^\"]*)\"");
  private static final SecureRandom RANDOM = new SecureRandom();

  /** A recorded request: the operation (encrypt or decrypt), its path and its body fields. */
  record Request(String op, String path, Map<String, String> body) {}

  private static final class Key {
    final List<String> versions = new ArrayList<>();
    final Map<String, byte[]> secrets = new HashMap<>();
    boolean enabled = true;
    List<String> ops = List.of("encrypt", "decrypt");
    int bits = 256;
  }

  private final Map<String, Key> keys = new HashMap<>();
  private final Map<String, String[]> failures = new HashMap<>();
  private final List<Request> requests = new ArrayList<>();
  private final List<String> scopes = new ArrayList<>();
  private final Map<String, String> replies = new HashMap<>();
  private final HttpClient jdk = new JdkHttpClientBuilder().build();
  private final HttpServer server;
  private int port;
  private int counter;

  FakeKeyVault() {
    try {
      server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    server.createContext("/", this::serve);
    server.start();
    port = server.getAddress().getPort();
  }

  @Override
  public void close() {
    server.stop(0);
  }

  static String url(String name) {
    return VAULT + "/keys/" + name;
  }

  synchronized FakeKeyVault key(String name) {
    keys.put(name, new Key());
    return rotate(name);
  }

  /** Adds a new current version. */
  synchronized FakeKeyVault rotate(String name) {
    var key = keys.get(name);
    var version = "%032x".formatted(++counter + 0xabc0L);
    var secret = new byte[32];
    RANDOM.nextBytes(secret);
    key.versions.add(version);
    key.secrets.put(version, secret);
    return this;
  }

  synchronized String currentVersion(String name) {
    return keys.get(name).versions.getLast();
  }

  synchronized void disable(String name) {
    keys.get(name).enabled = false;
  }

  synchronized void ops(String name, String... ops) {
    keys.get(name).ops = List.of(ops);
  }

  synchronized void bits(String name, int bits) {
    keys.get(name).bits = bits;
  }

  /** Every call naming the key answers with this status and body. */
  synchronized void fail(String name, int status, String body) {
    failures.put(name, new String[] {Integer.toString(status), body});
  }

  /** The next call of the operation (encrypt or decrypt) answers HTTP 200 with this body. */
  synchronized void reply(String op, String body) {
    replies.put(op, body);
  }

  /** Every request goes to a local port nothing listens on, so the connection is refused. */
  synchronized void unreachable() {
    try (var socket = new ServerSocket(0)) {
      port = socket.getLocalPort();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  synchronized List<Request> requests(String op) {
    return requests.stream().filter(r -> r.op().equals(op)).toList();
  }

  synchronized List<String> scopes() {
    return List.copyOf(scopes);
  }

  /** A credential that hands out a fake bearer token and records the scopes asked for. */
  TokenCredential credential() {
    return context -> {
      synchronized (this) {
        scopes.addAll(context.getScopes());
      }
      return Mono.just(new AccessToken("fake-token", OffsetDateTime.now().plusHours(1)));
    };
  }

  static String b64(byte[] bytes) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  static byte[] unb64(String value) {
    return Base64.getUrlDecoder().decode(value);
  }

  static String error(String code, String message) {
    return "{\"error\":{\"code\":\"" + code + "\",\"message\":\"" + message + "\"}}";
  }

  static String forbidden(String message, String inner) {
    return "{\"error\":{\"code\":\"Forbidden\",\"message\":\""
        + message
        + "\",\"innererror\":{\"code\":\""
        + inner
        + "\"}}}";
  }

  @Override
  public Mono<HttpResponse> send(HttpRequest request) {
    return jdk.send(local(request));
  }

  /** The SDK's synchronous clients call this, as they call the JDK client's own. */
  @Override
  public HttpResponse sendSync(HttpRequest request, Context context) {
    return jdk.sendSync(local(request), context);
  }

  /** The request, sent to the local server instead, with the host it was meant for. */
  private synchronized HttpRequest local(HttpRequest request) {
    return request
        .copy()
        .setHeader(HttpHeaderName.fromString(HOST), request.getUrl().getHost())
        .setUrl("http://127.0.0.1:" + port + request.getUrl().getFile());
  }

  private void serve(HttpExchange exchange) throws IOException {
    Reply reply;
    try (var in = exchange.getRequestBody()) {
      reply = handle(exchange, new String(in.readAllBytes(), UTF_8));
    }
    var bytes = reply.body().getBytes(UTF_8);
    exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
    if (reply.status() != 200) {
      // The SDK honours it over its own backoff, so a retried failure costs no real wait.
      exchange.getResponseHeaders().set("retry-after-ms", "1");
    }
    if (reply.status() == 401 && reply.challenge()) {
      // The resource is the host's service domain, as Key Vault and Managed HSM name it.
      var host = exchange.getRequestHeaders().getFirst(HOST);
      exchange
          .getResponseHeaders()
          .set(
              "WWW-Authenticate",
              CHALLENGE.replace("vault.azure.net", host.substring(host.indexOf('.') + 1)));
    }
    exchange.sendResponseHeaders(reply.status(), bytes.length);
    try (var out = exchange.getResponseBody()) {
      out.write(bytes);
    }
  }

  private record Reply(int status, String body, boolean challenge) {

    Reply(int status, String body) {
      this(status, body, false);
    }
  }

  private synchronized Reply handle(HttpExchange exchange, String json) {
    if (exchange.getRequestHeaders().getFirst("Authorization") == null) {
      return new Reply(
          401,
          error("Unauthorized", "AKV10000: Request is missing a Bearer, PoP, or MTLS_POP token."),
          true);
    }
    var path = exchange.getRequestURI().getPath();
    var segments = Arrays.stream(path.split("/")).filter(s -> !s.isEmpty()).toList();
    var body = fields(json);
    // Key names are case-insensitive; the kid names the key as stored, on the host asked for.
    var name = segments.get(1).toLowerCase(Locale.ROOT);
    var host = exchange.getRequestHeaders().getFirst(HOST);
    var op = segments.getLast();
    requests.add(new Request(op, path, body));
    var key = keys.get(name);
    if (failures.containsKey(name)) {
      var failure = failures.get(name);
      return new Reply(Integer.parseInt(failure[0]), failure[1]);
    }
    var version =
        segments.size() == 4 ? segments.get(2) : key == null ? null : key.versions.getLast();
    if (key == null || !key.secrets.containsKey(version)) {
      return new Reply(404, notFound(name, segments));
    }
    return crypt(op, "https://" + host + "/keys/" + name + "/" + version, key, body);
  }

  private Reply crypt(String op, String kid, Key key, Map<String, String> body) {
    if (!key.enabled) {
      return new Reply(
          403, forbidden("Operation " + op + " is not allowed on a disabled key.", "KeyDisabled"));
    }
    if (!key.ops.contains(op)) {
      return new Reply(
          403,
          forbidden("Operation " + op + " is not permitted on this key.", "KeyOperationForbidden"));
    }
    if (key.bits != 256) {
      return new Reply(
          400,
          error(
              "BadParameter",
              "Invalid encryption algorithm \\\"A256GCM\\\" for the given key size: " + key.bits));
    }
    if (op.equals("encrypt") && body.containsKey("iv")) {
      return new Reply(
          400,
          error(
              "BadParameter",
              "Do not provide an IV for AES-GCM. The HSM generates and returns a random IV."
                  + " Use that IV for decryption."));
    }
    var scripted = replies.remove(op);
    if (scripted != null) {
      return new Reply(200, scripted);
    }
    var secret = key.secrets.get(kid.substring(kid.lastIndexOf('/') + 1));

    try {
      if (op.equals("encrypt")) {
        var iv = new byte[12];
        RANDOM.nextBytes(iv);
        var sealed =
            gcm(Cipher.ENCRYPT_MODE, secret, iv, body.get("aad"), unb64(body.get("value")));
        var value = Arrays.copyOf(sealed, sealed.length - 16);
        var tag = Arrays.copyOfRange(sealed, sealed.length - 16, sealed.length);
        return new Reply(
            200,
            "{\"kid\":\"%s\",\"iv\":\"%s\",\"aad\":\"%s\",\"tag\":\"%s\",\"value\":\"%s\"}"
                .formatted(kid, b64(iv), body.get("aad"), b64(tag), b64(value)));
      }
      var value = unb64(body.get("value"));
      var tag = unb64(body.get("tag"));
      var joined = Arrays.copyOf(value, value.length + tag.length);
      System.arraycopy(tag, 0, joined, value.length, tag.length);
      var plaintext =
          gcm(Cipher.DECRYPT_MODE, secret, unb64(body.get("iv")), body.get("aad"), joined);
      return new Reply(200, "{\"kid\":\"%s\",\"value\":\"%s\"}".formatted(kid, b64(plaintext)));
    } catch (GeneralSecurityException | IllegalArgumentException _) {
      return new Reply(
          400, error("BadParameter", "Unable to decrypt specified value with this key."));
    }
  }

  private static byte[] gcm(int mode, byte[] secret, byte[] iv, String aad, byte[] input)
      throws GeneralSecurityException {
    var cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(mode, new SecretKeySpec(secret, "AES"), new GCMParameterSpec(128, iv));
    if (aad != null) {
      cipher.updateAAD(unb64(aad));
    }
    return cipher.doFinal(input);
  }

  private static String notFound(String name, List<String> segments) {
    var id = segments.size() == 4 ? name + "/" + segments.get(2) : name;
    return error("KeyNotFound", "A key with (name/id) " + id + " was not found in this key vault.");
  }

  private static Map<String, String> fields(String json) {
    var fields = new HashMap<String, String>();
    var matcher = FIELD.matcher(json);
    while (matcher.find()) {
      fields.put(matcher.group(1), matcher.group(2));
    }
    return fields;
  }
}
