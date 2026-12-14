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
import java.net.URI;
import java.time.Clock;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.regex.Pattern;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Kwk;

/**
 * The Transit calls Bulla makes, with their response checks: reading the key's metadata, the two
 * calls that make and open data keys, and signing with a held ML-DSA key. The two data key calls
 * carry the envelope's binding hash as {@code associated_data}, so Transit itself refuses a
 * ciphertext moved to another envelope. Success bodies (those of the data key calls hold the
 * key-wrapping key) are wiped after parsing, as are the decoded key bytes; the copy that survives
 * is the returned {@link Kwk}. (Jackson's parser and the JSON {@link String} of the base64 key
 * cannot be wiped.)
 */
final class TransitClient {

  /** The longest Transit ciphertext a slot may hold, in bytes (spec section 7.3). */
  static final int MAX_CIPHERTEXT_BYTES = 6144;

  private static final String PREFIX = "vault:v";
  private static final Pattern CIPHERTEXT =
      Pattern.compile("vault:v[1-9]\\d{0,8}:[A-Za-z0-9+/]+={0,2}");
  private static final int KEY_BITS = Kwk.LENGTH * 8;
  private static final int FORBIDDEN = 403;
  private static final byte[] NONE = new byte[0];
  private static final String POST = "POST";
  private static final String KEY_VERSION = "key_version";
  private static final Json.JsonObject EMPTY = new Json.JsonObject(Map.of());

  /**
   * A new data key.
   *
   * @param kwk the plaintext data key, the slot's KWK
   * @param ciphertext the Transit ciphertext, stored in the slot
   * @param version the key version from the ciphertext's prefix, such as {@code 3}
   */
  record DataKey(Kwk kwk, String ciphertext, String version) {}

  /** Maps a failed response; one of {@link OpenBaoErrors}' operations. */
  @FunctionalInterface
  private interface ErrorMapping {
    RuntimeException map(String keyName, int status, List<String> errors);
  }

  private final HttpTransport transport;
  private final Clock clock;

  TransitClient(HttpTransport transport, Clock clock) {
    this.transport = transport;
    this.clock = clock;
  }

  /**
   * {@code GET {address}/v1/{mount}/keys/{key}}: the Transit key's metadata, such as its {@code
   * type}, {@code derived} and {@code convergent_encryption}.
   *
   * @param keyName the configured key name, for exceptions
   * @param connection the key's connection
   * @return the response's {@code data}
   * @throws KeyUnusableException if the response has no {@code data} object Bulla can read
   */
  Json.JsonObject keyInfo(String keyName, Connection connection) {
    var body =
        call(keyName, connection, "GET", connection.uri("keys"), null, OpenBaoErrors::onKeyRead)
            .body();
    try {
      return Json.parseKeyInfo(body)
          .flatMap(root -> root.object("data"))
          .orElseThrow(() ->
              new KeyUnusableException(
                  keyName,
                  new IOException("OpenBao returned Transit key metadata Bulla cannot read")));
    } finally {
      Arrays.fill(body, (byte) 0);
    }
  }

  /**
   * {@code POST {address}/v1/{mount}/datakey/plaintext/{key}} with {@code {"bits": 256,
   * "associated_data": base64(bindHash)}}.
   *
   * @param keyName the configured key name, for exceptions
   * @param connection the key's connection
   * @param bind the envelope's binding hash
   * @return the data key
   * @throws KeyUnusableException if the response is not a 32-byte canonical-base64 plaintext and a
   *     valid ciphertext whose prefix version matches any {@code key_version} reported
   */
  DataKey dataKey(String keyName, Connection connection, BindHash bind) {
    var fields = new LinkedHashMap<String, Object>();
    fields.put("bits", KEY_BITS);
    fields.put("associated_data", encode(bind));
    var body =
        call(
                keyName,
                connection,
                POST,
                connection.uri("datakey/plaintext"),
                fields,
                OpenBaoErrors::onDataKey)
            .body();
    var plaintext = NONE;
    try {
      var data = Json.parse(body).flatMap(root -> root.object("data")).orElse(EMPTY);
      var ciphertext = data.string("ciphertext").filter(TransitClient::validCiphertext);
      plaintext = data.string("plaintext").map(TransitClient::decodeKey).orElse(NONE);
      if (ciphertext.isEmpty()
          || plaintext.length != Kwk.LENGTH
          || !consistentVersion(data, ciphertext.get())) {
        throw new KeyUnusableException(
            keyName, new IOException("OpenBao returned a data key Bulla cannot use"));
      }
      return new DataKey(Kwk.of(plaintext), ciphertext.get(), version(ciphertext.get()));
    } finally {
      Arrays.fill(body, (byte) 0);
      Arrays.fill(plaintext, (byte) 0);
    }
  }

  /**
   * {@code POST {address}/v1/{mount}/decrypt/{key}} with {@code {"ciphertext": ...,
   * "associated_data": base64(bindHash)}}.
   *
   * @param keyName the configured key name, for exceptions
   * @param connection the key's connection
   * @param ciphertext the slot's Transit ciphertext, already validated
   * @param bind the envelope's binding hash
   * @return the recovered KWK
   * @throws EnvelopeOpenException if the plaintext is not exactly 32 bytes in canonical base64
   */
  Kwk decrypt(String keyName, Connection connection, String ciphertext, BindHash bind) {
    var fields = new LinkedHashMap<String, Object>();
    fields.put("ciphertext", ciphertext);
    fields.put("associated_data", encode(bind));
    var body =
        call(keyName, connection, POST, connection.uri("decrypt"), fields, OpenBaoErrors::onDecrypt)
            .body();
    var plaintext = NONE;
    try {
      plaintext =
          Json.parse(body)
              .flatMap(root -> root.object("data"))
              .flatMap(data -> data.string("plaintext"))
              .map(TransitClient::decodeKey)
              .orElse(NONE);
      if (plaintext.length != Kwk.LENGTH) {
        throw new EnvelopeOpenException();
      }
      return Kwk.of(plaintext);
    } finally {
      Arrays.fill(body, (byte) 0);
      Arrays.fill(plaintext, (byte) 0);
    }
  }

  /**
   * {@code POST {address}/v1/{mount}/sign/{key}} with {@code {"input": base64(message),
   * "key_version": version}}: a pure ML-DSA signature with the empty context, which is what Transit
   * makes for an {@code mldsa-*} key when no {@code hash_algorithm} or {@code prehashed} is sent.
   *
   * @param keyName the configured signer name, for exceptions
   * @param connection the key's connection
   * @param version the key version to sign with
   * @param message the message
   * @return the raw signature
   * @throws KeyUnusableException if the signature is not {@code vault:v<version>:} then non-empty
   *     canonical base64, or a {@code key_version} in the response is another version
   */
  byte[] sign(String keyName, Connection connection, int version, byte[] message) {
    var fields = new LinkedHashMap<String, Object>();
    fields.put("input", Base64.getEncoder().encodeToString(message));
    fields.put(KEY_VERSION, version);
    var body =
        call(keyName, connection, POST, connection.uri("sign"), fields, OpenBaoErrors::onSign)
            .body();
    var prefix = PREFIX + version + ":";
    var data = Json.parse(body).flatMap(root -> root.object("data")).orElse(EMPTY);
    var signature =
        data.string("signature")
            .filter(text -> text.startsWith(prefix))
            .map(text -> decodeKey(text.substring(prefix.length())))
            .orElse(NONE);
    var reported = data.integer(KEY_VERSION);
    if (signature.length == 0 || (reported.isPresent() && reported.getAsLong() != version)) {
      throw new KeyUnusableException(
          keyName, new IOException("OpenBao returned a signature Bulla cannot use"));
    }
    return signature;
  }

  /**
   * Whether {@code ciphertext} is a Transit ciphertext a slot may hold: {@code vault:v<N>:} with
   * {@code N} from 1 to 999999999, then standard base64, at most {@link #MAX_CIPHERTEXT_BYTES}
   * bytes in all (the pattern is ASCII, so characters are bytes).
   */
  static boolean validCiphertext(String ciphertext) {
    return ciphertext.length() <= MAX_CIPHERTEXT_BYTES && CIPHERTEXT.matcher(ciphertext).matches();
  }

  /** The {@code N} of a valid ciphertext's {@code vault:v<N>:} prefix. */
  static String version(String ciphertext) {
    return ciphertext.substring(PREFIX.length(), ciphertext.indexOf(':', PREFIX.length()));
  }

  /** Sends {@code fields} as JSON, or no body when they are null. */
  private HttpTransport.Response call(
      String keyName,
      Connection connection,
      String method,
      URI uri,
      Map<String, Object> fields,
      ErrorMapping onError) {
    var token = token(keyName, connection);
    var request = fields == null ? new byte[0] : Json.write(fields);
    HttpTransport.Response response;
    try {
      response = transport.send(method, uri, connection.headers(token), request);
    } catch (IOException e) {
      throw OpenBaoErrors.unavailable(keyName, e);
    } finally {
      Arrays.fill(request, (byte) 0);
    }
    if (response.status() / 100 != 2) {
      if (response.status() == FORBIDDEN) {
        connection.auth().invalidate(token, clock);
      }
      throw onError.map(
          keyName,
          response.status(),
          OpenBaoErrors.redact(Json.errors(response.body()), List.of(token)));
    }
    return response;
  }

  /**
   * The connection's token. A failure names {@code keyName}: an auth shared by an {@link
   * OpenBaoKeyHolder}'s keys was built with the holder's name, not the signer's.
   */
  private String token(String keyName, Connection connection) {
    try {
      return connection.auth().token(transport, clock);
    } catch (KeyServiceUnavailableException e) {
      throw new KeyServiceUnavailableException(keyName, e.getCause());
    } catch (KeyUnusableException e) {
      throw new KeyUnusableException(keyName, e.getCause());
    }
  }

  /** A {@code key_version} in the response, if any, must be the ciphertext's version. */
  private static boolean consistentVersion(Json.JsonObject data, String ciphertext) {
    return !data.values().containsKey(KEY_VERSION)
        || data.integer(KEY_VERSION).equals(OptionalLong.of(Long.parseLong(version(ciphertext))));
  }

  /** The decoded key if {@code encoded} is canonical standard base64, else empty. */
  private static byte[] decodeKey(String encoded) {
    byte[] decoded;
    try {
      decoded = Base64.getDecoder().decode(encoded);
    } catch (IllegalArgumentException _) {
      return NONE;
    }
    if (!Base64.getEncoder().encodeToString(decoded).equals(encoded)) {
      Arrays.fill(decoded, (byte) 0);
      return NONE;
    }
    return decoded;
  }

  private static String encode(BindHash bind) {
    return Base64.getEncoder().encodeToString(bind.bytes());
  }
}
