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

import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Objects;
import java.util.OptionalInt;
import java.util.regex.Pattern;

/**
 * The Transit secrets engine at one mount of an {@link OpenBaoClient}: the calls Bulla makes, with
 * their response checks. Immutable and thread-safe. Every method throws {@link OpenBaoException} if
 * OpenBao does not answer, answers with an error status, or answers with a body that does not have
 * the documented shape; {@link IllegalArgumentException} if a key name is not a plain path segment
 * ({@code [A-Za-z0-9._-]}, not starting with a dot).
 *
 * <p>Verified (2026-12-13 and 2026-12-14) against the OpenBao Transit docs (via Context7) and an
 * OpenBao 2.7.3 dev server: responses are {@code {"data": {...}}}; ciphertexts and signatures are
 * {@code vault:v<N>:<base64>}; {@code datakey/plaintext} reports {@code key_version} (not in the
 * documented sample, so optional here); a missing key is a 400 "encryption key not found".
 */
public final class Transit {

  private static final Pattern CIPHERTEXT =
      Pattern.compile("vault:v([1-9]\\d{0,8}):([A-Za-z0-9+/]+={0,2})");

  private static final byte[] NONE = new byte[0];
  private static final String POST = "POST";
  private static final String KEY_VERSION = "key_version";
  private static final String ASSOCIATED_DATA = "associated_data";
  private static final String PLAINTEXT = "plaintext";

  private final OpenBaoClient client;
  private final String mount;

  Transit(OpenBaoClient client, String mount) {
    this.client = client;
    this.mount = mount;
  }

  /**
   * A Transit key's metadata.
   *
   * @param type the key type, such as {@code aes256-gcm96}, or empty if the response has none
   * @param derived whether the key is derived
   * @param convergentEncryption whether the key uses convergent encryption
   */
  public record KeyInfo(String type, boolean derived, boolean convergentEncryption) {}

  /** A new data key. {@code toString} never shows the plaintext. */
  public static final class DataKey {

    private final byte[] plaintext;
    private final String ciphertext;
    private final int keyVersion;

    DataKey(byte[] plaintext, String ciphertext, int keyVersion) {
      this.plaintext = plaintext;
      this.ciphertext = ciphertext;
      this.keyVersion = keyVersion;
    }

    /**
     * The data key, not copied: the caller owns the array and should wipe it.
     *
     * @return the plaintext data key
     */
    public byte[] plaintext() {
      return plaintext;
    }

    /**
     * The data key encrypted by Transit.
     *
     * @return {@code vault:v<N>:<base64>}
     */
    public String ciphertext() {
      return ciphertext;
    }

    /**
     * The key version that encrypted it.
     *
     * @return {@code N} of the ciphertext's prefix
     */
    public int keyVersion() {
      return keyVersion;
    }

    @Override
    public String toString() {
      return "DataKey[" + plaintext.length + " bytes, version " + keyVersion + "]";
    }
  }

  /**
   * {@code GET /v1/<mount>/keys/<key>}: the key's metadata. The response may be up to 1 MiB, as a
   * key's metadata lists every key version it still has.
   *
   * @param key the key name
   * @return the type, {@code derived} and {@code convergent_encryption}
   */
  public KeyInfo readKey(String key) {
    var data = client.data("GET", path("keys", key), null, Json::parseKeyInfo, "key metadata");
    return new KeyInfo(
        data.string("type").orElse(""),
        Boolean.TRUE.equals(data.values().get("derived")),
        Boolean.TRUE.equals(data.values().get("convergent_encryption")));
  }

  /**
   * {@code POST /v1/<mount>/datakey/plaintext/<key>} with {@code {"bits": bits, "associated_data":
   * base64(associatedData)}}. The response body is wiped after parsing.
   *
   * @param key the key name
   * @param bits 128, 256 or 512
   * @param associatedData authenticated with the data key's encryption; needed again to decrypt it
   * @return the data key; its plaintext is in canonical base64 in the response, and any {@code
   *     key_version} reported matches the ciphertext's
   */
  public DataKey generateDataKey(String key, int bits, byte[] associatedData) {
    var fields = new LinkedHashMap<String, Object>();
    fields.put("bits", bits);
    fields.put(ASSOCIATED_DATA, encode(associatedData));
    var data = client.data(POST, path("datakey/plaintext", key), fields, Json::parse, "a data key");
    var ciphertext = data.string("ciphertext").orElse("");
    var version = ciphertextVersion(ciphertext);
    var reported = data.integer(KEY_VERSION);
    var plaintext = data.string(PLAINTEXT).map(Transit::decode).orElse(NONE);
    if (version.isEmpty()
        || plaintext.length == 0
        || (data.values().containsKey(KEY_VERSION)
            && (reported.isEmpty() || reported.getAsLong() != version.getAsInt()))) {
      Arrays.fill(plaintext, (byte) 0);
      throw client.malformed("a data key");
    }
    return new DataKey(plaintext, ciphertext, version.getAsInt());
  }

  /**
   * {@code POST /v1/<mount>/decrypt/<key>} with {@code {"ciphertext": ciphertext,
   * "associated_data": base64(associatedData)}}. The response body is wiped after parsing.
   *
   * @param key the key name
   * @param ciphertext a Transit ciphertext
   * @param associatedData what it was encrypted with
   * @return the plaintext, decoded from canonical base64; the caller owns the array and should wipe
   *     it
   */
  public byte[] decrypt(String key, String ciphertext, byte[] associatedData) {
    var fields = new LinkedHashMap<String, Object>();
    fields.put("ciphertext", ciphertext);
    fields.put(ASSOCIATED_DATA, encode(associatedData));
    var plaintext =
        client
            .data(POST, path("decrypt", key), fields, Json::parse, "a plaintext")
            .string(PLAINTEXT)
            .map(Transit::decode)
            .orElse(NONE);
    if (plaintext.length == 0) {
      throw client.malformed("a plaintext");
    }
    return plaintext;
  }

  /**
   * {@code POST /v1/<mount>/sign/<key>} with {@code {"input": base64(input), "key_version":
   * keyVersion}}, and no {@code hash_algorithm}, {@code prehashed} or {@code context}: for an
   * {@code mldsa-*} key, a pure ML-DSA signature with the empty context.
   *
   * @param key the key name
   * @param keyVersion the key version to sign with
   * @param input the message
   * @return the raw signature: the response's {@code vault:v<keyVersion>:<base64>} decoded, with
   *     any {@code key_version} reported equal to {@code keyVersion}
   */
  public byte[] sign(String key, int keyVersion, byte[] input) {
    var fields = new LinkedHashMap<String, Object>();
    fields.put("input", Base64.getEncoder().encodeToString(input));
    fields.put(KEY_VERSION, keyVersion);
    var data = client.data(POST, path("sign", key), fields, Json::parse, "a signature");
    var prefix = "vault:v" + keyVersion + ":";
    var signature =
        data.string("signature")
            .filter(text -> text.startsWith(prefix))
            .map(text -> decode(text.substring(prefix.length())))
            .orElse(NONE);
    var reported = data.integer(KEY_VERSION);
    if (signature.length == 0 || (reported.isPresent() && reported.getAsLong() != keyVersion)) {
      throw client.malformed("a signature");
    }
    return signature;
  }

  /**
   * The key version of a Transit ciphertext.
   *
   * @param ciphertext the text to read
   * @return {@code N} of a {@code vault:v<N>:<base64>} ciphertext with {@code N} from 1 to
   *     999999999, or empty if {@code ciphertext} is not one
   */
  public static OptionalInt ciphertextVersion(String ciphertext) {
    var matcher = CIPHERTEXT.matcher(ciphertext);
    return matcher.matches()
        ? OptionalInt.of(Integer.parseInt(matcher.group(1)))
        : OptionalInt.empty();
  }

  private String path(String operation, String key) {
    return mount
        + "/"
        + operation
        + "/"
        + OpenBaoClient.checked("key", Objects.requireNonNull(key, "key"), OpenBaoClient.NAME);
  }

  /** The decoded bytes if {@code encoded} is canonical standard base64, else empty. */
  private static byte[] decode(String encoded) {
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

  private static String encode(byte[] bytes) {
    return Base64.getEncoder().encodeToString(bytes);
  }

  @Override
  public String toString() {
    return "Transit[" + mount + "]";
  }
}
