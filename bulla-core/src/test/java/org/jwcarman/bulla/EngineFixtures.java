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
package org.jwcarman.bulla;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.KeyPair;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.spi.KeySettings;

/** Keys, signers and assertions shared by the seal and open tests. */
final class EngineFixtures {

  static final String OPEN_FAILURE = "envelope could not be opened";
  static final Context CTX = Context.of("table", "patients", "id", "42");
  static final Context OTHER_CTX = Context.of("table", "patients", "id", "43");
  static final String DEPLOYMENT = "test";
  static final int FRAME_SIZE = 65_536;

  static final KeyPair DSA_65 = ConfigFixtures.pair("ML-DSA-65");
  static final KeyPair DSA_65_OTHER = ConfigFixtures.pair("ML-DSA-65");
  static final KeyPair DSA_44 = ConfigFixtures.pair("ML-DSA-44");
  static final KeyPair KEM_768 = ConfigFixtures.pair("ML-KEM-768");
  static final KeyPair KEM_1024 = ConfigFixtures.pair("ML-KEM-1024");

  private static final int SPKI_PREFIX = 22;

  private EngineFixtures() {}

  /** The signer {@code writer} with sid {@code writer-sid}, ML-DSA-65. */
  static Identity writer() {
    return ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-65", DSA_65);
  }

  /** The identity {@code writer} as a reader trusts it: the same key, public only. */
  static Identity writerVerifier() {
    return ConfigFixtures.verifyOnly("writer", "writer-sid", "ML-DSA-65", DSA_65);
  }

  /** A full (sealing and opening) ML-KEM key. */
  static KeyConfig kem(String name, String alg, KeyPair pair) {
    return kemKey(
        name,
        alg,
        Map.of(
            "public-key", rawPublic(pair),
            "private-key", Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded())));
  }

  /** A writer-only ML-KEM key: public key only. */
  static KeyConfig kemWriterOnly(String name, String alg, KeyPair pair) {
    return kemKey(name, alg, Map.of("public-key", rawPublic(pair)));
  }

  private static KeyConfig kemKey(String name, String alg, Map<String, String> settings) {
    return new KeyConfig(
        name,
        alg,
        name + "-kid",
        KeyState.ACTIVE,
        Optional.empty(),
        List.of(),
        KeySettings.of(settings));
  }

  private static String rawPublic(KeyPair pair) {
    var spki = pair.getPublic().getEncoded();
    return Base64.getEncoder().encodeToString(Arrays.copyOfRange(spki, SPKI_PREFIX, spki.length));
  }

  static KeyConfig withSignatures(KeyConfig key, SignaturePolicy signatures) {
    return new KeyConfig(
        key.name(),
        key.alg(),
        key.kid(),
        key.state(),
        Optional.of(signatures),
        key.equivalents(),
        key.settings());
  }

  static KeyConfig withState(KeyConfig key, KeyState state) {
    return new KeyConfig(
        key.name(),
        key.alg(),
        key.kid(),
        state,
        key.signatures(),
        key.equivalents(),
        key.settings());
  }

  /** A builder with the test deployment. */
  static BullaBuilder builder() {
    return Bulla.builder().deployment(DEPLOYMENT);
  }

  /** Returns {@code size} bytes of a fixed, non-trivial pattern. */
  static byte[] plaintext(int size) {
    byte[] bytes = new byte[size];
    for (int i = 0; i < size; i++) {
      bytes[i] = (byte) (i * 31 + 7);
    }
    return bytes;
  }

  /**
   * Asserts a refusal from parsing a part: the generic one, or, when the input is a whole other
   * part (a stored header or body where an envelope was expected, say), the one that names the
   * part.
   */
  static void assertParseRefusal(Throwable thrown) {
    assertThat(thrown).isExactlyInstanceOf(RefusedException.class).hasNoCause();
    if (!thrown.getMessage().startsWith("this is a ")) {
      assertThat(thrown).hasMessage(OPEN_FAILURE);
    }
  }

  /**
   * Asserts that the bytes are refused: when parsed as an envelope (generically, or naming the part
   * they are instead), or, if they parse, generically when opened.
   *
   * @return true if the bytes parsed and the failure came from {@code open}
   */
  static boolean assertOpenFails(Bulla bulla, byte[] envelope, Context ctx) {
    Envelope parsed;
    try {
      parsed = Envelope.fromBytes(envelope);
    } catch (RefusedException e) {
      assertParseRefusal(e);
      return false;
    }
    assertThatThrownBy(() -> Ops.open(bulla, parsed, ctx))
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage(OPEN_FAILURE)
        .hasNoCause();
    return true;
  }
}
