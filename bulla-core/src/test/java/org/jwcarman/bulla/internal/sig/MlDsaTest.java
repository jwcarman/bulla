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
package org.jwcarman.bulla.internal.sig;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.internal.format.Hex;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class MlDsaTest {

  private static final byte[] MSG = {1, 2, 3, 4, 5};
  private static final Map<String, KeyPair> PAIRS = new HashMap<>();

  @BeforeAll
  static void generateKeyPairs() {
    for (String alg : List.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")) {
      PAIRS.put(alg, fresh(alg));
    }
  }

  private static KeyPair fresh(String alg) {
    try {
      return KeyPairGenerator.getInstance(alg).generateKeyPair();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static KeyPair pair(String alg) {
    return PAIRS.get(alg);
  }

  /**
   * JDK 25 probe findings that MlDsa relies on, pinned so a JDK change is noticed:
   *
   * <ul>
   *   <li>{@code Signature.getInstance("ML-DSA-xx")} (per parameter set) rejects a key of another
   *       parameter set with InvalidKeyException; the generic "ML-DSA" name accepts any, so the
   *       per-set name is used to make {@code alg} authoritative.
   *   <li>Signing is randomized (hedged) by default, with the lengths below.
   *   <li>A wrong-length signature makes {@code verify} throw SignatureException; a right-length
   *       forgery returns false.
   *   <li>The JDK signature is pure ML-DSA with the empty context: it verifies under OpenSSL's pure
   *       ML-DSA verify (checked once with Python cryptography 51) and the Python signature in the
   *       fixture below verifies here.
   * </ul>
   */
  @Nested
  class Probe_findings {

    @ParameterizedTest
    @CsvSource({"ML-DSA-44, 2420", "ML-DSA-65, 3309", "ML-DSA-87, 4627"})
    void signature_lengths_are_the_fips_204_sizes(String alg, int length) {
      assertThat(MlDsa.sign(alg, pair(alg).getPrivate(), MSG)).hasSize(length);
    }

    @Test
    void the_per_parameter_set_name_refuses_a_key_of_another_set() throws NoSuchAlgorithmException {
      var wrongKey = pair("ML-DSA-44").getPrivate();
      var signature = Signature.getInstance("ML-DSA-65");

      assertThatThrownBy(() -> signature.initSign(wrongKey))
          .isExactlyInstanceOf(InvalidKeyException.class);
    }

    @Test
    void the_jdk_verifies_a_pure_empty_context_signature_made_by_openssl()
        throws IOException, GeneralSecurityException {
      List<String> lines;
      try (var in = MlDsaTest.class.getResourceAsStream("/sig/ml-dsa-44-python-kat.txt")) {
        lines = new String(in.readAllBytes(), StandardCharsets.US_ASCII).lines().toList();
      }
      var spki = Hex.decode(lines.get(0));
      var message = Hex.decode(lines.get(1));
      var signature = Hex.decode(lines.get(2));
      PublicKey key =
          KeyFactory.getInstance("ML-DSA-44").generatePublic(new X509EncodedKeySpec(spki));

      assertThat(MlDsa.verify("ML-DSA-44", key, message, signature)).isTrue();
    }
  }

  @Nested
  class Sign_and_verify {

    @ParameterizedTest
    @ValueSource(strings = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
    void a_signature_verifies(String alg) {
      var keys = pair(alg);
      var sig = MlDsa.sign(alg, keys.getPrivate(), MSG);

      assertThat(MlDsa.verify(alg, keys.getPublic(), MSG, sig)).isTrue();
    }

    @Test
    void signing_is_randomized_and_both_signatures_verify() {
      var keys = pair("ML-DSA-65");
      var first = MlDsa.sign("ML-DSA-65", keys.getPrivate(), MSG);
      var second = MlDsa.sign("ML-DSA-65", keys.getPrivate(), MSG);

      assertThat(first).isNotEqualTo(second);
      assertThat(MlDsa.verify("ML-DSA-65", keys.getPublic(), MSG, first)).isTrue();
      assertThat(MlDsa.verify("ML-DSA-65", keys.getPublic(), MSG, second)).isTrue();
    }

    @Test
    void signing_with_a_key_of_another_parameter_set_fails() {
      var wrongKey = pair("ML-DSA-44").getPrivate();

      assertThatThrownBy(() -> MlDsa.sign("ML-DSA-65", wrongKey, MSG))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("ML-DSA signing failed");
    }
  }

  @Nested
  class Verify_returns_false_and_never_throws {

    private final KeyPair keys = pair("ML-DSA-65");
    private final byte[] sig = MlDsa.sign("ML-DSA-65", keys.getPrivate(), MSG);

    @Test
    void for_a_different_message() {
      assertThat(MlDsa.verify("ML-DSA-65", keys.getPublic(), new byte[] {9}, sig)).isFalse();
    }

    @Test
    void for_a_flipped_signature_bit() {
      var edited = sig.clone();
      edited[100] ^= 1;

      assertThat(MlDsa.verify("ML-DSA-65", keys.getPublic(), MSG, edited)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 3308, 3310, 4627})
    void for_a_wrong_length_signature(int length) {
      var wrongLength = Arrays.copyOf(sig, length);

      assertThat(MlDsa.verify("ML-DSA-65", keys.getPublic(), MSG, wrongLength)).isFalse();
    }

    @Test
    void for_another_signers_key() {
      var other = fresh("ML-DSA-65");

      assertThat(MlDsa.verify("ML-DSA-65", other.getPublic(), MSG, sig)).isFalse();
    }

    @Test
    void for_a_key_of_another_parameter_set() {
      assertThat(MlDsa.verify("ML-DSA-65", pair("ML-DSA-44").getPublic(), MSG, sig)).isFalse();
    }

    @Test
    void for_an_unknown_algorithm() {
      assertThat(MlDsa.verify("ML-DSA-99", keys.getPublic(), MSG, sig)).isFalse();
    }

    @Test
    void for_a_public_key_that_is_not_ml_dsa() throws NoSuchAlgorithmException {
      var rsa = KeyPairGenerator.getInstance("RSA").generateKeyPair();

      assertThat(MlDsa.verify("ML-DSA-65", rsa.getPublic(), MSG, sig)).isFalse();
    }
  }

  @Nested
  class Key_fit {

    @ParameterizedTest
    @CsvSource({
      "ML-DSA-44,ML-DSA-44,true",
      "ML-DSA-65,ML-DSA-65,true",
      "ML-DSA-87,ML-DSA-87,true",
      "ML-DSA-65,ML-DSA-44,false",
      "ML-DSA-44,ML-DSA-87,false"
    })
    void a_public_key_fits_only_its_own_parameter_set(String keyAlg, String alg, boolean fits) {
      assertThat(MlDsa.acceptsPublicKey(alg, pair(keyAlg).getPublic())).isEqualTo(fits);
    }

    @ParameterizedTest
    @CsvSource({
      "ML-DSA-44,ML-DSA-44,true",
      "ML-DSA-65,ML-DSA-65,true",
      "ML-DSA-87,ML-DSA-87,true",
      "ML-DSA-65,ML-DSA-44,false",
      "ML-DSA-44,ML-DSA-87,false"
    })
    void a_private_key_fits_only_its_own_parameter_set(String keyAlg, String alg, boolean fits) {
      assertThat(MlDsa.acceptsPrivateKey(alg, pair(keyAlg).getPrivate())).isEqualTo(fits);
    }
  }

  @Nested
  class Supported_algorithms {

    @ParameterizedTest
    @ValueSource(strings = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
    void are_the_three_fips_204_sets(String alg) {
      assertThat(MlDsa.isSupported(alg)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"ML-DSA", "ML-DSA-99", "ed25519", ""})
    void exclude_everything_else(String alg) {
      assertThat(MlDsa.isSupported(alg)).isFalse();
    }
  }
}
