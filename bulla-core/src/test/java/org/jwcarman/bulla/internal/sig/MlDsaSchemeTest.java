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
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.jwcarman.bulla.ConfigFixtures.rawPublic;
import static org.jwcarman.bulla.ConfigFixtures.seed;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.NoSuchAlgorithmException;
import java.security.Signature;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.ConfigFixtures;
import org.jwcarman.bulla.HiddenAlgorithm;
import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.internal.format.Hex;
import org.jwcarman.bulla.spi.SignatureScheme;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
@Isolated("Missing_service hides ML-DSA from the JVM-wide security provider list")
class MlDsaSchemeTest {

  private static final byte[] MSG = {1, 2, 3, 4, 5};
  private static final Map<String, KeyPair> PAIRS = new HashMap<>();
  private static final Entropy ZEROS = out -> Arrays.fill(out, (byte) 0);

  @BeforeAll
  static void generateKeyPairs() {
    for (String alg : List.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")) {
      PAIRS.put(alg, ConfigFixtures.pair(alg));
    }
  }

  private static SignatureScheme scheme(String alg) {
    return switch (alg) {
      case "ML-DSA-44" -> MlDsaScheme.mlDsa44();
      case "ML-DSA-65" -> MlDsaScheme.mlDsa65();
      default -> MlDsaScheme.mlDsa87();
    };
  }

  private static SignatureScheme.Signer signer(String alg) {
    return scheme(alg).signer(seed(PAIRS.get(alg)));
  }

  private static SignatureScheme.Verifier verifier(String alg) {
    return scheme(alg).verifier(rawPublic(PAIRS.get(alg)));
  }

  /**
   * JDK 25 probe findings that MlDsaScheme relies on, pinned so a JDK change is noticed: the
   * encodings are fixed prefixes plus the raw key or seed; the per-set Signature refuses a key of
   * another set; the signature is pure ML-DSA with the empty context (the Python signature in the
   * fixture verifies here).
   */
  @Nested
  class Probe_findings {

    @ParameterizedTest
    @CsvSource({
      "ML-DSA-44, 30820532300b06096086480165030403110382052100, 3034020100300b060960864801650304031104228020",
      "ML-DSA-65, 308207b2300b0609608648016503040312038207a100, 3034020100300b060960864801650304031204228020",
      "ML-DSA-87, 30820a32300b060960864801650304031303820a2100, 3034020100300b060960864801650304031304228020"
    })
    void the_jdk_encodings_are_a_fixed_prefix_and_the_raw_key_or_seed(
        String alg, String spkiPrefix, String pkcs8Prefix) {
      var pair = PAIRS.get(alg);
      var spki = pair.getPublic().getEncoded();
      var pkcs8 = pair.getPrivate().getEncoded();

      assertThat(HexFormat.of().formatHex(spki, 0, 22)).isEqualTo(spkiPrefix);
      assertThat(pkcs8).hasSize(54);
      assertThat(HexFormat.of().formatHex(pkcs8, 0, 22)).isEqualTo(pkcs8Prefix);
    }

    @Test
    void the_per_parameter_set_name_refuses_a_key_of_another_set() throws NoSuchAlgorithmException {
      var wrongKey = PAIRS.get("ML-DSA-44").getPrivate();
      var signature = Signature.getInstance("ML-DSA-65");

      assertThatThrownBy(() -> signature.initSign(wrongKey))
          .isExactlyInstanceOf(InvalidKeyException.class);
    }

    @Test
    void the_scheme_verifies_a_pure_empty_context_signature_made_by_python() throws IOException {
      List<String> lines;
      try (var in = MlDsaSchemeTest.class.getResourceAsStream("/sig/ml-dsa-44-python-kat.txt")) {
        lines = new String(in.readAllBytes(), StandardCharsets.US_ASCII).lines().toList();
      }
      var spki = Hex.decode(lines.get(0));
      var raw = Arrays.copyOfRange(spki, 22, spki.length);
      var message = Hex.decode(lines.get(1));
      var signature = Hex.decode(lines.get(2));

      assertThat(MlDsaScheme.mlDsa44().verifier(raw).verify(message, signature)).isTrue();
    }
  }

  @Nested
  class Description {

    @ParameterizedTest
    @CsvSource({"ML-DSA-44, 2420", "ML-DSA-65, 3309", "ML-DSA-87, 4627"})
    void alg_and_maximum_signature_length_are_the_fips_204_values(String alg, int length) {
      var scheme = scheme(alg);

      assertThat(scheme.alg()).isEqualTo(alg);
      assertThat(scheme.maxSignatureLength()).isEqualTo(length);
      assertThat(scheme).hasToString(alg);
      assertThat(signer(alg)).hasToString("Signer[" + alg + "]");
      assertThat(verifier(alg)).hasToString("Verifier[" + alg + "]");
    }
  }

  @Nested
  class Sign_and_verify {

    @ParameterizedTest
    @CsvSource({"ML-DSA-44, 2420", "ML-DSA-65, 3309", "ML-DSA-87, 4627"})
    void a_signature_has_the_fips_204_length_and_verifies(String alg, int length) {
      var sig = signer(alg).sign(MSG);

      assertThat(sig).hasSize(length);
      assertThat(verifier(alg).verify(MSG, sig)).isTrue();
    }

    @Test
    void signing_is_randomized_by_default() {
      var signer = signer("ML-DSA-65");

      assertThat(signer.sign(MSG)).isNotEqualTo(signer.sign(MSG));
    }

    @Test
    void signing_is_deterministic_with_a_fixed_entropy() {
      var signer = MlDsaScheme.mlDsa65(ZEROS).signer(seed(PAIRS.get("ML-DSA-65")));

      assertThat(signer.sign(MSG)).isEqualTo(signer.sign(MSG));
    }

    @Test
    void the_seed_test_seams_build_each_parameter_set() {
      assertThat(MlDsaScheme.mlDsa44(ZEROS).alg()).isEqualTo("ML-DSA-44");
      assertThat(MlDsaScheme.mlDsa87(ZEROS).alg()).isEqualTo("ML-DSA-87");
    }
  }

  @Nested
  class Verify_returns_false_and_never_throws {

    private final byte[] sig = signer("ML-DSA-65").sign(MSG);

    static Stream<Arguments> forgeries() {
      var sig = signer("ML-DSA-65").sign(MSG);
      var flipped = sig.clone();
      flipped[100] ^= 1;
      return Stream.of(
          Arguments.of(new byte[] {9}, sig),
          Arguments.of(MSG, flipped),
          Arguments.of(MSG, new byte[0]),
          Arguments.of(MSG, Arrays.copyOf(sig, 3308)),
          Arguments.of(MSG, Arrays.copyOf(sig, 3310)));
    }

    @ParameterizedTest
    @MethodSource("forgeries")
    void for_a_wrong_message_or_a_bad_signature(byte[] message, byte[] signature) {
      assertThat(verifier("ML-DSA-65").verify(message, signature)).isFalse();
    }

    @Test
    void for_another_signers_key() {
      var other = MlDsaScheme.mlDsa65().verifier(rawPublic(ConfigFixtures.pair("ML-DSA-65")));

      assertThat(other.verify(MSG, sig)).isFalse();
    }
  }

  @Nested
  class Key_decoding {

    @ParameterizedTest
    @CsvSource({
      "ML-DSA-44, 1311, 'ML-DSA-44 public key must be the raw 1312-byte encoding'",
      "ML-DSA-65, 1312, 'ML-DSA-65 public key must be the raw 1952-byte encoding'",
      "ML-DSA-87, 2593, 'ML-DSA-87 public key must be the raw 2592-byte encoding'"
    })
    void a_public_key_of_the_wrong_length_is_refused(String alg, int length, String message) {
      var scheme = scheme(alg);
      var key = new byte[length];

      assertThatThrownBy(() -> scheme.verifier(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(message)
          .hasNoCause();
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 31, 33, 54})
    void a_private_key_that_is_not_a_32_byte_seed_is_refused(int length) {
      var scheme = MlDsaScheme.mlDsa65();
      var key = new byte[length];

      assertThatThrownBy(() -> scheme.signer(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("ML-DSA-65 private key must be the 32-byte seed")
          .hasNoCause();
    }

    @Test
    void any_32_byte_seed_is_a_key_but_only_its_own_public_key_verifies() {
      var stranger = MlDsaScheme.mlDsa65().signer(new byte[32]);

      assertThat(verifier("ML-DSA-65").verify(MSG, stranger.sign(MSG))).isFalse();
    }
  }

  @Nested
  class Independent_known_answers {

    /** Lines of {@code fixtures/ml-dsa-seed-kat.txt}: alg, seed, public key, signature (hex). */
    static Stream<Arguments> answers() throws IOException {
      try (var in = MlDsaSchemeTest.class.getResourceAsStream("/fixtures/ml-dsa-seed-kat.txt")) {
        return new String(in.readAllBytes(), StandardCharsets.US_ASCII)
                .lines()
                .filter(line -> !line.startsWith("#"))
                .map(line -> line.split(" "))
                .map(fields -> Arguments.of(fields[0], fields[1], fields[2], fields[3]))
                .toList()
                .stream();
      }
    }

    private static final byte[] MESSAGE = "bulla".getBytes(StandardCharsets.US_ASCII);

    @ParameterizedTest(name = "{0}")
    @MethodSource("answers")
    void a_seed_gives_the_public_key_another_implementation_derives(
        String alg, String seedHex, String publicHex, String signatureHex) {
      var scheme = scheme(alg);
      var verifier = scheme.verifier(HexFormat.of().parseHex(publicHex));
      var signer = scheme.signer(HexFormat.of().parseHex(seedHex));

      assertThat(verifier.verify(MESSAGE, signer.sign(MESSAGE))).isTrue();
      assertThat(verifier.verify(MESSAGE, HexFormat.of().parseHex(signatureHex))).isTrue();
    }

    @Test
    void every_parameter_set_has_an_answer() throws IOException {
      assertThat(answers().map(arguments -> arguments.get()[0]))
          .containsExactly("ML-DSA-44", "ML-DSA-65", "ML-DSA-87");
    }
  }

  /**
   * A runtime whose provider lacks ML-DSA (BC-FIPS has none) is a configuration error naming the
   * service, never a failed verification.
   */
  @Nested
  class Missing_service {

    private static final String ML_DSA_65 = "ML-DSA-65";

    private static Object use(
        String use,
        SignatureScheme.Signer signer,
        SignatureScheme.Verifier verifier,
        byte[] signature) {
      var scheme = scheme(ML_DSA_65);
      return switch (use) {
        case "check" -> {
          scheme.checkAvailable();
          yield null;
        }
        case "verifier" -> scheme.verifier(rawPublic(PAIRS.get(ML_DSA_65)));
        case "signer" -> scheme.signer(seed(PAIRS.get(ML_DSA_65)));
        case "sign" -> signer.sign(MSG);
        default -> verifier.verify(MSG, signature);
      };
    }

    @ParameterizedTest(name = "{0} missing: {1}")
    @CsvSource({
      "KeyFactory, check",
      "Signature, check",
      "KeyFactory, verifier",
      "KeyFactory, signer",
      "Signature, sign",
      "Signature, verify"
    })
    void is_a_configuration_error_naming_the_service(String type, String use) {
      var signer = signer(ML_DSA_65);
      var verifier = verifier(ML_DSA_65);
      byte[] signature = signer.sign(MSG);

      try (var _ = HiddenAlgorithm.hide(type, ML_DSA_65)) {
        assertThatThrownBy(() -> use(use, signer, verifier, signature))
            .isExactlyInstanceOf(BullaConfigurationException.class)
            .hasMessage(
                type + " " + ML_DSA_65 + " is not available from any installed security provider")
            .hasCauseExactlyInstanceOf(NoSuchAlgorithmException.class);
      }
    }

    @ParameterizedTest
    @ValueSource(strings = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
    void the_check_passes_on_a_standard_jdk(String alg) {
      var scheme = scheme(alg);

      assertThatCode(scheme::checkAvailable).doesNotThrowAnyException();
    }
  }
}
