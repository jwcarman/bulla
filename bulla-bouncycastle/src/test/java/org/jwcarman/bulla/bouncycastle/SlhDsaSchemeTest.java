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
package org.jwcarman.bulla.bouncycastle;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.Provider;
import java.security.Security;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.spi.SignatureScheme;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SlhDsaSchemeTest {

  private static final byte[] MESSAGE = "bulla".getBytes(StandardCharsets.US_ASCII);

  static Stream<Arguments> sigGen() {
    return Records.read(Schemes.SIGGEN).stream()
        .map(record -> Arguments.of(record.get("alg"), record));
  }

  static Stream<Arguments> sigVer() {
    return Records.read(Schemes.SIGVER).stream()
        .map(record -> Arguments.of(record.get("alg"), record.get("tcId"), record));
  }

  static Stream<String> algs() {
    return Schemes.discovered().stream().map(SignatureScheme::alg);
  }

  @Nested
  class Registration {

    @Test
    void every_parameter_set_is_discovered_once() {
      assertThat(algs())
          .containsExactlyInAnyOrder(
              "SLH-DSA-SHA2-128s",
              "SLH-DSA-SHA2-128f",
              "SLH-DSA-SHA2-192s",
              "SLH-DSA-SHA2-192f",
              "SLH-DSA-SHA2-256s",
              "SLH-DSA-SHA2-256f",
              "SLH-DSA-SHAKE-128s",
              "SLH-DSA-SHAKE-128f",
              "SLH-DSA-SHAKE-192s",
              "SLH-DSA-SHAKE-192f",
              "SLH-DSA-SHAKE-256s",
              "SLH-DSA-SHAKE-256f");
    }

    @ParameterizedTest
    @CsvSource({
      "SLH-DSA-SHA2-128s, 7856",
      "SLH-DSA-SHA2-128f, 17088",
      "SLH-DSA-SHA2-192s, 16224",
      "SLH-DSA-SHA2-192f, 35664",
      "SLH-DSA-SHA2-256s, 29792",
      "SLH-DSA-SHA2-256f, 49856",
      "SLH-DSA-SHAKE-128s, 7856",
      "SLH-DSA-SHAKE-128f, 17088",
      "SLH-DSA-SHAKE-192s, 16224",
      "SLH-DSA-SHAKE-192f, 35664",
      "SLH-DSA-SHAKE-256s, 29792",
      "SLH-DSA-SHAKE-256f, 49856"
    })
    void the_maximum_signature_length_is_the_fips_205_size(String alg, int length) {
      assertThat(Schemes.byAlg(alg).maxSignatureLength())
          .isEqualTo(length)
          .isLessThanOrEqualTo(65517);
    }

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.SlhDsaSchemeTest#algs")
    void the_id_carries_no_hash_suffix(String alg) {
      // A SignatureScheme declares no SuiteHash, so its id names none.
      assertThat(alg).startsWith("SLH-DSA-").doesNotEndWith("-SHA256").doesNotEndWith("-SHA384");
    }

    @Test
    void the_ids_are_constants_of_the_nested_classes() {
      assertThat(new SlhDsaScheme.Sha2Small128().alg()).isEqualTo(SlhDsaScheme.Sha2Small128.ALG);
      assertThat(new SlhDsaScheme.ShakeFast256().alg()).isEqualTo(SlhDsaScheme.ShakeFast256.ALG);
    }

    @ParameterizedTest
    @MethodSource("org.jwcarman.bulla.bouncycastle.SlhDsaSchemeTest#algs")
    void needs_no_provider(String alg) {
      assertThatCode(Schemes.byAlg(alg)::checkAvailable).doesNotThrowAnyException();
    }

    @Test
    void loading_and_using_every_scheme_registers_no_provider() {
      List<Provider> before = List.of(Security.getProviders());

      for (SignatureScheme scheme : Schemes.discovered()) {
        var alg = scheme.alg();
        scheme.verifier(Schemes.publicKey(alg)).verify(MESSAGE, new byte[1]);
      }
      var scheme = Schemes.byAlg("SLH-DSA-SHAKE-128f");
      byte[] signature = scheme.signer(Schemes.privateKey(scheme.alg())).sign(MESSAGE);

      assertThat(signature).hasSize(17088);
      assertThat(Security.getProviders()).containsExactlyElementsOf(before);
    }

    @Test
    void describes_itself_without_key_material() {
      var scheme = Schemes.byAlg("SLH-DSA-SHA2-128s");

      assertThat(scheme).hasToString("SLH-DSA-SHA2-128s");
      assertThat(scheme.signer(Schemes.privateKey(scheme.alg())))
          .hasToString("Signer[SLH-DSA-SHA2-128s]");
      assertThat(scheme.verifier(Schemes.publicKey(scheme.alg())))
          .hasToString("Verifier[SLH-DSA-SHA2-128s]");
    }
  }

  @Nested
  class Known_answers {

    @ParameterizedTest(name = "{0}")
    @MethodSource("org.jwcarman.bulla.bouncycastle.SlhDsaSchemeTest#sigGen")
    void deterministic_signing_matches_acvp(String alg, Map<String, String> record) {
      var scheme = Schemes.byAlg(alg).deterministic();
      byte[] message = Records.hex(record.get("message"));
      byte[] expected = Records.hex(record.get("signature"));

      byte[] signature = scheme.signer(Records.hex(record.get("sk"))).sign(message);

      assertThat(signature).isEqualTo(expected).hasSize(scheme.maxSignatureLength());
      assertThat(scheme.verifier(Records.hex(record.get("pk"))).verify(message, expected)).isTrue();
    }

    @ParameterizedTest(name = "{0} tcId {1}")
    @MethodSource("org.jwcarman.bulla.bouncycastle.SlhDsaSchemeTest#sigVer")
    void verification_matches_acvp(String alg, String tcId, Map<String, String> record) {
      var verifier = Schemes.byAlg(alg).verifier(Records.hex(record.get("pk")));

      boolean valid =
          verifier.verify(Records.hex(record.get("message")), Records.hex(record.get("signature")));

      assertThat(valid)
          .as(record.get("reason"))
          .isEqualTo(Boolean.parseBoolean(record.get("testPassed")));
    }

    @Test
    void the_sigver_cases_include_both_outcomes() {
      assertThat(Records.read(Schemes.SIGVER))
          .extracting(record -> record.get("testPassed"))
          .contains("true", "false");
    }
  }

  @Nested
  class Hedged_signing {

    @Test
    void signatures_are_randomized_and_verify() {
      var scheme = Schemes.byAlg("SLH-DSA-SHAKE-128f");
      var signer = scheme.signer(Schemes.privateKey(scheme.alg()));
      var verifier = scheme.verifier(Schemes.publicKey(scheme.alg()));

      byte[] first = signer.sign(MESSAGE);
      byte[] second = signer.sign(MESSAGE);

      assertThat(first).isNotEqualTo(second).hasSize(scheme.maxSignatureLength());
      assertThat(verifier.verify(MESSAGE, first)).isTrue();
      assertThat(verifier.verify(MESSAGE, second)).isTrue();
    }
  }

  @Nested
  class Refusals {

    private final SlhDsaScheme scheme = Schemes.byAlg("SLH-DSA-SHA2-128f");
    private final byte[] signature = scheme.signer(Schemes.privateKey(scheme.alg())).sign(MESSAGE);

    @Test
    void a_flipped_signature_byte_fails() {
      byte[] flipped = signature.clone();
      flipped[flipped.length / 2] ^= 1;

      assertThat(scheme.verifier(Schemes.publicKey(scheme.alg())).verify(MESSAGE, flipped))
          .isFalse();
    }

    @Test
    void a_wrong_public_key_fails() {
      byte[] other = Schemes.publicKey(scheme.alg());
      other[other.length - 1] ^= 1;

      assertThat(scheme.verifier(other).verify(MESSAGE, signature)).isFalse();
    }

    @Test
    void another_message_fails() {
      var verifier = scheme.verifier(Schemes.publicKey(scheme.alg()));

      assertThat(verifier.verify(new byte[] {1}, signature)).isFalse();
    }

    @Test
    void a_signature_of_the_wrong_length_fails_without_throwing() {
      var verifier = scheme.verifier(Schemes.publicKey(scheme.alg()));

      assertThat(verifier.verify(MESSAGE, Arrays.copyOf(signature, signature.length - 1)))
          .isFalse();
      assertThat(verifier.verify(MESSAGE, new byte[0])).isFalse();
    }

    @Test
    void a_public_key_of_the_wrong_length_is_refused() {
      byte[] key = new byte[33];

      assertThatThrownBy(() -> scheme.verifier(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("SLH-DSA-SHA2-128f public key must be the raw 32-byte encoding");
    }

    @Test
    void a_private_key_of_the_wrong_length_is_refused() {
      byte[] key = new byte[32];

      assertThatThrownBy(() -> scheme.signer(key))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("SLH-DSA-SHA2-128f private key must be the raw 64-byte encoding");
    }
  }
}
