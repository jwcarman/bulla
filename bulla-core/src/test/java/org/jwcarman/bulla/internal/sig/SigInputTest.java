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
import static org.junit.jupiter.params.provider.Arguments.argumentSet;

import java.util.Arrays;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.internal.crypto.SuiteHash;
import org.jwcarman.bulla.internal.format.Hex;
import org.jwcarman.bulla.internal.header.DataSection;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SigInputTest {

  private static final byte[] CTX = Hex.decode("010001000674656e616e74000461636d65");
  private static final byte[] BODY = filled(32, 0x33);

  private static byte[] filled(int length, int value) {
    byte[] bytes = new byte[length];
    Arrays.fill(bytes, (byte) value);
    return bytes;
  }

  private static DataSection data(int frameSize, String cipher, byte[] prefix, byte[] commit) {
    return new DataSection(1, cipher, frameSize, prefix, commit);
  }

  private static DataSection baseData() {
    return data(65536, "AES-256-GCM-SHA256", filled(7, 0x11), filled(32, 0x22));
  }

  private static SigInput input(
      String deployment, String sigAlg, String sid, DataSection data, byte[] ctxBytes) {
    return new SigInput(deployment, sigAlg, sid, data, ctxBytes, SuiteHash.SHA_256);
  }

  private static byte[] base() {
    return input("prod", "ML-DSA-65", "signer-1", baseData(), CTX).withBodyHash(BODY);
  }

  @Test
  void matches_the_independently_computed_value() {
    assertThat(Hex.encode(base()))
        .isEqualTo(
            "0a62756c6c612f736967310470726f64094d4c2d4453412d3635087369676e65722d310112414553"
                + "2d3235362d47434d2d5348413235360001000011111111111111202222222222222222222222222222"
                + "2222222222222222222222222222222222220011010001000674656e616e74000461636d65"
                + "3333333333333333333333333333333333333333333333333333333333333333");
  }

  static Stream<Arguments> every_input_changes_the_output() {
    return Stream.of(
        argumentSet(
            "deployment",
            input("stage", "ML-DSA-65", "signer-1", baseData(), CTX).withBodyHash(BODY)),
        argumentSet(
            "sigAlg", input("prod", "ML-DSA-87", "signer-1", baseData(), CTX).withBodyHash(BODY)),
        argumentSet(
            "sid", input("prod", "ML-DSA-65", "signer-2", baseData(), CTX).withBodyHash(BODY)),
        argumentSet(
            "context",
            input("prod", "ML-DSA-65", "signer-1", baseData(), new byte[] {1, 0, 0})
                .withBodyHash(BODY)),
        argumentSet(
            "frameSize",
            input(
                    "prod",
                    "ML-DSA-65",
                    "signer-1",
                    data(4096, "AES-256-GCM-SHA256", filled(7, 0x11), filled(32, 0x22)),
                    CTX)
                .withBodyHash(BODY)),
        argumentSet(
            "enc",
            input(
                    "prod",
                    "ML-DSA-65",
                    "signer-1",
                    data(65536, "ChaCha20-Poly1305-SHA256", filled(7, 0x11), filled(32, 0x22)),
                    CTX)
                .withBodyHash(BODY)),
        argumentSet(
            "noncePrefix",
            input(
                    "prod",
                    "ML-DSA-65",
                    "signer-1",
                    data(65536, "AES-256-GCM-SHA256", filled(7, 0x12), filled(32, 0x22)),
                    CTX)
                .withBodyHash(BODY)),
        argumentSet(
            "commit",
            input(
                    "prod",
                    "ML-DSA-65",
                    "signer-1",
                    data(65536, "AES-256-GCM-SHA256", filled(7, 0x11), filled(32, 0x23)),
                    CTX)
                .withBodyHash(BODY)),
        argumentSet(
            "bodyHash",
            input("prod", "ML-DSA-65", "signer-1", baseData(), CTX)
                .withBodyHash(filled(32, 0x34))));
  }

  @ParameterizedTest
  @MethodSource
  void every_input_changes_the_output(byte[] variant) {
    assertThat(variant).isNotEqualTo(base());
  }

  @Test
  void the_same_inputs_give_the_same_bytes() {
    assertThat(base()).isEqualTo(base());
  }

  @Test
  void a_prefix_built_once_completes_to_the_same_bytes() {
    var input = input("prod", "ML-DSA-65", "signer-1", baseData(), CTX);

    assertThat(input.withBodyHash(BODY)).isEqualTo(base());
    assertThat(input.withBodyHash(BODY)).isEqualTo(base());
  }

  @Test
  void to_string_shows_only_the_length() {
    assertThat(input("prod", "ML-DSA-65", "signer-1", baseData(), CTX))
        .hasToString("SigInput[118 bytes]");
  }
}
