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
package org.jwcarman.bulla.internal.engine;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.ConfigFixtures;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.internal.crypto.EntropyRandom;
import org.jwcarman.bulla.internal.crypto.TestCiphers;
import org.jwcarman.bulla.internal.sig.MlDsaScheme;
import org.jwcarman.bulla.internal.wrappers.MlKemKeyWrapper;
import org.jwcarman.bulla.internal.wrappers.SeededWrappers;

/**
 * Proves that the algorithm SPIs changed no byte of an envelope sealed with the built-ins. The
 * fixture {@code fixtures/pre-spi-envelopes.txt} was captured from the code before the change
 * (commit b90d35e) with the same deterministic entropy, a LOCAL key, an ML-DSA-65 key pair
 * generated from a fixed seed and hedged signing with all-zero randomness (FIPS 204's deterministic
 * variant). Its two signed envelopes were captured again, the same way, when the writer signature
 * moved into a trailer that covers the body (Task 29); the unsigned ones are unchanged. All four
 * were captured again, the same way, when the built-in cipher ids were renamed to name their hash
 * ({@code AES-256-GCM-SHA256}, {@code ChaCha20-Poly1305-SHA256}): only {@code enc} and the bytes
 * derived from it changed. And again when {@code commit} and {@code hdrMac} became {@code bytes8}
 * fields: each header is 2 bytes longer, and only the bytes that depend on the data section's
 * encoding changed.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ByteIdentityTest {

  private static final Context CTX = Context.of("table", "patients", "id", "42");
  private static final KeyConfig KEY = ConfigFixtures.local("a");
  private static final Entropy ZEROS = out -> Arrays.fill(out, (byte) 0);
  private static final List<CheckedCipher> BOTH = List.of(TestCiphers.AES, TestCiphers.CHACHA);

  private static Map<String, String> fixture;
  private static Identity identity;
  private static IdentityKey signerConfig;

  @BeforeAll
  static void load() throws Exception {
    try (InputStream in =
        ByteIdentityTest.class.getResourceAsStream("/fixtures/pre-spi-envelopes.txt")) {
      fixture =
          new String(in.readAllBytes(), StandardCharsets.US_ASCII)
              .lines()
              .collect(
                  Collectors.toMap(
                      line -> line.substring(0, line.lastIndexOf(' ')),
                      line -> line.substring(line.lastIndexOf(' ') + 1)));
    }
    var generator = KeyPairGenerator.getInstance("ML-DSA-65");
    generator.initialize(new NamedParameterSpec("ML-DSA-65"), fixed((byte) 5));
    KeyPair pair = generator.generateKeyPair();
    identity = ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-65", pair);
    signerConfig = identity.keys().getFirst();
  }

  private static SecureRandom fixed(byte value) {
    return new EntropyRandom(out -> Arrays.fill(out, value));
  }

  /** The entropy the capture used: an incrementing byte counter. */
  private static Entropy counter(int start) {
    int[] next = {start};
    return out -> {
      for (int i = 0; i < out.length; i++) {
        out[i] = (byte) next[0]++;
      }
    };
  }

  private static byte[] seal(CheckedCipher cipher, boolean signed, List<CheckedCipher> allowed) {
    var scheme = MlDsaScheme.mlDsa65(ZEROS);
    var trusted =
        new TrustedSigner(
            identity.name(),
            true,
            true,
            signerConfig,
            scheme.maxSignatureLength(),
            scheme.verifier(signerConfig.publicKey()),
            Optional.of(scheme.signer(signerConfig.privateKey().orElseThrow())));
    var builtins =
        new Algorithms.Catalog(
            List.of(
                SeededWrappers.local(counter(0x40)),
                new MlKemKeyWrapper.Kem768(),
                new MlKemKeyWrapper.Kem1024()),
            List.of(TestCiphers.AES.cipher(), TestCiphers.CHACHA.cipher()),
            List.of(MlDsaScheme.mlDsa44(), scheme, MlDsaScheme.mlDsa87()));
    var algorithms =
        Algorithms.of(
            builtins,
            new Algorithms.Discovery(List::of, List::of, List::of),
            new Algorithms.Catalog(List.of(), List.of(), List.of()),
            new Algorithms.Names(Set.of(), Set.of(), Set.of()));
    var policy =
        new Policy(
            "test",
            SeededEngines.refs(List.of(KEY)),
            List.of(trusted),
            new Seal(cipher, 4096, List.of(KEY), signed ? Optional.of(trusted) : Optional.empty()),
            new Forbidden(Set.of(), Set.of()),
            allowed,
            algorithms::wrapper);
    SignAs signAs = signed ? new SignAs.Identity(identity.name()) : new SignAs.None();
    return new Engine(policy, algorithms, counter(0x10)).seal(plaintext(), CTX, signAs);
  }

  private static byte[] plaintext() {
    byte[] bytes = new byte[10000];
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = (byte) (i * 31 + 7);
    }
    return bytes;
  }

  @ParameterizedTest(name = "{0} {1}")
  @CsvSource({
    "AES-256-GCM-SHA256, unsigned",
    "AES-256-GCM-SHA256, signed",
    "ChaCha20-Poly1305-SHA256, unsigned",
    "ChaCha20-Poly1305-SHA256, signed"
  })
  void built_in_envelopes_are_byte_identical(String cipher, String signing) {
    byte[] envelope = seal(TestCiphers.of(cipher), signing.equals("signed"), BOTH);

    assertThat(HexFormat.of().formatHex(envelope)).isEqualTo(fixture.get(cipher + " " + signing));
  }

  @ParameterizedTest(name = "{0} {1}")
  @CsvSource({
    "AES-256-GCM-SHA256, unsigned",
    "AES-256-GCM-SHA256, signed",
    "ChaCha20-Poly1305-SHA256, unsigned",
    "ChaCha20-Poly1305-SHA256, signed"
  })
  void envelopes_sealed_before_the_change_still_open(String cipher, String signing) {
    var bulla = Bulla.builder().deployment("test").key(KEY).signer(identity).build();
    byte[] envelope = HexFormat.of().parseHex(fixture.get(cipher + " " + signing));

    var opened = bulla.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope));

    assertThat(opened.value()).isEqualTo(plaintext());
    assertThat(opened.provenance())
        .isEqualTo(
            signing.equals("signed")
                ? new Provenance.Signed("writer", "writer-sid", "ML-DSA-65")
                : new Provenance.Unsigned());
  }

  @Test
  void leaving_the_data_cipher_aes_gcm_out_leaves_slot_and_signature_bytes_unchanged() {
    byte[] both = seal(TestCiphers.CHACHA, true, BOTH);
    byte[] chachaOnly = seal(TestCiphers.CHACHA, true, List.of(TestCiphers.CHACHA));

    assertThat(chachaOnly).isEqualTo(both);
    assertThat(HexFormat.of().formatHex(chachaOnly))
        .isEqualTo(fixture.get("ChaCha20-Poly1305-SHA256 signed"));
  }

  @Test
  void the_key_layer_ignores_cipher_configuration_when_opening() {
    var bulla =
        Bulla.builder()
            .deployment("test")
            .key(KEY)
            .signer(identity)
            .allowCipher("ChaCha20-Poly1305-SHA256")
            .sealCipher("ChaCha20-Poly1305-SHA256")
            .build();
    byte[] envelope = HexFormat.of().parseHex(fixture.get("ChaCha20-Poly1305-SHA256 signed"));

    assertThat(bulla.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope)).provenance())
        .isEqualTo(new Provenance.Signed("writer", "writer-sid", "ML-DSA-65"));
  }
}
