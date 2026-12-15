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
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.KEM_1024;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.kem;
import static org.jwcarman.bulla.EngineFixtures.plaintext;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Provenance.Signed;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.Slot;

/**
 * The built-in CNSA 2.0 suites, {@code AES-256-GCM-SHA384}, {@code LOCAL-HKDF-SHA384} and {@code
 * ML-KEM-1024-SHA384}, alone, mixed with the SHA-256 suites, and migrated onto.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class CnsaSuitesTest {

  private static final byte[] PLAINTEXT = plaintext(10_000);
  private static final KeyConfig LOCAL_256 = ConfigFixtures.local("local256");
  private static final KeyConfig LOCAL_384 =
      KeyConfig.local(
          "local384", KeyAlgs.LOCAL_HKDF_SHA384, "local384-kid", ConfigFixtures.secret());
  private static final KeyConfig KEM_256 = kem("kem256", KeyAlgs.ML_KEM_1024, KEM_1024);
  private static final KeyConfig KEM_384 = kem("kem384", KeyAlgs.ML_KEM_1024_SHA384, KEM_1024);
  private static final Identity DSA_87 =
      ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-87", ConfigFixtures.pair("ML-DSA-87"));

  private static BullaBuilder signing() {
    return builder().signer(DSA_87).sealSigner("writer");
  }

  private static void assertRoundTrip(Bulla bulla, String enc, String alg, int hashLength) {
    byte[] envelope = Ops.seal(bulla, PLAINTEXT, CTX).bytes();

    Header header = Envelopes.header(envelope);
    assertThat(header.data().enc()).isEqualTo(enc);
    assertThat(header.data().commit()).hasSize(hashLength);
    assertThat(header.hdrMac()).hasSize(hashLength);
    assertThat(header.slots()).extracting(Slot::alg).containsExactly(alg);
    assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), CTX).value()).isEqualTo(PLAINTEXT);
  }

  @Test
  void a_sha384_data_suite_with_a_sha256_slot() {
    var bulla = builder().key(LOCAL_256).sealCipher(Ciphers.AES_256_GCM_SHA384).build();

    assertRoundTrip(bulla, Ciphers.AES_256_GCM_SHA384, KeyAlgs.LOCAL_HKDF_SHA256, 48);
  }

  @Test
  void a_sha256_data_suite_with_a_local_sha384_slot() {
    var bulla = builder().key(LOCAL_384).build();

    assertRoundTrip(bulla, Ciphers.AES_256_GCM, KeyAlgs.LOCAL_HKDF_SHA384, 32);
  }

  @Test
  void a_sha256_data_suite_with_an_ml_kem_sha384_slot() {
    var bulla = signing().key(KEM_384).build();

    assertRoundTrip(bulla, Ciphers.AES_256_GCM, KeyAlgs.ML_KEM_1024_SHA384, 32);
  }

  @Test
  void all_sha384_signed_with_ml_dsa_87() {
    var bulla = signing().key(KEM_384).sealCipher(Ciphers.AES_256_GCM_SHA384).build();
    byte[] envelope = Ops.seal(bulla, PLAINTEXT, CTX).bytes();

    assertRoundTrip(bulla, Ciphers.AES_256_GCM_SHA384, KeyAlgs.ML_KEM_1024_SHA384, 48);
    assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), CTX).provenance())
        .isEqualTo(new Signed("writer", "writer-sid", "ML-DSA-87"));
  }

  @Test
  void all_sha384_with_a_local_slot() {
    var bulla = builder().key(LOCAL_384).sealCipher(Ciphers.AES_256_GCM_SHA384).build();

    assertRoundTrip(bulla, Ciphers.AES_256_GCM_SHA384, KeyAlgs.LOCAL_HKDF_SHA384, 48);
  }

  @Test
  void rewrap_from_ml_kem_sha256_to_sha384_keeps_the_body() {
    byte[] envelope = Ops.seal(signing().key(KEM_256).build(), PLAINTEXT, CTX).bytes();
    var both = signing().key(KEM_256).key(KEM_384).sealKeys("kem384").build();

    byte[] rewrapped = Ops.refreshed(both, envelope, CTX);

    assertThat(Envelopes.body(rewrapped)).isEqualTo(Envelopes.body(envelope));
    assertThat(Envelopes.header(rewrapped).slots())
        .extracting(Slot::alg)
        .containsExactly(KeyAlgs.ML_KEM_1024_SHA384);
    var only384 = signing().key(KEM_384).build();
    assertThat(Ops.open(only384, Envelope.fromBytes(rewrapped), CTX).value()).isEqualTo(PLAINTEXT);
  }

  @Test
  void reencrypt_from_aes_sha256_to_sha384() {
    byte[] envelope = Ops.seal(builder().key(LOCAL_256).build(), PLAINTEXT, CTX).bytes();
    var bulla = builder().key(LOCAL_256).sealCipher(Ciphers.AES_256_GCM_SHA384).build();

    byte[] moved = Ops.refreshed(bulla, envelope, CTX);

    assertThat(Envelope.fromBytes(moved).header().cipher()).isEqualTo(Ciphers.AES_256_GCM_SHA384);
    Header header = Envelopes.header(moved);
    assertThat(header.data().commit()).hasSize(48);
    assertThat(header.hdrMac()).hasSize(48);
    assertThat(Ops.open(bulla, Envelope.fromBytes(moved), CTX).value()).isEqualTo(PLAINTEXT);
  }
}
