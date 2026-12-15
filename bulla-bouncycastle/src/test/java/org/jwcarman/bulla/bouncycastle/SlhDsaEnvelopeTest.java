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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.BodyReader;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Header;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * Envelopes signed with {@code SLH-DSA-SHA2-256f}, whose 49,856-byte signatures are the largest of
 * any parameter set (Review Focus 4). The scheme is found through {@code ServiceLoader}, as in an
 * application with this module on the class path.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SlhDsaEnvelopeTest {

  private static final String ALG = SlhDsaScheme.Sha2Fast256.ALG_ID;
  private static final int FRAME_SIZE = 65_536;
  private static final int FINAL_FRAME = 100;
  private static final byte[] PLAINTEXT = plaintext(3 * FRAME_SIZE + FINAL_FRAME);
  private static final Context CTX = Context.of("table", "patients", "id", "42");

  private static final Bulla BULLA =
      Bulla.builder()
          .deployment("test")
          .key(KeyConfig.local("local", "local-kid", secret()))
          .signer(
              Identity.of(
                  "writer",
                  new IdentityKey(
                      "writer-sid",
                      ALG,
                      Schemes.publicKey(ALG),
                      Optional.of(Schemes.privateKey(ALG)),
                      Optional.empty())))
          .sealSigner("writer")
          .build();

  private static byte[] plaintext(int size) {
    byte[] bytes = new byte[size];
    for (int i = 0; i < size; i++) {
      bytes[i] = (byte) (i * 31 + 7);
    }
    return bytes;
  }

  private static String secret() {
    byte[] bytes = new byte[32];
    Arrays.fill(bytes, (byte) 7);
    return Base64.getEncoder().encodeToString(bytes);
  }

  private static final Provenance SIGNED = new Provenance.Signed("writer", "writer-sid", ALG);

  @Test
  void an_attached_envelope_opens_and_names_its_signer() {
    Envelope envelope = BULLA.sealer(Kind.raw()).seal(CTX, PLAINTEXT);

    var opened = BULLA.opener(Kind.raw()).open(CTX, envelope);

    assertThat(opened.value()).isEqualTo(PLAINTEXT);
    assertThat(opened.provenance()).isEqualTo(SIGNED);
  }

  /**
   * A signer whose SLH-DSA key a {@link PrivateKeyHolder} holds, as Cloud KMS holds an {@code
   * SLH-DSA-SHA2-128s} key: core resolves and checks it as it does a held ML-DSA key, and its
   * envelopes verify with the public key alone.
   */
  @Test
  void a_held_key_signs_envelopes_its_public_key_verifies() {
    var alg = SlhDsaScheme.Sha2Small128.ALG_ID;
    var holder =
        new PrivateKeyHolder() {
          @Override
          public boolean holds(String ref) {
            return ref.startsWith("slh:");
          }

          @Override
          public byte[] decapsulate(String keyName, String ref, byte[] ciphertext) {
            throw new UnsupportedOperationException("SLH-DSA keys do not decapsulate");
          }

          @Override
          public SignatureScheme.Signer signer(
              String signerName, String ref, String signAlg, byte[] publicKey) {
            return Schemes.byAlg(signAlg).signer(Schemes.privateKey(signAlg));
          }
        };
    var key = KeyConfig.local("local", "local-kid", secret());
    var writer =
        Bulla.builder()
            .deployment("test")
            .key(key)
            .privateKeyHolder(holder)
            .signer(
                Identity.of(
                    "writer",
                    new IdentityKey(
                        "writer-sid",
                        alg,
                        Schemes.publicKey(alg),
                        Optional.empty(),
                        Optional.of("slh:writer"))))
            .sealSigner("writer")
            .build();
    var reader =
        Bulla.builder()
            .deployment("test")
            .openOnly()
            .key(key.withSignatures(SignaturePolicy.REQUIRED))
            .verifier(
                Identity.of(
                    "writer",
                    new IdentityKey(
                        "writer-sid",
                        alg,
                        Schemes.publicKey(alg),
                        Optional.empty(),
                        Optional.empty())))
            .build();

    var opened =
        reader.opener(Kind.raw()).open(CTX, writer.sealer(Kind.raw()).seal(CTX, PLAINTEXT));

    assertThat(opened.value()).isEqualTo(PLAINTEXT);
    assertThat(opened.provenance()).isEqualTo(new Provenance.Signed("writer", "writer-sid", alg));
  }

  @Test
  void the_sealed_signature_is_padded_to_the_maximum_length() throws IOException {
    var unsigned =
        Bulla.builder()
            .deployment("test")
            .key(KeyConfig.local("local", "local-kid", secret()))
            .build();

    int signed = storedBody(BULLA, new byte[0]).body().length;
    int plain = storedBody(unsigned, new byte[0]).body().length;

    // The encrypted signature: a 2-byte length, the signature padded to 49,856 bytes, a 16-byte
    // tag.
    assertThat(signed - plain).isEqualTo(2 + 49_856 + 16);
  }

  @Test
  void a_header_stored_apart_from_its_body_opens() throws IOException {
    Stored stored = storedBody(BULLA, PLAINTEXT);

    var opened =
        BULLA
            .opener(Kind.raw())
            .openBody(
                CTX,
                stored.header(),
                new ByteArrayInputStream(stored.body()),
                InputStream::readAllBytes);

    assertThat(opened.value()).isEqualTo(PLAINTEXT);
    assertThat(opened.provenance()).isEqualTo(SIGNED);
  }

  @Test
  void a_streamed_envelope_opens_as_a_stream() throws IOException {
    var target = new ByteArrayOutputStream();
    BULLA.sealer(Kind.raw()).seal(CTX, target, body -> body.write(PLAINTEXT));

    var opened =
        BULLA
            .opener(Kind.raw())
            .open(CTX, new ByteArrayInputStream(target.toByteArray()), InputStream::readAllBytes);

    assertThat(opened.value()).isEqualTo(PLAINTEXT);
    assertThat(opened.provenance()).isEqualTo(SIGNED);
  }

  @Test
  void a_streaming_open_holds_back_the_final_frame_until_the_signature_verifies()
      throws IOException {
    byte[] envelope = BULLA.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
    envelope[envelope.length - 1] ^= 1;
    var delivered = new ByteArrayOutputStream();
    var opener = BULLA.opener(Kind.raw());
    var source = new ByteArrayInputStream(envelope);
    BodyReader<Long> reader = in -> drain(in, delivered);

    assertThatThrownBy(() -> opener.open(CTX, source, reader))
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage("envelope could not be opened");
    assertThat(delivered.size()).isLessThanOrEqualTo(PLAINTEXT.length - FINAL_FRAME);
  }

  @Test
  void a_tampered_signature_fails_to_open() {
    byte[] envelope = BULLA.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
    envelope[envelope.length - 1000] ^= 1;

    Envelope envelopeEnv = Envelope.fromBytes(envelope);
    var rawOpener = BULLA.opener(Kind.raw());
    assertThatThrownBy(() -> rawOpener.open(CTX, envelopeEnv))
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage("envelope could not be opened")
        .hasNoCause();
  }

  private static long drain(InputStream in, ByteArrayOutputStream out) throws IOException {
    long total = 0;
    byte[] buffer = new byte[4096];
    for (int n = in.read(buffer); n >= 0; n = in.read(buffer)) {
      out.write(buffer, 0, n);
      total += n;
    }
    return total;
  }

  /** A header and the body stored apart from it. */
  private record Stored(Header header, byte[] body) {}

  private static Stored storedBody(Bulla bulla, byte[] plaintext) throws IOException {
    var body = new ByteArrayOutputStream();
    Header header = bulla.sealer(Kind.raw()).sealBody(CTX, body, out -> out.write(plaintext));
    return new Stored(header, body.toByteArray());
  }
}
