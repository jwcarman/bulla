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
import static org.jwcarman.bulla.EngineFixtures.DEPLOYMENT;
import static org.jwcarman.bulla.EngineFixtures.DSA_65;
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.assertOpenFails;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.writer;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Arrays;
import javax.crypto.KDF;
import javax.crypto.Mac;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Provenance.Signed;
import org.jwcarman.bulla.internal.format.ByteWriter;
import org.jwcarman.bulla.internal.format.Labels;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.DataSection;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.SignatureSection;

/**
 * The data layer's hash belongs to the cipher suite: the built-in {@code AES-256-GCM-SHA384} suite
 * gets SHA-384 derivations, a SHA-384 header MAC and body hash, and 48-byte {@code commit} and
 * {@code hdrMac} fields, each recomputed here from the JDK directly.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HashSuiteTest {

  private static final String SHA_384 = Ciphers.AES_256_GCM_SHA384;
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final byte[] PLAINTEXT = plaintext(100_000);

  private static BullaBuilder sha384() {
    return builder().sealCipher(SHA_384);
  }

  private static Bulla sealer() {
    return sha384().key(A).build();
  }

  private static Bulla both() {
    return builder().key(A).build();
  }

  private static byte[] hkdf384(byte[] dek, byte[] info, int length)
      throws GeneralSecurityException {
    var spec = HKDFParameterSpec.ofExtract().addIKM(dek).thenExpand(info, length);
    return KDF.getInstance("HKDF-SHA384").deriveData(spec);
  }

  private static byte[] concat(byte[]... parts) {
    return Envelopes.concat(parts);
  }

  @Nested
  class Fields_and_derivations {

    @Test
    void commit_and_header_mac_are_48_bytes() {
      byte[] envelope = Ops.seal(sealer(), PLAINTEXT, CTX).bytes();

      Header header = Envelopes.header(envelope);
      assertThat(header.data().enc()).isEqualTo(SHA_384);
      assertThat(header.data().commit()).hasSize(48);
      assertThat(header.hdrMac()).hasSize(48);
    }

    @Test
    void commit_is_hkdf_sha384_of_the_data_key() throws GeneralSecurityException {
      byte[] envelope = Ops.seal(sealer(), PLAINTEXT, CTX).bytes();
      byte[] dek = Envelopes.dek(envelope, A);

      byte[] enc = new ByteWriter().str8(SHA_384).toByteArray();
      byte[] expected = hkdf384(dek, concat(Labels.label("data1/commit"), enc), 48);
      assertThat(Envelopes.header(envelope).data().commit()).isEqualTo(expected);
    }

    @Test
    void header_mac_is_hmac_sha384_under_an_hkdf_sha384_key() throws GeneralSecurityException {
      byte[] envelope = Ops.seal(sealer(), PLAINTEXT, CTX).bytes();
      byte[] dek = Envelopes.dek(envelope, A);
      var parsed = Containers.parse(envelope);
      byte[] headerBytes = parsed.headerBytes();

      byte[] hdrKey = hkdf384(dek, Labels.label("key1/header"), 48);
      Mac mac = Mac.getInstance("HmacSHA384");
      mac.init(new SecretKeySpec(hdrKey, "HmacSHA384"));
      mac.update(Labels.label("key1/header"));
      mac.update(new byte[] {1});
      mac.update(Arrays.copyOf(headerBytes, headerBytes.length - 49));
      mac.update(new ByteWriter().bytes16(CTX.encoded()).toByteArray());
      assertThat(parsed.header().hdrMac()).isEqualTo(mac.doFinal());
    }

    @Test
    void the_key_less_view_reads_the_48_byte_fields() {
      byte[] envelope = Ops.seal(sealer(), PLAINTEXT, CTX).bytes();

      var header = Envelope.fromBytes(envelope).header();

      assertThat(header.cipher()).isEqualTo(SHA_384);
      assertThat(header.slots()).hasSize(1);
    }
  }

  @Nested
  class Round_trips {

    @Test
    void seal_and_open() {
      var bulla = sealer();

      assertThat(
              Ops.open(bulla, Envelope.fromBytes(Ops.seal(bulla, PLAINTEXT, CTX).bytes()), CTX)
                  .value())
          .isEqualTo(PLAINTEXT);
    }

    @Test
    void streaming() throws IOException {
      var bulla = sealer();
      var sink = new ByteArrayOutputStream();
      try (SealingStream out = Ops.sealing(bulla, sink, CTX)) {
        out.write(PLAINTEXT);
        out.finish();
      }

      try (InputStream in = Ops.opening(bulla, new ByteArrayInputStream(sink.toByteArray()), CTX)) {
        assertThat(in.readAllBytes()).isEqualTo(PLAINTEXT);
      }
    }

    @Test
    void detached() {
      var bulla = sealer();
      DetachedEnvelope detached = Ops.sealDetached(bulla, PLAINTEXT, CTX);

      assertThat(Ops.openDetached(bulla, detached.header(), detached.body(), CTX).value())
          .isEqualTo(PLAINTEXT);
    }
  }

  @Nested
  class Signatures {

    private final Bulla signing = sha384().key(A).signer(writer()).sealSigner("writer").build();

    @Test
    void signed_and_verified() {
      byte[] envelope = Ops.seal(signing, PLAINTEXT, CTX).bytes();

      Opened<byte[]> opened = Ops.open(signing, Envelope.fromBytes(envelope), CTX);

      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.provenance()).isEqualTo(new Signed("writer", "writer-sid", "ML-DSA-65"));
    }

    @Test
    void the_signature_covers_a_sha384_body_hash() throws GeneralSecurityException {
      byte[] envelope = Ops.seal(signing, PLAINTEXT, CTX).bytes();
      Header header = Envelopes.header(envelope);
      var present = (SignatureSection.Present) header.signature();
      byte[] bodyHash =
          MessageDigest.getInstance("SHA-384")
              .digest(concat(Labels.label("sig1/body"), Envelopes.frames(envelope)));
      byte[] sigInput =
          new ByteWriter()
              .raw(Labels.label("sig1"))
              .str8(DEPLOYMENT)
              .str8(present.sigAlg())
              .str8(present.sid())
              .raw(header.data().encode())
              .bytes16(CTX.encoded())
              .raw(bodyHash)
              .toByteArray();

      Signature verifier = Signature.getInstance("ML-DSA");
      verifier.initVerify(DSA_65.getPublic());
      verifier.update(sigInput);
      assertThat(verifier.verify(Envelopes.signature(envelope, A))).isTrue();
    }

    @Test
    void a_rewrap_and_a_move_keep_the_suite() {
      byte[] envelope = Ops.seal(signing, PLAINTEXT, CTX).bytes();

      byte[] rewrapped = Ops.refreshed(signing, envelope, CTX, RefreshOption.ALWAYS_REWRAP);
      byte[] moved = Ops.moved(signing, rewrapped, CTX, OTHER_CTX);

      assertThat(Envelopes.header(moved).data().enc()).isEqualTo(SHA_384);
      assertThat(Ops.open(signing, Envelope.fromBytes(moved), OTHER_CTX).value())
          .isEqualTo(PLAINTEXT);
    }

    @Test
    void endorsing_keeps_the_suite() {
      byte[] unsigned = Ops.seal(sealer(), PLAINTEXT, CTX).bytes();

      byte[] endorsed = Ops.endorsed(signing, unsigned, CTX, "migration");

      assertThat(Envelopes.header(endorsed).data().enc()).isEqualTo(SHA_384);
      assertThat(Ops.open(signing, Envelope.fromBytes(endorsed), CTX).provenance())
          .isEqualTo(new Signed("writer", "writer-sid", "ML-DSA-65"));
    }
  }

  @Nested
  class Tampering {

    private final Bulla bulla = both();

    @Test
    void a_flipped_commit_fails() {
      byte[] envelope = Ops.seal(sealer(), PLAINTEXT, CTX).bytes();
      int commitAt = Envelopes.noncePrefixOffset(envelope) + 7 + 1 + 47;

      assertOpenFails(bulla, Envelopes.flip(envelope, commitAt), CTX);
    }

    @Test
    void a_flipped_header_mac_fails() {
      byte[] envelope = Ops.seal(sealer(), PLAINTEXT, CTX).bytes();
      int macAt = Containers.parse(envelope).bodyOffset() - 48;

      assertOpenFails(bulla, Envelopes.flip(envelope, macAt), CTX);
    }

    @Test
    void swapping_a_sha384_enc_for_a_sha256_one_fails() {
      byte[] envelope = Ops.seal(sealer(), PLAINTEXT, CTX).bytes();

      assertOpenFails(bulla, swapped(envelope, Ciphers.AES_256_GCM, 32), CTX);
    }

    @Test
    void swapping_a_sha256_enc_for_a_sha384_one_fails() {
      byte[] envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX).bytes();

      assertOpenFails(bulla, swapped(envelope, SHA_384, 48), CTX);
    }

    @Test
    void sha256_length_fields_under_the_sha384_suite_are_refused() {
      byte[] envelope = Ops.seal(sealer(), PLAINTEXT, CTX).bytes();

      assertOpenFails(bulla, resized(envelope, 32, 32), CTX);
    }

    @Test
    void sha384_length_fields_under_a_sha256_suite_are_refused() {
      byte[] envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX).bytes();

      assertOpenFails(bulla, resized(envelope, 48, 48), CTX);
    }

    @Test
    void a_commit_alone_of_the_wrong_length_is_refused() {
      byte[] envelope = Ops.seal(sealer(), PLAINTEXT, CTX).bytes();

      assertOpenFails(bulla, resized(envelope, 32, 48), CTX);
    }

    @Test
    void a_header_mac_alone_of_the_wrong_length_is_refused() {
      byte[] envelope = Ops.seal(sealer(), PLAINTEXT, CTX).bytes();

      assertOpenFails(bulla, resized(envelope, 48, 32), CTX);
    }

    /** Keeps {@code enc} and resizes {@code commit} and {@code hdrMac}, which still parse. */
    private static byte[] resized(byte[] envelope, int commitLength, int macLength) {
      Header h = Envelopes.header(envelope);
      DataSection d = h.data();
      var data =
          new DataSection(
              d.dataVersion(),
              d.enc(),
              d.frameSize(),
              d.noncePrefix(),
              Arrays.copyOf(d.commit(), commitLength));
      var header =
          new Header(
              h.headerVersion(),
              data,
              h.slots(),
              h.signature(),
              Arrays.copyOf(h.hdrMac(), macLength));
      return Envelopes.withHeader(envelope, header);
    }

    /** Swaps {@code enc}, resizing {@code commit} and {@code hdrMac} so the header still parses. */
    private static byte[] swapped(byte[] envelope, String enc, int length) {
      Header h = Envelopes.header(envelope);
      DataSection d = h.data();
      var data =
          new DataSection(
              d.dataVersion(),
              enc,
              d.frameSize(),
              d.noncePrefix(),
              Arrays.copyOf(d.commit(), length));
      var header =
          new Header(
              h.headerVersion(), data, h.slots(), h.signature(), Arrays.copyOf(h.hdrMac(), length));
      return Envelopes.withHeader(envelope, header);
    }
  }

  @Nested
  class Between_suites {

    @Test
    void rewrap_keeps_the_suite() {
      byte[] envelope = Ops.seal(sealer(), PLAINTEXT, CTX).bytes();
      var bulla = sha384().key(A).key(B).sealKeys("b").build();

      byte[] rewrapped = Ops.refreshed(bulla, envelope, CTX);

      assertThat(Envelopes.header(rewrapped).data().enc()).isEqualTo(SHA_384);
      assertThat(Ops.open(sha384().key(B).build(), Envelope.fromBytes(rewrapped), CTX).value())
          .isEqualTo(PLAINTEXT);
    }

    @Test
    void reencrypt_from_sha384_to_sha256() {
      byte[] envelope = Ops.seal(sealer(), PLAINTEXT, CTX).bytes();
      var bulla = builder().key(A).build();

      byte[] moved = Ops.refreshed(bulla, envelope, CTX);

      Header header = Envelopes.header(moved);
      assertThat(header.data().enc()).isEqualTo(Ciphers.AES_256_GCM);
      assertThat(header.data().commit()).hasSize(32);
      assertThat(header.hdrMac()).hasSize(32);
      assertThat(Ops.open(builder().key(A).build(), Envelope.fromBytes(moved), CTX).value())
          .isEqualTo(PLAINTEXT);
    }

    @Test
    void reencrypt_from_sha256_to_sha384() {
      byte[] envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX).bytes();

      byte[] moved = Ops.refreshed(sealer(), envelope, CTX);

      Header header = Envelopes.header(moved);
      assertThat(header.data().enc()).isEqualTo(SHA_384);
      assertThat(header.data().commit()).hasSize(48);
      assertThat(Ops.open(sealer(), Envelope.fromBytes(moved), CTX).value()).isEqualTo(PLAINTEXT);
    }
  }
}
