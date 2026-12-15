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
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.assertOpenFails;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.internal.format.Labels;
import org.jwcarman.bulla.internal.header.DataSection;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.Slot;
import org.jwcarman.bulla.internal.keylayer.SlotCrypto;
import org.jwcarman.bulla.internal.wrappers.LocalHkdfKeyWrapper;
import org.jwcarman.bulla.refresh.RefreshOption;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * The key layer's hash belongs to the slot suite: a test-only SHA-384 slot suite, registered
 * through the {@code KeyWrapper} SPI, gets a SHA-384 bind hash and an HKDF-SHA384 wrap over {@code
 * SHA-384(slotId)}, each recomputed here from the JDK directly, independently of the data suite.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SlotHashSuiteTest {

  private static final KeyConfig LOCAL = ConfigFixtures.local("a");
  private static final KeyConfig SLOT_384 = Sha384KeyWrapper.key("s");
  private static final byte[] PLAINTEXT = plaintext(10_000);

  private static BullaBuilder with384(Sha384KeyWrapper wrapper) {
    return builder().keyWrapper(wrapper);
  }

  private static byte[] sha384(byte[]... parts) throws GeneralSecurityException {
    var digest = MessageDigest.getInstance("SHA-384");
    for (byte[] part : parts) {
      digest.update(part);
    }
    return digest.digest();
  }

  private static byte[] slotId(Header header) {
    Slot slot = header.slots().getFirst();
    return SlotCrypto.slotId(header.headerVersion(), header.data(), slot.alg(), slot.kid());
  }

  @Test
  void the_test_only_suite_ends_in_the_hash_it_declares() {
    assertThat(new Sha384KeyWrapper().hash()).isEqualTo(SuiteHash.SHA_384);
    assertThat(Sha384KeyWrapper.ALG).endsWith("-SHA384");
  }

  @Nested
  class A_sha384_slot {

    @Test
    void sends_a_48_byte_bind_hash_of_the_slot_id() throws GeneralSecurityException {
      var wrapper = new Sha384KeyWrapper();
      byte[] envelope = Ops.seal(with384(wrapper).key(SLOT_384).build(), PLAINTEXT, CTX).bytes();

      byte[] expected = sha384(Labels.label("key1/bind"), slotId(Envelopes.header(envelope)));
      assertThat(wrapper.binds()).containsExactly(BindHash.of(expected));
    }

    @Test
    void wraps_the_data_key_with_hkdf_sha384_over_the_slot_id_digest()
        throws GeneralSecurityException {
      byte[] envelope =
          Ops.seal(with384(new Sha384KeyWrapper()).key(SLOT_384).build(), PLAINTEXT, CTX).bytes();
      Header header = Envelopes.header(envelope);
      Slot slot = header.slots().getFirst();
      byte[] slotId = slotId(header);
      var ref = new KeyRef(SLOT_384.name(), SLOT_384.alg(), SLOT_384.kid(), SLOT_384.settings());
      var salt = Fields.of(Map.of("salt", slot.fields().getFirst().value()));
      byte[] kwkBytes;
      try (Kwk kwk =
          new LocalHkdfKeyWrapper().recoverKwk(ref, salt, BindHash.of(new byte[48])).kwk()) {
        kwkBytes = kwk.bytes();
      }

      byte[] info = Envelopes.concat(Labels.label("key1/wrap"), sha384(slotId));
      byte[] material =
          KDF.getInstance("HKDF-SHA384")
              .deriveData(HKDFParameterSpec.ofExtract().addIKM(kwkBytes).thenExpand(info, 44));
      var cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(
          Cipher.DECRYPT_MODE,
          new SecretKeySpec(Arrays.copyOf(material, 32), "AES"),
          new GCMParameterSpec(128, Arrays.copyOfRange(material, 32, 44)));
      cipher.updateAAD(SlotCrypto.slotAad(slotId, Optional.empty(), slot.fieldBytes()));
      byte[] dek = cipher.doFinal(slot.ek());

      assertThat(slot.ek()).hasSize(48);
      assertThat(dek).isEqualTo(Envelopes.dek(envelope, SLOT_384));
    }

    @Test
    void with_a_sha256_data_suite_opens() {
      var bulla = with384(new Sha384KeyWrapper()).key(SLOT_384).build();
      byte[] envelope = Ops.seal(bulla, PLAINTEXT, CTX).bytes();

      assertThat(Envelopes.header(envelope).data().commit()).hasSize(32);
      assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), CTX).value()).isEqualTo(PLAINTEXT);
    }

    @Test
    void with_a_sha384_data_suite_opens() {
      var bulla =
          with384(new Sha384KeyWrapper())
              .key(SLOT_384)
              .sealCipher(Ciphers.AES_256_GCM_SHA384)
              .build();
      byte[] envelope = Ops.seal(bulla, PLAINTEXT, CTX).bytes();

      assertThat(Envelopes.header(envelope).data().commit()).hasSize(48);
      assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), CTX).value()).isEqualTo(PLAINTEXT);
    }
  }

  @Nested
  class A_sha256_slot {

    @Test
    void with_a_sha384_data_suite_opens() {
      var bulla = builder().key(LOCAL).sealCipher(Ciphers.AES_256_GCM_SHA384).build();
      byte[] envelope = Ops.seal(bulla, PLAINTEXT, CTX).bytes();

      assertThat(Envelopes.header(envelope).data().commit()).hasSize(48);
      assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), CTX).value()).isEqualTo(PLAINTEXT);
    }
  }

  @Nested
  class Other_operations_on_a_sha384_slot {

    private static final Bulla SEALER = with384(new Sha384KeyWrapper()).key(SLOT_384).build();
    private static final Bulla SIGNING =
        with384(new Sha384KeyWrapper())
            .key(SLOT_384)
            .signer(EngineFixtures.writer())
            .sealSigner("writer")
            .build();

    static Stream<Arguments> operations() {
      return Stream.of(
          Arguments.of(
              "refresh, always rewrapping",
              (UnaryOperator<byte[]>)
                  e ->
                      Ops.replaced(
                              SEALER
                                  .refresher(Kind.raw())
                                  .refresh(CTX, Envelope.fromBytes(e), RefreshOption.ALWAYS_REWRAP))
                          .bytes(),
              CTX),
          Arguments.of(
              "refresh off a previous context",
              (UnaryOperator<byte[]>)
                  e ->
                      Ops.replaced(
                              SEALER
                                  .refresher(Kind.raw().previously(_ -> CTX))
                                  .refresh(OTHER_CTX, Envelope.fromBytes(e)))
                          .bytes(),
              OTHER_CTX),
          Arguments.of(
              "endorse",
              (UnaryOperator<byte[]>)
                  e ->
                      SIGNING
                          .sealer(Kind.raw())
                          .endorse(CTX, Envelope.fromBytes(e), "migration")
                          .bytes(),
              CTX));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("operations")
    void keep_the_slot_and_open(String name, UnaryOperator<byte[]> operation, Context ctx) {
      byte[] changed = operation.apply(Ops.seal(SEALER, PLAINTEXT, CTX).bytes());

      assertThat(Envelopes.header(changed).slots())
          .extracting(Slot::alg)
          .containsExactly(Sha384KeyWrapper.ALG);
      assertThat(Ops.open(SIGNING, Envelope.fromBytes(changed), ctx).value()).isEqualTo(PLAINTEXT);
    }

    @Test
    void a_streaming_open() throws IOException {
      byte[] envelope = Ops.seal(SEALER, PLAINTEXT, CTX).bytes();

      assertThat(Ops.openStreamed(SEALER, new ByteArrayInputStream(envelope), CTX).value())
          .isEqualTo(PLAINTEXT);
    }

    @Test
    void an_open_of_a_header_stored_apart() {
      Ops.Stored stored = Ops.sealBody(SEALER, PLAINTEXT, CTX);

      assertThat(Ops.openBody(SEALER, stored.header(), stored.body(), CTX).value())
          .isEqualTo(PLAINTEXT);
    }
  }

  @Nested
  class Rewrap {

    @Test
    void moves_a_sha256_slot_to_a_sha384_slot_without_touching_the_body() {
      byte[] envelope = Ops.seal(builder().key(LOCAL).build(), PLAINTEXT, CTX).bytes();
      var both = with384(new Sha384KeyWrapper()).key(LOCAL).key(SLOT_384).sealKeys("s").build();

      byte[] rewrapped =
          Ops.replaced(both.refresher(Kind.raw()).refresh(CTX, Envelope.fromBytes(envelope)))
              .bytes();

      assertThat(Envelopes.body(rewrapped)).isEqualTo(Envelopes.body(envelope));
      assertThat(Envelopes.header(rewrapped).slots())
          .extracting(Slot::alg)
          .containsExactly(Sha384KeyWrapper.ALG);
      var only384 = with384(new Sha384KeyWrapper()).key(SLOT_384).build();
      assertThat(Ops.open(only384, Envelope.fromBytes(rewrapped), CTX).value())
          .isEqualTo(PLAINTEXT);
    }
  }

  @Nested
  class Refusals {

    @Test
    void a_slot_opened_under_the_wrong_declared_hash_fails() {
      byte[] envelope =
          Ops.seal(with384(new Sha384KeyWrapper()).key(SLOT_384).build(), PLAINTEXT, CTX).bytes();
      var misdeclared = with384(Sha384KeyWrapper.declaring256()).key(SLOT_384).build();

      assertOpenFails(misdeclared, envelope, CTX);
    }

    @Test
    void a_commit_of_the_wrong_length_is_refused_before_any_backend_call() {
      var wrapper = new Sha384KeyWrapper();
      var bulla = with384(wrapper).key(SLOT_384).build();
      byte[] envelope = Ops.seal(bulla, PLAINTEXT, CTX).bytes();
      Header h = Envelopes.header(envelope);
      DataSection d = h.data();
      var data =
          new DataSection(
              d.dataVersion(),
              d.enc(),
              d.frameSize(),
              d.noncePrefix(),
              Arrays.copyOf(d.commit(), 48));
      byte[] resized =
          Envelopes.withHeader(
              envelope, new Header(h.headerVersion(), data, h.slots(), h.signature(), h.hdrMac()));

      assertOpenFails(bulla, resized, CTX);
      assertThat(wrapper.binds()).hasSize(1);
    }

    @Test
    void a_header_mac_of_the_wrong_length_is_refused_before_any_backend_call() {
      var wrapper = new Sha384KeyWrapper();
      var bulla = with384(wrapper).key(SLOT_384).build();
      byte[] envelope = Ops.seal(bulla, PLAINTEXT, CTX).bytes();
      Header h = Envelopes.header(envelope);
      byte[] resized =
          Envelopes.withHeader(
              envelope,
              new Header(
                  h.headerVersion(),
                  h.data(),
                  h.slots(),
                  h.signature(),
                  Arrays.copyOf(h.hdrMac(), 48)));

      assertOpenFails(bulla, resized, CTX);
      assertThat(wrapper.binds()).hasSize(1);
    }

    @Test
    void a_tampered_sha384_slot_fails() {
      var bulla = with384(new Sha384KeyWrapper()).key(SLOT_384).build();
      byte[] envelope = Ops.seal(bulla, PLAINTEXT, CTX).bytes();
      byte[] tampered =
          Envelopes.withSlots(
              envelope,
              slots -> {
                Slot slot = slots.getFirst();
                byte[] ek = slot.ek();
                ek[0] ^= 1;
                return Envelopes.replace(slots, 0, Envelopes.withEk(slot, ek));
              });

      assertOpenFails(bulla, tampered, CTX);
    }
  }
}
