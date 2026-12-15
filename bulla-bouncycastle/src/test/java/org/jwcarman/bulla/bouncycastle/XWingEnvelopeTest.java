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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.bouncycastle.util.test.FixedSecureRandom;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaBuilder;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Header;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.refresh.RefreshOutcome;
import org.jwcarman.bulla.spi.KeySettings;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class XWingEnvelopeTest {

  private static final Map<String, String> VECTOR =
      Records.read(XWingKeyWrapperTest.VECTORS).getFirst();
  private static final String SIG_ALG = SlhDsaScheme.Sha2Fast128.ALG_ID;
  private static final byte[] PLAINTEXT = new byte[10_000];
  private static final Context CTX = Context.of("table", "patients", "id", "42");
  private static final Identity SIGNER =
      Identity.of(
          "writer",
          new IdentityKey(
              "writer-sid",
              SIG_ALG,
              Schemes.publicKey(SIG_ALG),
              Optional.of(Schemes.privateKey(SIG_ALG)),
              Optional.empty()));
  private static final KeyConfig FULL = xwing(true);

  /** The encrypted signature: a 2-byte length, the 17,088-byte signature and a 16-byte tag. */
  private static final int SIGNATURE_TRAILER = 2 + 17_088 + 16;

  private static final KeyConfig WRITER_ONLY = xwing(false);

  static {
    Arrays.fill(PLAINTEXT, (byte) 42);
  }

  /** The draft's first key pair, through the canonical constructor as for any add-on key. */
  private static KeyConfig xwing(boolean withPrivateKey) {
    var encoder = Base64.getEncoder();
    var settings =
        withPrivateKey
            ? Map.of(
                "public-key", encoder.encodeToString(Records.hex(VECTOR.get("pk"))),
                "private-key", encoder.encodeToString(Records.hex(VECTOR.get("seed"))))
            : Map.of("public-key", encoder.encodeToString(Records.hex(VECTOR.get("pk"))));
    return new KeyConfig(
        "xwing",
        XWingKeyWrapper.ALG_ID,
        "xwing-kid",
        KeyState.ACTIVE,
        Optional.empty(),
        List.of(),
        KeySettings.of(settings));
  }

  private static BullaBuilder builder(KeyConfig... keys) {
    var builder = Bulla.builder().deployment("test").signer(SIGNER);
    for (KeyConfig key : keys) {
      builder.key(key);
    }
    return builder;
  }

  private static Bulla sealer(KeyConfig key) {
    return builder(key).sealSigner("writer").build();
  }

  @Test
  void an_envelope_sealed_for_an_x_wing_key_opens_and_names_its_signer() {
    var bulla = sealer(FULL);

    var opened = bulla.opener(Kind.raw()).open(CTX, bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT));

    assertThat(opened.value()).isEqualTo(PLAINTEXT);
    assertThat(opened.provenance())
        .isEqualTo(new Provenance.Signed("writer", "writer-sid", SIG_ALG));
  }

  @Test
  void a_key_held_by_a_private_key_holder_opens_what_its_public_key_sealed() {
    var envelope = sealer(WRITER_ONLY).sealer(Kind.raw()).seal(CTX, PLAINTEXT);
    var settings =
        KeySettings.of(
            Map.of(
                "public-key",
                Base64.getEncoder().encodeToString(Records.hex(VECTOR.get("pk"))),
                "private-key-ref",
                "xwing:held"));
    var held =
        new KeyConfig(
            "xwing",
            XWingKeyWrapper.ALG_ID,
            "xwing-kid",
            KeyState.ACTIVE,
            Optional.empty(),
            List.of(),
            settings);
    var holder = new XWingKeyHolder().hold("xwing:held", Records.hex(VECTOR.get("seed")));
    var reader = builder(held).sealSigner("writer").privateKeyHolder(holder).build();

    assertThat(reader.opener(Kind.raw()).open(CTX, envelope).value()).isEqualTo(PLAINTEXT);
  }

  @Test
  void the_slot_holds_one_1120_byte_kemct() {
    Envelope envelope = sealer(FULL).sealer(Kind.raw()).seal(CTX, PLAINTEXT);

    var slot = envelope.header().slots().getFirst();

    assertThat(slot.alg()).isEqualTo("X-WING-DRAFT-11-SHA256");
    assertThat(slot.fields()).containsExactly(new Header.Field("kemct", 1120));
  }

  @Test
  void a_writer_only_key_seals_but_cannot_open() {
    var writer = sealer(WRITER_ONLY);
    Envelope envelope = writer.sealer(Kind.raw()).seal(CTX, PLAINTEXT);

    assertThat(sealer(FULL).opener(Kind.raw()).open(CTX, envelope).value()).isEqualTo(PLAINTEXT);
    var rawOpener = writer.opener(Kind.raw());
    assertThatThrownBy(() -> rawOpener.open(CTX, envelope))
        .isExactlyInstanceOf(KeyUnusableException.class)
        .hasMessageContaining("'xwing'");
  }

  @Test
  void a_writer_only_key_is_refused_in_an_open_only_configuration() {
    var builder = Bulla.builder().openOnly().key(WRITER_ONLY);

    assertThatThrownBy(builder::build)
        .isExactlyInstanceOf(ConfigurationException.class)
        .hasMessageContaining("key 'xwing': a writer-only key can neither seal nor open");
  }

  @Test
  void a_sealing_configuration_without_a_signer_is_refused() {
    var builder = Bulla.builder().deployment("test").key(WRITER_ONLY);

    assertThatThrownBy(builder::build)
        .isExactlyInstanceOf(ConfigurationException.class)
        .hasMessageContaining(
            "key 'xwing' requires signatures, but no signer identity is configured to sign");
  }

  @Test
  void a_tampered_kemct_gets_the_generic_refusal() {
    // A known eseed makes the slot's kemct the draft's ciphertext, so it can be found and changed.
    var random = new FixedSecureRandom(Records.hex(VECTOR.get("eseed")));
    var bulla = builder(FULL).keyWrapper(new XWingKeyWrapper(random)).sealSigner("writer").build();
    byte[] envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
    byte[] ct = Records.hex(VECTOR.get("ct"));
    int at = indexOf(envelope, ct);
    assertThat(at).isPositive();
    envelope[at + 10] ^= 1;
    var opener = sealer(FULL);

    Envelope envelopeEnv = Envelope.fromBytes(envelope);
    var rawOpener = opener.opener(Kind.raw());
    assertThatThrownBy(() -> rawOpener.open(CTX, envelopeEnv))
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage("envelope could not be opened")
        .hasNoCause();
  }

  @Test
  void rewrapping_from_ml_kem_768_keeps_the_body_byte_for_byte() throws NoSuchAlgorithmException {
    var pair = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
    byte[] spki = pair.getPublic().getEncoded();
    var encoder = Base64.getEncoder();
    var kem =
        KeyConfig.mlKem(
            "kem",
            KeyAlgs.ML_KEM_768,
            "kem-kid",
            encoder.encodeToString(Arrays.copyOfRange(spki, 22, spki.length)),
            encoder.encodeToString(pair.getPrivate().getEncoded()));
    var sealer = sealer(kem);
    Envelope original = sealer.sealer(Kind.raw()).seal(CTX, PLAINTEXT);
    // The body (every frame and the sealed signature) is the envelope's tail. Its length is that
    // of a body stored apart for the same plaintext and configuration, less that body's six-byte
    // container prefix (spec section 6.1).
    int bodyLength = storedBodyLength(sealer, PLAINTEXT) - 6;
    var migrating = builder(kem, FULL).sealKeys("xwing").sealSigner("writer").build();

    var refreshed = migrating.refresher(Kind.raw()).refresh(CTX, original);

    assertThat(refreshed).isInstanceOf(RefreshOutcome.Replaced.class);
    Envelope rewrapped = ((RefreshOutcome.Replaced<Envelope>) refreshed).replacement();

    assertThat(rewrapped.header().slots())
        .extracting(Header.Slot::alg)
        .containsExactly(XWingKeyWrapper.ALG_ID);
    assertThat(bodyLength).isGreaterThan(PLAINTEXT.length + SIGNATURE_TRAILER);
    assertThat(tail(rewrapped.bytes(), bodyLength)).isEqualTo(tail(original.bytes(), bodyLength));
    assertThat(sealer(FULL).opener(Kind.raw()).open(CTX, rewrapped).value()).isEqualTo(PLAINTEXT);
  }

  private static byte[] tail(byte[] bytes, int length) {
    return Arrays.copyOfRange(bytes, bytes.length - length, bytes.length);
  }

  private static int indexOf(byte[] haystack, byte[] needle) {
    var hex = HexFormat.of();
    return hex.formatHex(haystack).indexOf(hex.formatHex(needle)) / 2;
  }

  /** The length of the body {@code bulla} stores apart from its header, prefix included. */
  private static int storedBodyLength(Bulla bulla, byte[] plaintext) {
    var body = new ByteArrayOutputStream();
    try {
      bulla.sealer(Kind.raw()).sealBody(CTX, body, out -> out.write(plaintext));
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    return body.size();
  }
}
