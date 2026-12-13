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
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.DEPLOYMENT;
import static org.jwcarman.bulla.EngineFixtures.DSA_65;
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.KEM_768;
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.assertOpenFails;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.withSignatures;
import static org.jwcarman.bulla.EngineFixtures.withState;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.RecoveredKwk;

/**
 * An open-only instance: it opens envelopes and never seals one. The headline case is a reader that
 * holds an ML-KEM private key and only the public key of the writer that signs for it.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OpenOnlyTest {

  private static final String OPEN_ONLY = "this Bulla instance is open-only";
  private static final String KEM_ALG = "ML-KEM-768";
  private static final String WRITER = "writer";
  private static final String WRITER_SID = "writer-sid";
  private static final String DSA_ALG = "ML-DSA-65";
  private static final byte[] PLAINTEXT = {4, 5, 6};

  /** The reader's half of the key: public and private key. */
  private static final KeyConfig READER_KEY = EngineFixtures.kem("intake", KEM_ALG, KEM_768);

  /** The writer's half of the same key: public key only. */
  private static final KeyConfig WRITER_KEY =
      EngineFixtures.kemWriterOnly("intake", KEM_ALG, KEM_768);

  private static final KeyConfig LOCAL = ConfigFixtures.local("a");

  /** The writer service: seals to the ML-KEM public key and signs with its own private key. */
  private static Bulla writer() {
    return builder().key(WRITER_KEY).signer(EngineFixtures.writer()).sealSigner(WRITER).build();
  }

  /** The reader service: the ML-KEM private key and only the writer's public key. */
  private static Bulla reader() {
    return Bulla.builder()
        .deployment(DEPLOYMENT)
        .openOnly()
        .key(READER_KEY)
        .signer(ConfigFixtures.verifyOnly(WRITER, WRITER_SID, DSA_ALG, DSA_65))
        .build();
  }

  /** An open-only builder with one local key, and nothing else set. */
  private static BullaBuilder openOnlyLocal() {
    return Bulla.builder().openOnly().key(LOCAL);
  }

  private static void assertRefused(BullaBuilder builder, String message) {
    assertThatThrownBy(builder::build)
        .isExactlyInstanceOf(BullaConfigurationException.class)
        .hasMessage(message);
  }

  @Nested
  class Startup_validation {

    static Stream<Arguments> sealSettings() {
      return Stream.of(
          Arguments.of(
              named("seal keys", (UnaryOperator<BullaBuilder>) b -> b.sealKeys("a")), "seal.keys"),
          Arguments.of(
              named(
                  "a seal signer",
                  (UnaryOperator<BullaBuilder>)
                      b -> b.signer(EngineFixtures.writer()).sealSigner(WRITER)),
              "seal.signer"),
          Arguments.of(
              named(
                  "a seal cipher, even the default",
                  (UnaryOperator<BullaBuilder>) b -> b.sealCipher(Ciphers.AES_256_GCM)),
              "seal.cipher"),
          Arguments.of(
              named(
                  "a frame size, even the default",
                  (UnaryOperator<BullaBuilder>) b -> b.frameSize(65_536)),
              "seal.frame-size"));
    }

    @ParameterizedTest
    @MethodSource("sealSettings")
    void a_seal_setting_is_refused_naming_it(UnaryOperator<BullaBuilder> setting, String name) {
      var builder = setting.apply(openOnlyLocal().deployment(DEPLOYMENT));

      assertRefused(builder, "open-only: " + name + " must not be set");
    }

    @Test
    void an_empty_seal_keys_call_is_not_a_setting() {
      var bulla = openOnlyLocal().sealKeys().build();

      assertThat(bulla.policy().openOnly()).isTrue();
    }

    @Test
    void no_key_needs_to_be_active() {
      var key = withState(LOCAL, KeyState.DECRYPT_ONLY);
      byte[] envelope = builder().key(LOCAL).build().seal(PLAINTEXT, CTX);

      var reader = Bulla.builder().openOnly().key(key).build();

      assertThat(reader.open(envelope, CTX).bytes()).isEqualTo(PLAINTEXT);
    }

    @Test
    void a_key_that_requires_signatures_needs_no_seal_signer_but_a_trusted_signer() {
      var key = withSignatures(LOCAL, SignaturePolicy.REQUIRED);
      var signer = ConfigFixtures.verifyOnly(WRITER, WRITER_SID, DSA_ALG, DSA_65);

      var reader = Bulla.builder().deployment(DEPLOYMENT).openOnly().key(key).signer(signer);

      assertThat(reader.build().policy().openOnly()).isTrue();
    }

    @Test
    void a_reader_that_could_verify_no_signature_is_refused_naming_the_key() {
      var builder = Bulla.builder().openOnly().key(withSignatures(LOCAL, SignaturePolicy.REQUIRED));

      assertRefused(
          builder,
          "open-only: a trusted signer's public key must be configured because key 'a' requires"
              + " signatures");
    }

    @Test
    void every_key_that_requires_signatures_is_named() {
      var builder =
          Bulla.builder()
              .openOnly()
              .key(withSignatures(LOCAL, SignaturePolicy.REQUIRED))
              .key(READER_KEY);

      assertRefused(
          builder,
          "open-only: a trusted signer's public key must be configured because keys 'a', 'intake'"
              + " require signatures");
    }

    static Stream<Named<UnaryOperator<BullaBuilder>>> everySignerForbidden() {
      return Stream.of(
          named("by sid", b -> b.forbidSid(WRITER_SID)),
          named("by alg", b -> b.forbidAlg(DSA_ALG)));
    }

    @ParameterizedTest
    @MethodSource("everySignerForbidden")
    void a_forbidden_signer_is_no_trusted_signer(UnaryOperator<BullaBuilder> forbid) {
      var builder =
          forbid.apply(
              Bulla.builder()
                  .deployment(DEPLOYMENT)
                  .openOnly()
                  .key(READER_KEY)
                  .signer(ConfigFixtures.verifyOnly(WRITER, WRITER_SID, DSA_ALG, DSA_65)));

      assertRefused(
          builder,
          "open-only: a trusted signer's public key must be configured because key 'intake'"
              + " requires signatures");
    }

    @Test
    void a_key_that_opens_unsigned_envelopes_needs_no_signer() {
      var required = withSignatures(ConfigFixtures.local("b"), SignaturePolicy.REQUIRED);

      var reader = openOnlyLocal().key(required).build();

      assertThat(reader.policy().openOnly()).isTrue();
    }

    @Test
    void a_forbidden_key_does_not_count_as_one_that_opens_unsigned_envelopes() {
      var required = withSignatures(ConfigFixtures.local("b"), SignaturePolicy.REQUIRED);
      var builder = openOnlyLocal().key(required).forbidKid("a-kid");

      assertRefused(
          builder,
          "open-only: a trusted signer's public key must be configured because key 'b' requires"
              + " signatures");
    }

    @Test
    void a_wrapper_whose_can_open_throws_is_refused_naming_the_key() {
      var key =
          new KeyConfig(
              "odd",
              THROWING_ALG,
              "odd-kid",
              KeyState.ACTIVE,
              Optional.empty(),
              List.of(),
              KeySettings.of(Map.of()));
      var builder = Bulla.builder().openOnly().keyWrapper(new ThrowingCanOpen()).key(key);

      assertRefused(builder, "key 'odd': validation failed");
    }

    private static final String THROWING_ALG = "THROWING-CAN-OPEN";

    /** An add-on wrapper whose {@code canOpen} throws. */
    private static final class ThrowingCanOpen implements KeyWrapper {

      @Override
      public String alg() {
        return THROWING_ALG;
      }

      @Override
      public boolean canOpen(KeyRef key) {
        throw new IllegalStateException("broken add-on");
      }

      @Override
      public NewKwk newKwk(KeyRef key, BindHash bind) {
        throw new UnsupportedOperationException();
      }

      @Override
      public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
        throw new UnsupportedOperationException();
      }
    }

    @Test
    void signers_need_only_public_keys() {
      assertThat(reader().policy().openOnly()).isTrue();
    }

    @Test
    void a_signer_with_a_private_key_is_still_accepted_as_a_verifier() {
      var reader =
          Bulla.builder()
              .deployment(DEPLOYMENT)
              .openOnly()
              .key(READER_KEY)
              .signer(EngineFixtures.writer())
              .build();
      byte[] envelope = writer().seal(PLAINTEXT, CTX);

      assertThat(reader.open(envelope, CTX).writer())
          .isEqualTo(new Writer.Signed(WRITER_SID, DSA_ALG));
    }

    @Test
    void a_writer_only_key_is_refused_naming_it() {
      var builder = Bulla.builder().openOnly().key(LOCAL).key(WRITER_KEY);

      assertRefused(
          builder,
          "key 'intake': a writer-only key can neither seal nor open in an open-only configuration");
    }

    static Stream<Named<UnaryOperator<BullaBuilder>>> everyKeyForbidden() {
      return Stream.of(
          named("by kid", b -> b.forbidKid("a-kid")),
          named("by alg", b -> b.forbidAlg(ConfigFixtures.LOCAL_ALG)));
    }

    @ParameterizedTest
    @MethodSource("everyKeyForbidden")
    void a_configuration_whose_every_key_is_forbidden_is_refused(
        UnaryOperator<BullaBuilder> forbid) {
      var builder = forbid.apply(openOnlyLocal());

      assertRefused(builder, "open-only: no configured key can open; every key is forbidden");
    }

    @Test
    void one_key_that_can_open_is_enough() {
      var other = ConfigFixtures.local("b");
      byte[] envelope = builder().key(other).build().seal(PLAINTEXT, CTX);

      var reader = openOnlyLocal().key(other).forbidKid("a-kid").build();

      assertThat(reader.open(envelope, CTX).bytes()).isEqualTo(PLAINTEXT);
    }

    @Test
    void deployment_is_still_required_when_signers_are_configured() {
      var builder =
          Bulla.builder()
              .openOnly()
              .key(READER_KEY)
              .signer(ConfigFixtures.verifyOnly(WRITER, WRITER_SID, DSA_ALG, DSA_65));

      assertRefused(builder, "deployment must be set when signers are configured");
    }

    @Test
    void forbid_lists_are_still_checked() {
      var builder = openOnlyLocal().forbidAlg(Ciphers.AES_256_GCM);

      assertRefused(
          builder, "forbid.algs: AES-256-GCM is a data cipher id; forbid it in forbid.ciphers");
    }

    @Test
    void the_default_seal_cipher_may_be_forbidden_since_nothing_seals() {
      var sealer = builder().key(LOCAL).sealCipher(Ciphers.CHACHA20_POLY1305).build();
      byte[] chacha = sealer.seal(PLAINTEXT, CTX);
      byte[] gcm = builder().key(LOCAL).build().seal(PLAINTEXT, CTX);

      var reader = openOnlyLocal().forbidCipher(Ciphers.AES_256_GCM).build();

      assertThat(reader.open(chacha, CTX).bytes()).isEqualTo(PLAINTEXT);
      assertOpenFails(reader, gcm, CTX);
    }

    @Test
    void a_configuration_that_seals_is_not_open_only() {
      assertThat(builder().key(LOCAL).build().policy().openOnly()).isFalse();
    }
  }

  @Nested
  class An_ml_kem_reader {

    @Test
    void opens_a_signed_envelope_from_a_separate_writer() {
      byte[] envelope = writer().seal(PLAINTEXT, CTX);

      Opened opened = reader().open(envelope, CTX);

      assertThat(opened.bytes()).isEqualTo(PLAINTEXT);
      assertThat(opened.writer()).isEqualTo(new Writer.Signed(WRITER_SID, DSA_ALG));
      assertThat(opened.keyName()).isEqualTo("intake");
    }

    @Test
    void the_writer_cannot_open_what_it_sealed() {
      var writer = writer();
      byte[] envelope = writer.seal(PLAINTEXT, CTX);

      assertThatThrownBy(() -> writer.open(envelope, CTX))
          .isExactlyInstanceOf(KeyUnusableException.class);
    }

    @Test
    void refuses_an_unsigned_envelope() {
      var unsignedWriter =
          builder().key(withSignatures(WRITER_KEY, SignaturePolicy.OPTIONAL)).build();
      byte[] envelope = unsignedWriter.seal(PLAINTEXT, CTX);

      assertOpenFails(reader(), envelope, CTX);
    }

    static Stream<Named<SignerConfig>> forgers() {
      return Stream.of(
          named(
              "a stranger under its own sid",
              ConfigFixtures.signer(WRITER, "stranger-sid", DSA_ALG, DSA_65_OTHER)),
          named(
              "a stranger claiming the writer's sid",
              ConfigFixtures.signer(WRITER, WRITER_SID, DSA_ALG, DSA_65_OTHER)));
    }

    @ParameterizedTest
    @MethodSource("forgers")
    void refuses_an_envelope_forged_with_the_public_key(SignerConfig forger) {
      var forgery = builder().key(WRITER_KEY).signer(forger).sealSigner(WRITER).build();
      byte[] envelope = forgery.seal(PLAINTEXT, CTX);

      assertOpenFails(reader(), envelope, CTX);
    }

    @Test
    void opens_detached_envelopes() {
      Detached detached = writer().sealDetached(PLAINTEXT, CTX);

      Opened opened = reader().openDetached(detached.header(), detached.body(), CTX);

      assertThat(opened.bytes()).isEqualTo(PLAINTEXT);
    }

    @Test
    void opens_streams() throws IOException {
      byte[] envelope = writer().seal(PLAINTEXT, CTX);

      try (InputStream in = reader().opening(new ByteArrayInputStream(envelope), CTX)) {
        assertThat(in.readAllBytes()).isEqualTo(PLAINTEXT);
      }
    }

    @Test
    void opens_detached_streams() throws IOException {
      Detached detached = writer().sealDetached(PLAINTEXT, CTX);
      var body = new ByteArrayInputStream(detached.body());

      try (InputStream in = reader().openingDetached(detached.header(), body, CTX)) {
        assertThat(in.readAllBytes()).isEqualTo(PLAINTEXT);
      }
    }

    @Test
    void opens_verified() {
      byte[] envelope = writer().seal(PLAINTEXT, CTX);
      var source = new ByteArrayInputStream(envelope);

      assertThat(reader().openVerified(source, CTX, 1024)).isEqualTo(PLAINTEXT);
    }

    @Test
    void the_header_view_works_unchanged() {
      byte[] envelope = writer().seal(PLAINTEXT, CTX);

      assertThat(Envelope.header(envelope).slots())
          .extracting(HeaderView.SlotView::kid)
          .containsExactly("intake-kid");
    }

    @Test
    void reports_no_staleness_since_there_is_no_seal_configuration_to_measure_it_against() {
      Opened opened = reader().open(writer().seal(PLAINTEXT, CTX), CTX);

      assertThatThrownBy(opened::staleness)
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(OPEN_ONLY);
    }
  }

  @Nested
  class Every_operation_that_produces_an_envelope {

    static Stream<Named<Function<Bulla, Object>>> operations() {
      var writer = writer();
      byte[] envelope = writer.seal(PLAINTEXT, CTX);
      Detached detached = writer.sealDetached(PLAINTEXT, CTX);
      byte[] header = detached.header();
      var body = new ByteArrayInputStream(detached.body());
      return Stream.of(
          named("seal", b -> b.seal(PLAINTEXT, CTX)),
          named("sealDetached", b -> b.sealDetached(PLAINTEXT, CTX)),
          named("rewrap", b -> b.rewrap(envelope, CTX)),
          named("rewrap with options", b -> b.rewrap(envelope, CTX, Set.of(Verify.BODY))),
          named("rewrapHeader", b -> b.rewrapHeader(header, CTX)),
          named(
              "rewrapHeader with options",
              b -> b.rewrapHeader(header, CTX, Set.of(Slots.DROP_FOREIGN))),
          named(
              "rewrapHeader with a body",
              b -> b.rewrapHeader(header, body, CTX, Set.of(Verify.BODY))),
          named("recontext", b -> b.recontext(envelope, CTX, OTHER_CTX)),
          named("reencrypt", b -> b.reencrypt(envelope, CTX)),
          named(
              "reencrypt with options",
              b -> b.reencrypt(envelope, CTX, Set.of(Slots.DROP_FOREIGN))),
          named("resign", b -> b.resign(envelope, CTX)),
          named("attest", b -> b.attest(envelope, CTX, "checked by hand")),
          named("migrate", b -> b.migrate(envelope, CTX, "intake", "checked by hand")));
    }

    @ParameterizedTest
    @MethodSource("operations")
    void is_refused(Function<Bulla, Object> operation) {
      var reader = reader();

      assertThatThrownBy(() -> operation.apply(reader))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(OPEN_ONLY);
    }

    @Test
    void sealing_a_stream_is_refused_and_closes_the_target() {
      var reader = reader();
      var target = new ClosableSink();

      assertThatThrownBy(() -> reader.sealing(target, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(OPEN_ONLY);
      assertThat(target.closed()).isTrue();
      assertThat(target.size()).isZero();
    }

    @Test
    void sealing_a_detached_stream_is_refused_and_closes_the_target() {
      var reader = reader();
      var target = new ClosableSink();

      assertThatThrownBy(() -> reader.sealingDetached(target, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(OPEN_ONLY);
      assertThat(target.closed()).isTrue();
      assertThat(target.size()).isZero();
    }
  }
}
