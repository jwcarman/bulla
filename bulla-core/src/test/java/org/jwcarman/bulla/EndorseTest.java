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
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.DSA_44;
import static org.jwcarman.bulla.EngineFixtures.DSA_65;
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.KEM_768;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.assertOpenFails;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.kem;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.withSignatures;
import static org.jwcarman.bulla.EngineFixtures.writer;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.error.RejectedWriterException;
import org.jwcarman.bulla.internal.crypto.Sha256;
import org.jwcarman.bulla.internal.format.Hex;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.Slot;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class EndorseTest {

  private static final byte[] PLAINTEXT = plaintext(10_000);
  private static final String AUDIT_LOGGER = "org.jwcarman.bulla.audit";
  private static final String REASON = "provenance checked under ticket OPS-7";
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig KEM = kem("k", "ML-KEM-768-SHA256", KEM_768);
  private static final Identity OTHER =
      ConfigFixtures.signer("other", "other-sid", "ML-DSA-65", DSA_65_OTHER);

  private final Logger auditLogger = Logger.getLogger(AUDIT_LOGGER);
  private final AuditRecords audit = new AuditRecords();
  private Level auditLevel;

  @BeforeEach
  void captureAudit() {
    auditLogger.addHandler(audit);
  }

  @AfterEach
  void releaseAudit() {
    auditLogger.removeHandler(audit);
    auditLogger.setLevel(auditLevel);
  }

  /** Collects what the audit logger publishes. */
  private static final class AuditRecords extends Handler {

    private final List<LogRecord> records = new CopyOnWriteArrayList<>();

    @Override
    public void publish(LogRecord logRecord) {
      records.add(logRecord);
    }

    @Override
    public void flush() {
      // Nothing is buffered.
    }

    @Override
    public void close() {
      // Nothing to release.
    }
  }

  private static void assertGeneric(ThrowingCallable call) {
    assertThatThrownBy(call)
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage(OPEN_FAILURE)
        .hasNoCause();
  }

  private static Envelope env(byte[] bytes) {
    return Envelope.fromBytes(bytes);
  }

  /** The hex SHA-256 of an envelope's header as stored, without its MAC. */
  private static String digest(byte[] envelope) {
    byte[] headerBytes = Containers.parse(envelope).headerBytes();
    return Hex.encode(Sha256.digest(Arrays.copyOf(headerBytes, headerBytes.length - 33)));
  }

  /** The audit line expected for {@code in} endorsed into {@code out}. */
  private static String auditLine(
      String label, String sid, String previous, byte[] in, byte[] out) {
    return "endorse kind=\""
        + label
        + "\" sid="
        + sid
        + " previous="
        + previous
        + " header="
        + digest(in)
        + " out="
        + digest(out)
        + " reason=\""
        + REASON
        + "\"";
  }

  private static Bulla signedBy(Identity signer, String sealSigner) {
    return builder().key(A).signer(signer).sealSigner(sealSigner).build();
  }

  private static byte[] sealRaw(Bulla bulla, Context context) {
    return bulla.sealer(Kind.raw()).seal(context, PLAINTEXT).bytes();
  }

  private static byte[] flipped(byte[] bytes) {
    byte[] out = bytes.clone();
    for (int i = 0; i < out.length; i++) {
      out[i] ^= 0x5A;
    }
    return out;
  }

  private static Provenance signedAs(String identity, String sid) {
    return new Provenance.Signed(identity, sid, "ML-DSA-65");
  }

  @Nested
  class Endorsing {

    private final byte[] unsigned = sealRaw(builder().key(A).build(), CTX);
    private final Bulla endorsing = signedBy(writer(), "writer");
    private final ByteSealer<Context> sealer = endorsing.sealer(Kind.raw());

    @Test
    void signs_an_unsigned_value_and_logs_without_context() throws GeneralSecurityException {
      byte[] endorsed = sealer.endorse(CTX, env(unsigned), REASON).bytes();

      assertThat(Envelopes.signatureVerifies(endorsed, A, CTX, DSA_65.getPublic())).isTrue();
      Opened<byte[]> opened = endorsing.opener(Kind.raw()).open(CTX, env(endorsed));
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.provenance()).isEqualTo(signedAs("writer", "writer-sid"));
      assertThat(audit.records)
          .singleElement()
          .satisfies(entry -> {
            assertThat(entry.getLoggerName()).isEqualTo(AUDIT_LOGGER);
            assertThat(entry.getLevel()).isEqualTo(Level.INFO);
            assertThat(entry.getMessage())
                .isEqualTo(auditLine("raw", "writer-sid", "unsigned", unsigned, endorsed))
                .doesNotContain("patients", "table");
            assertThat(entry.getParameters()).isNull();
            assertThat(entry.getThrown()).isNull();
          });
    }

    @Test
    void records_the_purpose_of_a_kind_instead_of_raw() {
      record Ref(String id) {}
      ByteKind<Ref> kind = Kind.ofBytes("invoice", Ref.class).context("id", Ref::id);
      byte[] sealed = endorsing.sealer(kind).seal(new Ref("7"), PLAINTEXT).bytes();

      byte[] endorsed = endorsing.sealer(kind).endorse(new Ref("7"), env(sealed), REASON).bytes();

      assertThat(audit.records)
          .singleElement()
          .satisfies(entry ->
              assertThat(entry.getMessage())
                  .isEqualTo(
                      auditLine("invoice", "writer-sid", "writer/writer-sid", sealed, endorsed)));
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "x\"sid=evil\"previous=unsigned",
          "say\"hi\"sid=evil",
          "back\\slash\\\"sid=evil",
          "trailing\\"
        })
    void a_printable_but_hostile_purpose_cannot_forge_a_field(String purpose) {
      // Unprintable purposes (spaces, line breaks, controls) are refused when the kind is built.
      record Ref(String id) {}
      ByteKind<Ref> kind = Kind.ofBytes(purpose, Ref.class).context("id", Ref::id);
      byte[] sealed = endorsing.sealer(kind).seal(new Ref("7"), PLAINTEXT).bytes();

      endorsing.sealer(kind).endorse(new Ref("7"), env(sealed), REASON);

      String line = audit.records.getFirst().getMessage();
      assertThat(line.codePoints().noneMatch(c -> Character.isISOControl(c) || c == 0x2028))
          .isTrue();
      assertThat(line)
          .startsWith("endorse kind=\"")
          .containsOnlyOnce(" previous=writer/writer-sid header=");
      assertThat(line.split(" sid=writer-sid ", -1)).hasSize(2);
      assertThat(line.replaceAll("\\\\.", "").split("\"", -1)).hasSize(5);
    }

    @Test
    void an_honest_signed_value_from_a_trusted_signer_is_checked_and_endorsed() {
      var trusting = builder().key(A).signer(writer()).signer(OTHER).sealSigner("other").build();
      byte[] signed = sealRaw(endorsing, CTX);

      byte[] endorsed = trusting.sealer(Kind.raw()).endorse(CTX, env(signed), REASON).bytes();

      assertThat(trusting.opener(Kind.raw()).open(CTX, env(endorsed)).provenance())
          .isEqualTo(signedAs("other", "other-sid"));
      assertThat(audit.records)
          .singleElement()
          .satisfies(entry ->
              assertThat(entry.getMessage())
                  .isEqualTo(auditLine("raw", "other-sid", "writer/writer-sid", signed, endorsed)));
    }

    @Test
    void every_endorse_signs_afresh() {
      byte[] once = sealer.endorse(CTX, env(unsigned), REASON).bytes();
      byte[] twice = sealer.endorse(CTX, env(once), REASON).bytes();

      assertThat(twice).isNotEqualTo(once);
      assertThat(audit.records).hasSize(2);
    }

    @Test
    void reaches_an_unsigned_value_on_a_key_that_requires_signatures() {
      byte[] kemUnsigned =
          sealRaw(builder().key(withSignatures(KEM, SignaturePolicy.OPTIONAL)).build(), CTX);
      var strict = builder().key(KEM).signer(writer()).sealSigner("writer").build();
      assertOpenFails(strict, kemUnsigned, CTX);

      byte[] endorsed = strict.sealer(Kind.raw()).endorse(CTX, env(kemUnsigned), REASON).bytes();

      assertThat(strict.opener(Kind.raw()).open(CTX, env(endorsed)).provenance())
          .isEqualTo(signedAs("writer", "writer-sid"));
    }

    @Test
    void refuses_a_signed_body_shorter_than_its_signature() {
      byte[] signed = sealRaw(endorsing, CTX);
      Envelope tooShort = env(Envelopes.withBody(signed, new byte[100]));

      assertGeneric(() -> sealer.endorse(CTX, tooShort, REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void still_checks_every_frame() {
      Envelope badLastFrame = env(Envelopes.flip(unsigned, unsigned.length - 1));
      Envelope truncated = env(Arrays.copyOf(unsigned, unsigned.length - 1));

      assertGeneric(() -> sealer.endorse(CTX, badLastFrame, REASON));
      assertGeneric(() -> sealer.endorse(CTX, truncated, REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void refuses_a_tampered_header_and_a_value_for_no_key_here() {
      Envelope tampered = env(Envelopes.tamperedNonce(unsigned));
      Envelope unsignedEnv = env(unsigned);
      var stranger =
          builder()
              .key(ConfigFixtures.local("x"))
              .signer(writer())
              .sealSigner("writer")
              .build()
              .sealer(Kind.raw());

      assertGeneric(() -> sealer.endorse(CTX, tampered, REASON));
      assertGeneric(() -> stranger.endorse(CTX, unsignedEnv, REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void calls_no_key_service_for_a_new_key() {
      var backend = new ScriptedKeyWrapper();
      var scripted = ScriptedKeyWrapper.key("s");
      byte[] sealed = sealRaw(builder().key(scripted).keyWrapper(backend).build(), CTX);
      var withBackend =
          builder().key(scripted).keyWrapper(backend).signer(writer()).sealSigner("writer").build();
      int sealCalls = backend.newKwkCalls();

      byte[] endorsed = withBackend.sealer(Kind.raw()).endorse(CTX, env(sealed), REASON).bytes();

      assertThat(backend.newKwkCalls()).isEqualTo(sealCalls);
      assertThat(Envelopes.header(endorsed).slots()).isEqualTo(Envelopes.header(sealed).slots());
    }

    @Test
    void then_a_refresh_moves_an_unsigned_value_onto_a_key_that_requires_signatures() {
      var bulla =
          builder()
              .key(A)
              .key(KEM)
              .sealKeys("a", "k")
              .signer(writer())
              .sealSigner("writer")
              .build();
      var kemReader = builder().key(KEM).signer(writer()).sealSigner("writer").build();
      byte[] endorsed = bulla.sealer(Kind.raw()).endorse(CTX, env(unsigned), REASON).bytes();

      byte[] moved = Ops.replaced(bulla.refresher(Kind.raw()).refresh(CTX, env(endorsed))).bytes();

      assertThat(Envelopes.header(moved).slots())
          .extracting(Slot::kid)
          .containsExactly("a-kid", "k-kid");
      assertThat(Envelopes.frames(moved)).isEqualTo(Envelopes.body(unsigned));
      Opened<byte[]> opened = kemReader.opener(Kind.raw()).open(CTX, env(moved));
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.provenance()).isEqualTo(signedAs("writer", "writer-sid"));
      assertThat(audit.records).hasSize(1);
    }

    @Test
    void keeps_the_data_slots_and_frames() {
      byte[] endorsed = sealer.endorse(CTX, env(unsigned), REASON).bytes();

      assertThat(Envelopes.header(endorsed).slots()).isEqualTo(Envelopes.header(unsigned).slots());
      assertThat(Envelopes.header(endorsed).data()).isEqualTo(Envelopes.header(unsigned).data());
      assertThat(Envelopes.frames(endorsed)).isEqualTo(Envelopes.frames(unsigned));
    }
  }

  @Nested
  class Contexts {

    private final Bulla bulla = signedBy(writer(), "writer");

    @Test
    void a_value_found_under_a_previous_context_stays_under_it() {
      byte[] old = sealRaw(bulla, OTHER_CTX);
      var sealer = bulla.sealer(Kind.raw().previously(_ -> OTHER_CTX));

      byte[] endorsed = sealer.endorse(CTX, env(old), REASON).bytes();

      assertThat(bulla.opener(Kind.raw()).open(OTHER_CTX, env(endorsed)).value())
          .isEqualTo(PLAINTEXT);
      Envelope endorsedEnv = env(endorsed);
      ByteOpener<Context> current = bulla.opener(Kind.raw());
      assertGeneric(() -> current.open(CTX, endorsedEnv));
    }

    @Test
    void a_value_under_the_current_context_stays_current() {
      byte[] current = sealRaw(bulla, CTX);
      var sealer = bulla.sealer(Kind.raw().previously(_ -> OTHER_CTX));

      byte[] endorsed = sealer.endorse(CTX, env(current), REASON).bytes();

      assertThat(bulla.opener(Kind.raw()).open(CTX, env(endorsed)).value()).isEqualTo(PLAINTEXT);
    }

    @Test
    void a_value_under_neither_context_is_refused() {
      byte[] other = sealRaw(bulla, Context.of("table", "other"));
      Envelope otherEnv = env(other);
      var sealer = bulla.sealer(Kind.raw().previously(_ -> OTHER_CTX));

      assertGeneric(() -> sealer.endorse(CTX, otherEnv, REASON));
      assertThat(audit.records).isEmpty();
    }
  }

  @Nested
  class Existing_signature {

    private final Bulla writing = signedBy(writer(), "writer");
    private final byte[] envelope = sealRaw(writing, CTX);
    private final byte[] forged = BodyForgery.reBody(envelope, CTX, A, flipped(PLAINTEXT));
    private final Bulla trusting =
        builder().key(A).signer(writer()).signer(OTHER).sealSigner("other").build();
    private final Bulla forgetting = signedBy(OTHER, "other");

    @Test
    void a_forgery_under_a_trusted_signer_does_not_open_to_begin_with() {
      assertOpenFails(trusting, forged, CTX);
    }

    @Test
    void a_forgery_under_a_trusted_signer_is_refused() {
      Envelope forgedEnv = env(forged);
      var sealer = trusting.sealer(Kind.raw());

      assertGeneric(() -> sealer.endorse(CTX, forgedEnv, REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void a_trusted_signers_bad_signature_is_refused_even_over_the_real_body() {
      byte[] flippedTrailer =
          Envelopes.withTrailer(envelope, Envelopes.flip(Envelopes.trailer(envelope), 9));
      Envelope flippedEnv = env(flippedTrailer);
      var sealer = trusting.sealer(Kind.raw());

      assertGeneric(() -> sealer.endorse(CTX, flippedEnv, REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void an_unknown_signers_value_is_dropped_unread_and_endorsed() {
      byte[] endorsed = forgetting.sealer(Kind.raw()).endorse(CTX, env(forged), REASON).bytes();

      Opened<byte[]> opened = forgetting.opener(Kind.raw()).open(CTX, env(endorsed));
      assertThat(opened.value()).isEqualTo(flipped(PLAINTEXT));
      assertThat(opened.provenance()).isEqualTo(signedAs("other", "other-sid"));
      assertThat(audit.records)
          .singleElement()
          .satisfies(entry ->
              assertThat(entry.getMessage())
                  .isEqualTo(auditLine("raw", "other-sid", "dropped unread", forged, endorsed)));
    }

    @Test
    void a_signer_whose_algorithm_is_forbidden_is_dropped_unread() {
      var small = ConfigFixtures.signer("small", "small-sid", "ML-DSA-44", DSA_44);
      byte[] smallSigned = sealRaw(signedBy(small, "small"), CTX);
      byte[] smallForged = BodyForgery.reBody(smallSigned, CTX, A, flipped(PLAINTEXT));
      var bulla =
          builder()
              .key(A)
              .verifier(ConfigFixtures.verifyOnly("small", "small-sid", "ML-DSA-44", DSA_44))
              .signer(writer())
              .sealSigner("writer")
              .forbidAlg("ML-DSA-44")
              .build();

      byte[] endorsed = bulla.sealer(Kind.raw()).endorse(CTX, env(smallForged), REASON).bytes();

      assertThat(bulla.opener(Kind.raw()).open(CTX, env(endorsed)).value())
          .isEqualTo(flipped(PLAINTEXT));
      assertThat(audit.records)
          .singleElement()
          .satisfies(entry -> assertThat(entry.getMessage()).contains("previous=dropped unread"));
    }

    @Test
    void a_trusted_signer_whose_signature_length_differs_is_refused_not_dropped() {
      Envelope toySigned = env(sealRaw(toySigner(64), CTX));
      var longer = toySigner(100).sealer(Kind.raw());

      assertGeneric(() -> longer.endorse(CTX, toySigned, REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void a_trusted_signer_named_with_another_algorithm_is_refused_not_dropped() {
      var renamed = ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-44", DSA_44);
      var bulla = builder().key(A).signer(renamed).signer(OTHER).sealSigner("other").build();
      Envelope envelopeEnv = env(envelope);
      var sealer = bulla.sealer(Kind.raw());

      assertGeneric(() -> sealer.endorse(CTX, envelopeEnv, REASON));
      assertThat(audit.records).isEmpty();
    }
  }

  /** Seals and endorses as {@code toy-sid}, a toy scheme whose signatures are {@code length}. */
  private static Bulla toySigner(int length) {
    byte[] key = new byte[32];
    return builder()
        .key(A)
        .signatureScheme(new ToyScheme("TOY", length))
        .signer(
            Identity.of(
                "toy", new IdentityKey("toy-sid", "TOY", key, Optional.of(key), Optional.empty())))
        .sealSigner("toy")
        .build();
  }

  @Nested
  class The_writer_rule {

    record Ref(String id) {}

    private final Bulla bulla =
        builder().key(A).signer(writer()).signer(OTHER).sealSigner("writer").build();
    private final ByteKind<Ref> byOther =
        Kind.ofBytes("by-other", Ref.class).context("id", Ref::id).writtenBy("other");

    @Test
    void is_not_applied_to_a_value_from_another_writer() {
      Context same = byOther.contextFor(new Ref("1"));
      byte[] foreign = bulla.sealer(Kind.raw().writtenBy("writer")).seal(same, PLAINTEXT).bytes();
      Envelope foreignEnv = env(foreign);
      var opener = bulla.opener(byOther);
      var ref = new Ref("1");
      assertThatThrownBy(() -> opener.open(ref, foreignEnv))
          .isInstanceOf(RejectedWriterException.class);

      byte[] endorsed = bulla.sealer(byOther).endorse(new Ref("1"), foreignEnv, REASON).bytes();

      Opened<byte[]> opened = bulla.opener(byOther).open(new Ref("1"), env(endorsed));
      assertThat(opened.provenance()).isEqualTo(signedAs("other", "other-sid"));
    }

    @Test
    void is_not_applied_to_an_unsigned_value() {
      byte[] unsigned =
          builder()
              .key(A)
              .build()
              .sealer(Kind.ofBytes("by-other", Ref.class).context("id", Ref::id))
              .seal(new Ref("1"), PLAINTEXT)
              .bytes();

      byte[] endorsed = bulla.sealer(byOther).endorse(new Ref("1"), env(unsigned), REASON).bytes();

      assertThat(bulla.opener(byOther).open(new Ref("1"), env(endorsed)).value())
          .isEqualTo(PLAINTEXT);
    }
  }

  @Nested
  class A_sealer_that_does_not_sign {

    @Test
    void endorsing_with_an_unsigned_kind_is_a_programming_error() {
      var bulla = signedBy(writer(), "writer");
      var sealer = bulla.sealer(Kind.raw().unsigned());
      Envelope envelope = env(sealRaw(bulla, CTX));

      assertThatThrownBy(() -> sealer.endorse(CTX, envelope, REASON))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessageContaining("is unsigned, so there is no identity to endorse as")
          .hasNoCause();
      assertThat(audit.records).isEmpty();
    }

    @Test
    void endorsing_without_a_configured_signer_is_a_configuration_error() {
      var bulla = builder().key(A).signer(writer()).build();
      var sealer = bulla.sealer(Kind.raw());
      Envelope envelope = env(sealRaw(bulla, CTX));

      assertThatThrownBy(() -> sealer.endorse(CTX, envelope, REASON))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("bulla.seal.signer")
          .hasMessageContaining("writtenBy(...)")
          .hasNoCause();
      assertThat(audit.records).isEmpty();
    }
  }

  @Nested
  class The_reason_and_the_audit_log {

    private final Bulla bulla = signedBy(writer(), "writer");
    private final ByteSealer<Context> sealer = bulla.sealer(Kind.raw());
    private final Envelope unsigned = env(sealRaw(builder().key(A).build(), CTX));

    @ParameterizedTest
    @ValueSource(strings = {"", "   "})
    void a_blank_reason_is_refused(String reason) {
      assertThatThrownBy(() -> sealer.endorse(CTX, unsigned, reason))
          .isExactlyInstanceOf(IllegalArgumentException.class)
          .hasMessage("reason must not be blank")
          .hasNoCause();
      assertThat(audit.records).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "two\nlines",
          "carriage\rreturn",
          "tab\there",
          "nul\u0000",
          "next\u0085line",
          "ok\u2029paragraph",
          "bom\uFEFF",
          "ok\u2028endorse kind=raw",
          "bidi\u202Eoverride",
          "zero\u200Bwidth"
        })
    void a_reason_with_control_format_or_separator_characters_is_refused(String reason) {
      assertThatThrownBy(() -> sealer.endorse(CTX, unsigned, reason))
          .isExactlyInstanceOf(IllegalArgumentException.class)
          .hasMessage("reason must be one line without control, format or separator characters")
          .hasNoCause();
      assertThat(audit.records).isEmpty();
    }

    @Test
    void a_reason_that_imitates_fields_comes_last_and_quoted() {
      String spoof = "ok header=" + "0".repeat(64) + " sid=someone-else";
      byte[] in = unsigned.bytes();

      byte[] endorsed = sealer.endorse(CTX, unsigned, spoof).bytes();

      String line = audit.records.getFirst().getMessage();
      assertThat(line)
          .isEqualTo(
              "endorse kind=\"raw\" sid=writer-sid previous=unsigned header="
                  + digest(in)
                  + " out="
                  + digest(endorsed)
                  + " reason=\""
                  + spoof
                  + "\"");
      assertThat(line.substring(line.indexOf("header=") + 7, line.indexOf(" out=")))
          .isEqualTo(digest(in));
      assertThat(line.substring(line.indexOf(" sid=") + 5, line.indexOf(" previous=")))
          .isEqualTo("writer-sid");
    }

    @Test
    void quotes_and_backslashes_in_the_reason_are_escaped_and_it_comes_last() {
      byte[] endorsed = sealer.endorse(CTX, unsigned, "said \"done\" \\ \\\"").bytes();

      assertThat(audit.records.getFirst().getMessage())
          .endsWith(" out=" + digest(endorsed) + " reason=\"said \\\"done\\\" \\\\ \\\\\\\"\"");
    }

    @Test
    void is_refused_before_any_backend_call_when_the_audit_logger_drops_info() {
      var backend = new ScriptedKeyWrapper();
      var scripted = ScriptedKeyWrapper.key("s");
      byte[] sealed = sealRaw(builder().key(scripted).keyWrapper(backend).build(), CTX);
      var withBackend =
          builder().key(scripted).keyWrapper(backend).signer(writer()).sealSigner("writer").build();
      var scriptedSealer = withBackend.sealer(Kind.raw());
      Envelope sealedEnv = env(sealed);
      auditLevel = auditLogger.getLevel();
      auditLogger.setLevel(Level.WARNING);

      assertThatThrownBy(() -> scriptedSealer.endorse(CTX, sealedEnv, REASON))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("the audit logger org.jwcarman.bulla.audit must record INFO")
          .hasNoCause();
      assertThat(backend.recoveries()).isEmpty();
      assertThat(audit.records).isEmpty();
    }

    @Test
    void refuses_nulls() {
      assertThatThrownBy(() -> sealer.endorse(null, unsigned, REASON))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("ref");
      assertThatThrownBy(() -> sealer.endorse(CTX, null, REASON))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("envelope");
      assertThatThrownBy(() -> sealer.endorse(CTX, unsigned, null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("reason");
    }
  }

  @Nested
  class Nothing_calls_it_automatically {

    @Test
    void opening_a_stale_unsigned_value_never_endorses() {
      var strict =
          builder().key(A).key(KEM).sealKeys("k").signer(writer()).sealSigner("writer").build();
      byte[] unsigned = sealRaw(builder().key(A).build(), CTX);

      Opened<byte[]> opened = strict.opener(Kind.raw()).open(CTX, env(unsigned));

      assertThat(opened.staleness()).isInstanceOf(Staleness.Stale.class);
      assertThat(opened.provenance()).isEqualTo(new Provenance.Unsigned());
      assertThat(audit.records).isEmpty();
    }

    @Test
    void refresh_never_endorses() {
      var bulla = signedBy(writer(), "writer");
      byte[] unsigned = sealRaw(builder().key(A).build(), CTX);
      var refresher = bulla.refresher(Kind.raw().writtenBy("writer"));

      Envelope stored = env(unsigned);

      assertThatThrownBy(() -> refresher.refresh(CTX, stored))
          .isInstanceOf(RejectedWriterException.class);
      assertThat(audit.records).isEmpty();
    }
  }
}
