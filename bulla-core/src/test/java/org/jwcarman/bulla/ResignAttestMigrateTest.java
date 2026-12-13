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
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.DEPLOYMENT;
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
import static org.jwcarman.bulla.EngineFixtures.withState;
import static org.jwcarman.bulla.EngineFixtures.writer;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.IntStream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Staleness.Fix;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.internal.crypto.Sha256;
import org.jwcarman.bulla.internal.format.Hex;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.Slot;
import org.jwcarman.bulla.internal.sig.BodyHash;
import org.jwcarman.bulla.internal.sig.SigInput;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ResignAttestMigrateTest {

  private static final byte[] PLAINTEXT = plaintext(10_000);
  private static final String AUDIT_LOGGER = "org.jwcarman.bulla.audit";
  private static final String REASON = "provenance checked under ticket OPS-7";
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final KeyConfig X = ConfigFixtures.local("x");
  private static final KeyConfig KEM = kem("k", "ML-KEM-768", KEM_768);
  private static final KeyConfig SCRIPTED = ScriptedKeyWrapper.key("s");
  private static final SignerConfig OTHER =
      ConfigFixtures.signer("other", "other-sid", "ML-DSA-65", DSA_65_OTHER);
  private static final Staleness CURRENT = new Staleness(false, Fix.NONE, Set.of());

  private final Logger auditLogger = Logger.getLogger(AUDIT_LOGGER);
  private final AuditRecords audit = new AuditRecords();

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
        .isExactlyInstanceOf(EnvelopeOpenException.class)
        .hasMessage(OPEN_FAILURE)
        .hasNoCause();
  }

  private static Header header(byte[] envelope) {
    return Envelopes.header(envelope);
  }

  private static List<String> kids(byte[] envelope) {
    return header(envelope).slots().stream().map(Slot::kid).toList();
  }

  private static SignatureSection.Present signature(byte[] envelope) {
    return (SignatureSection.Present) header(envelope).signature();
  }

  /** The hex SHA-256 of an envelope's header as stored, without its MAC. */
  private static String digest(byte[] envelope) {
    byte[] headerBytes = Containers.parse(envelope).headerBytes();
    return Hex.encode(Sha256.digest(Arrays.copyOf(headerBytes, headerBytes.length - 32)));
  }

  /** The audit line expected for {@code in} attested by {@code sid} into {@code out}. */
  private static String auditLine(String sid, byte[] in, byte[] out) {
    return "attest sid="
        + sid
        + " header="
        + digest(in)
        + " out="
        + digest(out)
        + " reason=\""
        + REASON
        + "\"";
  }

  private Level auditLevel;

  /** Makes the audit logger drop INFO, as a misconfigured deployment might. */
  private void silenceAudit() {
    auditLevel = auditLogger.getLevel();
    auditLogger.setLevel(Level.WARNING);
  }

  /**
   * Checks the signature in a LOCAL envelope's header directly: decrypted under the data key
   * recovered through {@code key}, it verifies with {@code publicKey} over exactly the spec's
   * {@code sigInput} for this deployment, data section, context and frames.
   */
  private static boolean signatureVerifies(
      byte[] envelope, KeyConfig key, Context ctx, PublicKey publicKey)
      throws GeneralSecurityException {
    Header h = header(envelope);
    var present = (SignatureSection.Present) h.signature();
    byte[] sig = Envelopes.signature(envelope, key);
    byte[] input =
        SigInput.build(
            DEPLOYMENT,
            present.sigAlg(),
            present.sid(),
            h.data(),
            ctx.encoded(),
            BodyHash.of(Envelopes.frames(envelope)));
    var verifier = Signature.getInstance("ML-DSA");
    verifier.initVerify(publicKey);
    verifier.update(input);
    return verifier.verify(sig);
  }

  /** Asserts that only the signature section and the header MAC changed. */
  private static void assertOnlySignatureChanged(byte[] before, byte[] after) {
    assertThat(header(after).slots()).isEqualTo(header(before).slots());
    assertThat(header(after).data()).isEqualTo(header(before).data());
    assertThat(Envelopes.frames(after)).isEqualTo(Envelopes.frames(before));
    assertThat(Envelopes.trailer(after)).isNotEqualTo(Envelopes.trailer(before));
    assertThat(header(after).signature()).isNotEqualTo(header(before).signature());
    assertThat(header(after).hdrMac()).isNotEqualTo(header(before).hdrMac());
  }

  private static Bulla signedBy(SignerConfig signer, String sealSigner) {
    return builder().key(A).key(B).sealKeys("a", "b").signer(signer).sealSigner(sealSigner).build();
  }

  @Test
  void the_nonce_tamper_still_parses_and_changes_only_the_nonce_prefix() {
    byte[] envelope = builder().key(A).build().seal(PLAINTEXT, CTX);

    byte[] tampered = Envelopes.tamperedNonce(envelope);

    assertThat(header(tampered).slots()).isEqualTo(header(envelope).slots());
    assertThat(header(tampered).data().noncePrefix())
        .isNotEqualTo(header(envelope).data().noncePrefix());
    assertThat(header(tampered).data().commit()).isEqualTo(header(envelope).data().commit());
  }

  @Nested
  class Resign {

    private final byte[] envelope = signedBy(writer(), "writer").seal(PLAINTEXT, CTX);

    @Test
    void resign_rotates_signer_and_keeps_slots() throws GeneralSecurityException {
      var rotated =
          builder()
              .key(A)
              .key(B)
              .sealKeys("a", "b")
              .signer(writer())
              .signer(OTHER)
              .sealSigner("other")
              .build();
      Staleness before = rotated.open(envelope, CTX).staleness();

      byte[] resigned = rotated.resign(envelope, CTX);

      assertThat(before.fix()).isEqualTo(Fix.RESIGN);
      assertThat(before.reasons()).containsExactly(Reason.SIGNER);
      assertOnlySignatureChanged(envelope, resigned);
      assertThat(signature(resigned).sid()).isEqualTo("other-sid");
      assertThat(signatureVerifies(resigned, A, CTX, DSA_65_OTHER.getPublic())).isTrue();
      Opened opened = rotated.open(resigned, CTX);
      assertThat(opened.bytes()).isEqualTo(PLAINTEXT);
      assertThat(opened.writer()).isEqualTo(new Writer.Signed("other-sid", "ML-DSA-65"));
      assertThat(opened.staleness()).isEqualTo(CURRENT);
      assertThat(audit.records).isEmpty();
    }

    @Test
    void every_resign_uses_a_fresh_salt() {
      var bulla = signedBy(writer(), "writer");

      byte[] once = bulla.resign(envelope, CTX);
      byte[] twice = bulla.resign(envelope, CTX);

      assertThat(signature(once).sigSalt())
          .isNotEqualTo(signature(twice).sigSalt())
          .isNotEqualTo(signature(envelope).sigSalt());
      assertThat(bulla.open(twice, CTX).bytes()).isEqualTo(PLAINTEXT);
    }

    @Test
    void resign_calls_no_backend_for_a_new_key() {
      var backend = new ScriptedKeyWrapper();
      var bulla = builder().key(SCRIPTED).keyWrapper(backend).signer(writer());
      byte[] scripted = bulla.sealSigner("writer").build().seal(PLAINTEXT, CTX);
      var resigner =
          builder().key(SCRIPTED).keyWrapper(backend).signer(writer()).sealSigner("writer").build();
      int sealCalls = backend.newKwkCalls();

      assertThatCode(() -> resigner.resign(scripted, CTX)).doesNotThrowAnyException();
      assertThat(backend.newKwkCalls()).isEqualTo(sealCalls);
    }

    @Test
    void resign_reads_the_body_and_refuses_one_the_signature_does_not_cover() {
      var backend = new ScriptedKeyWrapper();
      var resigner =
          builder().key(SCRIPTED).keyWrapper(backend).signer(writer()).sealSigner("writer").build();
      byte[] scripted = resigner.seal(PLAINTEXT, CTX);
      byte[] badBody = Envelopes.flip(scripted, scripted.length - 1);
      int sealCalls = backend.newKwkCalls();

      assertGeneric(() -> resigner.resign(badBody, CTX));
      assertThat(backend.newKwkCalls()).isEqualTo(sealCalls);
    }

    @Test
    void resign_refuses_unsigned() {
      byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX);
      var bulla = signedBy(writer(), "writer");

      assertThatThrownBy(() -> bulla.resign(unsigned, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("an unsigned envelope cannot be re-signed; use attest or migrate")
          .hasNoCause();
    }

    @Test
    void unsigned_is_only_reported_after_the_header_authenticates() {
      byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX);
      byte[] tampered = Envelopes.tamperedNonce(unsigned);
      var bulla = signedBy(writer(), "writer");

      assertGeneric(() -> bulla.resign(unsigned, OTHER_CTX));
      assertGeneric(() -> bulla.resign(tampered, CTX));
    }

    @Test
    void resign_refuses_forbidden_signer() {
      var bulla =
          builder()
              .key(A)
              .key(B)
              .sealKeys("a", "b")
              .signer(writer())
              .signer(OTHER)
              .sealSigner("other")
              .forbidSid("writer-sid")
              .build();

      assertGeneric(() -> bulla.resign(envelope, CTX));
    }

    @Test
    void resign_refuses_an_unknown_signer() {
      var bulla =
          builder().key(A).key(B).sealKeys("a", "b").signer(OTHER).sealSigner("other").build();

      assertGeneric(() -> bulla.resign(envelope, CTX));
    }

    @Test
    void resign_refuses_a_bad_signature() {
      var impostor = ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-65", DSA_65_OTHER);
      var bulla =
          builder().key(A).key(B).sealKeys("a", "b").signer(impostor).sealSigner("writer").build();

      assertGeneric(() -> bulla.resign(envelope, CTX));
    }

    @Test
    void resign_without_a_seal_signer_is_refused_after_the_header_authenticates() {
      var bulla = builder().key(A).key(B).sealKeys("a", "b").signer(writer()).build();
      byte[] tampered = Envelopes.tamperedNonce(envelope);

      assertThatThrownBy(() -> bulla.resign(envelope, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("a signed envelope cannot be re-signed without a seal signer")
          .hasNoCause();
      assertGeneric(() -> bulla.resign(envelope, OTHER_CTX));
      assertGeneric(() -> bulla.resign(tampered, CTX));
    }

    @Test
    void resign_refuses_a_wrong_context_and_a_detached_header() {
      var bulla = signedBy(writer(), "writer");
      byte[] detachedHeader = bulla.sealDetached(PLAINTEXT, CTX).header();

      assertGeneric(() -> bulla.resign(envelope, OTHER_CTX));
      assertGeneric(() -> bulla.resign(detachedHeader, CTX));
    }

    @Test
    void resign_rotates_the_signature_algorithm() {
      var dsa44 = ConfigFixtures.signer("small", "small-sid", "ML-DSA-44", DSA_44);
      var bulla = builder().key(A).key(B).sealKeys("a", "b").signer(writer()).signer(dsa44);

      var rotated = bulla.sealSigner("small").build();
      byte[] resigned = rotated.resign(envelope, CTX);

      assertThat(rotated.open(resigned, CTX).writer())
          .isEqualTo(new Writer.Signed("small-sid", "ML-DSA-44"));
      assertThat(signature(resigned).sigAlg()).isEqualTo("ML-DSA-44");
    }
  }

  @Nested
  class Attest {

    private final byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX);
    private final Bulla attester = builder().key(A).signer(writer()).sealSigner("writer").build();

    @Test
    void attest_signs_unsigned_envelope_and_logs_without_context() throws GeneralSecurityException {
      byte[] attested = attester.attest(unsigned, CTX, REASON);

      assertOnlySignatureChanged(unsigned, attested);
      assertThat(signatureVerifies(attested, A, CTX, DSA_65.getPublic())).isTrue();
      Opened opened = attester.open(attested, CTX);
      assertThat(opened.bytes()).isEqualTo(PLAINTEXT);
      assertThat(opened.writer()).isEqualTo(new Writer.Signed("writer-sid", "ML-DSA-65"));
      assertThat(audit.records)
          .singleElement()
          .satisfies(entry -> {
            assertThat(entry.getLoggerName()).isEqualTo(AUDIT_LOGGER);
            assertThat(entry.getLevel()).isEqualTo(Level.INFO);
            assertThat(entry.getMessage())
                .isEqualTo(auditLine("writer-sid", unsigned, attested))
                .doesNotContain("patients", "table");
            assertThat(entry.getParameters()).isNull();
            assertThat(entry.getThrown()).isNull();
          });
    }

    @Test
    void attest_refuses_a_signed_body_shorter_than_its_signature() {
      byte[] signed = attester.seal(PLAINTEXT, CTX);
      byte[] tooShort = Envelopes.withBody(signed, new byte[100]);

      assertGeneric(() -> attester.attest(tooShort, CTX, REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void attest_makes_an_unsigned_envelope_open_under_a_required_key() {
      byte[] kemUnsigned =
          builder().key(withSignatures(KEM, SignaturePolicy.OPTIONAL)).build().seal(PLAINTEXT, CTX);
      var strict = builder().key(KEM).signer(writer()).sealSigner("writer").build();
      assertOpenFails(strict, kemUnsigned, CTX);

      byte[] attested = strict.attest(kemUnsigned, CTX, REASON);

      assertThat(strict.open(attested, CTX).writer())
          .isEqualTo(new Writer.Signed("writer-sid", "ML-DSA-65"));
      assertThat(kids(attested)).containsExactly("k-kid");
    }

    @Test
    void attest_replaces_a_forbidden_signer() {
      byte[] signed = signedBy(writer(), "writer").seal(PLAINTEXT, CTX);
      var bulla =
          builder()
              .key(A)
              .key(B)
              .sealKeys("a", "b")
              .signer(writer())
              .signer(OTHER)
              .sealSigner("other")
              .forbidSid("writer-sid")
              .build();
      assertOpenFails(bulla, signed, CTX);

      byte[] attested = bulla.attest(signed, CTX, REASON);

      assertOnlySignatureChanged(signed, attested);
      assertThat(bulla.open(attested, CTX).writer())
          .isEqualTo(new Writer.Signed("other-sid", "ML-DSA-65"));
      assertThat(audit.records)
          .singleElement()
          .extracting(LogRecord::getMessage)
          .isEqualTo(auditLine("other-sid", signed, attested));
    }

    @Test
    void every_attest_uses_a_fresh_salt() {
      byte[] once = attester.attest(unsigned, CTX, REASON);
      byte[] twice = attester.attest(once, CTX, REASON);

      assertThat(signature(once).sigSalt()).isNotEqualTo(signature(twice).sigSalt());
      assertThat(audit.records).hasSize(2);
    }

    @Test
    void attest_still_checks_every_frame() {
      byte[] badLastFrame = Envelopes.flip(unsigned, unsigned.length - 1);
      byte[] truncated = Arrays.copyOf(unsigned, unsigned.length - 1);

      assertGeneric(() -> attester.attest(badLastFrame, CTX, REASON));
      assertGeneric(() -> attester.attest(truncated, CTX, REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void attest_refuses_wrong_context() {
      assertGeneric(() -> attester.attest(unsigned, OTHER_CTX, REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void attest_refuses_a_tampered_header_and_an_unknown_key() {
      byte[] tampered = Envelopes.tamperedNonce(unsigned);
      var stranger = builder().key(X).signer(writer()).sealSigner("writer").build();

      assertGeneric(() -> attester.attest(tampered, CTX, REASON));
      assertGeneric(() -> stranger.attest(unsigned, CTX, REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void attest_calls_no_backend_for_a_new_key() {
      var backend = new ScriptedKeyWrapper();
      byte[] scripted = builder().key(SCRIPTED).keyWrapper(backend).build().seal(PLAINTEXT, CTX);
      var bulla =
          builder().key(SCRIPTED).keyWrapper(backend).signer(writer()).sealSigner("writer").build();
      int sealCalls = backend.newKwkCalls();

      byte[] attested = bulla.attest(scripted, CTX, REASON);

      assertThat(backend.newKwkCalls()).isEqualTo(sealCalls);
      assertThat(header(attested).slots()).isEqualTo(header(scripted).slots());
    }

    @Test
    void attest_without_a_seal_signer_is_refused_before_any_backend_call() {
      var backend = new ScriptedKeyWrapper();
      byte[] scripted = builder().key(SCRIPTED).keyWrapper(backend).build().seal(PLAINTEXT, CTX);
      var bulla = builder().key(SCRIPTED).keyWrapper(backend).signer(writer()).build();

      assertThatThrownBy(() -> bulla.attest(scripted, CTX, REASON))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("an envelope cannot be attested without a seal signer")
          .hasNoCause();
      assertThat(backend.recoveries()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   "})
    void a_blank_reason_is_refused(String reason) {
      assertThatThrownBy(() -> attester.attest(unsigned, CTX, reason))
          .isExactlyInstanceOf(IllegalArgumentException.class)
          .hasMessage("reason must not be blank")
          .hasNoCause();
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "two\nlines",
          "carriage\rreturn",
          "tab\there",
          "nul\u0000",
          "next\u0085line",
          "ok\u2028attest sid=someone-else",
          "ok\u2029paragraph",
          "bidi\u202Eoverride",
          "zero\u200Bwidth",
          "bom\uFEFF"
        })
    void a_reason_with_control_format_or_separator_characters_is_refused(String reason) {
      assertThatThrownBy(() -> attester.attest(unsigned, CTX, reason))
          .isExactlyInstanceOf(IllegalArgumentException.class)
          .hasMessage("reason must be one line without control, format or separator characters")
          .hasNoCause();
      assertThat(audit.records).isEmpty();
    }

    @Test
    void a_reason_that_imitates_fields_comes_last_and_quoted() {
      String spoof = "ok header=" + "0".repeat(64) + " sid=someone-else";

      byte[] attested = attester.attest(unsigned, CTX, spoof);

      String line = audit.records.getFirst().getMessage();
      assertThat(line)
          .isEqualTo(
              "attest sid=writer-sid header="
                  + digest(unsigned)
                  + " out="
                  + digest(attested)
                  + " reason=\""
                  + spoof
                  + "\"");
      assertThat(line.substring(line.indexOf("header=") + 7, line.indexOf(" out=")))
          .isEqualTo(digest(unsigned));
      assertThat(line.substring(line.indexOf("sid=") + 4, line.indexOf(" header=")))
          .isEqualTo("writer-sid");
    }

    @Test
    void quotes_and_backslashes_in_the_reason_are_escaped() {
      byte[] attested = attester.attest(unsigned, CTX, "said \"done\" \\ \\\"");

      assertThat(audit.records.getFirst().getMessage())
          .endsWith(" out=" + digest(attested) + " reason=\"said \\\"done\\\" \\\\ \\\\\\\"\"");
    }

    @Test
    void the_out_digest_matches_the_returned_envelope() {
      byte[] attested = attester.attest(unsigned, CTX, REASON);
      byte[] again = attester.attest(attested, CTX, REASON);

      assertThat(audit.records)
          .extracting(LogRecord::getMessage)
          .containsExactly(
              auditLine("writer-sid", unsigned, attested),
              auditLine("writer-sid", attested, again));
    }

    @Test
    void attest_is_refused_when_the_audit_logger_drops_info() {
      var backend = new ScriptedKeyWrapper();
      byte[] scripted = builder().key(SCRIPTED).keyWrapper(backend).build().seal(PLAINTEXT, CTX);
      var bulla =
          builder().key(SCRIPTED).keyWrapper(backend).signer(writer()).sealSigner("writer").build();
      silenceAudit();

      assertThatThrownBy(() -> bulla.attest(scripted, CTX, REASON))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "the audit logger org.jwcarman.bulla.audit must allow INFO to attest or migrate")
          .hasNoCause();
      assertThat(backend.recoveries()).isEmpty();
      assertThat(audit.records).isEmpty();
    }
  }

  @Nested
  class Migrate {

    private final byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX);
    private final Bulla migrator =
        builder().key(A).key(KEM).sealKeys("a").signer(writer()).sealSigner("writer").build();

    @Test
    void migrate_moves_unsigned_onto_required_mlkem_key() {
      var kemReader = builder().key(KEM).signer(writer()).sealSigner("writer").build();

      byte[] migrated = migrator.migrate(unsigned, CTX, "k", REASON);

      assertThat(kids(migrated)).containsExactly("a-kid", "k-kid");
      assertThat(header(migrated).data()).isEqualTo(header(unsigned).data());
      assertThat(Envelopes.frames(migrated)).isEqualTo(Envelopes.body(unsigned));
      Opened opened = kemReader.open(migrated, CTX);
      assertThat(opened.bytes()).isEqualTo(PLAINTEXT);
      assertThat(opened.writer()).isEqualTo(new Writer.Signed("writer-sid", "ML-DSA-65"));
      assertThat(opened.keyName()).isEqualTo("k");
      assertThat(audit.records)
          .singleElement()
          .extracting(LogRecord::getMessage)
          .isEqualTo(
              "migrate sid=writer-sid target=k-kid header="
                  + digest(unsigned)
                  + " out="
                  + digest(migrated)
                  + " reason=\""
                  + REASON
                  + "\"");
    }

    @Test
    void a_target_outside_seal_keys_is_undone_by_the_next_rewrap() {
      byte[] migrated = migrator.migrate(unsigned, CTX, "k", REASON);

      byte[] rewrapped = migrator.rewrap(migrated, CTX);

      assertThat(migrator.open(migrated, CTX).staleness().reasons())
          .containsExactly(Reason.SLOT_SET);
      assertThat(kids(rewrapped)).containsExactly("a-kid");
    }

    @Test
    void migrate_is_refused_when_the_audit_logger_drops_info() {
      var backend = new ScriptedKeyWrapper();
      var bulla =
          builder()
              .key(A)
              .key(SCRIPTED)
              .keyWrapper(backend)
              .sealKeys("a")
              .signer(writer())
              .sealSigner("writer")
              .build();
      silenceAudit();

      assertThatThrownBy(() -> bulla.migrate(unsigned, CTX, "s", REASON))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "the audit logger org.jwcarman.bulla.audit must allow INFO to attest or migrate")
          .hasNoCause();
      assertThat(backend.newKwkCalls()).isZero();
      assertThat(audit.records).isEmpty();
    }

    @Test
    void migrate_onto_a_sealing_key_adds_no_second_slot() {
      byte[] migrated = migrator.migrate(unsigned, CTX, "a", REASON);

      assertThat(kids(migrated)).containsExactly("a-kid");
      assertThat(migrator.open(migrated, CTX).staleness()).isEqualTo(CURRENT);
    }

    @Test
    void migrate_keeps_foreign_slots_and_drops_other_configured_ones() {
      byte[] envelope =
          builder().key(A).key(B).key(X).sealKeys("a", "b", "x").build().seal(PLAINTEXT, CTX);
      var bulla =
          builder()
              .key(A)
              .key(B)
              .key(KEM)
              .sealKeys("a")
              .signer(writer())
              .sealSigner("writer")
              .build();

      byte[] migrated = bulla.migrate(envelope, CTX, "k", REASON);

      assertThat(kids(migrated)).containsExactly("a-kid", "k-kid", "x-kid");
      assertThat(header(migrated).slots().getLast()).isEqualTo(header(envelope).slots().getLast());
    }

    @Test
    void migrate_still_checks_every_frame() {
      byte[] badLastFrame = Envelopes.flip(unsigned, unsigned.length - 1);

      assertGeneric(() -> migrator.migrate(badLastFrame, CTX, "k", REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void migrate_refuses_a_wrong_context_and_a_tampered_header() {
      byte[] tampered = Envelopes.tamperedNonce(unsigned);

      assertGeneric(() -> migrator.migrate(unsigned, OTHER_CTX, "k", REASON));
      assertGeneric(() -> migrator.migrate(tampered, CTX, "k", REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void too_many_slots_is_refused_after_authentication_and_before_any_new_key() {
      List<KeyConfig> eight =
          IntStream.range(0, 8).mapToObj(i -> ConfigFixtures.local("k" + i)).toList();
      var sealer = builder();
      eight.forEach(sealer::key);
      byte[] full =
          sealer
              .sealKeys("k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7")
              .build()
              .seal(PLAINTEXT, CTX);
      byte[] tampered = Envelopes.tamperedNonce(full);
      var backend = new ScriptedKeyWrapper();
      var bulla =
          builder()
              .key(eight.getFirst())
              .key(SCRIPTED)
              .keyWrapper(backend)
              .sealKeys("k0")
              .signer(writer())
              .sealSigner("writer")
              .build();

      assertThatThrownBy(() -> bulla.migrate(full, CTX, "s", REASON))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "the migrated envelope would have 9 slots, more than 8; attest it, then rewrap it"
                  + " with Slots.DROP_FOREIGN")
          .hasNoCause();
      assertGeneric(() -> bulla.migrate(full, OTHER_CTX, "s", REASON));
      assertGeneric(() -> bulla.migrate(tampered, CTX, "s", REASON));
      assertThat(backend.newKwkCalls()).isZero();
      assertThat(audit.records).isEmpty();
    }

    @Test
    void an_unavailable_target_backend_logs_nothing() {
      var backend = new ScriptedKeyWrapper().unavailableOnSeal();
      var bulla =
          builder()
              .key(A)
              .key(SCRIPTED)
              .keyWrapper(backend)
              .sealKeys("a")
              .signer(writer())
              .sealSigner("writer")
              .build();

      assertThatThrownBy(() -> bulla.migrate(unsigned, CTX, "s", REASON))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
      assertThat(audit.records).isEmpty();
    }

    @Test
    void an_unknown_target_is_refused_before_any_backend_call() {
      var backend = new ScriptedKeyWrapper();
      var bulla =
          builder().key(SCRIPTED).keyWrapper(backend).signer(writer()).sealSigner("writer").build();
      byte[] scripted = bulla.seal(PLAINTEXT, CTX);

      assertThatThrownBy(() -> bulla.migrate(scripted, CTX, "nope", REASON))
          .isExactlyInstanceOf(IllegalArgumentException.class)
          .hasMessage("no key named 'nope' is configured")
          .hasNoCause();
      assertThat(backend.recoveries()).isEmpty();
    }

    @Test
    void a_decrypt_only_target_is_refused() {
      var bulla =
          builder()
              .key(A)
              .key(withState(B, KeyState.DECRYPT_ONLY))
              .sealKeys("a")
              .signer(writer())
              .sealSigner("writer")
              .build();

      assertThatThrownBy(() -> bulla.migrate(unsigned, CTX, "b", REASON))
          .isExactlyInstanceOf(IllegalArgumentException.class)
          .hasMessage("key 'b' is decrypt-only and cannot be migrated onto")
          .hasNoCause();
    }

    @Test
    void a_forbidden_target_is_refused() {
      var bulla =
          builder()
              .key(A)
              .key(B)
              .sealKeys("a")
              .signer(writer())
              .sealSigner("writer")
              .forbidKid("b-kid")
              .build();

      assertThatThrownBy(() -> bulla.migrate(unsigned, CTX, "b", REASON))
          .isExactlyInstanceOf(IllegalArgumentException.class)
          .hasMessage("key 'b' is forbidden and cannot be migrated onto")
          .hasNoCause();
    }

    @Test
    void migrate_without_a_seal_signer_is_refused() {
      var bulla = builder().key(A).key(B).sealKeys("a").signer(writer()).build();

      assertThatThrownBy(() -> bulla.migrate(unsigned, CTX, "b", REASON))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("an envelope cannot be migrated without a seal signer")
          .hasNoCause();
    }

    @Test
    void a_blank_reason_is_refused() {
      assertThatThrownBy(() -> migrator.migrate(unsigned, CTX, "k", " "))
          .isExactlyInstanceOf(IllegalArgumentException.class)
          .hasMessage("reason must not be blank")
          .hasNoCause();
    }
  }

  /**
   * What attest and migrate do with the signature already there: check it over the body when its
   * signer is trusted here, drop it unread when the signer is retired (unknown or forbidden).
   */
  @Nested
  class Existing_signature {

    private final byte[] envelope = signedBy(writer(), "writer").seal(PLAINTEXT, CTX);
    private final byte[] forged = BodyForgery.reBody(envelope, CTX, A, flipped(PLAINTEXT));
    private final Bulla trusting =
        builder()
            .key(A)
            .key(KEM)
            .sealKeys("a")
            .signer(writer())
            .signer(OTHER)
            .sealSigner("other")
            .build();
    private final Bulla forbidding =
        builder()
            .key(A)
            .key(KEM)
            .sealKeys("a")
            .signer(writer())
            .signer(OTHER)
            .sealSigner("other")
            .forbidSid("writer-sid")
            .build();
    private final Bulla forgetting =
        builder().key(A).key(KEM).sealKeys("a").signer(OTHER).sealSigner("other").build();

    private static byte[] flipped(byte[] bytes) {
      byte[] out = bytes.clone();
      for (int i = 0; i < out.length; i++) {
        out[i] ^= 0x5A;
      }
      return out;
    }

    @Test
    void a_reader_forgery_under_a_trusted_writer_does_not_open_to_begin_with() {
      assertOpenFails(trusting, forged, CTX);
    }

    @Test
    void attest_refuses_a_forgery_under_a_trusted_signer() {
      assertGeneric(() -> trusting.attest(forged, CTX, REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void migrate_refuses_a_forgery_under_a_trusted_signer() {
      assertGeneric(() -> trusting.migrate(forged, CTX, "k", REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void attest_refuses_a_trusted_signers_bad_signature_even_over_the_real_body() {
      byte[] flippedTrailer =
          Envelopes.withTrailer(envelope, Envelopes.flip(Envelopes.trailer(envelope), 9));

      assertGeneric(() -> trusting.attest(flippedTrailer, CTX, REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void attest_of_an_honest_signed_envelope_still_works() {
      byte[] attested = trusting.attest(envelope, CTX, REASON);

      assertOnlySignatureChanged(envelope, attested);
      Opened opened = trusting.open(attested, CTX);
      assertThat(opened.bytes()).isEqualTo(PLAINTEXT);
      assertThat(opened.writer()).isEqualTo(new Writer.Signed("other-sid", "ML-DSA-65"));
      assertThat(audit.records).hasSize(1);
    }

    @Test
    void migrate_of_an_honest_signed_envelope_still_works() {
      byte[] migrated = trusting.migrate(envelope, CTX, "k", REASON);

      assertThat(kids(migrated)).containsSubsequence("a-kid", "k-kid");
      Opened opened = trusting.open(migrated, CTX);
      assertThat(opened.bytes()).isEqualTo(PLAINTEXT);
      assertThat(opened.writer()).isEqualTo(new Writer.Signed("other-sid", "ML-DSA-65"));
    }

    @Test
    void an_unknown_signers_envelope_is_attested_unchecked() {
      byte[] attested = forgetting.attest(forged, CTX, REASON);

      Opened opened = forgetting.open(attested, CTX);
      assertThat(opened.bytes()).isEqualTo(flipped(PLAINTEXT));
      assertThat(opened.writer()).isEqualTo(new Writer.Signed("other-sid", "ML-DSA-65"));
    }

    @Test
    void an_unknown_signers_envelope_is_migrated_unchecked() {
      byte[] migrated = forgetting.migrate(forged, CTX, "k", REASON);

      assertThat(kids(migrated)).containsSubsequence("a-kid", "k-kid");
      assertThat(forgetting.open(migrated, CTX).bytes()).isEqualTo(flipped(PLAINTEXT));
    }

    @Test
    void a_forbidden_signers_envelope_is_attested_unchecked() {
      assertOpenFails(forbidding, envelope, CTX);

      byte[] attested = forbidding.attest(forged, CTX, REASON);

      Opened opened = forbidding.open(attested, CTX);
      assertThat(opened.bytes()).isEqualTo(flipped(PLAINTEXT));
      assertThat(opened.writer()).isEqualTo(new Writer.Signed("other-sid", "ML-DSA-65"));
    }

    @Test
    void a_forbidden_signers_envelope_is_migrated_unchecked() {
      byte[] migrated = forbidding.migrate(forged, CTX, "k", REASON);

      assertThat(kids(migrated)).containsSubsequence("a-kid", "k-kid");
      assertThat(forbidding.open(migrated, CTX).bytes()).isEqualTo(flipped(PLAINTEXT));
    }

    @Test
    void a_signer_whose_algorithm_is_forbidden_is_retired_too() {
      var small = ConfigFixtures.signer("small", "small-sid", "ML-DSA-44", DSA_44);
      byte[] smallSigned = signedBy(small, "small").seal(PLAINTEXT, CTX);
      byte[] smallForged = BodyForgery.reBody(smallSigned, CTX, A, flipped(PLAINTEXT));
      var bulla =
          builder()
              .key(A)
              .key(B)
              .sealKeys("a", "b")
              .signer(small)
              .signer(writer())
              .sealSigner("writer")
              .forbidAlg("ML-DSA-44")
              .build();
      assertOpenFails(bulla, smallSigned, CTX);

      byte[] attested = bulla.attest(smallForged, CTX, REASON);

      assertThat(bulla.open(attested, CTX).bytes()).isEqualTo(flipped(PLAINTEXT));
    }

    @Test
    void a_trusted_signer_named_with_another_algorithm_is_refused_not_dropped() {
      var renamed = ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-44", DSA_44);
      var bulla =
          builder()
              .key(A)
              .key(KEM)
              .sealKeys("a")
              .signer(renamed)
              .signer(OTHER)
              .sealSigner("other")
              .build();

      assertGeneric(() -> bulla.attest(envelope, CTX, REASON));
      assertGeneric(() -> bulla.migrate(envelope, CTX, "k", REASON));
      assertThat(audit.records).isEmpty();
    }

    @Test
    void a_trusted_signer_whose_signature_length_differs_is_refused_not_dropped() {
      byte[] toySigned = toySigner(64).seal(PLAINTEXT, CTX);
      var longer = toySigner(100);

      assertGeneric(() -> longer.attest(toySigned, CTX, REASON));
      assertGeneric(() -> longer.migrate(toySigned, CTX, "k", REASON));
      assertThat(audit.records).isEmpty();
    }

    /** Seals and attests as {@code toy-sid}, a toy scheme whose signatures are {@code length}. */
    private static Bulla toySigner(int length) {
      byte[] key = new byte[32];
      return builder()
          .key(A)
          .key(KEM)
          .sealKeys("a")
          .signatureScheme(new ToyScheme("TOY", length))
          .signer(new SignerConfig("toy", "toy-sid", "TOY", key, Optional.of(key)))
          .sealSigner("toy")
          .build();
    }

    @Test
    void an_unsigned_envelope_is_attested_as_before() {
      byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX);

      byte[] attested = trusting.attest(unsigned, CTX, REASON);

      assertThat(trusting.open(attested, CTX).writer())
          .isEqualTo(new Writer.Signed("other-sid", "ML-DSA-65"));
    }
  }

  @Nested
  class No_automation {

    private final byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX);
    private final Bulla strict =
        builder().key(A).key(KEM).sealKeys("k").signer(writer()).sealSigner("writer").build();

    @Test
    void no_automatic_path_calls_attest() {
      assertThatThrownBy(() -> strict.rewrap(unsigned, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "unsigned envelope cannot be rewrapped onto a key that requires signatures; use"
                  + " attest or migrate")
          .hasNoCause();
      assertThatThrownBy(() -> strict.reencrypt(unsigned, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "unsigned envelope cannot be reencrypted onto a key that requires signatures; use"
                  + " attest or migrate")
          .hasNoCause();
      assertThat(strict.open(unsigned, CTX).writer()).isEqualTo(new Writer.Unsigned());
      assertThat(audit.records).isEmpty();
    }

    @Test
    void stale_handling_on_open_never_attests_or_signs() {
      Opened opened = strict.open(unsigned, CTX);

      assertThat(opened.staleness().fix()).isEqualTo(Fix.REWRAP);
      assertThat(opened.writer()).isEqualTo(new Writer.Unsigned());
      assertThat(audit.records).isEmpty();
    }
  }

  @Nested
  class Arguments {

    private final Bulla bulla = builder().key(A).signer(writer()).sealSigner("writer").build();
    private final byte[] envelope = bulla.seal(PLAINTEXT, CTX);

    @Test
    void resign_refuses_nulls() {
      assertThatThrownBy(() -> bulla.resign(null, CTX))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("envelope");
      assertThatThrownBy(() -> bulla.resign(envelope, null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("ctx");
    }

    @Test
    void attest_refuses_nulls() {
      assertThatThrownBy(() -> bulla.attest(null, CTX, REASON))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("envelope");
      assertThatThrownBy(() -> bulla.attest(envelope, null, REASON))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("ctx");
      assertThatThrownBy(() -> bulla.attest(envelope, CTX, null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("reason");
    }

    @Test
    void migrate_refuses_nulls() {
      assertThatThrownBy(() -> bulla.migrate(null, CTX, "a", REASON))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("envelope");
      assertThatThrownBy(() -> bulla.migrate(envelope, null, "a", REASON))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("ctx");
      assertThatThrownBy(() -> bulla.migrate(envelope, CTX, null, REASON))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("targetKeyName");
      assertThatThrownBy(() -> bulla.migrate(envelope, CTX, "a", null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("reason");
    }
  }
}
