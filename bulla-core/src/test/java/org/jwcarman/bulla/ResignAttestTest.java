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
import static org.jwcarman.bulla.EngineFixtures.writer;
import static org.jwcarman.bulla.EngineFixtures.writerVerifier;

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
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.internal.crypto.JcaHash;
import org.jwcarman.bulla.internal.crypto.Sha256;
import org.jwcarman.bulla.internal.format.Hex;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.Slot;
import org.jwcarman.bulla.internal.sig.BodyHash;
import org.jwcarman.bulla.internal.sig.SigInput;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ResignAttestTest {

  private static final byte[] PLAINTEXT = plaintext(10_000);
  private static final String AUDIT_LOGGER = "org.jwcarman.bulla.audit";
  private static final String REASON = "provenance checked under ticket OPS-7";
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final KeyConfig X = ConfigFixtures.local("x");
  private static final KeyConfig KEM = kem("k", "ML-KEM-768-SHA256", KEM_768);
  private static final KeyConfig SCRIPTED = ScriptedKeyWrapper.key("s");
  private static final Identity OTHER =
      ConfigFixtures.signer("other", "other-sid", "ML-DSA-65", DSA_65_OTHER);
  private static final Staleness CURRENT = new Staleness.Current();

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
        .isExactlyInstanceOf(RefusedException.class)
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
    return Hex.encode(Sha256.digest(Arrays.copyOf(headerBytes, headerBytes.length - 33)));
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
        new SigInput(
                DEPLOYMENT,
                present.sigAlg(),
                present.sid(),
                h.data(),
                ctx.encoded(),
                JcaHash.SHA_256)
            .withBodyHash(bodyHash(Envelopes.frames(envelope)));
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

  private static Bulla signedBy(Identity signer, String sealSigner) {
    return builder().key(A).key(B).sealKeys("a", "b").signer(signer).sealSigner(sealSigner).build();
  }

  @Test
  void the_nonce_tamper_still_parses_and_changes_only_the_nonce_prefix() {
    byte[] envelope = builder().key(A).build().seal(PLAINTEXT, CTX).bytes();

    byte[] tampered = Envelopes.tamperedNonce(envelope);

    assertThat(header(tampered).slots()).isEqualTo(header(envelope).slots());
    assertThat(header(tampered).data().noncePrefix())
        .isNotEqualTo(header(envelope).data().noncePrefix());
    assertThat(header(tampered).data().commit()).isEqualTo(header(envelope).data().commit());
  }

  @Nested
  class Resign {

    private final byte[] envelope = signedBy(writer(), "writer").seal(PLAINTEXT, CTX).bytes();

    /** The identity {@code writer} after rotating onto a new key; its old key is earlier. */
    private static Identity rotatedWriter(IdentityKey signingKey) {
      return Identity.of(
          "writer", signingKey, ConfigFixtures.verifyingKey("writer-sid", "ML-DSA-65", DSA_65));
    }

    @Test
    void resign_rotates_the_identitys_key_and_keeps_slots() throws GeneralSecurityException {
      var rotated =
          builder()
              .key(A)
              .key(B)
              .sealKeys("a", "b")
              .signer(
                  rotatedWriter(ConfigFixtures.signingKey("other-sid", "ML-DSA-65", DSA_65_OTHER)))
              .sealSigner("writer")
              .build();
      Staleness before = rotated.open(Envelope.fromBytes(envelope), CTX).staleness();

      byte[] resigned = rotated.resign(Envelope.fromBytes(envelope), CTX).bytes();

      assertThat(before).isEqualTo(new Staleness.Stale(Set.of(Reason.SIGNER)));
      assertOnlySignatureChanged(envelope, resigned);
      assertThat(signature(resigned).sid()).isEqualTo("other-sid");
      assertThat(signatureVerifies(resigned, A, CTX, DSA_65_OTHER.getPublic())).isTrue();
      Opened<byte[]> opened = rotated.open(Envelope.fromBytes(resigned), CTX);
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.writer()).isEqualTo(new Writer.Signed("writer", "other-sid", "ML-DSA-65"));
      assertThat(opened.staleness()).isEqualTo(CURRENT);
      assertThat(audit.records).isEmpty();
    }

    @Test
    void every_resign_uses_a_fresh_salt() {
      var bulla = signedBy(writer(), "writer");

      byte[] once = bulla.resign(Envelope.fromBytes(envelope), CTX).bytes();
      byte[] twice = bulla.resign(Envelope.fromBytes(envelope), CTX).bytes();

      assertThat(signature(once).sigSalt())
          .isNotEqualTo(signature(twice).sigSalt())
          .isNotEqualTo(signature(envelope).sigSalt());
      assertThat(bulla.open(Envelope.fromBytes(twice), CTX).value()).isEqualTo(PLAINTEXT);
    }

    @Test
    void resign_calls_no_backend_for_a_new_key() {
      var backend = new ScriptedKeyWrapper();
      var bulla = builder().key(SCRIPTED).keyWrapper(backend).signer(writer());
      byte[] scripted = bulla.sealSigner("writer").build().seal(PLAINTEXT, CTX).bytes();
      var resigner =
          builder().key(SCRIPTED).keyWrapper(backend).signer(writer()).sealSigner("writer").build();
      int sealCalls = backend.newKwkCalls();

      Envelope scriptedEnv = Envelope.fromBytes(scripted);
      assertThatCode(() -> resigner.resign(scriptedEnv, CTX).bytes()).doesNotThrowAnyException();
      assertThat(backend.newKwkCalls()).isEqualTo(sealCalls);
    }

    @Test
    void resign_reads_the_body_and_refuses_one_the_signature_does_not_cover() {
      var backend = new ScriptedKeyWrapper();
      var resigner =
          builder().key(SCRIPTED).keyWrapper(backend).signer(writer()).sealSigner("writer").build();
      byte[] scripted = resigner.seal(PLAINTEXT, CTX).bytes();
      byte[] badBody = Envelopes.flip(scripted, scripted.length - 1);
      int sealCalls = backend.newKwkCalls();

      Envelope badBodyEnv = Envelope.fromBytes(badBody);
      assertGeneric(() -> resigner.resign(badBodyEnv, CTX).bytes());
      assertThat(backend.newKwkCalls()).isEqualTo(sealCalls);
    }

    @Test
    void resign_refuses_unsigned() {
      byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX).bytes();
      var bulla = signedBy(writer(), "writer");

      Envelope unsignedEnv = Envelope.fromBytes(unsigned);
      assertThatThrownBy(() -> bulla.resign(unsignedEnv, CTX).bytes())
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("an unsigned envelope cannot be re-signed; use attest")
          .hasNoCause();
    }

    @Test
    void unsigned_is_only_reported_after_the_header_authenticates() {
      byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX).bytes();
      byte[] tampered = Envelopes.tamperedNonce(unsigned);
      var bulla = signedBy(writer(), "writer");

      Envelope unsignedEnv = Envelope.fromBytes(unsigned);
      assertGeneric(() -> bulla.resign(unsignedEnv, OTHER_CTX).bytes());
      Envelope tamperedEnv = Envelope.fromBytes(tampered);
      assertGeneric(() -> bulla.resign(tamperedEnv, CTX).bytes());
    }

    @Test
    void resign_refuses_an_unknown_signer() {
      var bulla =
          builder().key(A).key(B).sealKeys("a", "b").signer(OTHER).sealSigner("other").build();

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertGeneric(() -> bulla.resign(envelopeEnv, CTX).bytes());
    }

    @Test
    void resign_refuses_a_bad_signature() {
      var impostor = ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-65", DSA_65_OTHER);
      var bulla =
          builder().key(A).key(B).sealKeys("a", "b").signer(impostor).sealSigner("writer").build();

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertGeneric(() -> bulla.resign(envelopeEnv, CTX).bytes());
    }

    @Test
    void resign_needs_no_seal_signer_when_the_writer_is_a_signer_identity_here() {
      var bulla = builder().key(A).key(B).sealKeys("a", "b").signer(writer()).build();

      byte[] resigned = bulla.resign(Envelope.fromBytes(envelope), CTX).bytes();

      assertThat(signature(resigned).sid()).isEqualTo("writer-sid");
      assertThat(bulla.open(Envelope.fromBytes(resigned), CTX).value()).isEqualTo(PLAINTEXT);
    }

    @Test
    void resign_never_moves_a_value_to_another_identity() {
      var bulla =
          builder()
              .key(A)
              .key(B)
              .sealKeys("a", "b")
              .verifier(writerVerifier())
              .signer(OTHER)
              .sealSigner("other")
              .build();
      byte[] tampered = Envelopes.tamperedNonce(envelope);

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertThatThrownBy(() -> bulla.resign(envelopeEnv, CTX).bytes())
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "a signed envelope cannot be re-signed here: its writer is not a signer identity of"
                  + " this service")
          .hasNoCause();
      assertGeneric(() -> bulla.resign(envelopeEnv, OTHER_CTX).bytes());
      Envelope tamperedEnv = Envelope.fromBytes(tampered);
      assertGeneric(() -> bulla.resign(tamperedEnv, CTX).bytes());
    }

    @Test
    void resign_refuses_a_wrong_context() {
      var bulla = signedBy(writer(), "writer");

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertGeneric(() -> bulla.resign(envelopeEnv, OTHER_CTX).bytes());
    }

    @Test
    void resign_rotates_the_signature_algorithm() {
      var identity = rotatedWriter(ConfigFixtures.signingKey("small-sid", "ML-DSA-44", DSA_44));
      var bulla = builder().key(A).key(B).sealKeys("a", "b").signer(identity);

      var rotated = bulla.sealSigner("writer").build();
      byte[] resigned = rotated.resign(Envelope.fromBytes(envelope), CTX).bytes();

      assertThat(rotated.open(Envelope.fromBytes(resigned), CTX).writer())
          .isEqualTo(new Writer.Signed("writer", "small-sid", "ML-DSA-44"));
      assertThat(signature(resigned).sigAlg()).isEqualTo("ML-DSA-44");
    }
  }

  @Nested
  class Attest {

    private final byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX).bytes();
    private final Bulla attester = builder().key(A).signer(writer()).sealSigner("writer").build();

    @Test
    void attest_signs_unsigned_envelope_and_logs_without_context() throws GeneralSecurityException {
      byte[] attested = attester.attest(Envelope.fromBytes(unsigned), CTX, REASON).bytes();

      assertOnlySignatureChanged(unsigned, attested);
      assertThat(signatureVerifies(attested, A, CTX, DSA_65.getPublic())).isTrue();
      Opened<byte[]> opened = attester.open(Envelope.fromBytes(attested), CTX);
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.writer()).isEqualTo(new Writer.Signed("writer", "writer-sid", "ML-DSA-65"));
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
      byte[] signed = attester.seal(PLAINTEXT, CTX).bytes();
      byte[] tooShort = Envelopes.withBody(signed, new byte[100]);

      Envelope tooShortEnv = Envelope.fromBytes(tooShort);
      assertGeneric(() -> attester.attest(tooShortEnv, CTX, REASON).bytes());
      assertThat(audit.records).isEmpty();
    }

    @Test
    void attest_makes_an_unsigned_envelope_open_under_a_required_key() {
      byte[] kemUnsigned =
          builder()
              .key(withSignatures(KEM, SignaturePolicy.OPTIONAL))
              .build()
              .seal(PLAINTEXT, CTX)
              .bytes();
      var strict = builder().key(KEM).signer(writer()).sealSigner("writer").build();
      assertOpenFails(strict, kemUnsigned, CTX);

      byte[] attested = strict.attest(Envelope.fromBytes(kemUnsigned), CTX, REASON).bytes();

      assertThat(strict.open(Envelope.fromBytes(attested), CTX).writer())
          .isEqualTo(new Writer.Signed("writer", "writer-sid", "ML-DSA-65"));
      assertThat(kids(attested)).containsExactly("k-kid");
    }

    @Test
    void attest_replaces_a_removed_signer() {
      byte[] signed = signedBy(writer(), "writer").seal(PLAINTEXT, CTX).bytes();
      var bulla =
          builder().key(A).key(B).sealKeys("a", "b").signer(OTHER).sealSigner("other").build();
      assertOpenFails(bulla, signed, CTX);

      byte[] attested = bulla.attest(Envelope.fromBytes(signed), CTX, REASON).bytes();

      assertOnlySignatureChanged(signed, attested);
      assertThat(bulla.open(Envelope.fromBytes(attested), CTX).writer())
          .isEqualTo(new Writer.Signed("other", "other-sid", "ML-DSA-65"));
      assertThat(audit.records)
          .singleElement()
          .extracting(LogRecord::getMessage)
          .isEqualTo(auditLine("other-sid", signed, attested));
    }

    @Test
    void every_attest_uses_a_fresh_salt() {
      byte[] once = attester.attest(Envelope.fromBytes(unsigned), CTX, REASON).bytes();
      byte[] twice = attester.attest(Envelope.fromBytes(once), CTX, REASON).bytes();

      assertThat(signature(once).sigSalt()).isNotEqualTo(signature(twice).sigSalt());
      assertThat(audit.records).hasSize(2);
    }

    @Test
    void attest_still_checks_every_frame() {
      byte[] badLastFrame = Envelopes.flip(unsigned, unsigned.length - 1);
      byte[] truncated = Arrays.copyOf(unsigned, unsigned.length - 1);

      Envelope badLastFrameEnv = Envelope.fromBytes(badLastFrame);
      assertGeneric(() -> attester.attest(badLastFrameEnv, CTX, REASON).bytes());
      Envelope truncatedEnv = Envelope.fromBytes(truncated);
      assertGeneric(() -> attester.attest(truncatedEnv, CTX, REASON).bytes());
      assertThat(audit.records).isEmpty();
    }

    @Test
    void attest_refuses_wrong_context() {
      Envelope unsignedEnv = Envelope.fromBytes(unsigned);
      assertGeneric(() -> attester.attest(unsignedEnv, OTHER_CTX, REASON).bytes());
      assertThat(audit.records).isEmpty();
    }

    @Test
    void attest_refuses_a_tampered_header_and_an_unknown_key() {
      byte[] tampered = Envelopes.tamperedNonce(unsigned);
      var stranger = builder().key(X).signer(writer()).sealSigner("writer").build();

      Envelope tamperedEnv = Envelope.fromBytes(tampered);
      assertGeneric(() -> attester.attest(tamperedEnv, CTX, REASON).bytes());
      Envelope unsignedEnv = Envelope.fromBytes(unsigned);
      assertGeneric(() -> stranger.attest(unsignedEnv, CTX, REASON).bytes());
      assertThat(audit.records).isEmpty();
    }

    @Test
    void attest_calls_no_backend_for_a_new_key() {
      var backend = new ScriptedKeyWrapper();
      byte[] scripted =
          builder().key(SCRIPTED).keyWrapper(backend).build().seal(PLAINTEXT, CTX).bytes();
      var bulla =
          builder().key(SCRIPTED).keyWrapper(backend).signer(writer()).sealSigner("writer").build();
      int sealCalls = backend.newKwkCalls();

      byte[] attested = bulla.attest(Envelope.fromBytes(scripted), CTX, REASON).bytes();

      assertThat(backend.newKwkCalls()).isEqualTo(sealCalls);
      assertThat(header(attested).slots()).isEqualTo(header(scripted).slots());
    }

    @Test
    void attest_without_a_seal_signer_is_refused_before_any_backend_call() {
      var backend = new ScriptedKeyWrapper();
      byte[] scripted =
          builder().key(SCRIPTED).keyWrapper(backend).build().seal(PLAINTEXT, CTX).bytes();
      var bulla = builder().key(SCRIPTED).keyWrapper(backend).signer(writer()).build();

      Envelope scriptedEnv = Envelope.fromBytes(scripted);
      assertThatThrownBy(() -> bulla.attest(scriptedEnv, CTX, REASON).bytes())
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("an envelope cannot be attested without a seal signer")
          .hasNoCause();
      assertThat(backend.recoveries()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   "})
    void a_blank_reason_is_refused(String reason) {
      Envelope unsignedEnv = Envelope.fromBytes(unsigned);
      assertThatThrownBy(() -> attester.attest(unsignedEnv, CTX, reason).bytes())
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
      Envelope unsignedEnv = Envelope.fromBytes(unsigned);
      assertThatThrownBy(() -> attester.attest(unsignedEnv, CTX, reason).bytes())
          .isExactlyInstanceOf(IllegalArgumentException.class)
          .hasMessage("reason must be one line without control, format or separator characters")
          .hasNoCause();
      assertThat(audit.records).isEmpty();
    }

    @Test
    void a_reason_that_imitates_fields_comes_last_and_quoted() {
      String spoof = "ok header=" + "0".repeat(64) + " sid=someone-else";

      byte[] attested = attester.attest(Envelope.fromBytes(unsigned), CTX, spoof).bytes();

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
      byte[] attested =
          attester.attest(Envelope.fromBytes(unsigned), CTX, "said \"done\" \\ \\\"").bytes();

      assertThat(audit.records.getFirst().getMessage())
          .endsWith(" out=" + digest(attested) + " reason=\"said \\\"done\\\" \\\\ \\\\\\\"\"");
    }

    @Test
    void the_out_digest_matches_the_returned_envelope() {
      byte[] attested = attester.attest(Envelope.fromBytes(unsigned), CTX, REASON).bytes();
      byte[] again = attester.attest(Envelope.fromBytes(attested), CTX, REASON).bytes();

      assertThat(audit.records)
          .extracting(LogRecord::getMessage)
          .containsExactly(
              auditLine("writer-sid", unsigned, attested),
              auditLine("writer-sid", attested, again));
    }

    @Test
    void attest_is_refused_when_the_audit_logger_drops_info() {
      var backend = new ScriptedKeyWrapper();
      byte[] scripted =
          builder().key(SCRIPTED).keyWrapper(backend).build().seal(PLAINTEXT, CTX).bytes();
      var bulla =
          builder().key(SCRIPTED).keyWrapper(backend).signer(writer()).sealSigner("writer").build();
      silenceAudit();

      Envelope scriptedEnv = Envelope.fromBytes(scripted);
      assertThatThrownBy(() -> bulla.attest(scriptedEnv, CTX, REASON).bytes())
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("the audit logger org.jwcarman.bulla.audit must allow INFO to attest")
          .hasNoCause();
      assertThat(backend.recoveries()).isEmpty();
      assertThat(audit.records).isEmpty();
    }
  }

  @Nested
  class Attest_then_rewrap {

    @Test
    void moves_an_unsigned_envelope_onto_a_required_mlkem_key() {
      byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX).bytes();
      var bulla =
          builder()
              .key(A)
              .key(KEM)
              .sealKeys("a", "k")
              .signer(writer())
              .sealSigner("writer")
              .build();
      var kemReader = builder().key(KEM).signer(writer()).sealSigner("writer").build();

      byte[] moved =
          bulla
              .rewrap(
                  Envelope.fromBytes(
                      bulla.attest(Envelope.fromBytes(unsigned), CTX, REASON).bytes()),
                  CTX)
              .bytes();

      assertThat(kids(moved)).containsExactly("a-kid", "k-kid");
      assertThat(Envelopes.frames(moved)).isEqualTo(Envelopes.body(unsigned));
      Opened<byte[]> opened = kemReader.open(Envelope.fromBytes(moved), CTX);
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.writer()).isEqualTo(new Writer.Signed("writer", "writer-sid", "ML-DSA-65"));
      assertThat(audit.records).hasSize(1);
    }
  }

  /**
   * What attest does with the signature already there: check it over the body when its signer is
   * trusted here, drop it unread when the signer is retired (unknown or forbidden).
   */
  @Nested
  class Existing_signature {

    private final byte[] envelope = signedBy(writer(), "writer").seal(PLAINTEXT, CTX).bytes();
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
      Envelope forgedEnv = Envelope.fromBytes(forged);
      assertGeneric(() -> trusting.attest(forgedEnv, CTX, REASON).bytes());
      assertThat(audit.records).isEmpty();
    }

    @Test
    void attest_refuses_a_trusted_signers_bad_signature_even_over_the_real_body() {
      byte[] flippedTrailer =
          Envelopes.withTrailer(envelope, Envelopes.flip(Envelopes.trailer(envelope), 9));

      Envelope flippedTrailerEnv = Envelope.fromBytes(flippedTrailer);
      assertGeneric(() -> trusting.attest(flippedTrailerEnv, CTX, REASON).bytes());
      assertThat(audit.records).isEmpty();
    }

    @Test
    void attest_of_an_honest_signed_envelope_still_works() {
      byte[] attested = trusting.attest(Envelope.fromBytes(envelope), CTX, REASON).bytes();

      assertOnlySignatureChanged(envelope, attested);
      Opened<byte[]> opened = trusting.open(Envelope.fromBytes(attested), CTX);
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.writer()).isEqualTo(new Writer.Signed("other", "other-sid", "ML-DSA-65"));
      assertThat(audit.records).hasSize(1);
    }

    @Test
    void an_unknown_signers_envelope_is_attested_unchecked() {
      byte[] attested = forgetting.attest(Envelope.fromBytes(forged), CTX, REASON).bytes();

      Opened<byte[]> opened = forgetting.open(Envelope.fromBytes(attested), CTX);
      assertThat(opened.value()).isEqualTo(flipped(PLAINTEXT));
      assertThat(opened.writer()).isEqualTo(new Writer.Signed("other", "other-sid", "ML-DSA-65"));
    }

    @Test
    void a_signer_whose_algorithm_is_forbidden_is_retired_too() {
      var small = ConfigFixtures.signer("small", "small-sid", "ML-DSA-44", DSA_44);
      byte[] smallSigned = signedBy(small, "small").seal(PLAINTEXT, CTX).bytes();
      byte[] smallForged = BodyForgery.reBody(smallSigned, CTX, A, flipped(PLAINTEXT));
      var bulla =
          builder()
              .key(A)
              .key(B)
              .sealKeys("a", "b")
              .verifier(ConfigFixtures.verifyOnly("small", "small-sid", "ML-DSA-44", DSA_44))
              .signer(writer())
              .sealSigner("writer")
              .forbidAlg("ML-DSA-44")
              .build();
      assertOpenFails(bulla, smallSigned, CTX);

      byte[] attested = bulla.attest(Envelope.fromBytes(smallForged), CTX, REASON).bytes();

      assertThat(bulla.open(Envelope.fromBytes(attested), CTX).value())
          .isEqualTo(flipped(PLAINTEXT));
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

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertGeneric(() -> bulla.attest(envelopeEnv, CTX, REASON).bytes());
      assertThat(audit.records).isEmpty();
    }

    @Test
    void a_trusted_signer_whose_signature_length_differs_is_refused_not_dropped() {
      byte[] toySigned = toySigner(64).seal(PLAINTEXT, CTX).bytes();
      var longer = toySigner(100);

      Envelope toySignedEnv = Envelope.fromBytes(toySigned);
      assertGeneric(() -> longer.attest(toySignedEnv, CTX, REASON));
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
          .signer(
              Identity.of(
                  "toy",
                  new IdentityKey("toy-sid", "TOY", key, Optional.of(key), Optional.empty())))
          .sealSigner("toy")
          .build();
    }

    @Test
    void an_unsigned_envelope_is_attested_as_before() {
      byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX).bytes();

      byte[] attested = trusting.attest(Envelope.fromBytes(unsigned), CTX, REASON).bytes();

      assertThat(trusting.open(Envelope.fromBytes(attested), CTX).writer())
          .isEqualTo(new Writer.Signed("other", "other-sid", "ML-DSA-65"));
    }
  }

  @Nested
  class No_automation {

    private final byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX).bytes();
    private final Bulla strict =
        builder().key(A).key(KEM).sealKeys("k").signer(writer()).sealSigner("writer").build();

    @Test
    void no_automatic_path_calls_attest() {
      Envelope unsignedEnv = Envelope.fromBytes(unsigned);
      assertThatThrownBy(() -> strict.rewrap(unsignedEnv, CTX).bytes())
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "unsigned envelope cannot be rewrapped onto a key that requires signatures; attest"
                  + " it first")
          .hasNoCause();
      assertThatThrownBy(() -> strict.reencrypt(unsignedEnv, CTX).bytes())
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "unsigned envelope cannot be reencrypted onto a key that requires signatures;"
                  + " attest it first")
          .hasNoCause();
      assertThat(strict.open(Envelope.fromBytes(unsigned), CTX).writer())
          .isEqualTo(new Writer.Unsigned());
      assertThat(audit.records).isEmpty();
    }

    @Test
    void stale_handling_on_open_never_attests_or_signs() {
      Opened<byte[]> opened = strict.open(Envelope.fromBytes(unsigned), CTX);

      assertThat(opened.staleness()).isInstanceOf(Staleness.Stale.class);
      assertThat(opened.writer()).isEqualTo(new Writer.Unsigned());
      assertThat(audit.records).isEmpty();
    }
  }

  @Nested
  class Arguments {

    private final Bulla bulla = builder().key(A).signer(writer()).sealSigner("writer").build();
    private final byte[] envelope = bulla.seal(PLAINTEXT, CTX).bytes();

    @Test
    void resign_refuses_nulls() {
      assertThatThrownBy(() -> bulla.resign(null, CTX).bytes())
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("envelope");
      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertThatThrownBy(() -> bulla.resign(envelopeEnv, null).bytes())
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("ctx");
    }

    @Test
    void attest_refuses_nulls() {
      assertThatThrownBy(() -> bulla.attest(null, CTX, REASON).bytes())
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("envelope");
      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      assertThatThrownBy(() -> bulla.attest(envelopeEnv, null, REASON).bytes())
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("ctx");
      assertThatThrownBy(() -> bulla.attest(envelopeEnv, CTX, null).bytes())
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("reason");
    }
  }

  private static byte[] bodyHash(byte[] frames) {
    BodyHash hash = new BodyHash(JcaHash.SHA_256);
    hash.update(frames, 0, frames.length);
    return hash.digest();
  }
}
