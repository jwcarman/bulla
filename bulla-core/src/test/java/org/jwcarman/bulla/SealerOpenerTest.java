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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.withSignatures;
import static org.jwcarman.bulla.EngineFixtures.writer;
import static org.jwcarman.bulla.EngineFixtures.writerVerifier;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.ToIntFunction;
import java.util.function.ToLongFunction;
import java.util.logging.Level;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.config.ValueCodec;
import org.jwcarman.bulla.error.CodecException;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.error.RejectedWriterException;
import org.jwcarman.bulla.refresh.StaleRead;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SealerOpenerTest {

  record Account(UUID id, String tenant) {}

  record OtherAccount(UUID id, String tenant) {}

  record Point(int x, int y) {}

  private static final String WARNINGS = Bulla.class.getName();
  private static final UUID ID = UUID.fromString("0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0");
  private static final Account ACCOUNT = new Account(ID, "acme");
  private static final Account OTHER_ACCOUNT = new Account(ID, "globex");
  private static final String SECRET = "s3cr3t-token-value";
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig SCRIPTED = ScriptedKeyWrapper.key("s");

  private static final ValueCodec<Point> POINT_CODEC =
      ValueCodec.of(
          point -> (point.x() + "," + point.y()).getBytes(UTF_8),
          bytes -> {
            String[] parts = new String(bytes, UTF_8).split(",");
            return new Point(Integer.parseInt(parts[0]), Integer.parseInt(parts[1]));
          });

  private static final Kind<Account, String> TOKEN =
      Kind.ofString("api-token", Account.class)
          .contextUuid("id", Account::id)
          .context("tenant", Account::tenant);
  private static final Kind<Account, Point> POINT =
      Kind.of("point", Account.class, POINT_CODEC).contextUuid("id", Account::id);
  private static final ByteKind<Account> BLOB =
      Kind.ofBytes("blob", Account.class).contextUuid("id", Account::id);

  /** The context {@link #TOKEN} builds for {@link #ACCOUNT}. */
  private static final Context TOKEN_CTX =
      Context.of("purpose", "api-token", "id", ID.toString(), "tenant", "acme");

  private static final Context RAW_CTX = Context.of("table", "accounts", "id", "42");

  /** Another service's identity, signing with its own key pair under its own sid. */
  private static Identity partner() {
    return ConfigFixtures.signer("partner", "partner-sid", "ML-DSA-65", DSA_65_OTHER);
  }

  private static Identity partnerVerifier() {
    return ConfigFixtures.verifyOnly("partner", "partner-sid", "ML-DSA-65", DSA_65_OTHER);
  }

  private static Bulla plain() {
    return builder().key(A).build();
  }

  private static Bulla signing() {
    return builder().key(A).signer(writer()).sealSigner("writer").build();
  }

  @Nested
  class Round_trips {

    @Test
    void a_typed_kind_round_trips_through_its_codec() {
      var bulla = plain();

      var envelope = bulla.sealer(POINT).seal(ACCOUNT, new Point(3, -4));

      assertThat(bulla.opener(POINT).open(ACCOUNT, envelope).value()).isEqualTo(new Point(3, -4));
    }

    @Test
    void a_string_kind_round_trips() {
      var bulla = plain();

      var envelope = bulla.sealer(TOKEN).seal(ACCOUNT, SECRET);

      assertThat(bulla.opener(TOKEN).open(ACCOUNT, envelope).value()).isEqualTo(SECRET);
    }

    @Test
    void a_byte_kind_round_trips_and_hands_over_a_fresh_array() {
      var bulla = plain();
      byte[] value = {1, 2, 3};
      var envelope = bulla.sealer(BLOB).seal(ACCOUNT, value);
      value[0] = 9;
      var opener = bulla.opener(BLOB);

      byte[] first = opener.open(ACCOUNT, envelope).value();
      first[1] = 9;

      assertThat(first).containsExactly(1, 9, 3);
      assertThat(opener.open(ACCOUNT, envelope).value()).containsExactly(1, 2, 3);
    }

    @Test
    void a_raw_kind_round_trips_under_the_context_given() {
      var bulla = plain();
      byte[] value = {7, 8};

      var envelope = bulla.sealer(Kind.raw()).seal(RAW_CTX, value);

      assertThat(bulla.opener(Kind.raw()).open(RAW_CTX, envelope).value()).containsExactly(7, 8);
      assertThat(Ops.open(bulla, envelope, RAW_CTX).value()).containsExactly(7, 8);
    }

    @Test
    void a_kind_seals_under_its_purpose_and_entries() {
      var bulla = plain();

      var envelope = bulla.sealer(TOKEN).seal(ACCOUNT, SECRET);

      assertThat(Ops.open(bulla, envelope, TOKEN_CTX).value()).isEqualTo(SECRET.getBytes(UTF_8));
    }

    @Test
    void open_returns_the_value_its_provenance_and_staleness() {
      var bulla = signing();
      var envelope = bulla.sealer(TOKEN).seal(ACCOUNT, SECRET);

      Opened<String> opened = bulla.opener(TOKEN).open(ACCOUNT, envelope);

      assertThat(opened.value()).isEqualTo(SECRET);
      assertThat(opened.provenance())
          .isEqualTo(new Provenance.Signed("writer", "writer-sid", "ML-DSA-65"));
      assertThat(opened.staleness()).isEqualTo(new Staleness.Current());
      assertThat(opened.openedBy().keyName()).isEqualTo("a");
    }

    @Test
    void another_reference_is_refused_with_the_single_message() {
      var bulla = plain();
      var envelope = bulla.sealer(TOKEN).seal(ACCOUNT, SECRET);
      var opener = bulla.opener(TOKEN);

      assertThatThrownBy(() -> opener.open(OTHER_ACCOUNT, envelope))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }

    @Test
    void a_null_value_is_refused() {
      var sealer = plain().sealer(TOKEN);

      assertThatThrownBy(() -> sealer.seal(ACCOUNT, null))
          .isExactlyInstanceOf(NullPointerException.class);
    }

    @Test
    void a_null_reference_is_refused() {
      var sealer = plain().sealer(TOKEN);

      assertThatThrownBy(() -> sealer.seal(null, SECRET))
          .isExactlyInstanceOf(NullPointerException.class);
    }

    @Test
    void a_null_envelope_is_refused() {
      var opener = plain().opener(TOKEN);

      assertThatThrownBy(() -> opener.open(ACCOUNT, null))
          .isExactlyInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class Creating_a_sealer {

    @Test
    void is_refused_on_an_open_only_bulla_naming_the_purpose() {
      var bulla = builder().key(A).openOnly().build();

      assertThatThrownBy(() -> bulla.sealer(TOKEN))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'api-token'")
          .hasMessageContaining("open-only");
    }

    @Test
    void is_refused_for_a_raw_kind_on_an_open_only_bulla() {
      var bulla = builder().key(A).openOnly().build();
      var raw = Kind.raw();

      assertThatThrownBy(() -> bulla.sealer(raw))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'raw'");
    }

    @Test
    void is_refused_when_no_written_by_identity_is_a_signer_here() {
      var bulla = builder().key(A).signer(writer()).verifier(partnerVerifier()).build();
      var kind = TOKEN.writtenBy("partner", "billing");

      assertThatThrownBy(() -> bulla.sealer(kind))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'api-token'")
          .hasMessageContaining("'partner'")
          .hasMessageContaining("'billing'");
    }

    @Test
    void is_refused_when_more_than_one_written_by_identity_is_a_signer_here() {
      var bulla = builder().key(A).signer(writer()).signer(partner()).build();
      var kind = TOKEN.writtenBy("writer", "partner");

      assertThatThrownBy(() -> bulla.sealer(kind))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'api-token'")
          .hasMessageContaining("'writer'")
          .hasMessageContaining("'partner'");
    }

    @Test
    void is_refused_for_an_unsigned_kind_when_a_sealing_key_requires_signatures() {
      var bulla =
          builder()
              .key(withSignatures(A, SignaturePolicy.REQUIRED))
              .signer(writer())
              .sealSigner("writer")
              .build();
      var kind = TOKEN.unsigned();

      assertThatThrownBy(() -> bulla.sealer(kind))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'api-token'")
          .hasMessageContaining("'a'")
          .hasMessageContaining("requires signatures")
          .hasMessageEndingWith("; name its writer with writtenBy(...) instead of unsigned()");
    }

    @Test
    void is_refused_without_written_by_or_a_default_signer_when_a_key_requires_signatures() {
      var bulla =
          builder().key(withSignatures(A, SignaturePolicy.REQUIRED)).signer(writer()).build();

      assertThatThrownBy(() -> bulla.sealer(TOKEN))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'api-token'")
          .hasMessageContaining("seal.signer is not set")
          .hasMessageContaining("'a'")
          .hasMessageContaining("requires signatures")
          .hasMessageEndingWith("; name its writer with writtenBy(...) or set seal.signer");
    }

    @Test
    void a_written_by_kind_seals_on_a_key_requiring_signatures_with_no_default_signer() {
      var bulla =
          builder().key(withSignatures(A, SignaturePolicy.REQUIRED)).signer(writer()).build();
      var kind = TOKEN.writtenBy("writer");

      var envelope = bulla.sealer(kind).seal(ACCOUNT, SECRET);

      assertThat(bulla.opener(kind).open(ACCOUNT, envelope).provenance())
          .isEqualTo(new Provenance.Signed("writer", "writer-sid", "ML-DSA-65"));
    }

    @Test
    void written_by_signs_as_the_one_listed_signer_whatever_the_default() {
      var bulla = builder().key(A).signer(writer()).signer(partner()).sealSigner("partner").build();
      var kind = TOKEN.writtenBy("writer", "billing");

      var envelope = bulla.sealer(kind).seal(ACCOUNT, SECRET);

      assertThat(bulla.opener(kind).open(ACCOUNT, envelope).provenance())
          .isEqualTo(new Provenance.Signed("writer", "writer-sid", "ML-DSA-65"));
    }

    @Test
    void with_no_writer_rule_signs_as_the_default_signer() {
      var bulla = builder().key(A).signer(writer()).signer(partner()).sealSigner("partner").build();

      var envelope = bulla.sealer(TOKEN).seal(ACCOUNT, SECRET);

      assertThat(bulla.opener(TOKEN).open(ACCOUNT, envelope).provenance())
          .isEqualTo(new Provenance.Signed("partner", "partner-sid", "ML-DSA-65"));
    }

    @Test
    void with_no_writer_rule_and_no_default_signer_does_not_sign() {
      var bulla = builder().key(A).signer(writer()).build();

      var envelope = bulla.sealer(TOKEN).seal(ACCOUNT, SECRET);

      assertThat(bulla.opener(TOKEN).open(ACCOUNT, envelope).provenance())
          .isEqualTo(new Provenance.Unsigned());
    }

    @Test
    void unsigned_never_signs_even_with_a_default_signer() {
      var bulla = signing();
      var kind = TOKEN.unsigned();

      var envelope = bulla.sealer(kind).seal(ACCOUNT, SECRET);

      assertThat(bulla.opener(kind).open(ACCOUNT, envelope).provenance())
          .isEqualTo(new Provenance.Unsigned());
    }
  }

  @Nested
  class Creating_an_opener {

    @Test
    void is_refused_when_no_written_by_identity_is_configured() {
      var bulla = builder().key(A).signer(writer()).build();
      var kind = TOKEN.writtenBy("partner", "billing");

      assertThatThrownBy(() -> bulla.opener(kind))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'api-token'")
          .hasMessageContaining("'partner'")
          .hasMessageContaining("'billing'");
    }

    @Test
    void accepts_a_written_by_identity_configured_as_a_verifier() {
      var bulla = builder().key(A).verifier(partnerVerifier()).openOnly().build();

      assertThat(bulla.opener(TOKEN.writtenBy("partner"))).isNotNull();
    }

    @Test
    void logs_each_written_by_name_not_configured_at_every_creation() {
      var bulla = builder().key(A).signer(writer()).build();
      var kind = TOKEN.writtenBy("writer", "billing");

      try (var log = LogCapture.of(WARNINGS)) {
        bulla.opener(kind);
        bulla.opener(kind);

        assertThat(log.messages(Level.WARNING))
            .hasSize(2)
            .allSatisfy(message ->
                assertThat(message)
                    .contains("'api-token'")
                    .contains("'billing'")
                    .doesNotContain("'writer'"));
      }
    }

    @Test
    void works_on_an_open_only_bulla() {
      var writerBulla = plain();
      var envelope = writerBulla.sealer(TOKEN).seal(ACCOUNT, SECRET);
      var reader = builder().key(A).openOnly().build();

      Opened<String> opened = reader.opener(TOKEN).open(ACCOUNT, envelope);

      assertThat(opened.value()).isEqualTo(SECRET);
      assertThat(opened.staleness()).isEqualTo(new Staleness.Unmeasured());
    }
  }

  @Nested
  class Purpose_registry {

    @Test
    void an_equal_kind_is_accepted_every_time() {
      var bulla = plain();

      bulla.sealer(TOKEN);
      bulla.opener(TOKEN);

      assertThat(bulla.sealer(TOKEN)).isNotNull();
      assertThat(bulla.opener(TOKEN)).isNotNull();
    }

    @Test
    void a_kind_rebuilt_from_equal_parts_is_accepted() {
      var bulla = plain();
      var first = Kind.ofString("static", Account.class).context("table", "accounts");
      var second = Kind.ofString("static", Account.class).context("table", "accounts");
      bulla.sealer(first);

      assertThat(bulla.opener(second)).isNotNull();
    }

    @Test
    void a_different_kind_with_the_same_purpose_is_refused_naming_it() {
      var bulla = plain();
      bulla.sealer(TOKEN);
      var other = Kind.ofString("api-token", Account.class);

      assertThatThrownBy(() -> bulla.opener(other))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'api-token'");
    }

    @Test
    void equal_parts_but_another_reference_class_is_refused() {
      var bulla = plain();
      bulla.sealer(Kind.ofString("static", Account.class).context("table", "accounts"));
      var other = Kind.ofString("static", OtherAccount.class).context("table", "accounts");

      assertThatThrownBy(() -> bulla.sealer(other))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'static'");
    }

    @Test
    void equal_parts_but_another_entry_type_is_refused() {
      var bulla = plain();
      var numeric = new Numeric();
      bulla.sealer(Kind.ofString("shard", Account.class).contextLong("shard", numeric));
      var asInt = Kind.ofString("shard", Account.class).contextInt("shard", numeric);

      assertThatThrownBy(() -> bulla.opener(asInt))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("'shard'");
    }

    @Test
    void a_refused_creation_is_not_recorded() {
      var bulla = builder().key(A).signer(writer()).build();
      var refused = TOKEN.writtenBy("billing");
      assertThatThrownBy(() -> bulla.sealer(refused))
          .isExactlyInstanceOf(ConfigurationException.class);

      assertThat(bulla.sealer(TOKEN)).isNotNull();
    }

    @Test
    void purposes_are_per_bulla() {
      plain().sealer(TOKEN);

      assertThat(plain().sealer(Kind.ofString("api-token", Account.class))).isNotNull();
    }

    @Test
    void raw_kinds_are_not_registered() {
      var bulla = plain();
      bulla.sealer(Kind.raw());

      assertThat(bulla.sealer(Kind.raw().unsigned())).isNotNull();
      assertThat(bulla.opener(Kind.raw().previously(ctx -> ctx))).isNotNull();
    }
  }

  @Nested
  class Accepting_writers {

    private final ScriptedKeyWrapper sealing = new ScriptedKeyWrapper();
    private final Bulla signedBy =
        builder().key(SCRIPTED).keyWrapper(sealing).signer(writer()).sealSigner("writer").build();
    private final Bulla unsignedBy = builder().key(SCRIPTED).keyWrapper(sealing).build();
    private final ScriptedKeyWrapper backend = new ScriptedKeyWrapper();

    /** A reader trusting {@code writer} and {@code partner}, with its own counting backend. */
    private Bulla reader() {
      return builder()
          .key(SCRIPTED)
          .keyWrapper(backend)
          .verifier(writerVerifier())
          .verifier(partnerVerifier())
          .openOnly()
          .build();
    }

    @Test
    void written_by_accepts_a_listed_writer() {
      var envelope = signedBy.sealer(TOKEN).seal(ACCOUNT, SECRET);

      assertThat(
              reader().opener(TOKEN.writtenBy("partner", "writer")).open(ACCOUNT, envelope).value())
          .isEqualTo(SECRET);
    }

    @Test
    void written_by_rejects_another_trusted_writer_naming_it() {
      var envelope = signedBy.sealer(TOKEN).seal(ACCOUNT, SECRET);
      var opener = reader().opener(TOKEN.writtenBy("partner"));

      assertThatThrownBy(() -> opener.open(ACCOUNT, envelope))
          .isInstanceOfSatisfying(
              RejectedWriterException.class,
              e ->
                  assertThat(e.provenance())
                      .isEqualTo(new Provenance.Signed("writer", "writer-sid", "ML-DSA-65")))
          .hasMessage(
              "kind 'api-token': written by writer, which the kind does not accept; a person can"
                  + " endorse it with Sealer.endorse(...) or delete it")
          .hasNoCause();
    }

    @Test
    void written_by_rejects_an_unsigned_value_with_unsigned_provenance() {
      var envelope = unsignedBy.sealer(TOKEN).seal(ACCOUNT, SECRET);
      var opener = reader().opener(TOKEN.writtenBy("writer"));

      assertThatThrownBy(() -> opener.open(ACCOUNT, envelope))
          .isInstanceOfSatisfying(
              RejectedWriterException.class,
              e -> assertThat(e.provenance()).isEqualTo(new Provenance.Unsigned()))
          .hasMessage(
              "kind 'api-token': written by an unsigned writer, which the kind does not accept; a"
                  + " person can endorse it with Sealer.endorse(...) or delete it");
    }

    @Test
    void the_writer_rule_is_applied_only_after_the_envelope_authenticates() {
      var envelope = signedBy.sealer(TOKEN).seal(ACCOUNT, SECRET);
      var opener = reader().opener(TOKEN.writtenBy("partner"));

      assertThatThrownBy(() -> opener.open(ACCOUNT, envelope))
          .isExactlyInstanceOf(RejectedWriterException.class);
      assertThat(backend.recoveries()).hasSize(1);
    }

    @Test
    void a_tampered_value_from_an_unaccepted_writer_is_refused_not_rejected() {
      byte[] bytes = signedBy.sealer(TOKEN).seal(ACCOUNT, SECRET).bytes();
      bytes[bytes.length - 1] ^= 1;
      var tampered = Envelope.fromBytes(bytes);
      var opener = reader().opener(TOKEN.writtenBy("partner"));

      assertThatThrownBy(() -> opener.open(ACCOUNT, tampered))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }

    @Test
    void a_signer_nobody_here_trusts_is_refused_not_rejected() {
      var envelope = signedBy.sealer(TOKEN).seal(ACCOUNT, SECRET);
      var strangers = new ScriptedKeyWrapper();
      var unknown =
          builder()
              .key(SCRIPTED)
              .keyWrapper(strangers)
              .verifier(partnerVerifier())
              .openOnly()
              .build()
              .opener(TOKEN);

      assertThatThrownBy(() -> unknown.open(ACCOUNT, envelope))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
      assertThat(strangers.recoveries()).isEmpty();
    }

    @Test
    void an_unsigned_value_under_a_signature_required_key_is_refused_not_rejected() {
      var envelope = Envelope.fromBytes(plain().sealer(TOKEN).seal(ACCOUNT, SECRET).bytes());
      var opener =
          builder()
              .key(withSignatures(A, SignaturePolicy.REQUIRED))
              .verifier(writerVerifier())
              .openOnly()
              .build()
              .opener(TOKEN.writtenBy("writer"));

      assertThatThrownBy(() -> opener.open(ACCOUNT, envelope))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE);
    }

    @Test
    void a_stale_value_from_an_unaccepted_writer_is_neither_reported_nor_decoded() {
      var decoded = new ArrayList<String>();
      var reported = new ArrayList<StaleRead>();
      var codec =
          ValueCodec.<String>of(
              value -> value.getBytes(UTF_8),
              bytes -> {
                decoded.add("decode");
                return new String(bytes, UTF_8);
              });
      var kind =
          Kind.of("api-token", Account.class, codec)
              .contextUuid("id", Account::id)
              .context("tenant", Account::tenant);
      var envelope =
          builder()
              .key(A)
              .signer(writer())
              .sealSigner("writer")
              .build()
              .sealer(TOKEN)
              .seal(ACCOUNT, SECRET);
      var other = ConfigFixtures.local("b");
      var opener =
          builder()
              .key(A)
              .key(other)
              .sealKeys("b")
              .verifier(writerVerifier())
              .verifier(partnerVerifier())
              .staleListener(reported::add)
              .build()
              .opener(kind.writtenBy("partner"));

      assertThatThrownBy(() -> opener.open(ACCOUNT, envelope))
          .isExactlyInstanceOf(RejectedWriterException.class);
      assertThat(reported).isEmpty();
      assertThat(decoded).isEmpty();
    }

    @Test
    void any_trusted_accepts_unsigned_values_under_an_optional_key() {
      var envelope = unsignedBy.sealer(TOKEN).seal(ACCOUNT, SECRET);

      assertThat(reader().opener(TOKEN).open(ACCOUNT, envelope).value()).isEqualTo(SECRET);
    }

    @Test
    void unsigned_accepts_signed_values_from_any_trusted_writer() {
      var kind = TOKEN.unsigned();
      var envelope = signedBy.sealer(TOKEN).seal(ACCOUNT, SECRET);

      assertThat(reader().opener(kind).open(ACCOUNT, envelope).provenance())
          .isEqualTo(new Provenance.Signed("writer", "writer-sid", "ML-DSA-65"));
    }

    @Test
    void unsigned_still_follows_the_opening_keys_signature_policy() {
      var envelope = unsignedBy.sealer(Kind.raw()).seal(RAW_CTX, new byte[] {1});
      var opener =
          builder()
              .key(withSignatures(SCRIPTED, SignaturePolicy.REQUIRED))
              .keyWrapper(backend)
              .verifier(writerVerifier())
              .openOnly()
              .build()
              .opener(Kind.raw().unsigned());

      assertThatThrownBy(() -> opener.open(RAW_CTX, envelope))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE);
    }
  }

  @Nested
  class Previous_contexts {

    private static final Function<Account, Context> LEDGER =
        account ->
            Context.of("table", "accounts", "column", "token", "id", account.id().toString());
    private static final Function<Account, Context> NO_TENANT =
        account -> Context.of("purpose", "api-token", "id", account.id().toString());
    private static final Kind<Account, String> MIGRATED =
        Kind.ofString("migrated-token", Account.class)
            .contextUuid("id", Account::id)
            .context("tenant", Account::tenant)
            .previously(NO_TENANT)
            .previously(LEDGER);

    private final ScriptedKeyWrapper backend = new ScriptedKeyWrapper();
    private final Bulla bulla = builder().key(SCRIPTED).keyWrapper(backend).build();

    private Envelope sealedUnder(Context context) {
      return Ops.seal(bulla, SECRET.getBytes(UTF_8), context);
    }

    @Test
    void a_value_under_the_current_context_is_current() {
      var envelope = bulla.sealer(MIGRATED).seal(ACCOUNT, SECRET);

      assertThat(bulla.opener(MIGRATED).open(ACCOUNT, envelope).staleness())
          .isEqualTo(new Staleness.Current());
    }

    @Test
    void a_value_under_a_previous_context_opens_stale_with_context() {
      var envelope = sealedUnder(LEDGER.apply(ACCOUNT));

      Opened<String> opened = bulla.opener(MIGRATED).open(ACCOUNT, envelope);

      assertThat(opened.value()).isEqualTo(SECRET);
      assertThat(opened.staleness()).isEqualTo(new Staleness.Stale(Set.of(Reason.CONTEXT)));
    }

    @Test
    void every_previous_context_is_tried_with_one_key_service_call() {
      var envelope = sealedUnder(LEDGER.apply(ACCOUNT));

      bulla.opener(MIGRATED).open(ACCOUNT, envelope).value();

      assertThat(backend.recoveries()).containsExactly("s");
    }

    @Test
    void the_earlier_declaration_is_tried_first() {
      var envelope = sealedUnder(NO_TENANT.apply(ACCOUNT));

      assertThat(bulla.opener(MIGRATED).open(ACCOUNT, envelope).staleness())
          .isEqualTo(new Staleness.Stale(Set.of(Reason.CONTEXT)));
    }

    @Test
    void a_value_under_none_of_them_is_refused_with_the_single_message() {
      var envelope = sealedUnder(LEDGER.apply(new Account(UUID.randomUUID(), "acme")));
      var opener = bulla.opener(MIGRATED);

      assertThatThrownBy(() -> opener.open(ACCOUNT, envelope))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }

    @Test
    void a_key_service_failure_is_not_a_reason_to_try_the_next_context() {
      var envelope = sealedUnder(LEDGER.apply(ACCOUNT));
      backend.script("s", ScriptedKeyWrapper.Outcome.UNAVAILABLE);
      var opener = bulla.opener(MIGRATED);

      assertThatThrownBy(() -> opener.open(ACCOUNT, envelope))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
      assertThat(backend.recoveries()).containsExactly("s");
    }

    @Test
    void a_previous_context_equal_to_the_current_one_is_skipped() {
      var version2 = Context.of("table", "accounts", "id", "42", "version", "2");
      var version1 = Context.of("table", "accounts", "id", "42");
      var raw = Kind.raw().previously(ctx -> ctx.equals(version2) ? version1 : ctx);
      var opener = bulla.opener(raw);

      assertThat(opener.open(version1, sealedUnder(version1)).staleness())
          .isEqualTo(new Staleness.Current());
      assertThat(opener.open(version2, sealedUnder(version2)).staleness())
          .isEqualTo(new Staleness.Current());
      assertThat(opener.open(version2, sealedUnder(version1)).staleness())
          .isEqualTo(new Staleness.Stale(Set.of(Reason.CONTEXT)));
    }

    @Test
    void a_raw_mapping_to_itself_refuses_a_value_under_another_context() {
      var opener = bulla.opener(Kind.raw().previously(ctx -> ctx));
      var envelope = sealedUnder(Context.of("table", "accounts", "id", "43"));

      assertThatThrownBy(() -> opener.open(RAW_CTX, envelope))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE);
    }

    @Test
    void a_kind_with_previous_contexts_warns_once_per_purpose() {
      try (var log = LogCapture.of(WARNINGS)) {
        bulla.sealer(MIGRATED);
        bulla.opener(MIGRATED);
        bulla.opener(MIGRATED);

        assertThat(log.messages(Level.WARNING))
            .singleElement()
            .asString()
            .contains("'migrated-token'")
            .contains("previous context");
      }
    }

    @Test
    void a_raw_kind_with_previous_contexts_does_not_warn() {
      try (var log = LogCapture.of(WARNINGS)) {
        bulla.opener(Kind.raw().previously(ctx -> ctx));

        assertThat(log.messages(Level.WARNING)).isEmpty();
      }
    }

    @Test
    void a_refused_creation_does_not_warn() {
      var openOnly = builder().key(A).openOnly().build();
      try (var log = LogCapture.of(WARNINGS)) {
        assertThatThrownBy(() -> openOnly.sealer(MIGRATED))
            .isExactlyInstanceOf(ConfigurationException.class);

        assertThat(log.messages(Level.WARNING)).isEmpty();
      }
    }
  }

  @Nested
  class Codecs {

    /** A codec that records what it was handed, and can be told to fail or return null. */
    private static final class Recording implements ValueCodec<String> {

      private final List<byte[]> encoded = new ArrayList<>();
      private final List<byte[]> decoded = new ArrayList<>();
      private final String failWith;
      private final boolean returnNull;

      Recording(String failWith, boolean returnNull) {
        this.failWith = failWith;
        this.returnNull = returnNull;
      }

      @Override
      public byte[] encode(String value) {
        if (failWith != null) {
          throw new IllegalArgumentException(failWith);
        }
        if (returnNull) {
          return null;
        }
        byte[] bytes = value.getBytes(UTF_8);
        encoded.add(bytes);
        return bytes;
      }

      @Override
      public String decode(byte[] bytes) {
        decoded.add(bytes);
        if (failWith != null) {
          throw new IllegalArgumentException(failWith + new String(bytes, UTF_8));
        }
        return returnNull ? null : new String(bytes, UTF_8);
      }
    }

    private final Bulla bulla = plain();

    private Kind<Account, String> kind(Recording codec) {
      return Kind.of("coded", Account.class, codec).contextUuid("id", Account::id);
    }

    @Test
    void the_encoded_bytes_are_zeroed_after_sealing() {
      var codec = new Recording(null, false);

      bulla.sealer(kind(codec)).seal(ACCOUNT, SECRET);

      assertThat(codec.encoded).singleElement().satisfies(SealerOpenerTest::assertZeroed);
    }

    @Test
    void the_plaintext_is_zeroed_after_decoding() {
      var codec = new Recording(null, false);
      var coded = kind(codec);
      var envelope = bulla.sealer(coded).seal(ACCOUNT, SECRET);

      assertThat(bulla.opener(coded).open(ACCOUNT, envelope).value()).isEqualTo(SECRET);
      assertThat(codec.decoded).singleElement().satisfies(SealerOpenerTest::assertZeroed);
    }

    @Test
    void a_decoder_that_throws_is_a_codec_exception_without_the_cause() {
      var envelope =
          Ops.seal(
              bulla, SECRET.getBytes(UTF_8), Context.of("purpose", "coded", "id", ID.toString()));
      var opener = bulla.opener(kind(new Recording("bad input: ", false)));

      assertThatThrownBy(() -> opener.open(ACCOUNT, envelope))
          .isExactlyInstanceOf(CodecException.class)
          .hasMessageContaining("'coded'")
          .hasMessageContaining(IllegalArgumentException.class.getName())
          .hasMessageNotContaining(SECRET)
          .hasMessageNotContaining("bad input")
          .hasNoCause();
    }

    @Test
    void a_decoder_that_returns_null_is_a_codec_exception() {
      var envelope =
          Ops.seal(
              bulla, SECRET.getBytes(UTF_8), Context.of("purpose", "coded", "id", ID.toString()));
      var codec = new Recording(null, true);
      var opener = bulla.opener(kind(codec));

      assertThatThrownBy(() -> opener.open(ACCOUNT, envelope))
          .isExactlyInstanceOf(CodecException.class)
          .hasMessageContaining("'coded'")
          .hasMessageNotContaining(SECRET);
      assertThat(codec.decoded).singleElement().satisfies(SealerOpenerTest::assertZeroed);
    }

    @Test
    void an_encoder_that_throws_is_a_codec_exception_without_the_cause() {
      var sealer = bulla.sealer(kind(new Recording("cannot encode " + SECRET, false)));

      assertThatThrownBy(() -> sealer.seal(ACCOUNT, SECRET))
          .isExactlyInstanceOf(CodecException.class)
          .hasMessageContaining("'coded'")
          .hasMessageNotContaining(SECRET)
          .hasNoCause();
    }

    @Test
    void a_codec_exception_from_the_encoder_is_rethrown_as_it_is() {
      var thrown = new CodecException("coded", new IllegalStateException());
      ValueCodec<String> codec =
          ValueCodec.of(
              value -> {
                throw thrown;
              },
              bytes -> new String(bytes, UTF_8));
      var sealer =
          bulla.sealer(Kind.of("coded", Account.class, codec).contextUuid("id", Account::id));

      assertThatThrownBy(() -> sealer.seal(ACCOUNT, SECRET)).isSameAs(thrown);
    }

    @Test
    void a_codec_exception_from_the_decoder_is_rethrown_as_it_is() {
      var thrown = new CodecException("coded", new IllegalStateException());
      ValueCodec<String> codec =
          ValueCodec.of(
              value -> value.getBytes(UTF_8),
              bytes -> {
                throw thrown;
              });
      var coded = Kind.of("coded", Account.class, codec).contextUuid("id", Account::id);
      var envelope = bulla.sealer(coded).seal(ACCOUNT, SECRET);
      var opener = bulla.opener(coded);

      assertThatThrownBy(() -> opener.open(ACCOUNT, envelope)).isSameAs(thrown);
    }

    @Test
    void an_encoder_that_returns_null_is_a_codec_exception() {
      var sealer = bulla.sealer(kind(new Recording(null, true)));

      assertThatThrownBy(() -> sealer.seal(ACCOUNT, SECRET))
          .isExactlyInstanceOf(CodecException.class)
          .hasMessageContaining("'coded'");
    }

    @Test
    void a_refused_value_is_never_decoded_or_reported() {
      var reads = new ArrayList<StaleRead>();
      var writerBulla = plain();
      var reader =
          builder()
              .key(A)
              .key(ConfigFixtures.local("b"))
              .sealKeys("b")
              .staleListener(reads::add)
              .build();
      var codec = new Recording(null, false);
      var coded = kind(codec);
      var envelope =
          Ops.seal(
              writerBulla, SECRET.getBytes(UTF_8), Context.of("purpose", "coded", "id", "other"));
      var opener = reader.opener(coded);

      assertThatThrownBy(() -> opener.open(ACCOUNT, envelope))
          .isExactlyInstanceOf(RefusedException.class);
      assertThat(codec.decoded).isEmpty();
      assertThat(reads).isEmpty();
    }
  }

  private static void assertZeroed(byte[] bytes) {
    byte[] zeros = new byte[bytes.length];
    assertThat(Arrays.equals(bytes, zeros)).as("zeroed").isTrue();
  }

  /** One object serving as both a long and an int function, so only the entry type differs. */
  private static final class Numeric implements ToLongFunction<Account>, ToIntFunction<Account> {

    @Override
    public long applyAsLong(Account ref) {
      return 1L;
    }

    @Override
    public int applyAsInt(Account ref) {
      return 1;
    }
  }
}
