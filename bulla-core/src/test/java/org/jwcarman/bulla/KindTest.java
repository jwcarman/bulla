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
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.ToIntFunction;
import java.util.function.ToLongFunction;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.config.ValueCodec;
import org.jwcarman.bulla.config.WriterRule;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class KindTest {

  record TokenRef(UUID id, String tenant, long version, int shard) {}

  record OtherRef(UUID id, String tenant, long version, int shard) {}

  private static final UUID ID = UUID.fromString("0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0");
  private static final TokenRef REF = new TokenRef(ID, "acme", -42L, 7);
  private static final String SECRET_TENANT = "tenant-value-never-printed";

  private static Kind<TokenRef, String> token() {
    return Kind.ofString("plaid-access-token", TokenRef.class);
  }

  /** One object serving as both a long and an int function, so only the entry type differs. */
  private static final class Numeric implements ToLongFunction<TokenRef>, ToIntFunction<TokenRef> {

    @Override
    public long applyAsLong(TokenRef ref) {
      return ref.shard();
    }

    @Override
    public int applyAsInt(TokenRef ref) {
      return ref.shard();
    }
  }

  @Nested
  class Building {

    @Test
    void of_keeps_its_purpose_reference_type_and_codec() {
      ValueCodec<Integer> codec = ValueCodec.of(i -> new byte[] {i.byteValue()}, b -> (int) b[0]);

      Kind<TokenRef, Integer> kind = Kind.of("counter", TokenRef.class, codec);

      assertThat(kind.purpose()).isEqualTo("counter");
      assertThat(kind.referenceType()).isEqualTo(TokenRef.class);
      assertThat(kind.codec()).isSameAs(codec);
    }

    @Test
    void of_string_uses_the_shared_utf8_codec() {
      assertThat(token().codec()).isSameAs(ValueCodec.utf8());
    }

    @Test
    void of_bytes_uses_the_shared_bytes_codec() {
      assertThat(Kind.ofBytes("blob", TokenRef.class).codec()).isSameAs(ValueCodec.bytes());
    }

    @Test
    void a_new_kind_trusts_any_writer_and_has_no_previous_context() {
      Kind<TokenRef, String> kind = token();

      assertThat(kind.writerRule()).isEqualTo(new WriterRule.AnyTrusted());
      assertThat(kind.hasPrevious()).isFalse();
    }

    @Test
    void every_builder_method_returns_a_new_kind_and_leaves_the_original_unchanged() {
      Kind<TokenRef, String> base = token();

      Kind<TokenRef, String> derived =
          base.context("table", "items").writtenBy("svc").previously(r -> Context.none());

      assertThat(derived).isNotSameAs(base).isNotEqualTo(base);
      assertThat(base.writerRule()).isEqualTo(new WriterRule.AnyTrusted());
      assertThat(base.hasPrevious()).isFalse();
      assertThat(base.contextFor(REF)).isEqualTo(Context.of("purpose", "plaid-access-token"));
    }

    @Test
    void a_blank_purpose_is_refused() {
      assertThatIllegalArgumentException().isThrownBy(() -> Kind.ofString(" ", TokenRef.class));
    }

    @Test
    void an_empty_purpose_is_refused() {
      assertThatIllegalArgumentException().isThrownBy(() -> Kind.ofString("", TokenRef.class));
    }

    @Test
    void the_purpose_raw_is_refused_because_it_labels_raw_kinds() {
      assertThatIllegalArgumentException()
          .isThrownBy(() -> Kind.ofString("raw", TokenRef.class))
          .withMessageContaining("'raw'");
    }

    @Test
    void a_purpose_differing_from_raw_only_in_case_is_allowed() {
      assertThat(Kind.ofString("Raw", TokenRef.class).purpose()).isEqualTo("Raw");
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "plaid access-token",
          "plaid\taccess",
          "plaid\naccess",
          "plaid\u0000access",
          "plaid\u202Eaccess",
          "plaid\u200Baccess",
          "plaid\u00A0access",
          "plaid\uE000access"
        })
    void an_unprintable_purpose_is_refused_without_echoing_it(String purpose) {
      assertThatIllegalArgumentException()
          .isThrownBy(() -> Kind.ofBytes(purpose, TokenRef.class))
          .withMessage("kind purpose " + Identifiers.NOT_PRINTABLE);
    }

    @Test
    void a_purpose_of_the_maximum_length_is_allowed() {
      String purpose = "p".repeat(Kind.MAX_PURPOSE_BYTES);

      assertThat(Kind.ofString(purpose, TokenRef.class).contextFor(REF))
          .isEqualTo(Context.of("purpose", purpose));
    }

    @Test
    void a_purpose_one_byte_too_long_is_refused() {
      String purpose = "p".repeat(Kind.MAX_PURPOSE_BYTES + 1);

      assertThatIllegalArgumentException()
          .isThrownBy(() -> Kind.ofString(purpose, TokenRef.class))
          .withMessage("kind purpose must be at most 128 bytes in UTF-8");
    }

    @Test
    void purpose_length_is_counted_in_utf8_bytes() {
      String purpose = "\u00E9".repeat(Kind.MAX_PURPOSE_BYTES / 2 + 1);

      assertThatIllegalArgumentException()
          .isThrownBy(() -> Kind.ofString(purpose, TokenRef.class))
          .withMessageContaining("bytes in UTF-8");
    }

    @Test
    void a_null_purpose_is_refused() {
      assertThatNullPointerException().isThrownBy(() -> Kind.ofString(null, TokenRef.class));
    }

    @Test
    void a_null_reference_type_is_refused() {
      assertThatNullPointerException().isThrownBy(() -> Kind.ofString("p", null));
    }

    @Test
    void a_null_codec_is_refused() {
      assertThatNullPointerException().isThrownBy(() -> Kind.of("p", TokenRef.class, null));
    }

    @Test
    void to_string_names_the_purpose() {
      assertThat(token().context("tenant", SECRET_TENANT)).hasToString("Kind[plaid-access-token]");
    }
  }

  @Nested
  class Context_entries {

    @Test
    void a_blank_key_is_refused() {
      Kind<TokenRef, String> kind = token();

      assertThatIllegalArgumentException().isThrownBy(() -> kind.context(" ", "v"));
    }

    @Test
    void an_empty_key_is_refused() {
      Kind<TokenRef, String> kind = token();

      assertThatIllegalArgumentException()
          .isThrownBy(() -> kind.contextLong("", TokenRef::version));
    }

    @Test
    void a_null_key_is_refused() {
      Kind<TokenRef, String> kind = token();

      assertThatNullPointerException().isThrownBy(() -> kind.contextInt(null, TokenRef::shard));
    }

    @Test
    void a_key_declared_twice_is_refused_whatever_the_entry_types() {
      Kind<TokenRef, String> kind = token().context("id", "static");

      assertThatIllegalArgumentException()
          .isThrownBy(() -> kind.contextUuid("id", TokenRef::id))
          .withMessageContaining("plaid-access-token")
          .withMessageContaining("'id'");
    }

    @Test
    void purpose_is_refused_as_a_key() {
      Kind<TokenRef, String> kind = token();

      assertThatIllegalArgumentException()
          .isThrownBy(() -> kind.context("purpose", TokenRef::tenant))
          .withMessageContaining("purpose");
    }

    @Test
    void thirty_one_entries_fit_beside_the_purpose() {
      Kind<TokenRef, String> kind = withEntries(31);

      assertThat(kind.contextFor(REF)).isNotNull();
    }

    @Test
    void a_thirty_second_entry_is_refused_since_the_purpose_takes_one() {
      Kind<TokenRef, String> kind = withEntries(31);

      assertThatIllegalArgumentException()
          .isThrownBy(() -> kind.context("k31", "v"))
          .withMessageContaining("plaid-access-token");
    }

    @Test
    void a_null_static_value_is_refused() {
      Kind<TokenRef, String> kind = token();
      String value = null;

      assertThatNullPointerException().isThrownBy(() -> kind.context("table", value));
    }

    @Test
    void a_blank_static_value_is_refused() {
      Kind<TokenRef, String> kind = token();

      assertThatIllegalArgumentException().isThrownBy(() -> kind.context("table", " "));
    }

    @Test
    void a_null_function_is_refused() {
      Kind<TokenRef, String> kind = token();
      Function<TokenRef, UUID> function = null;

      assertThatNullPointerException().isThrownBy(() -> kind.contextUuid("id", function));
    }

    private Kind<TokenRef, String> withEntries(int count) {
      Kind<TokenRef, String> kind = token();
      for (int i = 0; i < count; i++) {
        kind = kind.context("k" + i, "v");
      }
      return kind;
    }
  }

  @Nested
  class Context_for_a_reference {

    @Test
    void holds_the_purpose_and_every_entry_in_its_form() {
      Kind<TokenRef, String> kind =
          token()
              .context("table", "items")
              .context("tenant", TokenRef::tenant)
              .contextUuid("id", TokenRef::id)
              .contextLong("version", TokenRef::version)
              .contextInt("shard", TokenRef::shard);

      assertThat(kind.contextFor(REF))
          .isEqualTo(
              Context.of(
                  "purpose", "plaid-access-token",
                  "table", "items",
                  "tenant", "acme",
                  "id", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
                  "version", "-42",
                  "shard", "7"));
    }

    @Test
    void a_null_reference_is_refused() {
      Kind<TokenRef, String> kind = token();

      assertThatNullPointerException().isThrownBy(() -> kind.contextFor(null));
    }

    @Test
    void a_string_function_returning_null_is_refused_naming_purpose_and_key() {
      Kind<TokenRef, String> kind = token().context("tenant", r -> null);

      assertThatIllegalArgumentException()
          .isThrownBy(() -> kind.contextFor(REF))
          .withMessageContaining("plaid-access-token")
          .withMessageContaining("'tenant'");
    }

    @Test
    void a_uuid_function_returning_null_is_refused_before_conversion() {
      Kind<TokenRef, String> kind = token().contextUuid("id", r -> null);

      assertThatIllegalArgumentException()
          .isThrownBy(() -> kind.contextFor(REF))
          .withMessageContaining("plaid-access-token")
          .withMessageContaining("'id'");
    }

    @Test
    void a_string_function_returning_blank_is_refused_naming_purpose_and_key() {
      Kind<TokenRef, String> kind = token().context("tenant", r -> "   ");

      assertThatIllegalArgumentException()
          .isThrownBy(() -> kind.contextFor(REF))
          .withMessageContaining("plaid-access-token")
          .withMessageContaining("'tenant'");
    }

    @Test
    void a_value_too_large_for_a_context_is_refused_without_quoting_it() {
      String huge = SECRET_TENANT.repeat(200);
      Kind<TokenRef, String> kind = token().context("tenant", r -> huge);

      assertThatIllegalArgumentException()
          .isThrownBy(() -> kind.contextFor(REF))
          .withMessageNotContaining(SECRET_TENANT);
    }

    @Test
    void refusals_never_quote_a_value() {
      Kind<TokenRef, String> kind =
          token().context("table", SECRET_TENANT).context("tenant", r -> null);

      assertThatIllegalArgumentException()
          .isThrownBy(() -> kind.contextFor(REF))
          .withMessageNotContaining(SECRET_TENANT);
    }
  }

  @Nested
  class Writer_rule {

    @Test
    void written_by_names_the_identities() {
      Kind<TokenRef, String> kind = token().writtenBy("pricing-svc", "billing-svc");

      assertThat(kind.writerRule())
          .isEqualTo(new WriterRule.WrittenBy(Set.of("pricing-svc", "billing-svc")));
    }

    @Test
    void unsigned_declares_an_unsigned_writer() {
      assertThat(token().unsigned().writerRule()).isEqualTo(new WriterRule.Unsigned());
    }

    @Test
    void written_by_with_no_names_is_refused() {
      Kind<TokenRef, String> kind = token();

      assertThatIllegalArgumentException().isThrownBy(kind::writtenBy);
    }

    @Test
    void written_by_with_a_blank_name_is_refused() {
      Kind<TokenRef, String> kind = token();

      assertThatIllegalArgumentException().isThrownBy(() -> kind.writtenBy("svc", " "));
    }

    @Test
    void written_by_with_a_repeated_name_is_refused() {
      Kind<TokenRef, String> kind = token();

      assertThatIllegalArgumentException().isThrownBy(() -> kind.writtenBy("svc", "svc"));
    }

    @Test
    void written_by_with_a_null_name_is_refused() {
      Kind<TokenRef, String> kind = token();

      assertThatNullPointerException().isThrownBy(() -> kind.writtenBy("svc", null));
    }

    @Test
    void unsigned_after_written_by_is_refused() {
      Kind<TokenRef, String> kind = token().writtenBy("svc");

      assertThatIllegalArgumentException()
          .isThrownBy(kind::unsigned)
          .withMessageContaining("plaid-access-token");
    }

    @Test
    void written_by_after_unsigned_is_refused() {
      Kind<TokenRef, String> kind = token().unsigned();

      assertThatIllegalArgumentException().isThrownBy(() -> kind.writtenBy("svc"));
    }

    @Test
    void written_by_twice_is_refused() {
      Kind<TokenRef, String> kind = token().writtenBy("svc");

      assertThatIllegalArgumentException().isThrownBy(() -> kind.writtenBy("other"));
    }

    @Test
    void unsigned_twice_is_refused() {
      Kind<TokenRef, String> kind = token().unsigned();

      assertThatIllegalArgumentException().isThrownBy(kind::unsigned);
    }
  }

  @Nested
  class Previous_contexts {

    @Test
    void are_returned_in_declaration_order() {
      Kind<TokenRef, String> kind =
          token()
              .previously(r -> Context.of("id", r.id().toString()))
              .previously(r -> Context.of("tenant", r.tenant()));

      assertThat(kind.hasPrevious()).isTrue();
      assertThat(kind.previousContextsFor(REF))
          .containsExactly(
              Context.of("id", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"),
              Context.of("tenant", "acme"));
    }

    @Test
    void none_declared_gives_an_empty_list() {
      assertThat(token().previousContextsFor(REF)).isEmpty();
    }

    @Test
    void a_function_returning_null_is_refused_naming_purpose_and_previous_context() {
      Kind<TokenRef, String> kind = token().previously(r -> null);

      assertThatIllegalArgumentException()
          .isThrownBy(() -> kind.previousContextsFor(REF))
          .withMessageContaining("plaid-access-token")
          .withMessageContaining("previous context");
    }

    @Test
    void a_null_function_is_refused() {
      Kind<TokenRef, String> kind = token();
      Function<TokenRef, Context> previous = null;

      assertThatNullPointerException().isThrownBy(() -> kind.previously(previous));
    }
  }

  @Nested
  class Equality {

    private static final Function<TokenRef, String> TENANT = TokenRef::tenant;
    private static final Function<TokenRef, UUID> ID_FN = TokenRef::id;
    private static final Function<TokenRef, Context> PREVIOUS = r -> Context.none();
    private static final Numeric NUMERIC = new Numeric();

    private Kind<TokenRef, String> full() {
      return token()
          .context("table", "items")
          .context("tenant", TENANT)
          .contextUuid("id", ID_FN)
          .contextLong("shard", NUMERIC)
          .writtenBy("svc")
          .previously(PREVIOUS);
    }

    @Test
    void kinds_built_from_equal_parts_are_equal() {
      assertThat(full()).isEqualTo(full()).hasSameHashCodeAs(full());
    }

    @Test
    void entry_order_does_not_matter() {
      Kind<TokenRef, String> reordered =
          token()
              .contextLong("shard", NUMERIC)
              .contextUuid("id", ID_FN)
              .context("tenant", TENANT)
              .context("table", "items")
              .writtenBy("svc")
              .previously(PREVIOUS);

      assertThat(reordered).isEqualTo(full()).hasSameHashCodeAs(full());
    }

    @Test
    void a_kind_equals_itself_and_nothing_else() {
      Kind<TokenRef, String> kind = full();

      assertThat(kind).isEqualTo(kind).isNotEqualTo(null).isNotEqualTo("plaid-access-token");
    }

    @Test
    void a_different_purpose_is_not_equal() {
      assertThat(Kind.ofString("other", TokenRef.class)).isNotEqualTo(token());
    }

    @Test
    void a_different_reference_class_is_not_equal() {
      assertThat(Kind.ofString("plaid-access-token", OtherRef.class)).isNotEqualTo(token());
    }

    @Test
    void a_different_entry_type_with_the_same_function_is_not_equal() {
      Kind<TokenRef, String> asInt =
          token()
              .context("table", "items")
              .context("tenant", TENANT)
              .contextUuid("id", ID_FN)
              .contextInt("shard", NUMERIC)
              .writtenBy("svc")
              .previously(PREVIOUS);

      assertThat(asInt).isNotEqualTo(full());
    }

    @Test
    void a_different_static_value_is_not_equal() {
      assertThat(token().context("table", "a")).isNotEqualTo(token().context("table", "b"));
    }

    @Test
    void a_different_function_instance_is_not_equal() {
      Function<TokenRef, String> other = r -> r.tenant();

      assertThat(token().context("tenant", other)).isNotEqualTo(token().context("tenant", TENANT));
    }

    @Test
    void a_different_writer_rule_is_not_equal() {
      assertThat(token().unsigned()).isNotEqualTo(token()).isNotEqualTo(token().writtenBy("svc"));
    }

    @Test
    void a_different_codec_is_not_equal() {
      ValueCodec<String> codec =
          ValueCodec.of(ValueCodec.utf8()::encode, ValueCodec.utf8()::decode);

      assertThat(Kind.of("plaid-access-token", TokenRef.class, codec)).isNotEqualTo(token());
    }

    @Test
    void a_different_previous_function_is_not_equal() {
      Function<TokenRef, Context> other = r -> Context.none();

      assertThat(token().previously(other)).isNotEqualTo(token().previously(PREVIOUS));
    }

    @Test
    void previous_functions_in_a_different_order_are_not_equal() {
      Function<TokenRef, Context> other = r -> Context.none();

      assertThat(token().previously(other).previously(PREVIOUS))
          .isNotEqualTo(token().previously(PREVIOUS).previously(other));
    }

    @Test
    void previous_contexts_list_is_unmodifiable() {
      List<Context> contexts = token().previously(PREVIOUS).previousContextsFor(REF);

      assertThat(contexts).isUnmodifiable();
    }
  }
}
