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
package org.jwcarman.bulla.internal.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.refresh.Obstacle;
import org.jwcarman.bulla.refresh.Remaining;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RefreshPlanTest {

  private static final Obstacle OUTSIDE = new Obstacle.OutsideIdentity();
  private static final Obstacle UNSIGNED = new Obstacle.UnsignedValue();
  private static final Obstacle FOREIGN = new Obstacle.ForeignSlots();
  private static final Obstacle LIMIT = new Obstacle.SlotLimit();
  private static final Obstacle NEEDS_BODY = new Obstacle.NeedsBody();
  private static final Obstacle NEEDS_IN_MEMORY_REFRESH = new Obstacle.NeedsInMemoryRefresh();

  /** A value signed by a signer identity here, with nothing in the way. */
  private static Facts owned(Reason... reasons) {
    return new Facts(EnumSet.of(reasons[0], reasons), true, true, false, false, false);
  }

  /** A value signed by an identity that isn't a signer here. */
  private static Facts outside(Reason... reasons) {
    return new Facts(EnumSet.of(reasons[0], reasons), true, false, false, false, false);
  }

  /** An unsigned value. */
  private static Facts unsigned(Reason... reasons) {
    return new Facts(EnumSet.of(reasons[0], reasons), false, false, false, false, false);
  }

  /** Mutable copy of the facts, for one test's tweaks. */
  private static final class Facts {
    private final Set<Reason> reasons;
    private boolean signed;
    private boolean ownedHere;
    private boolean unsignedOntoRequired;
    private boolean foreignKept;
    private boolean overSlotLimit;
    private boolean detached;
    private boolean needsInMemoryRefresh;

    Facts(
        Set<Reason> reasons,
        boolean signed,
        boolean ownedHere,
        boolean unsignedOntoRequired,
        boolean foreignKept,
        boolean overSlotLimit) {
      this.reasons = reasons;
      this.signed = signed;
      this.ownedHere = ownedHere;
      this.unsignedOntoRequired = unsignedOntoRequired;
      this.foreignKept = foreignKept;
      this.overSlotLimit = overSlotLimit;
    }

    Facts ontoRequired() {
      unsignedOntoRequired = !signed;
      return this;
    }

    Facts foreign() {
      foreignKept = true;
      return this;
    }

    Facts overLimit() {
      overSlotLimit = true;
      return this;
    }

    Facts detached() {
      detached = true;
      return this;
    }

    /** Header only, and a rewrap must verify the body, which wasn't passed. */
    Facts withoutBody() {
      detached = true;
      needsInMemoryRefresh = true;
      return this;
    }

    RefreshPlan plan() {
      return RefreshPlan.of(
          new RefreshPlan.Facts(
              reasons,
              signed,
              ownedHere,
              unsignedOntoRequired,
              foreignKept,
              overSlotLimit,
              detached,
              needsInMemoryRefresh));
    }
  }

  @Nested
  class Cipher {

    @Test
    void re_encrypts_when_nothing_blocks_it_and_that_fixes_everything() {
      RefreshPlan plan =
          owned(Reason.CIPHER, Reason.SLOT_SET, Reason.SIGNER, Reason.CONTEXT).plan();

      assertThat(plan).isEqualTo(new RefreshPlan(true, false, false, false, List.of()));
    }

    @Test
    void an_unsigned_value_is_re_encrypted_too() {
      assertThat(unsigned(Reason.CIPHER).plan().reencrypt()).isTrue();
    }

    @Test
    void outside_identity_blocks_a_signed_value_whose_writer_is_not_a_signer_here() {
      assertThat(outside(Reason.CIPHER).plan().remaining())
          .containsExactly(new Remaining(Reason.CIPHER, OUTSIDE));
    }

    @Test
    void unsigned_value_blocks_it_onto_keys_that_require_signatures() {
      assertThat(unsigned(Reason.CIPHER).ontoRequired().plan().remaining())
          .containsExactly(new Remaining(Reason.CIPHER, UNSIGNED));
    }

    @Test
    void foreign_slots_block_it() {
      assertThat(owned(Reason.CIPHER).foreign().plan().remaining())
          .containsExactly(new Remaining(Reason.CIPHER, FOREIGN));
    }

    @Test
    void outside_identity_comes_before_foreign_slots() {
      assertThat(outside(Reason.CIPHER).foreign().plan().remaining())
          .containsExactly(new Remaining(Reason.CIPHER, OUTSIDE));
    }

    @Test
    void unsigned_value_comes_before_foreign_slots() {
      assertThat(unsigned(Reason.CIPHER).ontoRequired().foreign().plan().remaining())
          .containsExactly(new Remaining(Reason.CIPHER, UNSIGNED));
    }

    @Test
    void the_slot_limit_never_blocks_a_re_encrypt() {
      assertThat(owned(Reason.CIPHER).overLimit().plan().reencrypt()).isTrue();
    }

    @Test
    void a_blocked_cipher_still_lets_the_rewrap_through() {
      RefreshPlan plan = owned(Reason.CIPHER, Reason.DECRYPT_ONLY_KEY).foreign().plan();

      assertThat(plan.rewrap()).isTrue();
      assertThat(plan.reencrypt()).isFalse();
      assertThat(plan.remaining()).containsExactly(new Remaining(Reason.CIPHER, FOREIGN));
    }
  }

  @Nested
  class Slots {

    @Test
    void slot_set_and_decrypt_only_key_are_fixed_by_one_rewrap() {
      RefreshPlan plan = outside(Reason.SLOT_SET, Reason.DECRYPT_ONLY_KEY).plan();

      assertThat(plan).isEqualTo(new RefreshPlan(false, true, false, false, List.of()));
    }

    @Test
    void unsigned_value_blocks_each_reason_onto_keys_that_require_signatures() {
      assertThat(
              unsigned(Reason.SLOT_SET, Reason.DECRYPT_ONLY_KEY).ontoRequired().plan().remaining())
          .containsExactly(
              new Remaining(Reason.SLOT_SET, UNSIGNED),
              new Remaining(Reason.DECRYPT_ONLY_KEY, UNSIGNED));
    }

    @Test
    void the_slot_limit_blocks_a_rewrap() {
      assertThat(owned(Reason.SLOT_SET).overLimit().plan().remaining())
          .containsExactly(new Remaining(Reason.SLOT_SET, LIMIT));
    }

    @Test
    void unsigned_value_comes_before_the_slot_limit() {
      assertThat(unsigned(Reason.SLOT_SET).ontoRequired().overLimit().plan().remaining())
          .containsExactly(new Remaining(Reason.SLOT_SET, UNSIGNED));
    }

    @Test
    void foreign_slots_never_block_a_rewrap() {
      assertThat(owned(Reason.SLOT_SET).foreign().plan().rewrap()).isTrue();
    }

    @Test
    void a_rewrap_needs_no_identity() {
      assertThat(outside(Reason.SLOT_SET).plan().resign()).isFalse();
    }
  }

  @Nested
  class Signer {

    @Test
    void is_fixed_by_a_re_sign() {
      assertThat(owned(Reason.SIGNER).plan())
          .isEqualTo(new RefreshPlan(false, false, false, true, List.of()));
    }

    @Test
    void can_never_meet_outside_identity_so_that_is_a_bug() {
      Facts facts = outside(Reason.SIGNER);

      assertThatThrownBy(facts::plan)
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "a value stale with SIGNER must be signed by a signer identity of this service");
    }
  }

  @Nested
  class Context {

    @Test
    void moving_a_signed_value_re_signs_it() {
      assertThat(owned(Reason.CONTEXT).plan())
          .isEqualTo(new RefreshPlan(false, false, true, true, List.of()));
    }

    @Test
    void moving_an_unsigned_value_does_not_sign_it() {
      assertThat(unsigned(Reason.CONTEXT).plan())
          .isEqualTo(new RefreshPlan(false, false, true, false, List.of()));
    }

    @Test
    void outside_identity_blocks_the_move_of_a_signed_value() {
      assertThat(outside(Reason.CONTEXT).plan())
          .isEqualTo(
              new RefreshPlan(
                  false, false, false, false, List.of(new Remaining(Reason.CONTEXT, OUTSIDE))));
    }

    @Test
    void a_move_never_meets_unsigned_value() {
      RefreshPlan plan = unsigned(Reason.CONTEXT, Reason.SLOT_SET).ontoRequired().plan();

      assertThat(plan.move()).isTrue();
      assertThat(plan.remaining()).containsExactly(new Remaining(Reason.SLOT_SET, UNSIGNED));
    }
  }

  @Nested
  class Outcome {

    @Test
    void nothing_applies_when_every_reason_is_blocked() {
      RefreshPlan plan = outside(Reason.CIPHER, Reason.CONTEXT).plan();

      assertThat(plan.applies()).isFalse();
      assertThat(plan.remaining())
          .containsExactly(
              new Remaining(Reason.CIPHER, OUTSIDE), new Remaining(Reason.CONTEXT, OUTSIDE));
    }

    @Test
    void remaining_is_in_reason_order() {
      RefreshPlan plan =
          outside(Reason.CONTEXT, Reason.CIPHER, Reason.SLOT_SET).foreign().overLimit().plan();

      assertThat(plan.remaining())
          .extracting(Remaining::reason)
          .containsExactly(Reason.CIPHER, Reason.SLOT_SET, Reason.CONTEXT);
    }
  }

  @Nested
  class Header_only {

    @Test
    void every_plan_for_a_detached_header_leaves_the_body_alone() {
      List<Facts> every =
          List.of(
              owned(Reason.CIPHER, Reason.SLOT_SET, Reason.SIGNER, Reason.CONTEXT).detached(),
              owned(Reason.CIPHER, Reason.SIGNER, Reason.CONTEXT).withoutBody(),
              outside(Reason.CIPHER, Reason.SLOT_SET, Reason.CONTEXT).detached(),
              unsigned(Reason.CIPHER, Reason.DECRYPT_ONLY_KEY, Reason.CONTEXT).detached());

      for (Facts facts : every) {
        RefreshPlan plan = facts.plan();

        plan.requireHeaderOnly();
        assertThat(plan.reencrypt() || plan.resign()).isFalse();
      }
    }

    @Test
    void a_plan_that_re_encrypts_or_re_signs_is_refused_for_a_header_as_a_bug() {
      var reencrypt = new RefreshPlan(true, false, false, false, List.of());
      var resign = new RefreshPlan(false, false, true, true, List.of());

      assertThatThrownBy(reencrypt::requireHeaderOnly)
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("a header refresh never rewrites the body");
      assertThatThrownBy(resign::requireHeaderOnly)
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("a header refresh never rewrites the body");
    }

    @Test
    void a_cipher_change_needs_the_body() {
      assertThat(owned(Reason.CIPHER).detached().plan())
          .isEqualTo(
              new RefreshPlan(
                  false, false, false, false, List.of(new Remaining(Reason.CIPHER, NEEDS_BODY))));
    }

    @Test
    void an_unsigned_value_needs_the_body_for_a_cipher_change_too() {
      assertThat(unsigned(Reason.CIPHER).detached().plan().remaining())
          .containsExactly(new Remaining(Reason.CIPHER, NEEDS_BODY));
    }

    @Test
    void outside_identity_comes_before_needs_body() {
      assertThat(outside(Reason.CIPHER, Reason.CONTEXT).detached().plan().remaining())
          .containsExactly(
              new Remaining(Reason.CIPHER, OUTSIDE), new Remaining(Reason.CONTEXT, OUTSIDE));
    }

    @Test
    void unsigned_value_comes_before_needs_body() {
      assertThat(unsigned(Reason.CIPHER).ontoRequired().detached().plan().remaining())
          .containsExactly(new Remaining(Reason.CIPHER, UNSIGNED));
    }

    @Test
    void needs_body_comes_before_foreign_slots() {
      assertThat(owned(Reason.CIPHER).foreign().detached().plan().remaining())
          .containsExactly(new Remaining(Reason.CIPHER, NEEDS_BODY));
    }

    @Test
    void a_re_sign_needs_the_body() {
      assertThat(owned(Reason.SIGNER).detached().plan())
          .isEqualTo(
              new RefreshPlan(
                  false, false, false, false, List.of(new Remaining(Reason.SIGNER, NEEDS_BODY))));
    }

    @Test
    void moving_a_signed_value_needs_the_body() {
      assertThat(owned(Reason.CONTEXT).detached().plan())
          .isEqualTo(
              new RefreshPlan(
                  false, false, false, false, List.of(new Remaining(Reason.CONTEXT, NEEDS_BODY))));
    }

    @Test
    void an_unsigned_value_is_moved_by_its_header_alone() {
      assertThat(unsigned(Reason.CONTEXT).withoutBody().plan())
          .isEqualTo(new RefreshPlan(false, false, true, false, List.of()));
    }

    @Test
    void a_rewrap_applies_when_the_body_need_not_be_verified_first() {
      assertThat(outside(Reason.SLOT_SET, Reason.DECRYPT_ONLY_KEY).detached().plan())
          .isEqualTo(new RefreshPlan(false, true, false, false, List.of()));
    }

    @Test
    void a_rewrap_that_must_verify_the_body_needs_the_in_memory_refresh() {
      assertThat(owned(Reason.SLOT_SET, Reason.DECRYPT_ONLY_KEY).withoutBody().plan())
          .isEqualTo(
              new RefreshPlan(
                  false,
                  false,
                  false,
                  false,
                  List.of(
                      new Remaining(Reason.SLOT_SET, NEEDS_IN_MEMORY_REFRESH),
                      new Remaining(Reason.DECRYPT_ONLY_KEY, NEEDS_IN_MEMORY_REFRESH))));
    }

    @Test
    void needs_in_memory_refresh_comes_before_the_slot_limit() {
      assertThat(owned(Reason.SLOT_SET).withoutBody().overLimit().plan().remaining())
          .containsExactly(new Remaining(Reason.SLOT_SET, NEEDS_IN_MEMORY_REFRESH));
    }

    @Test
    void each_reason_without_the_body_gets_its_own_obstacle() {
      assertThat(owned(Reason.CIPHER, Reason.SLOT_SET, Reason.CONTEXT).withoutBody().plan())
          .isEqualTo(
              new RefreshPlan(
                  false,
                  false,
                  false,
                  false,
                  List.of(
                      new Remaining(Reason.CIPHER, NEEDS_BODY),
                      new Remaining(Reason.SLOT_SET, NEEDS_IN_MEMORY_REFRESH),
                      new Remaining(Reason.CONTEXT, NEEDS_BODY))));
    }

    @Test
    void a_cipher_change_that_needs_the_body_still_lets_the_rewrap_through() {
      RefreshPlan plan = owned(Reason.CIPHER, Reason.DECRYPT_ONLY_KEY).detached().plan();

      assertThat(plan.rewrap()).isTrue();
      assertThat(plan.reencrypt()).isFalse();
      assertThat(plan.remaining()).containsExactly(new Remaining(Reason.CIPHER, NEEDS_BODY));
    }

    @Test
    void a_signer_stale_value_this_service_cannot_re_sign_is_still_a_bug() {
      Facts facts = outside(Reason.SIGNER).detached();

      assertThatThrownBy(facts::plan).isExactlyInstanceOf(IllegalStateException.class);
    }
  }
}
