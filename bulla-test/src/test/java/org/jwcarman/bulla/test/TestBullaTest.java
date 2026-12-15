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
package org.jwcarman.bulla.test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.ByteKind;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Opened;
import org.jwcarman.bulla.Opener;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.Sealer;
import org.jwcarman.bulla.Staleness;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.refresh.RefreshOutcome;
import org.jwcarman.bulla.refresh.StaleRead;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class TestBullaTest {

  private static final Kind<String, String> NOTE =
      Kind.ofString("test.note", String.class).context("id", id -> id);
  private static final String API_SVC = "acme.api-svc";
  private static final Kind<String, String> SIGNED =
      Kind.ofString("test.signed", String.class).context("id", id -> id).writtenBy(API_SVC);
  private static final Kind<String, String> SOMEONE_ELSES =
      Kind.ofString("test.someone-elses", String.class)
          .context("id", id -> id)
          .writtenBy("acme.other-svc");
  private static final Kind<String, String> UNSIGNED =
      Kind.ofString("test.unsigned", String.class).context("id", id -> id).unsigned();
  private static final ByteKind<String> SCAN =
      Kind.ofBytes("test.scan", String.class).context("id", id -> id);

  @Nested
  class Create {

    private final TestBulla test = TestBulla.create();

    @Test
    void seals_and_opens_with_no_configuration() {
      Bulla bulla = test.bulla();
      Envelope envelope = bulla.sealer(NOTE).seal("1", "v");
      Opened<String> opened = bulla.opener(NOTE).open("1", envelope);
      assertThat(opened.value()).isEqualTo("v");
      assertThat(opened.staleness()).isInstanceOf(Staleness.Current.class);
    }

    @Test
    void writes_unsigned_values() {
      Bulla bulla = test.bulla();
      Envelope envelope = bulla.sealer(NOTE).seal("1", "v");
      assertThat(bulla.opener(NOTE).open("1", envelope).provenance())
          .isInstanceOf(Provenance.Unsigned.class);
    }

    @Test
    void bulla_returns_the_same_instance() {
      assertThat(test.bulla()).isSameAs(test.bulla());
    }

    @Test
    void reports_the_test_deployment() {
      assertThat(test.bulla().summary().header().deployment()).isEqualTo("test");
    }

    @Test
    void each_kit_has_its_own_keys() {
      Envelope envelope = test.bulla().sealer(NOTE).seal("1", "v");
      Opener<String, String> other = TestBulla.create().bulla().opener(NOTE);
      assertThatThrownBy(() -> other.open("1", envelope))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void starts_with_nothing_heard() {
      assertThat(test.staleListener().staleReads()).isEmpty();
      assertThat(test.staleListener().refreshLeftovers()).isEmpty();
    }
  }

  @Nested
  class Seal_stale {

    private final TestBulla test = TestBulla.create();

    @Test
    void opens_stale_with_a_decrypt_only_key() {
      Envelope old = test.sealStale(NOTE, "1", "v");
      Opened<String> opened = test.bulla().opener(NOTE).open("1", old);
      assertThat(opened.value()).isEqualTo("v");
      assertThat(opened.staleness())
          .isInstanceOfSatisfying(
              Staleness.Stale.class,
              stale -> assertThat(stale.reasons()).contains(Reason.DECRYPT_ONLY_KEY));
    }

    @Test
    void reports_the_stale_read_to_the_listener() {
      Envelope old = test.sealStale(NOTE, "1", "v");
      test.bulla().opener(NOTE).open("1", old);
      assertThat(test.staleListener().staleReads())
          .singleElement()
          .extracting(StaleRead::purpose)
          .isEqualTo("test.note");
    }

    @Test
    void a_refresh_replaces_it_with_a_current_value() {
      Envelope old = test.sealStale(NOTE, "1", "v");
      RefreshOutcome<Envelope> outcome = test.bulla().refresher(NOTE).refresh("1", old);
      assertThat(outcome).isInstanceOf(RefreshOutcome.Replaced.class);
      if (outcome instanceof RefreshOutcome.Replaced<Envelope>(Envelope fresh, var remaining)) {
        assertThat(remaining).isEmpty();
        assertThat(test.bulla().opener(NOTE).open("1", fresh).staleness())
            .isInstanceOf(Staleness.Current.class);
      }
    }

    @Test
    void works_for_byte_kinds() {
      byte[] scan = "scan".getBytes(StandardCharsets.UTF_8);
      Envelope old = test.sealStale(SCAN, "1", scan);
      Opened<byte[]> opened = test.bulla().opener(SCAN).open("1", old);
      assertThat(opened.value()).isEqualTo(scan);
      assertThat(opened.staleness()).isInstanceOf(Staleness.Stale.class);
    }

    @Test
    void does_not_open_in_another_kit() {
      Envelope old = test.sealStale(NOTE, "1", "v");
      Opener<String, String> other = TestBulla.create().bulla().opener(NOTE);
      assertThatThrownBy(() -> other.open("1", old)).isExactlyInstanceOf(RefusedException.class);
    }
  }

  @Nested
  class Signing_as {

    private final TestBulla test = TestBulla.signingAs(API_SVC);

    @Test
    void signs_written_by_kinds_as_the_identity() {
      Bulla bulla = test.bulla();
      Envelope envelope = bulla.sealer(SIGNED).seal("1", "v");
      assertThat(bulla.opener(SIGNED).open("1", envelope).provenance())
          .isInstanceOfSatisfying(
              Provenance.Signed.class, signed -> assertThat(signed.identity()).isEqualTo(API_SVC));
    }

    @Test
    void signs_kinds_naming_no_writer() {
      Bulla bulla = test.bulla();
      Envelope envelope = bulla.sealer(NOTE).seal("1", "v");
      assertThat(bulla.opener(NOTE).open("1", envelope).provenance())
          .isInstanceOf(Provenance.Signed.class);
    }

    @Test
    void leaves_unsigned_kinds_unsigned() {
      Bulla bulla = test.bulla();
      Envelope envelope = bulla.sealer(UNSIGNED).seal("1", "v");
      assertThat(bulla.opener(UNSIGNED).open("1", envelope).provenance())
          .isInstanceOf(Provenance.Unsigned.class);
    }

    @Test
    void refuses_kinds_written_by_someone_else() {
      Bulla bulla = test.bulla();
      assertThatThrownBy(() -> bulla.sealer(SOMEONE_ELSES))
          .isInstanceOf(ConfigurationException.class);
    }

    @Test
    void endorses() {
      Sealer<String, String> sealer = test.bulla().sealer(SIGNED);
      Envelope envelope = sealer.seal("1", "v");
      Envelope endorsed = sealer.endorse("1", envelope, "checked by hand");
      assertThat(test.bulla().opener(SIGNED).open("1", endorsed).provenance())
          .isInstanceOf(Provenance.Signed.class);
    }

    @Test
    void seals_stale_values_signed() {
      Envelope old = test.sealStale(SIGNED, "1", "v");
      Opened<String> opened = test.bulla().opener(SIGNED).open("1", old);
      assertThat(opened.provenance()).isInstanceOf(Provenance.Signed.class);
      assertThat(opened.staleness()).isInstanceOf(Staleness.Stale.class);
    }

    @Test
    void refuses_to_seal_stale_values_of_someone_else() {
      assertThatThrownBy(() -> test.sealStale(SOMEONE_ELSES, "1", "v"))
          .isInstanceOf(ConfigurationException.class);
    }

    @Test
    void each_kit_has_its_own_signing_key() {
      Envelope envelope = test.bulla().sealer(SIGNED).seal("1", "v");
      Opener<String, String> other = TestBulla.signingAs(API_SVC).bulla().opener(SIGNED);
      assertThatThrownBy(() -> other.open("1", envelope))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void refuses_a_null_identity() {
      assertThatNullPointerException().isThrownBy(() -> TestBulla.signingAs(null));
    }
  }

  @Nested
  class Signing_key_encoding {

    @Test
    void takes_the_seed_from_the_jdk_seed_only_encoding() {
      byte[] pkcs8 = new byte[54];
      pkcs8[20] = (byte) 0x80;
      pkcs8[21] = 0x20;
      pkcs8[53] = 7;
      assertThat(TestBulla.seedOf(pkcs8)).hasSize(32).endsWith((byte) 7);
    }

    @Test
    void refuses_any_other_encoding_naming_the_setting() {
      byte[] expanded = new byte[4098];
      assertThatThrownBy(() -> TestBulla.seedOf(expanded))
          .isInstanceOf(IllegalStateException.class)
          .hasMessageContaining("jdk.mldsa.pkcs8.encoding");
    }
  }
}
