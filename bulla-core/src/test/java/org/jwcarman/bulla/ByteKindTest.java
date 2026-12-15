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
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.ToIntFunction;
import java.util.function.ToLongFunction;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.ValueCodec;
import org.jwcarman.bulla.config.WriterRule;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ByteKindTest {

  record Scan(UUID id, String tenant, long version, int shard) {}

  private static final Scan SCAN =
      new Scan(UUID.fromString("0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0"), "acme", 9L, 3);
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final Function<Scan, UUID> ID = Scan::id;
  private static final Function<Scan, String> TENANT = Scan::tenant;
  private static final ToLongFunction<Scan> VERSION = Scan::version;
  private static final ToIntFunction<Scan> SHARD = Scan::shard;
  private static final Function<Scan, Context> PREVIOUS = _ -> Context.of("purpose", "old-scans");

  /** Every builder, on the byte kind. */
  private static final ByteKind<Scan> BYTES =
      Kind.ofBytes("scans", Scan.class)
          .context("region", "us")
          .context("tenant", TENANT)
          .contextUuid("id", ID)
          .contextLong("version", VERSION)
          .contextInt("shard", SHARD)
          .writtenBy("writer")
          .previously(PREVIOUS);

  /** The same declarations on a value kind with the bytes codec. */
  private static final Kind<Scan, byte[]> VALUE =
      Kind.of("scans", Scan.class, ValueCodec.bytes())
          .context("region", "us")
          .context("tenant", TENANT)
          .contextUuid("id", ID)
          .contextLong("version", VERSION)
          .contextInt("shard", SHARD)
          .writtenBy("writer")
          .previously(PREVIOUS);

  private static final ByteKind<Scan> SIMPLE =
      Kind.ofBytes("simple-scans", Scan.class).contextUuid("id", ID);
  private static final Kind<Scan, byte[]> SIMPLE_VALUE =
      Kind.of("simple-scans", Scan.class, ValueCodec.bytes()).contextUuid("id", ID);

  @Nested
  class Building {

    @Test
    void every_builder_returns_a_byte_kind() {
      Kind<Scan, byte[]> declared =
          Kind.ofBytes("scans", Scan.class)
              .context("region", "us")
              .context("tenant", TENANT)
              .contextUuid("id", ID)
              .contextLong("version", VERSION)
              .contextInt("shard", SHARD)
              .writtenBy("writer")
              .previously(PREVIOUS);
      ByteKind<Scan> unsigned = Kind.ofBytes("unsigned-scans", Scan.class).unsigned();

      assertThat(declared).isInstanceOf(ByteKind.class);
      assertThat(unsigned.writerRule()).isInstanceOf(WriterRule.Unsigned.class);
    }

    @Test
    void it_resolves_the_same_purpose_context_and_previous_contexts_as_the_value_kind() {
      assertThat(BYTES.purpose()).isEqualTo(VALUE.purpose());
      assertThat(BYTES.codec()).isSameAs(ValueCodec.bytes());
      assertThat(BYTES.writerRule()).isEqualTo(VALUE.writerRule());
      assertThat(BYTES.contextFor(SCAN)).isEqualTo(VALUE.contextFor(SCAN));
      assertThat(BYTES.previousContextsFor(SCAN)).isEqualTo(VALUE.previousContextsFor(SCAN));
    }

    @Test
    void it_equals_the_value_kind_it_replaces_and_prints_the_same() {
      assertThat(BYTES).isEqualTo(VALUE).hasSameHashCodeAs(VALUE).hasToString(VALUE.toString());
      assertThat(VALUE).isEqualTo(BYTES);
    }

    @Test
    void it_never_equals_a_kind_with_another_codec() {
      Kind<Scan, String> notes = Kind.ofString("simple-scans", Scan.class).contextUuid("id", ID);

      assertThat(notes).isNotEqualTo(SIMPLE);
    }

    @Test
    void it_overrides_every_kind_builder_to_return_a_byte_kind() throws NoSuchMethodException {
      var builders =
          Arrays.stream(Kind.class.getDeclaredMethods())
              .filter(m -> Modifier.isPublic(m.getModifiers()))
              .filter(m -> !Modifier.isStatic(m.getModifiers()))
              .filter(m -> m.getReturnType() == Kind.class)
              .toList();

      assertThat(builders).isNotEmpty();
      for (Method builder : builders) {
        Method override =
            ByteKind.class.getDeclaredMethod(builder.getName(), builder.getParameterTypes());
        assertThat(override.getReturnType()).as(override.toString()).isEqualTo(ByteKind.class);
      }
    }
  }

  @Nested
  class Sealers_and_openers {

    private final Bulla bulla = builder().key(A).build();

    @Test
    void a_byte_kind_gets_a_byte_sealer_and_a_byte_opener() {
      ByteSealer<Scan> sealer = bulla.sealer(SIMPLE);
      ByteOpener<Scan> opener = bulla.opener(SIMPLE);

      assertThat(sealer).isInstanceOf(Sealer.class);
      assertThat(opener).isInstanceOf(Opener.class);
    }

    @Test
    void a_raw_kind_gets_a_byte_sealer_and_a_byte_opener() {
      ByteSealer<Context> sealer = bulla.sealer(Kind.raw());
      ByteOpener<Context> opener = bulla.opener(Kind.raw());

      assertThat(sealer).hasToString("Sealer[raw]");
      assertThat(opener).hasToString("Opener[raw]");
    }

    @Test
    void a_byte_sealer_still_seals_in_memory() {
      byte[] value = plaintext(10);

      Envelope envelope = bulla.sealer(SIMPLE).seal(SCAN, value);

      assertThat(bulla.opener(SIMPLE).open(SCAN, envelope).value()).isEqualTo(value);
    }
  }

  @Nested
  class Envelopes_are_interchangeable_with_the_value_kind {

    private final Bulla writer = builder().key(A).build();
    private final Bulla reader = builder().key(A).build();

    @Test
    void streamed_from_the_byte_kind_and_opened_by_the_value_kind() throws IOException {
      byte[] value = plaintext(100);
      var out = new ByteArrayOutputStream();
      writer.sealer(SIMPLE).seal(SCAN, out, body -> body.write(value));

      Envelope envelope = Envelope.fromBytes(out.toByteArray());

      assertThat(reader.opener(SIMPLE_VALUE).open(SCAN, envelope).value()).isEqualTo(value);
    }

    @Test
    void sealed_by_the_value_kind_and_streamed_open_by_the_byte_kind() throws IOException {
      byte[] value = plaintext(100);
      byte[] envelope = writer.sealer(SIMPLE_VALUE).seal(SCAN, value).bytes();
      var in = new ByteArrayInputStream(envelope);

      Opened<byte[]> opened = reader.opener(SIMPLE).open(SCAN, in, InputStream::readAllBytes);

      assertThat(opened.value()).isEqualTo(value);
    }

    @Test
    void one_service_serves_both_since_the_kinds_are_equal() {
      byte[] value = plaintext(10);

      Envelope envelope = writer.sealer(SIMPLE).seal(SCAN, value);

      assertThat(writer.opener(SIMPLE_VALUE).open(SCAN, envelope).value()).isEqualTo(value);
    }
  }
}
