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
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.writer;
import static org.jwcarman.bulla.EngineFixtures.writerVerifier;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.List;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.refresh.RefreshOption;

/**
 * Spec invariant 6: a signed envelope naming a signer that is not configured here, is forbidden, or
 * whose configured scheme is not the header's {@code sigAlg} is refused before any backend call, on
 * every path that verifies signer policy. Endorsing replaces such signatures, so it still reaches
 * the backend.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SignerAllowlistTest {

  private static final byte[] PLAINTEXT = plaintext(10_000);
  private static final KeyConfig SCRIPTED = ScriptedKeyWrapper.key("s");
  private static final Bulla SEALER =
      builder()
          .key(SCRIPTED)
          .keyWrapper(new ScriptedKeyWrapper())
          .signer(writer())
          .sealSigner("writer")
          .build();
  private static final Envelope ATTACHED = Ops.seal(SEALER, PLAINTEXT, CTX);
  private static final Ops.Stored STORED = Ops.sealBody(SEALER, PLAINTEXT, CTX);

  /** A reader configuration that must refuse the writer's signature, and its own backend. */
  private record Reader(String name, UnaryOperator<BullaBuilder> signers) {

    Bulla build(ScriptedKeyWrapper backend) {
      return signers.apply(builder().key(SCRIPTED).keyWrapper(backend)).build();
    }

    @Override
    public String toString() {
      return name;
    }
  }

  /** One public operation that authenticates a signed envelope. */
  @FunctionalInterface
  private interface Operation {
    Object run(Bulla bulla) throws IOException;
  }

  private record Route(String name, Operation operation) {
    @Override
    public String toString() {
      return name;
    }
  }

  private static final List<Reader> READERS =
      List.of(
          new Reader(
              "unknown sid",
              b ->
                  b.signer(ConfigFixtures.signer("other", "other-sid", "ML-DSA-65", DSA_65_OTHER))),
          new Reader(
              "sigAlg not the configured scheme",
              b -> b.signer(ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-44", DSA_44))),
          new Reader(
              "forbidden signature alg", b -> b.verifier(writerVerifier()).forbidAlg("ML-DSA-65")));

  private static final List<Route> ROUTES =
      List.of(
          new Route("open", b -> Ops.open(b, ATTACHED, CTX)),
          new Route("openBody", b -> Ops.openBody(b, STORED.header(), STORED.body(), CTX)),
          new Route(
              "open streamed",
              b -> Ops.openStreamed(b, new ByteArrayInputStream(ATTACHED.bytes()), CTX)),
          new Route(
              "openBody with a header read off the stream",
              b -> {
                var in = new ByteArrayInputStream(ATTACHED.bytes());
                return Ops.openBody(b, Header.fromStream(in), in, CTX);
              }),
          new Route("refresh", b -> b.refresher(Kind.raw()).refresh(CTX, ATTACHED)),
          new Route(
              "refresh, always rewrapping",
              b -> b.refresher(Kind.raw()).refresh(CTX, ATTACHED, RefreshOption.ALWAYS_REWRAP)),
          new Route(
              "refreshHeader", b -> b.refresher(Kind.raw()).refreshHeader(CTX, STORED.header())),
          new Route(
              "refresh streamed",
              b ->
                  b.refresher(Kind.raw())
                      .refresh(
                          CTX,
                          new ByteArrayInputStream(ATTACHED.bytes()),
                          new ByteArrayOutputStream())),
          new Route(
              "refreshBody",
              b ->
                  b.refresher(Kind.raw())
                      .refreshBody(
                          CTX,
                          STORED.header(),
                          new ByteArrayInputStream(STORED.body()),
                          new ByteArrayOutputStream())),
          new Route(
              "refresh off a previous context",
              b -> b.refresher(Kind.raw().previously(_ -> CTX)).refresh(OTHER_CTX, ATTACHED)));

  static Stream<Arguments> refusals() {
    return READERS.stream().flatMap(r -> ROUTES.stream().map(p -> Arguments.of(r, p)));
  }

  @Nested
  class A_signer_that_is_not_trusted_here {

    @ParameterizedTest(name = "{0}: {1}")
    @MethodSource("org.jwcarman.bulla.SignerAllowlistTest#refusals")
    void is_refused_before_any_backend_call(Reader reader, Route route) {
      var backend = new ScriptedKeyWrapper();
      Bulla bulla = reader.build(backend);
      Operation operation = route.operation();

      assertThatThrownBy(() -> operation.run(bulla))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
      assertThat(backend.recoveries()).isEmpty();
    }
  }

  @Nested
  class A_trusted_signer {

    @Test
    void reaches_the_backend_and_opens() {
      var backend = new ScriptedKeyWrapper();
      Bulla bulla = builder().key(SCRIPTED).keyWrapper(backend).signer(writer()).build();

      assertThat(Ops.open(bulla, ATTACHED, CTX).value()).isEqualTo(PLAINTEXT);
      assertThat(backend.recoveries()).containsExactly("s");
    }

    @Test
    void an_unsigned_envelope_reaches_the_backend() {
      var backend = new ScriptedKeyWrapper();
      byte[] unsigned =
          Ops.seal(builder().key(SCRIPTED).keyWrapper(backend).build(), PLAINTEXT, CTX).bytes();
      Bulla bulla = builder().key(SCRIPTED).keyWrapper(backend).signer(writer()).build();

      assertThat(Ops.open(bulla, Envelope.fromBytes(unsigned), CTX).value()).isEqualTo(PLAINTEXT);
      assertThat(backend.recoveries()).containsExactly("s");
    }
  }
}
