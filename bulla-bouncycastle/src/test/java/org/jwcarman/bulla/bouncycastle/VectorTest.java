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
package org.jwcarman.bulla.bouncycastle;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Provenance;

/** The committed SLH-DSA vector opens, and so does a freshly generated one. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class VectorTest {

  private static final HexFormat HEX = HexFormat.of();

  static List<String> names() {
    return Vectors.NAMES;
  }

  @ParameterizedTest
  @MethodSource("names")
  void the_committed_vector_opens_to_its_plaintext(String name) {
    assertOpens(Records.read(Vectors.resource(name)).getFirst());
  }

  @ParameterizedTest
  @MethodSource("names")
  void a_regenerated_vector_opens_to_its_plaintext(String name) {
    assertOpens(Records.parse(Vectors.generate(name)).getFirst());
  }

  private static void assertOpens(Map<String, String> fields) {
    assertThat(fields).containsEntry("expect", "open").containsEntry("reproduce", "false");
    var ctx = Context.of("table", "patients", "id", "42");
    assertThat(HEX.formatHex(ctx.encoded())).isEqualTo(fields.get("context"));

    var opened =
        Vectors.opener(fields)
            .opener(Kind.raw())
            .open(ctx, Envelope.fromBytes(HEX.parseHex(fields.get("envelope"))));

    assertThat(opened.value()).isEqualTo(HEX.parseHex(fields.get("plaintext")));
    assertThat(opened.provenance())
        .isEqualTo(
            new Provenance.Signed(
                fields.get("signer.1.name"),
                fields.get("signer.1.sid"),
                fields.get("signer.1.alg")));
  }
}
