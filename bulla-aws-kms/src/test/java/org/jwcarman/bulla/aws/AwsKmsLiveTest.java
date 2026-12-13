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
package org.jwcarman.bulla.aws;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assumptions.assumeThat;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyState;
import org.jwcarman.bulla.spi.KeySettings;

/**
 * Opt-in tests against real AWS KMS. Off unless {@code BULLA_AWS_LIVE=true}. Credentials come from
 * the SDK's default chain (environment, {@code AWS_PROFILE}, SSO, instance role).
 *
 * <ul>
 *   <li>{@code BULLA_AWS_KEY_ARN}: a symmetric encryption key ARN (required). Use the primary of a
 *       multi-Region key to also run the equivalents test.
 *   <li>{@code BULLA_AWS_REPLICA_ARN}: the ARN of a replica of that multi-Region key in another
 *       Region (optional; the equivalents test is skipped without it).
 * </ul>
 *
 * <p>Run: {@code BULLA_AWS_LIVE=true BULLA_AWS_KEY_ARN=... BULLA_AWS_REPLICA_ARN=... ./mvnw -B -pl
 * bulla-aws-kms -am test -Dtest=AwsKmsLiveTest -Dsurefire.failIfNoSpecifiedTests=false}
 */
@EnabledIfEnvironmentVariable(named = "BULLA_AWS_LIVE", matches = "true")
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class AwsKmsLiveTest {

  private static final String ALG = "AWS-KMS-SHA256";
  private static final Context CTX = Context.of("table", "live-test", "id", "1");
  private static final byte[] PLAINTEXT = "bulla live test".getBytes(UTF_8);

  private static String env(String name) {
    var value = System.getenv(name);
    assertThat(value).as(name + " must be set for the live tests").isNotBlank();
    return value;
  }

  private static KeyConfig config(String name, String kid, List<String> equivalents) {
    return new KeyConfig(
        name, ALG, kid, KeyState.ACTIVE, Optional.empty(), equivalents, KeySettings.of(Map.of()));
  }

  private static Bulla bulla(KeyConfig key) {
    return Bulla.builder().key(key).build();
  }

  @Test
  void seal_open_round_trip_against_real_kms() {
    var bulla = bulla(config("live", env("BULLA_AWS_KEY_ARN"), List.of()));
    var envelope = bulla.seal(PLAINTEXT, CTX);

    assertThat(bulla.open(envelope, CTX).bytes()).isEqualTo(PLAINTEXT);
  }

  @Test
  void multi_region_equivalent_opens() {
    var primary = env("BULLA_AWS_KEY_ARN");
    var replica = System.getenv("BULLA_AWS_REPLICA_ARN");
    assumeThat(replica).as("BULLA_AWS_REPLICA_ARN").isNotBlank();
    var writer = bulla(config("primary", primary, List.of()));
    var envelope = writer.seal(PLAINTEXT, CTX);
    var reader = bulla(config("replica", replica, List.of(primary)));

    assertThat(reader.open(envelope, CTX).bytes()).isEqualTo(PLAINTEXT);
  }

  @Test
  void key_material_id_reported() {
    var bulla = bulla(config("live", env("BULLA_AWS_KEY_ARN"), List.of()));
    var envelope = bulla.seal(PLAINTEXT, CTX);
    var opened = bulla.open(envelope, CTX);

    assertThat(opened.keyVersion())
        .hasValueSatisfying(id -> assertThat(id).matches("[a-f0-9]{64}"));
  }
}
