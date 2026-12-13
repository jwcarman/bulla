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
package org.jwcarman.bulla.openbao;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assumptions.assumeThat;

import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyState;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;

/**
 * Opt-in tests against a real OpenBao. Off unless {@code BULLA_OPENBAO_LIVE=true}. They use the
 * default JDK transport.
 *
 * <ul>
 *   <li>{@code BAO_ADDR}: the server, such as {@code http://127.0.0.1:8200} (required).
 *   <li>{@code BAO_TOKEN}: a token with {@code update} on the Transit key's {@code
 *       datakey/plaintext} and {@code decrypt} paths (required).
 *   <li>{@code BULLA_OPENBAO_KEY}: the Transit key on the {@code transit} mount (default {@code
 *       bulla}); an {@code aes256-gcm96} or {@code chacha20-poly1305} key.
 *   <li>{@code BULLA_OPENBAO_ROLE_ID} and {@code BULLA_OPENBAO_SECRET_ID}: an AppRole whose tokens
 *       have that policy (optional; the AppRole test is skipped without them).
 * </ul>
 *
 * <p>Setup and the run command are in {@code docs/backends/openbao.md}, "Testing".
 */
@EnabledIfEnvironmentVariable(named = "BULLA_OPENBAO_LIVE", matches = "true")
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OpenBaoLiveTest {

  private static final String ALG = "OPENBAO-TRANSIT";
  private static final Context CTX = Context.of("table", "live-test", "id", "1");
  private static final byte[] PLAINTEXT = "bulla live test".getBytes(UTF_8);

  private static String env(String name) {
    var value = System.getenv(name);
    assertThat(value).as(name + " must be set for the live tests").isNotBlank();
    return value;
  }

  private static String transitKey() {
    return Optional.ofNullable(System.getenv("BULLA_OPENBAO_KEY")).orElse("bulla");
  }

  private static Map<String, String> tokenSettings(String key) {
    return Map.of(
        "address", env("BAO_ADDR"), "key", key, "auth", "token", "token", env("BAO_TOKEN"));
  }

  private static KeyConfig config(String name, Map<String, String> settings) {
    return new KeyConfig(
        name,
        ALG,
        name + "-kid",
        KeyState.ACTIVE,
        Optional.empty(),
        List.of(),
        KeySettings.of(settings));
  }

  private static BindHash bind(int fill) {
    var bytes = new byte[BindHash.LENGTH];
    Arrays.fill(bytes, (byte) fill);
    return BindHash.of(bytes);
  }

  @Test
  void round_trip_against_dev_server() {
    var bulla = Bulla.builder().key(config("live", tokenSettings(transitKey()))).build();
    var envelope = bulla.seal(PLAINTEXT, CTX);
    var opened = bulla.open(envelope, CTX);

    assertThat(opened.bytes()).isEqualTo(PLAINTEXT);
    assertThat(opened.keyVersion()).hasValueSatisfying(v -> assertThat(v).matches("[1-9][0-9]*"));
  }

  @Test
  void approle_login_against_dev_server() {
    var roleId = System.getenv("BULLA_OPENBAO_ROLE_ID");
    var secretId = System.getenv("BULLA_OPENBAO_SECRET_ID");
    assumeThat(roleId).as("BULLA_OPENBAO_ROLE_ID").isNotBlank();
    assumeThat(secretId).as("BULLA_OPENBAO_SECRET_ID").isNotBlank();
    var settings =
        Map.of(
            "address",
            env("BAO_ADDR"),
            "key",
            transitKey(),
            "auth",
            "approle",
            "role-id",
            roleId,
            "secret-id",
            secretId);
    var bulla = Bulla.builder().key(config("live-approle", settings)).build();
    var envelope = bulla.seal(PLAINTEXT, CTX);

    assertThat(bulla.open(envelope, CTX).bytes()).isEqualTo(PLAINTEXT);
  }

  @Test
  void transit_refuses_a_slot_moved_to_another_envelope() {
    var wrapper = new OpenBaoTransitKeyWrapper();
    var ref = new KeyRef("live", ALG, "live-kid", KeySettings.of(tokenSettings(transitKey())));
    var fields = wrapper.newKwk(ref, bind(1)).fields();
    var otherBind = bind(2);

    assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, otherBind))
        .isExactlyInstanceOf(EnvelopeOpenException.class);
  }

  @Test
  void a_missing_transit_key_is_key_unusable() {
    var wrapper = new OpenBaoTransitKeyWrapper();
    var settings = new HashMap<>(tokenSettings("bulla-live-test-no-such-key"));
    var ref = new KeyRef("live", ALG, "live-kid", KeySettings.of(settings));
    var bind = bind(1);

    assertThatThrownBy(() -> wrapper.newKwk(ref, bind)).isInstanceOf(KeyUnusableException.class);
  }
}
