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

import java.io.IOException;
import java.net.ConnectException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.ServiceLoader;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.openbao.client.Auth;
import org.jwcarman.bulla.openbao.client.FakeTransit;
import org.jwcarman.bulla.openbao.client.HttpTransport;
import org.jwcarman.bulla.openbao.client.MutableClock;
import org.jwcarman.bulla.openbao.client.OpenBaoAuthException;
import org.jwcarman.bulla.openbao.client.OpenBaoException;
import org.jwcarman.bulla.openbao.client.TestClients;
import org.jwcarman.bulla.spi.PrivateKeyHolder;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OpenBaoKeyHolderTest {

  private static final String REF = "openbao:transit/keys/sig/versions/1";
  private static final String SIGN = "/v1/transit/sign/sig";
  private static final byte[] MESSAGE = "the message".getBytes(UTF_8);
  private static final byte[] SIGNATURE = {1, 2, 3, 4, 5};

  private final MutableClock clock = new MutableClock(Instant.parse("2026-12-14T00:00:00Z"));
  private final FakeTransit bao =
      new FakeTransit(clock)
          .key("transit", "sig", "mldsa-65")
          .key("team/transit", "sig87", "mldsa-87")
          .key("bulla");
  private final OpenBaoKeyHolder holder = holder(bao, Auth.token(FakeTransit.ROOT_TOKEN));

  private OpenBaoKeyHolder holder(HttpTransport transport, Auth auth) {
    return new OpenBaoKeyHolder(TestClients.builder(transport, clock).auth(auth).build());
  }

  private static String signed(String signature) {
    return "{\"data\":{\"key_version\":1,\"signature\":\"" + signature + "\"}}";
  }

  private static String b64(byte[] bytes) {
    return Base64.getEncoder().encodeToString(bytes);
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        REF,
        "openbao:team/transit/keys/sig87/versions/12",
        "openbao:keys/keys/keys/versions/999999999",
        "openbao:a/versions/keys/k/versions/1"
      })
  void holds_a_versioned_transit_key(String ref) {
    assertThat(holder.holds(ref)).isTrue();
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "openbao:https://bao.test:8200/transit/keys/sig/versions/1",
        "openbao:transit/keys/sig",
        "openbao:transit/keys/sig/versions/0",
        "openbao:transit/keys/sig/versions/01",
        "openbao:transit/keys/sig/versions/1000000000",
        "openbao:transit/keys/sig/versions/",
        "openbao:transit/keys/sig/versions/1x",
        "openbao:transit/keys/.sig/versions/1",
        "openbao:../keys/sig/versions/1",
        "openbao://keys/sig/versions/1",
        "openbao:keys/sig/versions/1",
        "openbao:/versions/1",
        "openbao:tran?sit/keys/sig/versions/1",
        "openbao:tran#sit/keys/sig/versions/1",
        "openbao:team%2ftransit/keys/sig/versions/1",
        "openbao:transit/keys/sig/versions/1\n",
        "openbao:trans it/keys/sig/versions/1",
        "OPENBAO:transit/keys/sig/versions/1",
        "transit/keys/sig/versions/1",
        "arn:aws:kms:us-east-2:111122223333:key/2222bbbb-12ab-34cd-56ef-1234567890ab",
        "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
      })
  void does_not_hold_anything_else(String ref) {
    assertThat(holder.holds(ref)).isFalse();
  }

  @Test
  void holds_makes_no_request_and_needs_no_client() {
    var discovered = new OpenBaoKeyHolder();

    assertThat(discovered.holds(REF)).isTrue();
    assertThat(bao.requests()).isEmpty();
  }

  @Test
  void discovered_through_service_loader() {
    var discovered =
        ServiceLoader.load(PrivateKeyHolder.class).stream()
            .map(ServiceLoader.Provider::type)
            .toList();

    assertThat(discovered).contains(OpenBaoKeyHolder.class);
  }

  @Test
  void a_client_from_an_unusable_environment_fails_the_signer_check_naming_the_variable() {
    var broken =
        new OpenBaoKeyHolder(
            TestClients.fromEnvironment(Map.of("VAULT_ADDR", "http://vault:8200")));
    var publicKey = new byte[1952];

    assertThatThrownBy(() -> broken.signer("w", REF, "ML-DSA-65", publicKey))
        .isExactlyInstanceOf(KeyUnusableException.class)
        .cause()
        .hasMessageContaining("address from VAULT_ADDR must be an https URL")
        .hasMessageNotContaining("vault:8200");
  }

  @Test
  void decapsulation_is_refused() {
    var ciphertext = new byte[1088];

    assertThatThrownBy(() -> holder.decapsulate("kem", REF, ciphertext))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("OpenBao holds no KEM keys; it signs only");
  }

  @ParameterizedTest
  @ValueSource(strings = {"SLH-DSA-SHA2-128s", "ML-KEM-768", "Ed25519"})
  void refuses_an_alg_other_than_ml_dsa_before_any_request(String alg) {
    var publicKey = new byte[32];

    assertThatThrownBy(() -> holder.signer("w", REF, alg, publicKey))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("OpenBao signs only with ML-DSA-44, ML-DSA-65 and ML-DSA-87");
    assertThat(bao.requests()).isEmpty();
  }

  @Test
  void refuses_a_transit_key_of_another_type() {
    var publicKey = new byte[1312];

    assertThatThrownBy(() -> holder.signer("w", REF, "ML-DSA-44", publicKey))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("the Transit key is mldsa-65; ML-DSA-44 needs mldsa-44");
  }

  @Test
  void refuses_a_transit_key_of_no_known_type() {
    bao.script("/v1/transit/keys/sig", 200, "{\"data\":{\"type\":\"Not A Type\"}}");
    var publicKey = new byte[1952];

    assertThatThrownBy(() -> holder.signer("w", REF, "ML-DSA-65", publicKey))
        .isInstanceOf(BullaConfigurationException.class)
        .hasMessage("the Transit key is of no known type; ML-DSA-65 needs mldsa-65");
  }

  @Test
  void a_refused_key_read_is_key_unusable() {
    var other = holder(bao, Auth.token("wrong"));
    var publicKey = new byte[1952];

    assertThatThrownBy(() -> other.signer("w", REF, "ML-DSA-65", publicKey))
        .isInstanceOf(KeyUnusableException.class)
        .hasMessageContaining("'w'");
  }

  @Test
  void an_auth_failure_names_the_signer() {
    var unreadable = holder(bao, Auth.tokenFile(Path.of("/no/such/bulla/token")));
    var publicKey = new byte[1952];

    assertThatThrownBy(() -> unreadable.signer("w", REF, "ML-DSA-65", publicKey))
        .isExactlyInstanceOf(KeyServiceUnavailableException.class)
        .hasMessage("key service unavailable for key 'w'")
        .hasCauseInstanceOf(OpenBaoAuthException.class)
        .hasRootCauseInstanceOf(IOException.class);
  }

  @Test
  void a_refused_login_names_the_signer() {
    var refused = holder(bao, Auth.appRole(Auth.APPROLE_MOUNT, "r", "s"));
    var publicKey = new byte[1952];

    assertThatThrownBy(() -> refused.signer("w", REF, "ML-DSA-65", publicKey))
        .isExactlyInstanceOf(KeyUnusableException.class)
        .hasMessageContaining("'w'");
  }

  @Test
  void an_unreachable_server_is_key_service_unavailable() {
    var offline =
        holder(
            (method, uri, headers, body) -> {
              throw new ConnectException("offline");
            },
            Auth.token(FakeTransit.ROOT_TOKEN));
    var publicKey = new byte[1952];

    assertThatThrownBy(() -> offline.signer("w", REF, "ML-DSA-65", publicKey))
        .isInstanceOf(KeyServiceUnavailableException.class);
  }

  @Test
  void signs_pure_with_the_pinned_version_and_returns_the_raw_signature() {
    bao.script(SIGN, 200, signed("vault:v1:" + b64(SIGNATURE)));
    var signer = holder.signer("w", REF, "ML-DSA-65", new byte[1952]);

    assertThat(signer.sign(MESSAGE)).isEqualTo(SIGNATURE);
    var request = bao.requests().getLast();
    assertThat(request.method()).isEqualTo("POST");
    assertThat(request.uri()).hasToString(FakeTransit.ADDRESS + SIGN);
    assertThat(request.headers()).containsEntry("X-Vault-Token", FakeTransit.ROOT_TOKEN);
    assertThat(request.body()).isEqualTo("{\"input\":\"" + b64(MESSAGE) + "\",\"key_version\":1}");
    assertThat(signer).hasToString("Signer[OpenBao]");
  }

  @Test
  void signs_with_a_key_on_a_nested_mount() {
    var ref = "openbao:team/transit/keys/sig87/versions/3";
    bao.script(
        "/v1/team/transit/sign/sig87",
        200,
        "{\"data\":{\"signature\":\"vault:v3:" + b64(SIGNATURE) + "\"}}");
    var signer = holder.signer("w", ref, "ML-DSA-87", new byte[2592]);

    assertThat(signer.sign(MESSAGE)).isEqualTo(SIGNATURE);
    assertThat(bao.requests().getLast().body()).endsWith(",\"key_version\":3}");
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "{\"data\":{\"key_version\":1,\"signature\":\"vault:v2:AQIDBAU=\"}}",
        "{\"data\":{\"key_version\":2,\"signature\":\"vault:v1:AQIDBAU=\"}}",
        "{\"data\":{\"key_version\":1,\"signature\":\"vault:v1:\"}}",
        "{\"data\":{\"key_version\":1,\"signature\":\"vault:v1:AQIDBAU\"}}",
        "{\"data\":{\"key_version\":1,\"signature\":\"vault:v1:AQIDBAV=\"}}",
        "{\"data\":{\"key_version\":1,\"signature\":\"AQIDBAU=\"}}",
        "{\"data\":{\"key_version\":1}}",
        "{\"data\":\"none\"}",
        "not json"
      })
  void a_signature_response_bulla_cannot_use_is_key_unusable(String body) {
    bao.script(SIGN, 200, body);
    var signer = holder.signer("w", REF, "ML-DSA-65", new byte[1952]);

    assertThatThrownBy(() -> signer.sign(MESSAGE))
        .isInstanceOf(KeyUnusableException.class)
        .hasMessageContaining("'w'")
        .cause()
        .isInstanceOf(OpenBaoException.class)
        .hasMessage(FakeTransit.AT + "OpenBao returned a signature this client cannot read");
  }

  @Test
  void a_refused_signing_is_key_unusable() {
    bao.script(SIGN, 400, "{\"errors\":[\"signing key not found\"]}");
    var signer = holder.signer("w", REF, "ML-DSA-65", new byte[1952]);

    assertThatThrownBy(() -> signer.sign(MESSAGE))
        .isInstanceOf(KeyUnusableException.class)
        .cause()
        .hasMessageContaining("signing key not found");
  }

  @Test
  void a_sealed_server_is_key_service_unavailable_when_signing() {
    var signer = holder.signer("w", REF, "ML-DSA-65", new byte[1952]);
    bao.seal();

    assertThatThrownBy(() -> signer.sign(MESSAGE))
        .isInstanceOf(KeyServiceUnavailableException.class);
  }

  @Test
  void prints_no_credential() {
    assertThat(holder).hasToString("OpenBaoKeyHolder");
  }
}
