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
package org.jwcarman.bulla.gcp;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.google.api.gax.core.NoCredentialsProvider;
import com.google.api.gax.rpc.StatusCode.Code;
import com.google.cloud.kms.v1.DecryptRequest;
import com.google.cloud.kms.v1.DecryptResponse;
import com.google.cloud.kms.v1.EncryptRequest;
import com.google.cloud.kms.v1.EncryptResponse;
import com.google.cloud.kms.v1.KeyManagementServiceClient;
import com.google.cloud.kms.v1.KeyManagementServiceSettings;
import com.google.protobuf.ByteString;
import com.google.protobuf.Int64Value;
import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Header;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.SuiteHash;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class GcpKmsKeyWrapperTest {

  private static final String ALG = "GCP-KMS-AES-256-GCM-SHA256";
  private static final String PROJECT = "acme-prod-4711";
  private static final String KID =
      "projects/" + PROJECT + "/locations/us-east1/keyRings/bulla/cryptoKeys/kwk";
  private static final String OTHER =
      "projects/" + PROJECT + "/locations/europe-west1/keyRings/bulla/cryptoKeys/kwk";
  private static final Context CTX = Context.of("table", "patients", "id", "42");
  private static final byte[] PLAINTEXT = "the record".getBytes(UTF_8);

  private final FakeKms kms = new FakeKms().key(KID).key(OTHER);
  private final GcpKmsKeyWrapper wrapper = new GcpKmsKeyWrapper.Sha256(kms.client());

  private static BindHash bind(int fill) {
    var bytes = new byte[32];
    Arrays.fill(bytes, (byte) fill);
    return BindHash.of(bytes);
  }

  private static KeyRef key(String kid) {
    return new KeyRef("prod-gcp", ALG, kid, KeySettings.of(Map.of()));
  }

  private static KeyConfig config(String name, String kid) {
    return new KeyConfig(
        name, ALG, kid, KeyState.ACTIVE, Optional.empty(), List.of(), KeySettings.of(Map.of()));
  }

  private static Fields ciphertext(byte[] bytes) {
    return Fields.of(Map.of("ciphertext", bytes));
  }

  @Nested
  class Identity {

    @Test
    void alg_is_gcp_kms_and_ends_in_the_sha256_it_declares() {
      assertThat(wrapper.alg()).isEqualTo(ALG).matches("[A-Za-z0-9._+-]{1,64}");
      assertThat(wrapper.hash()).isEqualTo(SuiteHash.SHA_256);
    }

    @Test
    void allows_no_equivalents() {
      assertThat(wrapper.allowsEquivalents()).isFalse();
    }

    @Test
    void discovered_through_service_loader() {
      var discovered =
          ServiceLoader.load(KeyWrapper.class).stream().map(ServiceLoader.Provider::type).toList();

      assertThat(discovered).contains(GcpKmsKeyWrapper.Sha256.class, GcpKmsKeyWrapper.Sha384.class);
    }

    @Test
    void enabled_by_configuration_without_registration_or_credentials() {
      var builder = Bulla.builder().key(config("prod-gcp", KID));

      assertThat(builder.build()).isNotNull();
    }

    @Test
    void a_null_client_is_refused() {
      KeyManagementServiceClient none = null;

      assertThatThrownBy(() -> new GcpKmsKeyWrapper.Sha256(none))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("client");
    }
  }

  @Nested
  class Sha384 {

    private static final String ALG_384 = "GCP-KMS-AES-256-GCM-SHA384";

    @Test
    void alg_id_ends_in_the_sha384_it_declares() {
      var sha384 = new GcpKmsKeyWrapper.Sha384();

      assertThat(sha384.alg()).isEqualTo(ALG_384);
      assertThat(sha384.hash()).isEqualTo(SuiteHash.SHA_384);
    }

    @Test
    void a_null_client_is_refused() {
      KeyManagementServiceClient none = null;

      assertThatThrownBy(() -> new GcpKmsKeyWrapper.Sha384(none))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("client");
    }

    @Test
    void seal_open_round_trip_under_the_sha384_id() {
      var bulla =
          Bulla.builder()
              .keyWrapper(new GcpKmsKeyWrapper.Sha384(kms.client()))
              .key(
                  new KeyConfig(
                      "cnsa",
                      ALG_384,
                      KID,
                      KeyState.ACTIVE,
                      Optional.empty(),
                      List.of(),
                      KeySettings.of(Map.of())))
              .build();
      var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();

      assertThat(bulla.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope)).value())
          .isEqualTo(PLAINTEXT);
      assertThat(Envelope.fromBytes(envelope).header().slots())
          .extracting(Header.Slot::alg)
          .containsExactly(ALG_384);
    }
  }

  @Nested
  class Client {

    @Test
    void is_created_once_on_first_use_with_the_http_json_transport() {
      var created = new AtomicInteger();
      var transports = new ArrayList<String>();
      var lazy =
          new GcpKmsKeyWrapper.Sha256(settings -> {
            created.incrementAndGet();
            transports.add(settings.getTransportChannelProvider().getTransportName());
            return kms.client();
          });
      lazy.validate(key(KID));
      assertThat(created).hasValue(0);

      lazy.newKwk(key(KID), bind(1));
      lazy.newKwk(key(KID), bind(1));

      assertThat(created).hasValue(1);
      assertThat(transports).containsExactly("httpjson");
    }

    @Test
    void
        every_call_bulla_makes_has_10_seconds_per_attempt_and_30_in_all_with_the_sdk_retry_codes() {
      var captured = new ArrayList<KeyManagementServiceSettings>();
      var lazy =
          new GcpKmsKeyWrapper.Sha256(settings -> {
            captured.add(settings);
            return kms.client();
          });

      lazy.newKwk(key(KID), bind(1));

      var settings = captured.getFirst();
      var defaults = KeyManagementServiceSettings.newHttpJsonBuilder();
      assertThat(
              List.of(
                  settings.encryptSettings(),
                  settings.decryptSettings(),
                  settings.decapsulateSettings(),
                  settings.asymmetricSignSettings(),
                  settings.getPublicKeySettings()))
          .allSatisfy(call -> {
            var retry = call.getRetrySettings();
            assertThat(retry.getInitialRpcTimeoutDuration()).isEqualTo(Duration.ofSeconds(10));
            assertThat(retry.getMaxRpcTimeoutDuration()).isEqualTo(Duration.ofSeconds(10));
            assertThat(retry.getTotalTimeoutDuration()).isEqualTo(Duration.ofSeconds(30));
          });
      assertThat(settings.encryptSettings().getRetryableCodes())
          .isEqualTo(defaults.encryptSettings().getRetryableCodes())
          .isNotEmpty();
      assertThat(settings.decapsulateSettings().getRetryableCodes())
          .isEqualTo(defaults.decapsulateSettings().getRetryableCodes());
    }

    @Test
    void a_client_that_cannot_be_created_is_service_unavailable_and_tried_again() {
      var failure = new IOException("no Application Default Credentials");
      var attempts = new AtomicInteger();
      var broken =
          new GcpKmsKeyWrapper.Sha256(_ -> {
            attempts.incrementAndGet();
            throw failure;
          });
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> broken.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class)
          .hasMessageContaining("prod-gcp")
          .hasCause(failure);
      assertThatThrownBy(() -> broken.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
      assertThat(attempts).hasValue(2);
    }

    @Test
    void an_unreachable_endpoint_over_the_real_http_json_client_is_service_unavailable()
        throws IOException {
      var settings = KeyManagementServiceSettings.newHttpJsonBuilder();
      settings.setCredentialsProvider(NoCredentialsProvider.create());
      settings.setEndpoint("http://localhost:1");
      settings.encryptSettings().setSimpleTimeoutNoRetriesDuration(Duration.ofSeconds(10));
      try (var client = KeyManagementServiceClient.create(settings.build())) {
        var real = new GcpKmsKeyWrapper.Sha256(client);
        var ref = key(KID);
        var bind = bind(1);

        assertThatThrownBy(() -> real.newKwk(ref, bind))
            .isExactlyInstanceOf(KeyServiceUnavailableException.class);
      }
    }
  }

  @Nested
  class Validate {

    @Test
    void a_crypto_key_name_is_accepted_without_calling_kms() {
      wrapper.validate(key(KID));
      wrapper.validate(
          key("projects/example.com:acme/locations/global/keyRings/r_1/cryptoKeys/K-2"));

      assertThat(kms.requests(Object.class)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          KID + "/cryptoKeyVersions/1",
          "keyRings/bulla/cryptoKeys/kwk",
          "projects/p/locations/us-east1/keyRings/bulla/cryptoKeys/",
          "projects/P/locations/us-east1/keyRings/bulla/cryptoKeys/kwk",
          "arn:aws:kms:us-east-2:111122223333:key/1234"
        })
    void anything_but_a_crypto_key_name_is_refused(String kid) {
      var ref = key(kid);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageStartingWith("kid must be a Cloud KMS crypto key name");
    }

    @Test
    void any_setting_is_refused() {
      var ref = new KeyRef("prod-gcp", ALG, KID, KeySettings.of(Map.of("location", "us")));

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("unknown setting for key prod-gcp: location");
    }
  }

  @Nested
  class Seal {

    @Test
    void encrypts_a_fresh_kwk_with_the_bind_hash_as_associated_data() {
      var first = wrapper.newKwk(key(KID), bind(7));
      var second = wrapper.newKwk(key(KID), bind(7));

      var request = kms.requests(EncryptRequest.class).getFirst();
      assertThat(request.getName()).isEqualTo(KID);
      assertThat(request.getAdditionalAuthenticatedData().toByteArray()).isEqualTo(bind(7).bytes());
      assertThat(request.getPlaintext().toByteArray()).isEqualTo(first.kwk().bytes());
      assertThat(first.kwk().bytes()).isNotEqualTo(second.kwk().bytes());
    }

    @Test
    void stores_the_ciphertext_and_reports_the_key_version() {
      kms.rotate(KID);

      var created = wrapper.newKwk(key(KID), bind(1));

      assertThat(created.fields().names()).containsExactly("ciphertext");
      assertThat(created.keyVersion()).contains("2");
    }

    @Test
    void unavailable_is_service_unavailable() {
      kms.fail(KID, Code.UNAVAILABLE);
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void permission_denied_is_key_unusable_with_its_cause() {
      kms.fail(KID, Code.PERMISSION_DENIED);
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasMessage("key 'prod-gcp' is unusable")
          .hasRootCauseMessage("fake PERMISSION_DENIED");
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          OTHER + "/cryptoKeyVersions/1",
          KID,
          KID + "/cryptoKeyVersions/",
          KID + "/cryptoKeyVersions/0",
          KID + "/cryptoKeyVersions/1/x"
        })
    void a_response_naming_anything_but_a_version_of_the_key_is_key_unusable(String name) {
      kms.reply(
          EncryptResponse.newBuilder()
              .setName(name)
              .setCiphertext(ByteString.copyFrom(new byte[64]))
              .build());
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_ciphertext_that_fails_its_crc32c_is_service_unavailable() {
      kms.reply(
          EncryptResponse.newBuilder()
              .setName(KID + "/cryptoKeyVersions/1")
              .setCiphertext(ByteString.copyFrom(new byte[64]))
              .setCiphertextCrc32C(Int64Value.of(FakeKms.crc32c(new byte[64]) + 1))
              .build());
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 6145})
    void a_ciphertext_that_could_never_be_opened_is_key_unusable(int length) {
      kms.reply(
          EncryptResponse.newBuilder()
              .setName(KID + "/cryptoKeyVersions/1")
              .setCiphertext(ByteString.copyFrom(new byte[length]))
              .build());
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyUnusableException.class);
    }
  }

  @Nested
  class Open {

    @Test
    void recovers_the_kwk_with_the_same_associated_data() {
      var created = wrapper.newKwk(key(KID), bind(3));

      var recovered = wrapper.recoverKwk(key(KID), created.fields(), bind(3));

      assertThat(recovered.kwk().bytes()).isEqualTo(created.kwk().bytes());
      assertThat(recovered.keyVersion()).isEmpty();
      var request = kms.requests(DecryptRequest.class).getLast();
      assertThat(request.getName()).isEqualTo(KID);
      assertThat(request.getAdditionalAuthenticatedData().toByteArray()).isEqualTo(bind(3).bytes());
    }

    @Test
    void a_slot_sealed_before_a_rotation_still_opens() {
      var created = wrapper.newKwk(key(KID), bind(3));
      kms.rotate(KID);

      var recovered = wrapper.recoverKwk(key(KID), created.fields(), bind(3));

      assertThat(recovered.kwk().bytes()).isEqualTo(created.kwk().bytes());
    }

    @Test
    void another_bind_hash_fails_generically() {
      var fields = wrapper.newKwk(key(KID), bind(3)).fields();
      var ref = key(KID);
      var other = bind(4);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, other))
          .isExactlyInstanceOf(RefusedException.class)
          .hasNoCause();
    }

    @Test
    void a_damaged_ciphertext_fails_generically() {
      var ref = key(KID);
      var fields = ciphertext(new byte[40]);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(RefusedException.class)
          .hasNoCause();
    }

    @Test
    void deadline_exceeded_is_service_unavailable() {
      var fields = wrapper.newKwk(key(KID), bind(3)).fields();
      kms.fail(KID, Code.DEADLINE_EXCEEDED);
      var ref = key(KID);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void permission_denied_is_key_unusable() {
      var fields = wrapper.newKwk(key(KID), bind(3)).fields();
      kms.fail(KID, Code.PERMISSION_DENIED);
      var ref = key(KID);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_disabled_key_version_is_key_unusable() {
      var fields = wrapper.newKwk(key(KID), bind(3)).fields();
      kms.disable(KID);
      var ref = key(KID);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasMessage("key '" + ref.name() + "' is unusable");
    }

    @Test
    void a_plaintext_that_fails_its_crc32c_is_service_unavailable() {
      kms.reply(
          DecryptResponse.newBuilder()
              .setPlaintext(ByteString.copyFrom(new byte[32]))
              .setPlaintextCrc32C(Int64Value.of(FakeKms.crc32c(new byte[32]) + 1))
              .build());
      var ref = key(KID);
      var fields = ciphertext(new byte[40]);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void a_plaintext_of_31_bytes_fails_generically() {
      kms.reply(
          DecryptResponse.newBuilder().setPlaintext(ByteString.copyFrom(new byte[31])).build());
      var ref = key(KID);
      var fields = ciphertext(new byte[40]);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void malformed_fields_are_refused_before_calling_kms() {
      var ref = key(KID);
      var fields = ciphertext(new byte[0]);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(RefusedException.class);
      assertThat(kms.requests(DecryptRequest.class)).isEmpty();
    }
  }

  @Nested
  class Slot_fields {

    @ParameterizedTest
    @ValueSource(ints = {1, 6144})
    void a_ciphertext_of_1_to_6144_bytes_is_accepted(int length) {
      wrapper.validateFields(ciphertext(new byte[length]));

      assertThat(length).isBetween(1, 6144);
    }

    @Test
    void a_ciphertext_that_fails_its_crc32c_is_service_unavailable() {
      kms.reply(
          EncryptResponse.newBuilder()
              .setName(KID + "/cryptoKeyVersions/1")
              .setCiphertext(ByteString.copyFrom(new byte[64]))
              .setCiphertextCrc32C(Int64Value.of(FakeKms.crc32c(new byte[64]) + 1))
              .build());
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 6145})
    void a_ciphertext_outside_1_to_6144_bytes_is_refused(int length) {
      var fields = ciphertext(new byte[length]);

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void an_extra_field_is_refused() {
      var fields = Fields.of(Map.of("ciphertext", new byte[8], "blob", new byte[8]));

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(RefusedException.class);
    }
  }

  @Nested
  class Describe {

    @Test
    void shows_the_location_key_ring_and_key_but_not_the_project() {
      assertThat(wrapper.describe(key(KID)))
          .isEqualTo("location us-east1, key ring bulla, key kwk")
          .doesNotContain(PROJECT);
    }

    @Test
    void shows_nothing_for_a_kid_that_is_not_a_crypto_key_name() {
      assertThat(wrapper.describe(key("not-a-key"))).isEmpty();
    }
  }

  @Nested
  class Through_Bulla {

    @Test
    void seal_open_round_trip() {
      var bulla = Bulla.builder().keyWrapper(wrapper).key(config("prod-gcp", KID)).build();
      var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      var opened = bulla.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope));

      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.openedBy().keyName()).isEqualTo("prod-gcp");
    }

    @Test
    void falls_through_to_the_second_slot_when_the_first_is_unavailable() {
      var bulla =
          Bulla.builder()
              .keyWrapper(wrapper)
              .key(config("east", KID))
              .key(config("europe", OTHER))
              .sealKeys("east", "europe")
              .build();
      var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      kms.fail(KID, Code.UNAVAILABLE);

      var opened = bulla.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope));

      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.openedBy().keyName()).isEqualTo("europe");
    }
  }
}
