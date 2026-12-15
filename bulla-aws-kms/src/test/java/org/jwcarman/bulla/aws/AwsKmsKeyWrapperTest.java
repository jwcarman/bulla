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
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.function.Function;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.ConfigurationException;
import org.jwcarman.bulla.ConfigurationSummary;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.HeaderView;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyState;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.RefusedException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.SuiteHash;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.DecryptRequest;
import software.amazon.awssdk.services.kms.model.DecryptResponse;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyRequest;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyResponse;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class AwsKmsKeyWrapperTest {

  private static final String ALG = "AWS-KMS-AES-256-GCM-SHA256";
  private static final String ACCOUNT = "111122223333";
  private static final String EAST = "arn:aws:kms:us-east-2:" + ACCOUNT + ":key/mrk-1234abcd";
  private static final String WEST = "arn:aws:kms:us-west-2:" + ACCOUNT + ":key/mrk-1234abcd";
  private static final String SINGLE =
      "arn:aws:kms:us-east-1:" + ACCOUNT + ":key/1234abcd-12ab-34cd-56ef-1234567890ab";
  private static final String FOREIGN = "arn:aws:kms:us-east-2:444455556666:key/mrk-1234abcd";
  private static final String OTHER_PARTITION =
      "arn:aws-cn:kms:cn-north-1:" + ACCOUNT + ":key/mrk-1234abcd";
  private static final String OTHER_KEY_SAME_ACCOUNT =
      "arn:aws:kms:us-east-2:" + ACCOUNT + ":key/mrk-9999ffff";
  private static final String SINGLE_IN_WRONG_REGION =
      "arn:aws:kms:us-west-2:" + ACCOUNT + ":key/1234abcd-12ab-34cd-56ef-1234567890ab";
  private static final String RETARGETED_ALIAS =
      "arn:aws:kms:us-east-2:" + ACCOUNT + ":alias/retargeted";
  private static final String ALIAS = "arn:aws:kms:us-east-2:" + ACCOUNT + ":alias/bulla-prod";
  private static final String FOREIGN_ALIAS =
      "arn:aws:kms:us-east-2:" + ACCOUNT + ":alias/points-elsewhere";
  private static final String BROKEN_ALIAS = "arn:aws:kms:us-east-2:" + ACCOUNT + ":alias/broken";
  private static final String MISSING_ALIAS = "arn:aws:kms:us-east-2:" + ACCOUNT + ":alias/gone";
  private static final BindHash BIND = bind(1);
  private static final BindHash OTHER_BIND = bind(2);
  private static final Context CTX = Context.of("table", "patients", "id", "42");
  private static final byte[] PLAINTEXT = "the record".getBytes(UTF_8);

  private final FakeKmsClient kms =
      new FakeKmsClient()
          .key(EAST)
          .replica(WEST, EAST)
          .key(SINGLE)
          .alias(ALIAS, EAST)
          .alias(FOREIGN_ALIAS, FOREIGN)
          .alias(BROKEN_ALIAS, "not-a-key-arn")
          .alias(RETARGETED_ALIAS, SINGLE);
  private final List<Region> regions = Collections.synchronizedList(new ArrayList<>());
  private final AwsKmsKeyWrapper wrapper = wrapperOver(kms);

  private AwsKmsKeyWrapper wrapperOver(KmsClient client) {
    return new AwsKmsKeyWrapper.Sha256(region -> {
      regions.add(region);
      return client;
    });
  }

  private static BindHash bind(int fill) {
    var bytes = new byte[32];
    Arrays.fill(bytes, (byte) fill);
    return BindHash.of(bytes);
  }

  private static KeyRef key(String kid) {
    return new KeyRef("prod-aws", ALG, kid, KeySettings.of(Map.of()));
  }

  private static KeyRef key(String kid, String callAs) {
    return new KeyRef("prod-aws", ALG, kid, KeySettings.of(Map.of("call-as", callAs)));
  }

  private static KeyConfig config(String name, String kid, List<String> equivalents) {
    return new KeyConfig(
        name, ALG, kid, KeyState.ACTIVE, Optional.empty(), equivalents, KeySettings.of(Map.of()));
  }

  private static Fields blob(int length) {
    return Fields.of(Map.of("blob", new byte[length]));
  }

  private static KmsClient decryptingTo(DecryptResponse response) {
    return new StubKms() {
      @Override
      public DecryptResponse decrypt(DecryptRequest request) {
        return response;
      }
    };
  }

  private static KmsClient generating(GenerateDataKeyResponse response) {
    return new StubKms() {
      @Override
      public GenerateDataKeyResponse generateDataKey(GenerateDataKeyRequest request) {
        return response;
      }
    };
  }

  private abstract static class StubKms implements KmsClient {

    @Override
    public String serviceName() {
      return SERVICE_NAME;
    }

    @Override
    public void close() {
      // Nothing to release.
    }
  }

  @Nested
  class Identity {

    @Test
    void alg_is_aws_kms() {
      assertThat(wrapper.alg()).isEqualTo(ALG);
    }

    @Test
    void alg_id_satisfies_the_registry_rules() {
      assertThat(wrapper.alg()).matches("[A-Za-z0-9._+-]{1,64}");
    }

    @Test
    void alg_id_ends_in_the_sha256_it_declares() {
      assertThat(wrapper.hash()).isEqualTo(SuiteHash.SHA_256);
      assertThat(wrapper.alg()).endsWith("-SHA256");
    }

    @Test
    void discovered_through_service_loader() {
      var discovered =
          ServiceLoader.load(KeyWrapper.class).stream().map(ServiceLoader.Provider::type).toList();

      assertThat(discovered).contains(AwsKmsKeyWrapper.Sha256.class, AwsKmsKeyWrapper.Sha384.class);
    }

    @Test
    void enabled_by_configuration_naming_aws_kms_without_registration() {
      var builder = Bulla.builder().key(config("prod-aws", EAST, List.of()));

      assertThat(builder.build()).isNotNull();
    }

    @Test
    void default_client_is_built_for_the_region() {
      try (var client = AwsKmsKeyWrapper.defaultClient(Region.US_WEST_2)) {
        var configuration = client.serviceClientConfiguration();
        assertThat(configuration.region()).isEqualTo(Region.US_WEST_2);
        assertThat(configuration.overrideConfiguration().apiCallAttemptTimeout())
            .contains(Duration.ofSeconds(10));
        assertThat(configuration.overrideConfiguration().apiCallTimeout())
            .contains(Duration.ofSeconds(30));
      }
    }

    @Test
    void default_constructor_builds_no_client_until_needed() {
      var lazy = new AwsKmsKeyWrapper.Sha256();
      lazy.validate(key(EAST));
      lazy.validate(key(EAST, WEST));
      var alias = key(ALIAS);

      assertThat(lazy.clientCount()).isZero();
      assertThatThrownBy(() -> lazy.validate(alias)).isInstanceOf(ConfigurationException.class);
      assertThat(lazy.clientCount()).isZero();
    }
  }

  @Nested
  class Sha384 {

    private static final String ALG_384 = "AWS-KMS-AES-256-GCM-SHA384";

    @Test
    void alg_id_ends_in_the_sha384_it_declares() {
      var sha384 = new AwsKmsKeyWrapper.Sha384();

      assertThat(sha384.alg()).isEqualTo(ALG_384);
      assertThat(sha384.hash()).isEqualTo(SuiteHash.SHA_384);
    }

    @Test
    void seal_open_round_trip_under_the_sha384_id() {
      var bulla =
          Bulla.builder()
              .keyWrapper(new AwsKmsKeyWrapper.Sha384(_ -> kms))
              .key(
                  new KeyConfig(
                      "cnsa",
                      ALG_384,
                      EAST,
                      KeyState.ACTIVE,
                      Optional.empty(),
                      List.of(),
                      KeySettings.of(Map.of())))
              .build();
      var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();

      assertThat(bulla.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(envelope)).value())
          .isEqualTo(PLAINTEXT);
      assertThat(Envelope.fromBytes(envelope).header().slots())
          .extracting(HeaderView.SlotView::alg)
          .containsExactly(ALG_384);
    }
  }

  @Nested
  class Validate {

    @Test
    void key_arn_kid_is_accepted_without_calling_kms() {
      wrapper.validate(key(EAST));

      assertThat(regions).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          ALIAS,
          "alias/bulla-prod",
          "mrk-1234abcd",
          "1234abcd-12ab-34cd-56ef-1234567890ab",
          "arn:aws:kms:us-east-2:1111:key/mrk-1234abcd",
          "arn:aws:s3:::bucket",
          "arn:aws:kms:us-east-2:111122223333:key/MRK-1234ABCD"
        })
    void alias_kid_refused(String kid) {
      var ref = key(kid);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(ConfigurationException.class)
          .hasMessageContaining("kid must be a KMS key ARN")
          .hasMessageNotContaining(kid);
    }

    @ParameterizedTest
    @ValueSource(
        strings = {"us-1", "us-east-", "us--east-1", "us-East-1", "us-east-1-1", "u-east-1"})
    void malformed_region_refused(String region) {
      var ref = key("arn:aws:kms:" + region + ":" + ACCOUNT + ":key/mrk-1234abcd");

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(ConfigurationException.class)
          .hasMessageContaining("kid must be a KMS key ARN");
    }

    @ParameterizedTest
    @ValueSource(strings = {"us-gov-west-1", "ap-southeast-10", "eu-central-1"})
    void multi_part_region_is_accepted(String region) {
      wrapper.validate(key("arn:aws:kms:" + region + ":" + ACCOUNT + ":key/mrk-1234abcd"));

      assertThat(regions).isEmpty();
    }

    @Test
    void very_long_region_is_matched_without_overflowing_the_stack() {
      var region = "us" + "-east".repeat(200_000) + "-1";
      var ref = key("arn:aws:kms:" + region + ":" + ACCOUNT + ":key/mrk-1234abcd");

      wrapper.validate(ref);

      assertThat(regions).isEmpty();
    }

    @Test
    void unknown_setting_refused() {
      var ref = new KeyRef("prod-aws", ALG, EAST, KeySettings.of(Map.of("region", "us-east-2")));

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(ConfigurationException.class)
          .hasMessageContaining("unknown setting")
          .hasMessageContaining("region")
          .hasMessageNotContaining("us-east-2");
    }

    @Test
    void call_as_key_arn_is_accepted_without_calling_kms() {
      wrapper.validate(key(EAST, WEST));

      assertThat(kms.describeRequests()).isEmpty();
    }

    @Test
    void call_as_alias_resolved_to_arn() {
      var ref = key(EAST, ALIAS);
      wrapper.validate(ref);
      wrapper.newKwk(ref, BIND);

      assertThat(kms.describeRequests())
          .singleElement()
          .satisfies(r -> assertThat(r.keyId()).isEqualTo(ALIAS));
      assertThat(kms.generateRequests())
          .singleElement()
          .satisfies(r -> assertThat(r.keyId()).isEqualTo(EAST));
      assertThat(regions).containsOnly(Region.US_EAST_2);
    }

    @Test
    void call_as_multi_region_replica_in_another_region_accepted() {
      var ref = key(EAST, WEST);

      assertThatCode(() -> wrapper.validate(ref)).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(strings = {OTHER_KEY_SAME_ACCOUNT, RETARGETED_ALIAS})
    void call_as_naming_a_different_key_in_the_same_account_refused(String callAs) {
      var ref = key(EAST, callAs);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(ConfigurationException.class)
          .hasMessageContaining("must name the same key as kid")
          .hasMessageNotContaining(callAs);
    }

    @Test
    void call_as_single_region_key_in_another_region_refused() {
      var ref = key(SINGLE, SINGLE_IN_WRONG_REGION);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(ConfigurationException.class)
          .hasMessageContaining("must name the same key as kid")
          .hasMessageNotContaining(SINGLE_IN_WRONG_REGION);
    }

    @Test
    void a_client_factory_returning_null_is_a_configuration_error_for_an_alias() {
      var broken = new AwsKmsKeyWrapper.Sha256(_ -> null);
      var ref = key(EAST, ALIAS);

      assertThatThrownBy(() -> broken.validate(ref))
          .isInstanceOf(ConfigurationException.class)
          .hasMessageContaining("KeyServiceUnavailableException");
    }

    @ParameterizedTest
    @ValueSource(strings = {"alias/bulla-prod", "mrk-1234abcd", "arn:aws:s3:::bucket"})
    void call_as_that_is_not_a_kms_arn_refused(String callAs) {
      var ref = key(EAST, callAs);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(ConfigurationException.class)
          .hasMessageContaining("call-as must be a KMS key ARN or alias ARN")
          .hasMessageNotContaining(callAs);
    }

    @ParameterizedTest
    @ValueSource(strings = {FOREIGN, OTHER_PARTITION})
    void call_as_key_in_another_account_or_partition_refused(String callAs) {
      var ref = key(EAST, callAs);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(ConfigurationException.class)
          .hasMessageContaining("same account");
    }

    @Test
    void call_as_alias_resolving_to_another_account_refused() {
      var ref = key(EAST, FOREIGN_ALIAS);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(ConfigurationException.class)
          .hasMessageContaining("same account");
    }

    @Test
    void call_as_alias_resolving_to_something_other_than_a_key_arn_refused() {
      var ref = key(EAST, BROKEN_ALIAS);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(ConfigurationException.class)
          .hasMessageContaining("did not resolve to a key ARN");
    }

    @Test
    void call_as_alias_that_kms_cannot_resolve_is_a_configuration_error() {
      var ref = key(EAST, MISSING_ALIAS);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isInstanceOf(ConfigurationException.class)
          .hasMessageContaining("could not be resolved")
          .hasMessageContaining("NotFoundException")
          .hasMessageNotContaining(MISSING_ALIAS);
    }
  }

  @Nested
  class NewKwk {

    @Test
    void encryption_context_is_only_bulla_bind() {
      wrapper.newKwk(key(EAST), BIND);

      assertThat(kms.generateRequests())
          .singleElement()
          .satisfies(r ->
              assertThat(r.encryptionContext())
                  .containsExactly(Map.entry("bulla:bind", BIND.hex())));
    }

    @Test
    void asks_the_call_as_key_for_32_bytes() {
      wrapper.newKwk(key(EAST, WEST), BIND);

      assertThat(kms.generateRequests())
          .singleElement()
          .satisfies(r -> {
            assertThat(r.keyId()).isEqualTo(WEST);
            assertThat(r.numberOfBytes()).isEqualTo(32);
            assertThat(r.keySpec()).isNull();
          });
      assertThat(regions).containsOnly(Region.US_WEST_2);
    }

    @Test
    void stores_the_blob_and_reports_the_key_material_id() {
      var created = wrapper.newKwk(key(EAST), BIND);

      assertThat(created.fields().names()).containsExactly("blob");
      assertThat(created.fields().require("blob")).isNotEmpty();
      assertThat(created.keyVersion()).contains(FakeKmsClient.keyMaterialId(EAST));
      assertThat(created.kwk().bytes()).hasSize(32);
    }

    @Test
    void one_client_per_region_is_cached() {
      wrapper.newKwk(key(EAST), BIND);
      wrapper.newKwk(key(EAST), BIND);
      wrapper.newKwk(key(WEST), BIND);

      assertThat(regions).containsExactly(Region.US_EAST_2, Region.US_WEST_2);
    }

    @Test
    void a_response_without_key_material_id_has_no_key_version() {
      var response =
          GenerateDataKeyResponse.builder()
              .keyId(EAST)
              .plaintext(SdkBytes.fromByteArray(new byte[32]))
              .ciphertextBlob(SdkBytes.fromByteArray(new byte[100]))
              .build();
      var created = wrapperOver(generating(response)).newKwk(key(EAST), BIND);

      assertThat(created.keyVersion()).isEmpty();
    }

    @Test
    void disabled_key_is_key_unusable() {
      kms.disable(EAST);
      var ref = key(EAST);

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND))
          .isInstanceOf(KeyUnusableException.class)
          .hasMessageContaining("prod-aws");
    }

    @Test
    void throttling_on_seal_is_service_unavailable() {
      kms.fail(EAST, AwsErrorsTest.coded("ThrottlingException", 400));
      var ref = key(EAST);

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND))
          .isInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void a_response_naming_another_key_is_key_unusable() {
      kms.reportKeyId(EAST, SINGLE);
      var ref = key(EAST);

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND)).isInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_client_factory_returning_null_is_service_unavailable() {
      var broken = new AwsKmsKeyWrapper.Sha256(_ -> null);
      var ref = key(EAST);

      assertThatThrownBy(() -> broken.newKwk(ref, BIND))
          .isInstanceOf(KeyServiceUnavailableException.class)
          .hasRootCauseInstanceOf(IllegalStateException.class);
    }

    @Test
    void an_unvalidated_alias_call_as_is_key_unusable() {
      var ref = key(EAST, ALIAS);

      assertThatThrownBy(() -> wrapper.newKwk(ref, BIND)).isInstanceOf(KeyUnusableException.class);
      assertThat(kms.generateRequests()).isEmpty();
    }

    @Test
    void a_plaintext_of_the_wrong_length_is_key_unusable() {
      var response =
          GenerateDataKeyResponse.builder()
              .plaintext(SdkBytes.fromByteArray(new byte[31]))
              .ciphertextBlob(SdkBytes.fromByteArray(new byte[100]))
              .build();
      var stubbed = wrapperOver(generating(response));
      var ref = key(EAST);

      assertThatThrownBy(() -> stubbed.newKwk(ref, BIND)).isInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_missing_plaintext_is_key_unusable() {
      var response =
          GenerateDataKeyResponse.builder()
              .ciphertextBlob(SdkBytes.fromByteArray(new byte[100]))
              .build();
      var stubbed = wrapperOver(generating(response));
      var ref = key(EAST);

      assertThatThrownBy(() -> stubbed.newKwk(ref, BIND)).isInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_blob_that_could_never_be_opened_is_key_unusable() {
      var response =
          GenerateDataKeyResponse.builder()
              .plaintext(SdkBytes.fromByteArray(new byte[32]))
              .ciphertextBlob(SdkBytes.fromByteArray(new byte[6145]))
              .build();
      var stubbed = wrapperOver(generating(response));
      var ref = key(EAST);

      assertThatThrownBy(() -> stubbed.newKwk(ref, BIND)).isInstanceOf(KeyUnusableException.class);
    }
  }

  @Nested
  class RecoverKwk {

    @Test
    void recovers_the_kwk_and_reports_the_key_material() {
      var ref = key(EAST);
      var created = wrapper.newKwk(ref, BIND);
      var recovered = wrapper.recoverKwk(ref, created.fields(), BIND);

      assertThat(recovered.kwk().bytes()).isEqualTo(created.kwk().bytes());
      assertThat(recovered.keyVersion()).contains(FakeKmsClient.keyMaterialId(EAST));
    }

    @Test
    void decrypt_always_names_the_call_as_key_and_the_bind_context() {
      var created = wrapper.newKwk(key(EAST), BIND);
      wrapper.recoverKwk(key(EAST, WEST), created.fields(), BIND);

      assertThat(kms.decryptRequests())
          .singleElement()
          .satisfies(r -> {
            assertThat(r.keyId()).isEqualTo(WEST);
            assertThat(r.encryptionContext()).containsExactly(Map.entry("bulla:bind", BIND.hex()));
          });
    }

    @Test
    void throttling_on_open_is_service_unavailable() {
      var ref = key(EAST);
      var fields = wrapper.newKwk(ref, BIND).fields();
      kms.fail(EAST, AwsErrorsTest.coded("ThrottlingException", 400));

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isInstanceOf(KeyServiceUnavailableException.class)
          .hasMessageContaining("prod-aws");
    }

    @Test
    void blob_moved_to_other_envelope_refused_by_kms() {
      var ref = key(EAST);
      var fields = wrapper.newKwk(ref, BIND).fields();

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, OTHER_BIND))
          .isExactlyInstanceOf(RefusedException.class)
          .hasNoCause();
    }

    @Test
    void blob_of_another_key_refused_by_kms() {
      var fields = wrapper.newKwk(key(SINGLE), BIND).fields();
      var ref = key(EAST);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void disabled_key_is_key_unusable() {
      var ref = key(EAST);
      var fields = wrapper.newKwk(ref, BIND).fields();
      kms.disable(EAST);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isInstanceOf(KeyUnusableException.class);
    }

    @Test
    void decrypted_plaintext_of_31_bytes_fails_generically() {
      var response =
          DecryptResponse.builder()
              .keyId(EAST)
              .plaintext(SdkBytes.fromByteArray(new byte[31]))
              .build();
      var stubbed = wrapperOver(decryptingTo(response));
      var ref = key(EAST);
      var fields = blob(100);

      assertThatThrownBy(() -> stubbed.recoverKwk(ref, fields, BIND))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void a_response_from_a_key_other_than_call_as_fails_generically() {
      var ref = key(EAST);
      var fields = wrapper.newKwk(ref, BIND).fields();
      kms.reportKeyId(EAST, SINGLE);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void a_client_factory_returning_null_is_service_unavailable() {
      var broken = new AwsKmsKeyWrapper.Sha256(_ -> null);
      var ref = key(EAST);
      var fields = blob(100);

      assertThatThrownBy(() -> broken.recoverKwk(ref, fields, BIND))
          .isInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void malformed_fields_are_refused_before_calling_kms() {
      var ref = key(EAST);
      var fields = blob(0);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isExactlyInstanceOf(RefusedException.class);
      assertThat(kms.decryptRequests()).isEmpty();
    }
  }

  @Nested
  class ValidateFields {

    @ParameterizedTest
    @ValueSource(ints = {1, 184, 6144})
    void a_blob_of_1_to_6144_bytes_is_accepted(int length) {
      var fields = blob(length);
      var ref = key(EAST);

      assertThatCode(() -> wrapper.validateFields(fields)).doesNotThrowAnyException();
      // Accepted, so it reaches KMS, which refuses the zero bytes as a ciphertext.
      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, BIND))
          .isExactlyInstanceOf(RefusedException.class);
      assertThat(kms.decryptRequests())
          .singleElement()
          .satisfies(r -> assertThat(r.ciphertextBlob().asByteArray()).hasSize(length));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 6145})
    void a_blob_outside_1_to_6144_bytes_is_refused(int length) {
      var fields = blob(length);

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void an_extra_field_is_refused() {
      var fields = Fields.of(Map.of("blob", new byte[10], "salt", new byte[32]));

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void a_missing_blob_is_refused() {
      var fields = Fields.of(Map.of("ciphertext", new byte[10]));

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(RefusedException.class);
    }
  }

  @Nested
  class Describe {

    @Test
    void shows_the_region_and_key_id_but_not_the_arn_or_account() {
      var key = key(EAST);
      wrapper.validate(key);

      assertThat(wrapper.describe(key))
          .isEqualTo("region us-east-2, key mrk-1234abcd")
          .doesNotContain(EAST, ACCOUNT, "arn:");
    }

    @Test
    void shows_where_call_as_points_by_key_id() {
      var key = key(EAST, WEST);
      wrapper.validate(key);

      assertThat(wrapper.describe(key))
          .isEqualTo(
              "region us-east-2, key mrk-1234abcd, call-as region us-west-2, key mrk-1234abcd")
          .doesNotContain(ACCOUNT, "arn:");
    }

    @Test
    void shows_a_call_as_alias_by_name() {
      var key = key(EAST, ALIAS);
      wrapper.validate(key);

      assertThat(wrapper.describe(key))
          .isEqualTo(
              "region us-east-2, key mrk-1234abcd, call-as region us-east-2, alias bulla-prod")
          .doesNotContain(ACCOUNT, "arn:");
    }

    @Test
    void shows_nothing_for_a_kid_that_is_not_a_key_arn() {
      assertThat(wrapper.describe(key(ALIAS))).isEmpty();
    }

    @Test
    void shows_no_call_as_that_is_not_an_arn() {
      assertThat(wrapper.describe(key(EAST, "alias/bulla-prod")))
          .isEqualTo("region us-east-2, key mrk-1234abcd");
    }

    @Test
    void the_startup_summary_shows_no_arn_or_account_id() {
      try (var capture = SummaryCapture.start()) {
        var bulla =
            Bulla.builder()
                .keyWrapper(wrapper)
                .key(config("prod-aws", EAST, List.of(WEST)))
                .key(config("single", SINGLE, List.of()))
                .sealKeys("prod-aws")
                .forbidKid(FOREIGN)
                .build();

        assertThat(capture.messages())
            .singleElement()
            .isEqualTo(
                """
                Bulla configuration: deployment (none), mode sealing, cipher AES-256-GCM-SHA256, \
                frame-size 65536
                  stale reads: logged
                  default signer: none (kinds without writtenBy seal unsigned)
                  key 'prod-aws': role seal, alg AWS-KMS-AES-256-GCM-SHA256, signatures optional, \
                description 'region us-east-2, key mrk-1234abcd'
                  key 'single': role open, alg AWS-KMS-AES-256-GCM-SHA256, signatures optional, \
                description 'region us-east-1, key 1234abcd-12ab-34cd-56ef-1234567890ab'
                  forbid.keys: 1 (kids not shown)\
                """)
            .asString()
            .doesNotContain(ACCOUNT, "444455556666", "arn:");
        assertThat(bulla.summary().keys())
            .extracting(ConfigurationSummary.Key::description)
            .containsExactly(
                "region us-east-2, key mrk-1234abcd",
                "region us-east-1, key 1234abcd-12ab-34cd-56ef-1234567890ab");
        assertThat(bulla.summary()).asString().doesNotContain(ACCOUNT, "444455556666", "arn:");
      }
    }
  }

  @Nested
  class ThroughBulla {

    private Bulla bulla(Function<Region, KmsClient> clients, KeyConfig... keys) {
      var builder = Bulla.builder().keyWrapper(new AwsKmsKeyWrapper.Sha256(clients));
      var names = new ArrayList<String>();
      for (KeyConfig key : keys) {
        builder.key(key);
        names.add(key.name());
      }
      return builder.sealKeys(names.toArray(String[]::new)).build();
    }

    @Test
    void seal_open_round_trip() {
      var bulla = bulla(_ -> kms, config("prod-aws", EAST, List.of()));
      var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      var opened = bulla.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(envelope));

      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.openedBy().keyName()).isEqualTo("prod-aws");
      assertThat(opened.openedBy().keyVersion()).contains(FakeKmsClient.keyMaterialId(EAST));
    }

    @Test
    void falls_through_to_second_region_slot_when_first_throttles() {
      var bulla =
          bulla(_ -> kms, config("east", EAST, List.of()), config("single", SINGLE, List.of()));
      var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      kms.fail(EAST, AwsErrorsTest.coded("ThrottlingException", 400));
      var opened = bulla.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(envelope));

      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.openedBy().keyName()).isEqualTo("single");
    }

    @Test
    void every_slot_throttled_is_service_unavailable() {
      var bulla =
          bulla(_ -> kms, config("east", EAST, List.of()), config("single", SINGLE, List.of()));
      var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      kms.fail(EAST, AwsErrorsTest.coded("ThrottlingException", 400));
      kms.fail(SINGLE, AwsErrorsTest.coded("ThrottlingException", 400));

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      var rawOpener = bulla.opener(Kind.raw());
      assertThatThrownBy(() -> rawOpener.openDetailed(CTX, envelopeEnv))
          .isInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void multi_region_equivalent_opens_through_its_own_region() {
      var writer = bulla(_ -> kms, config("prod-aws", EAST, List.of()));
      var envelope = writer.sealer(Kind.raw()).seal(CTX, PLAINTEXT);
      var reader = bulla(_ -> kms, config("prod-aws-west", WEST, List.of(EAST)));
      var opened = reader.opener(Kind.raw()).openDetailed(CTX, envelope);

      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(kms.decryptRequests())
          .singleElement()
          .satisfies(r -> assertThat(r.keyId()).isEqualTo(WEST));
    }
  }
}
