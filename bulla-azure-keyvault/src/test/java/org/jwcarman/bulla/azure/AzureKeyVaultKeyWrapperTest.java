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
package org.jwcarman.bulla.azure;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.jwcarman.bulla.azure.FakeKeyVault.b64;
import static org.jwcarman.bulla.azure.FakeKeyVault.error;
import static org.jwcarman.bulla.azure.FakeKeyVault.forbidden;
import static org.jwcarman.bulla.azure.FakeKeyVault.unb64;
import static org.jwcarman.bulla.azure.FakeKeyVault.url;

import com.azure.core.credential.TokenCredential;
import com.azure.core.exception.ClientAuthenticationException;
import com.azure.core.http.HttpClient;
import java.io.UncheckedIOException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceLoader;
import org.junit.jupiter.api.AfterEach;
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
import reactor.core.publisher.Mono;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class AzureKeyVaultKeyWrapperTest {

  private static final String ALG = "AZURE-KV-AES-256-GCM-SHA256";
  private static final String KID = url("kwk");
  private static final String OTHER = url("other");
  private static final Context CTX = Context.of("table", "patients", "id", "42");
  private static final byte[] PLAINTEXT = "the record".getBytes(UTF_8);

  private final FakeKeyVault vault = new FakeKeyVault().key("kwk").key("other");
  private final AzureKeyVaultKeyWrapper wrapper =
      new AzureKeyVaultKeyWrapper.Sha256(vault.credential(), vault);

  @AfterEach
  void stop_the_vault() {
    vault.close();
  }

  private static BindHash bind(int fill) {
    var bytes = new byte[32];
    Arrays.fill(bytes, (byte) fill);
    return BindHash.of(bytes);
  }

  private static KeyRef key(String kid) {
    return new KeyRef("prod-azure", ALG, kid, KeySettings.of(Map.of()));
  }

  private static KeyConfig config(String name, String kid) {
    return new KeyConfig(
        name, ALG, kid, KeyState.ACTIVE, Optional.empty(), List.of(), KeySettings.of(Map.of()));
  }

  private static Fields with(Fields fields, String name, byte[] value) {
    var values = new HashMap<String, byte[]>();
    for (var field : fields.names()) {
      values.put(field, fields.require(field));
    }
    values.put(name, value);
    return Fields.of(values);
  }

  private static Fields slot(String version, int iv, int tag, int ciphertext) {
    return Fields.of(
        Map.of(
            "version", version.getBytes(UTF_8),
            "iv", new byte[iv],
            "tag", new byte[tag],
            "ciphertext", new byte[ciphertext]));
  }

  private static final String VERSION = "0123456789abcdef0123456789abcdef";

  @Nested
  class Identity {

    @Test
    void alg_names_the_mechanism_and_ends_in_the_sha256_it_declares() {
      assertThat(wrapper.alg()).isEqualTo(ALG).matches("[A-Za-z0-9._+-]{1,64}");
      assertThat(wrapper.hash()).isEqualTo(SuiteHash.SHA_256);
    }

    @Test
    void discovered_through_service_loader() {
      var discovered =
          ServiceLoader.load(KeyWrapper.class).stream().map(ServiceLoader.Provider::type).toList();

      assertThat(discovered)
          .contains(AzureKeyVaultKeyWrapper.Sha256.class, AzureKeyVaultKeyWrapper.Sha384.class);
    }

    @Test
    void the_defaults_are_the_default_azure_credential_and_the_jdk_http_client() {
      var credential = AzureKeyVaultKeyWrapper.Defaults.credential();
      var httpClient = AzureKeyVaultKeyWrapper.Defaults.httpClient();

      assertThat(credential).isNotNull().isSameAs(AzureKeyVaultKeyWrapper.Defaults.credential());
      assertThat(httpClient).isSameAs(AzureKeyVaultKeyWrapper.Defaults.httpClient());
      assertThat(httpClient.getClass().getName()).contains("Jdk");
      assertThat(new AzureKeyVaultKeyWrapper.Sha256().alg()).isEqualTo(ALG);
    }

    @Test
    void a_null_credential_or_http_client_is_refused() {
      TokenCredential noCredential = null;
      HttpClient noClient = null;
      var credential = vault.credential();

      assertThatThrownBy(() -> new AzureKeyVaultKeyWrapper.Sha256(noCredential, vault))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("credential");
      assertThatThrownBy(() -> new AzureKeyVaultKeyWrapper.Sha256(credential, noClient))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("httpClient");
    }
  }

  @Nested
  class Sha384 {

    private static final String ALG_384 = "AZURE-KV-AES-256-GCM-SHA384";

    @Test
    void alg_id_ends_in_the_sha384_it_declares() {
      var sha384 = new AzureKeyVaultKeyWrapper.Sha384();

      assertThat(sha384.alg()).isEqualTo(ALG_384);
      assertThat(sha384.hash()).isEqualTo(SuiteHash.SHA_384);
    }

    @Test
    void a_null_credential_or_http_client_is_refused() {
      TokenCredential noCredential = null;
      HttpClient noClient = null;
      var credential = vault.credential();

      assertThatThrownBy(() -> new AzureKeyVaultKeyWrapper.Sha384(noCredential, vault))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("credential");
      assertThatThrownBy(() -> new AzureKeyVaultKeyWrapper.Sha384(credential, noClient))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("httpClient");
    }

    @Test
    void seal_open_round_trip_under_the_sha384_id() {
      var bulla =
          Bulla.builder()
              .keyWrapper(new AzureKeyVaultKeyWrapper.Sha384(vault.credential(), vault))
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
  class Validate {

    @Test
    void a_key_url_is_accepted_without_calling_the_vault() {
      vault.disable("kwk");

      wrapper.validate(key(KID));
      wrapper.validate(key(url("missing")));

      assertThat(vault.requests("encrypt")).isEmpty();
      assertThat(vault.requests("decrypt")).isEmpty();
    }

    @Test
    void a_managed_hsm_key_url_is_a_valid_kid() {
      assertThat(
              AzureKeyVaultKeyWrapper.KEY_URL
                  .matcher("https://acme-hsm.managedhsm.azure.net/keys/kwk")
                  .matches())
          .isTrue();
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "https://acme-kv.vault.azure.net/keys/kwk/0123456789abcdef0123456789abcdef",
          "https://acme-kv.vault.azure.net/keys/kwk/",
          "https://acme-kv.vault.azure.net/secrets/kwk",
          "http://acme-kv.vault.azure.net/keys/kwk",
          "https://ACME-kv.vault.azure.net/keys/kwk",
          "https://acme-kv.example.com/keys/kwk",
          "https://localhost/keys/kwk",
          "projects/p/locations/l/keyRings/r/cryptoKeys/k"
        })
    void anything_but_a_versionless_key_url_is_refused_without_calling_the_vault(String kid) {
      var ref = key(kid);

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageStartingWith("kid must be a Key Vault or Managed HSM key URL");
      assertThat(vault.requests("encrypt")).isEmpty();
    }

    @Test
    void any_setting_is_refused() {
      var ref = new KeyRef("prod-azure", ALG, KID, KeySettings.of(Map.of("version", "1")));

      assertThatThrownBy(() -> wrapper.validate(ref))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("unknown setting for key prod-azure: version");
    }
  }

  @Nested
  class Seal {

    @Test
    void encrypts_a_fresh_kwk_with_a256gcm_and_the_bind_hash_as_aad_and_no_iv() {
      var first = wrapper.newKwk(key(KID), bind(7));
      var second = wrapper.newKwk(key(KID), bind(7));

      var request = vault.requests("encrypt").getFirst();
      assertThat(request.path()).isEqualTo("/keys/kwk//encrypt");
      assertThat(request.body())
          .containsOnlyKeys("alg", "value", "aad")
          .containsEntry("alg", "A256GCM");
      assertThat(unb64(request.body().get("aad"))).isEqualTo(bind(7).bytes());
      assertThat(unb64(request.body().get("value"))).isEqualTo(first.kwk().bytes());
      assertThat(first.kwk().bytes()).isNotEqualTo(second.kwk().bytes());
      assertThat(vault.scopes()).containsOnly("https://vault.azure.net/.default");
    }

    @Test
    void stores_the_version_iv_tag_and_ciphertext_and_reports_the_version() {
      vault.rotate("kwk");

      var created = wrapper.newKwk(key(KID), bind(1));

      assertThat(created.fields().names()).containsExactly("ciphertext", "iv", "tag", "version");
      assertThat(created.fields().require("iv")).hasSize(12);
      assertThat(created.fields().require("tag")).hasSize(16);
      assertThat(created.fields().require("ciphertext")).hasSize(32);
      assertThat(new String(created.fields().require("version"), UTF_8))
          .isEqualTo(vault.currentVersion("kwk"));
      assertThat(created.keyVersion()).contains(vault.currentVersion("kwk"));
    }

    @ParameterizedTest
    @ValueSource(ints = {429, 500, 503, 401, 408})
    void throttling_server_errors_and_authentication_are_service_unavailable(int status) {
      vault.fail("kwk", status, error("Throttled", "fake"));
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class)
          .hasMessageContaining("prod-azure");
    }

    @Test
    void a_failing_call_is_retried_once() {
      vault.fail("kwk", 503, error("ServiceUnavailable", "fake"));
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
      assertThat(vault.requests("encrypt")).hasSize(2);
    }

    @Test
    void an_unreachable_vault_is_service_unavailable_with_its_cause() {
      vault.unreachable();
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class)
          .hasCauseInstanceOf(UncheckedIOException.class);
    }

    @Test
    void a_credential_that_cannot_get_a_token_is_service_unavailable_with_its_cause() {
      TokenCredential none =
          context -> Mono.error(new ClientAuthenticationException("no credentials", null));
      var broken = new AzureKeyVaultKeyWrapper.Sha256(none, vault);
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> broken.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class)
          .cause()
          .isExactlyInstanceOf(ClientAuthenticationException.class)
          .hasMessage("no credentials");
    }

    @Test
    void a_disabled_key_is_key_unusable_with_its_cause() {
      vault.disable("kwk");
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasMessage("key 'prod-azure' is unusable")
          .hasRootCauseMessage(
              "Status code 403, \""
                  + forbidden("Operation encrypt is not allowed on a disabled key.", "KeyDisabled")
                  + "\"");
    }

    @Test
    void a_bad_request_is_key_unusable() {
      vault.bits("kwk", 192);
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyUnusableException.class);
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "OTHER/" + VERSION,
          "KID",
          "KID/",
          "KID/0123456789ABCDEF0123456789ABCDEF",
          "KID/" + VERSION + "/x",
          "KIDx/" + VERSION
        })
    void a_response_naming_anything_but_a_version_of_the_key_is_key_unusable(String kid) {
      var named = kid.replace("OTHER", OTHER).replace("KID", KID);
      vault.reply(
          "encrypt",
          "{\"kid\":\"%s\",\"iv\":\"%s\",\"tag\":\"%s\",\"value\":\"%s\"}"
              .formatted(named, b64(new byte[12]), b64(new byte[16]), b64(new byte[32])));
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .cause()
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessageContaining("named another key");
    }

    @ParameterizedTest
    @ValueSource(strings = {"11,16,32", "12,15,32", "12,16,31", "12,16,48"})
    void a_response_with_wrong_lengths_is_key_unusable(String lengths) {
      var parts = Arrays.stream(lengths.split(",")).mapToInt(Integer::parseInt).toArray();
      vault.reply(
          "encrypt",
          "{\"kid\":\"%s/%s\",\"iv\":\"%s\",\"tag\":\"%s\",\"value\":\"%s\"}"
              .formatted(
                  KID,
                  VERSION,
                  b64(new byte[parts[0]]),
                  b64(new byte[parts[1]]),
                  b64(new byte[parts[2]])));
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyUnusableException.class);
    }

    @Test
    void the_key_name_in_the_response_kid_may_differ_in_case() {
      var created = wrapper.newKwk(key(url("KWK")), bind(1));

      assertThat(created.keyVersion()).contains(vault.currentVersion("kwk"));
      assertThat(wrapper.recoverKwk(key(url("KWK")), created.fields(), bind(1)).kwk().bytes())
          .isEqualTo(created.kwk().bytes());
    }

    @Test
    void a_managed_hsm_key_asks_for_a_managed_hsm_token() {
      var ref = key("https://acme-hsm.managedhsm.azure.net/keys/kwk");

      wrapper.newKwk(ref, bind(1));

      assertThat(vault.scopes()).containsOnly("https://managedhsm.azure.net/.default");
    }

    @Test
    void a_response_without_a_kid_is_key_unusable() {
      vault.reply(
          "encrypt",
          "{\"iv\":\"%s\",\"tag\":\"%s\",\"value\":\"%s\"}"
              .formatted(b64(new byte[12]), b64(new byte[16]), b64(new byte[32])));
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_response_without_iv_or_tag_is_key_unusable() {
      vault.reply(
          "encrypt",
          "{\"kid\":\"%s/%s\",\"value\":\"%s\"}".formatted(KID, VERSION, b64(new byte[32])));
      var ref = key(KID);
      var bind = bind(1);

      assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
          .isExactlyInstanceOf(KeyUnusableException.class);
    }
  }

  @Nested
  class Open {

    @Test
    void decrypts_with_the_stored_version_iv_tag_and_the_bind_hash_as_aad() {
      var created = wrapper.newKwk(key(KID), bind(3));
      var version = vault.currentVersion("kwk");

      var recovered = wrapper.recoverKwk(key(KID), created.fields(), bind(3));

      assertThat(recovered.kwk().bytes()).isEqualTo(created.kwk().bytes());
      assertThat(recovered.keyVersion()).contains(version);
      var request = vault.requests("decrypt").getLast();
      assertThat(request.path()).isEqualTo("/keys/kwk/" + version + "/decrypt");
      assertThat(request.body())
          .containsOnlyKeys("alg", "value", "iv", "tag", "aad")
          .containsEntry("alg", "A256GCM");
      assertThat(unb64(request.body().get("aad"))).isEqualTo(bind(3).bytes());
    }

    @Test
    void a_slot_sealed_before_a_rotation_still_opens() {
      var created = wrapper.newKwk(key(KID), bind(3));
      vault.rotate("kwk");

      var recovered = wrapper.recoverKwk(key(KID), created.fields(), bind(3));

      assertThat(recovered.kwk().bytes()).isEqualTo(created.kwk().bytes());
      assertThat(wrapper.newKwk(key(KID), bind(3)).keyVersion())
          .contains(vault.currentVersion("kwk"))
          .isNotEqualTo(recovered.keyVersion());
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

    @ParameterizedTest
    @ValueSource(strings = {"iv", "tag", "ciphertext"})
    void a_tampered_field_fails_generically(String field) {
      var fields = wrapper.newKwk(key(KID), bind(3)).fields();
      var bytes = fields.require(field);
      bytes[0] ^= 1;
      var tampered = with(fields, field, bytes);
      var ref = key(KID);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, tampered, bind))
          .isExactlyInstanceOf(RefusedException.class)
          .hasNoCause();
    }

    @Test
    void a_slot_moved_to_another_key_is_refused() {
      var fields = wrapper.newKwk(key(KID), bind(3)).fields();
      var ref = key(OTHER);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(KeyUnusableException.class);
    }

    @Test
    void an_unknown_version_is_key_unusable() {
      var ref = key(KID);
      var fields = slot(VERSION, 12, 16, 32);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(KeyUnusableException.class);
    }

    @Test
    void a_disabled_key_is_key_unusable_not_tampering() {
      var fields = wrapper.newKwk(key(KID), bind(3)).fields();
      vault.disable("kwk");
      var ref = key(KID);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasMessage("key 'prod-azure' is unusable");
    }

    @Test
    void throttling_is_service_unavailable() {
      var fields = wrapper.newKwk(key(KID), bind(3)).fields();
      vault.fail(
          "kwk",
          429,
          error("Throttled", "Request was not processed because too many requests were received."));
      var ref = key(KID);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(KeyServiceUnavailableException.class);
    }

    @Test
    void another_client_error_fails_generically() {
      var fields = wrapper.newKwk(key(KID), bind(3)).fields();
      vault.fail("kwk", 409, error("Conflict", "fake"));
      var ref = key(KID);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(RefusedException.class)
          .hasNoCause();
    }

    @Test
    void a_plaintext_of_31_bytes_fails_generically() {
      var fields = wrapper.newKwk(key(KID), bind(3)).fields();
      vault.reply(
          "decrypt",
          "{\"kid\":\"%s/%s\",\"value\":\"%s\"}".formatted(KID, VERSION, b64(new byte[31])));
      var ref = key(KID);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void a_response_without_a_plaintext_fails_generically() {
      var fields = wrapper.newKwk(key(KID), bind(3)).fields();
      vault.reply("decrypt", "{\"kid\":\"%s/%s\"}".formatted(KID, VERSION));
      var ref = key(KID);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void malformed_fields_are_refused_before_calling_the_vault() {
      var ref = key(KID);
      var fields = slot(VERSION, 12, 16, 31);
      var bind = bind(3);

      assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
          .isExactlyInstanceOf(RefusedException.class);
      assertThat(vault.requests("decrypt")).isEmpty();
    }
  }

  @Nested
  class Slot_fields {

    @Test
    void a_version_a_12_byte_iv_a_16_byte_tag_and_a_32_byte_ciphertext_are_accepted() {
      var fields = slot(VERSION, 12, 16, 32);

      wrapper.validateFields(fields);

      assertThat(fields.names()).hasSize(4);
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "0123456789abcdef0123456789abcde",
          "0123456789abcdef0123456789abcdef0",
          "0123456789ABCDEF0123456789ABCDEF",
          "0123456789abcdef0123456789abcde/",
          "../../secrets/0123456789abcdef01"
        })
    void a_version_that_is_not_32_lowercase_hex_characters_is_refused(String version) {
      var fields = slot(version, 12, 16, 32);

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"11,16,32", "13,16,32", "12,15,32", "12,17,32", "12,16,0", "12,16,64"})
    void wrong_lengths_are_refused(String lengths) {
      var parts = Arrays.stream(lengths.split(",")).mapToInt(Integer::parseInt).toArray();
      var fields = slot(VERSION, parts[0], parts[1], parts[2]);

      assertThatThrownBy(() -> wrapper.validateFields(fields))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void a_missing_or_extra_field_is_refused() {
      var missing =
          Fields.of(Map.of("iv", new byte[12], "tag", new byte[16], "ciphertext", new byte[32]));
      var extra = with(slot(VERSION, 12, 16, 32), "blob", new byte[8]);

      assertThatThrownBy(() -> wrapper.validateFields(missing))
          .isExactlyInstanceOf(RefusedException.class);
      assertThatThrownBy(() -> wrapper.validateFields(extra))
          .isExactlyInstanceOf(RefusedException.class);
    }
  }

  @Nested
  class Describe {

    @Test
    void shows_the_vault_and_the_key() {
      assertThat(wrapper.describe(key(KID))).isEqualTo("vault acme-kv, key kwk");
      assertThat(wrapper.describe(key("https://acme-hsm.managedhsm.azure.net/keys/kwk")))
          .isEqualTo("managed HSM acme-hsm, key kwk");
    }

    @Test
    void shows_nothing_for_a_kid_that_is_not_a_key_url() {
      assertThat(wrapper.describe(key("not-a-key"))).isEmpty();
    }
  }

  @Nested
  class Through_Bulla {

    @Test
    void seal_open_round_trip() {
      var bulla = Bulla.builder().keyWrapper(wrapper).key(config("prod-azure", KID)).build();
      var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      var opened = bulla.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope));

      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.openedBy().keyName()).isEqualTo("prod-azure");
    }

    @Test
    void enabled_by_configuration_without_registration_or_credentials() {
      var builder = Bulla.builder().key(config("prod-azure", KID));

      assertThat(builder.build()).isNotNull();
    }

    @Test
    void a_disabled_key_starts_and_fails_on_first_use_as_key_unusable() {
      vault.disable("kwk");
      var bulla = Bulla.builder().keyWrapper(wrapper).key(config("prod-azure", KID)).build();

      var rawSealer = bulla.sealer(Kind.raw());
      assertThatThrownBy(() -> rawSealer.seal(CTX, PLAINTEXT))
          .isExactlyInstanceOf(KeyUnusableException.class)
          .hasMessage("key 'prod-azure' is unusable");
    }

    @Test
    void falls_through_to_the_second_slot_when_the_first_vault_is_throttled() {
      var bulla =
          Bulla.builder()
              .keyWrapper(wrapper)
              .key(config("east", KID))
              .key(config("west", OTHER))
              .sealKeys("east", "west")
              .build();
      var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      vault.fail("kwk", 503, error("ServiceUnavailable", "fake"));

      var opened = bulla.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope));

      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.openedBy().keyName()).isEqualTo("west");
    }
  }
}
