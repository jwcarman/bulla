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
import static org.assertj.core.api.Assumptions.assumeThat;

import com.azure.core.exception.HttpResponseException;
import com.azure.identity.DefaultAzureCredentialBuilder;
import com.azure.security.keyvault.keys.cryptography.CryptographyAsyncClient;
import com.azure.security.keyvault.keys.cryptography.CryptographyClientBuilder;
import com.azure.security.keyvault.keys.cryptography.models.EncryptParameters;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;

/**
 * Opt-in tests against a real Azure Key Vault. Off unless {@code BULLA_AZURE_KEY} is set.
 * Credentials come from {@code DefaultAzureCredential} ({@code az login}, environment variables or
 * a managed identity).
 *
 * <ul>
 *   <li>{@code BULLA_AZURE_KEY}: an AES-256 key's URL without a version, such as {@code
 *       https://<vault>.vault.azure.net/keys/<name>} (an {@code oct-HSM} key allowing encrypt and
 *       decrypt). Needs {@code Key Vault Crypto User}.
 *   <li>{@code BULLA_AZURE_OLD_VERSION}: a version of that key other than the current one, left by
 *       a rotation (optional; the rotation test is skipped without it).
 *   <li>{@code BULLA_AZURE_DISABLED_KEY}: another such key whose current version is disabled
 *       (optional). Reading its current version also needs the key read permission, which {@code
 *       Key Vault Crypto User} includes.
 * </ul>
 *
 * <p>Run: {@code BULLA_AZURE_KEY=... BULLA_AZURE_OLD_VERSION=... BULLA_AZURE_DISABLED_KEY=...
 * ./mvnw -B -pl bulla-azure-keyvault -am test -Dtest=AzureKeyVaultLiveTest
 * -Dsurefire.failIfNoSpecifiedTests=false}.
 */
@EnabledIfEnvironmentVariable(named = "BULLA_AZURE_KEY", matches = ".+")
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class AzureKeyVaultLiveTest {

  private static final String ALG = "AZURE-KV-AES-256-GCM-SHA256";
  private static final Context CTX = Context.of("table", "live-test", "id", "1");
  private static final byte[] PLAINTEXT = "bulla live test".getBytes(UTF_8);

  private final AzureKeyVaultKeyWrapper wrapper = new AzureKeyVaultKeyWrapper.Sha256();

  private static String optionalEnv(String name) {
    var value = System.getenv(name);
    assumeThat(value).as(name).isNotBlank();
    return value;
  }

  private static KeyRef ref(String kid) {
    return new KeyRef("live", ALG, kid, KeySettings.of(Map.of()));
  }

  private static BindHash bind(int fill) {
    var bytes = new byte[32];
    Arrays.fill(bytes, (byte) fill);
    return BindHash.of(bytes);
  }

  /** A client of the SDK's own, outside the wrapper. */
  private static CryptographyAsyncClient direct(String keyId) {
    return new CryptographyClientBuilder()
        .credential(new DefaultAzureCredentialBuilder().build())
        .keyIdentifier(keyId)
        .disableKeyCaching()
        .buildAsyncClient();
  }

  @ParameterizedTest
  @ValueSource(strings = {ALG, "AZURE-KV-AES-256-GCM-SHA384"})
  void seal_open_round_trip_against_real_key_vault(String alg) {
    var key =
        new KeyConfig(
            "live",
            alg,
            System.getenv("BULLA_AZURE_KEY"),
            KeyState.ACTIVE,
            Optional.empty(),
            List.of(),
            KeySettings.of(Map.of()));
    // Found with ServiceLoader.
    var bulla = Bulla.builder().key(key).build();
    var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();

    assertThat(bulla.opener(Kind.raw()).open(CTX, Envelope.fromBytes(envelope)).value())
        .isEqualTo(PLAINTEXT);
  }

  @Test
  void a_slot_moved_to_another_envelope_is_refused_generically() {
    var ref = ref(System.getenv("BULLA_AZURE_KEY"));
    var fields = wrapper.newKwk(ref, bind(1)).fields();
    var other = bind(2);

    assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, other))
        .isExactlyInstanceOf(RefusedException.class)
        .hasNoCause();
  }

  /** A slot sealed by an older version, as before a rotation, opens with that version. */
  @Test
  void a_slot_sealed_by_a_version_before_a_rotation_still_opens() {
    var kid = System.getenv("BULLA_AZURE_KEY");
    var old = optionalEnv("BULLA_AZURE_OLD_VERSION");
    var ref = ref(kid);
    assertThat(wrapper.newKwk(ref, bind(5)).keyVersion()).isPresent().get().isNotEqualTo(old);
    var kwk = new byte[32];
    new SecureRandom().nextBytes(kwk);
    var sealed =
        direct(kid + "/" + old)
            .encrypt(EncryptParameters.createA256GcmParameters(kwk, bind(5).bytes()))
            .block();
    var fields =
        Fields.of(
            Map.of(
                "version", old.getBytes(UTF_8),
                "iv", sealed.getIv(),
                "tag", sealed.getAuthenticationTag(),
                "ciphertext", sealed.getCipherText()));

    var recovered = wrapper.recoverKwk(ref, fields, bind(5));

    assertThat(recovered.kwk().bytes()).isEqualTo(kwk);
    assertThat(recovered.keyVersion()).contains(old);
  }

  @Test
  void a_disabled_key_is_key_unusable_on_seal_and_open() {
    var kid = optionalEnv("BULLA_AZURE_DISABLED_KEY");
    var ref = ref(kid);
    var bind = bind(1);
    var current = direct(kid).getKey().block().getId();
    var version = current.substring(current.lastIndexOf('/') + 1);
    var fields =
        Fields.of(
            Map.of(
                "version", version.getBytes(UTF_8),
                "iv", new byte[12],
                "tag", new byte[16],
                "ciphertext", new byte[32]));

    assertThatThrownBy(() -> wrapper.newKwk(ref, bind))
        .isExactlyInstanceOf(KeyUnusableException.class)
        .cause()
        .isInstanceOf(HttpResponseException.class)
        .hasMessageContaining("KeyDisabled");
    assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
        .isExactlyInstanceOf(KeyUnusableException.class)
        .cause()
        .hasMessageContaining("KeyDisabled");
  }
}
