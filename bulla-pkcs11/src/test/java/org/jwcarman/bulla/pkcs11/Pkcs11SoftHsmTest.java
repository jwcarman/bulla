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
package org.jwcarman.bulla.pkcs11;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.security.AuthProvider;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.Security;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.IntStream;
import javax.security.auth.login.LoginException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.ConfigurationException;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyState;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Refreshed;
import org.jwcarman.bulla.RefusedException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;

/** Bulla against a real PKCS#11 token: a throwaway SoftHSM2 token, see {@link SoftHsm}. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class Pkcs11SoftHsmTest {

  private static final Context CTX = Context.of("table", "pkcs11-test", "id", "1");
  private static final byte[] PLAINTEXT = "bulla pkcs11 test".getBytes(UTF_8);
  private static final int DETACHED_BODY_PREFIX = 6;
  private static final String LOCAL_SECRET = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

  private static SoftHsm hsm;

  @BeforeAll
  static void token() throws IOException, GeneralSecurityException {
    hsm = SoftHsm.token();
  }

  private static Bulla bulla(KeyConfig key) {
    return Bulla.builder().key(key).build();
  }

  private static KeyRef ref(String keyLabel) {
    return new KeyRef(
        "hsm", SoftHsm.ALG, "hsm-kid", KeySettings.of(hsm.settings(keyLabel, SoftHsm.PIN)));
  }

  @Nested
  class Envelopes {

    @Test
    void round_trip() {
      var bulla = bulla(hsm.config("hsm"));

      var opened =
          bulla
              .opener(Kind.raw())
              .openDetailed(
                  CTX, Envelope.fromBytes(bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes()));

      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.openedBy().keyName()).isEqualTo("hsm");
      assertThat(opened.openedBy().keyVersion()).isEmpty();
    }

    @Test
    void sha384_round_trip() {
      var config = hsm.config("hsm", SoftHsm.KEY_384, SoftHsm.PIN);
      var key =
          new KeyConfig(
              "hsm",
              SoftHsm.ALG_384,
              "hsm-kid",
              KeyState.ACTIVE,
              Optional.empty(),
              List.of(),
              config.settings());
      var bulla = bulla(key);

      var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();

      assertThat(bulla.opener(Kind.raw()).openDetailed(CTX, Envelope.fromBytes(envelope)).value())
          .isEqualTo(PLAINTEXT);
      assertThat(Envelope.fromBytes(envelope).header().slots().getFirst().alg())
          .isEqualTo(SoftHsm.ALG_384);
    }

    @Test
    void the_slot_holds_one_32_byte_salt() {
      var envelope = bulla(hsm.config("hsm")).sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();

      var slot = Envelope.fromBytes(envelope).header().slots().getFirst();

      assertThat(slot.alg()).isEqualTo(SoftHsm.ALG);
      assertThat(slot.fields())
          .singleElement()
          .satisfies(field -> {
            assertThat(field.name()).isEqualTo("salt");
            assertThat(field.length()).isEqualTo(32);
          });
    }

    @Test
    void streaming_round_trip() throws IOException {
      var bulla = bulla(hsm.config("hsm"));
      var large = new byte[300_000];
      new SecureRandom().nextBytes(large);
      var sealed = new ByteArrayOutputStream();

      try (var out = bulla.streamSealer(Kind.raw()).sealing(CTX, sealed)) {
        out.write(large);
        out.finish();
      }
      byte[] opened;
      try (var in =
          bulla
              .streamOpener(Kind.raw())
              .opening(CTX, new ByteArrayInputStream(sealed.toByteArray()))) {
        opened = in.readAllBytes();
      }

      assertThat(opened).isEqualTo(large);
    }

    @Test
    void rewrap_from_a_local_key_keeps_the_body() {
      var local = KeyConfig.local("local", "local-kid", LOCAL_SECRET);
      var bulla = Bulla.builder().key(local).key(hsm.config("hsm")).sealKeys("hsm").build();
      var sealer = Bulla.builder().key(local).build();
      var plaintext = new byte[10_000];
      new SecureRandom().nextBytes(plaintext);
      // An unsigned body is all frames, and its length depends only on the plaintext's. A
      // detached body container is magic(4) | dataVersion u8 | form u8 | body (format spec).
      var bodyLength =
          sealer.streamSealer(Kind.raw()).sealDetached(CTX, plaintext).body().length
              - DETACHED_BODY_PREFIX;
      var before = sealer.sealer(Kind.raw()).seal(CTX, plaintext).bytes();

      var refreshed = bulla.refresher(Kind.raw()).refresh(CTX, Envelope.fromBytes(before));

      assertThat(refreshed).isInstanceOf(Refreshed.Updated.class);
      var after = ((Refreshed.Updated<Envelope>) refreshed).value().bytes();

      assertThat(bodyLength).isGreaterThan(plaintext.length);
      assertThat(tail(after, bodyLength)).isEqualTo(tail(before, bodyLength));
      assertThat(Arrays.copyOf(after, after.length - bodyLength))
          .isNotEqualTo(Arrays.copyOf(before, before.length - bodyLength));
      assertThat(Envelope.fromBytes(after).header().slots())
          .singleElement()
          .satisfies(slot -> assertThat(slot.alg()).isEqualTo(SoftHsm.ALG));
      assertThat(
              bulla(hsm.config("hsm"))
                  .opener(Kind.raw())
                  .openDetailed(CTX, Envelope.fromBytes(after))
                  .value())
          .isEqualTo(plaintext);
    }

    @Test
    void a_tampered_salt_is_refused_generically() {
      var salt = new byte[32];
      Arrays.fill(salt, (byte) 0x5a);
      var fixed =
          new SecureRandom() {
            @Override
            public void nextBytes(byte[] bytes) {
              System.arraycopy(salt, 0, bytes, 0, bytes.length);
            }
          };
      var bulla =
          Bulla.builder()
              .keyWrapper(
                  new Pkcs11KeyWrapper.Sha256(ref -> TokenKey.open(ref, Prf.HMAC_SHA256), fixed))
              .key(hsm.config("hsm"))
              .build();
      var envelope = bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes();
      var at = indexOf(envelope, salt);
      assertThat(at).isNotNegative();
      envelope[at + 7] ^= 0x01;

      Envelope envelopeEnv = Envelope.fromBytes(envelope);
      var rawOpener = bulla.opener(Kind.raw());
      assertThatThrownBy(() -> rawOpener.openDetailed(CTX, envelopeEnv))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void another_key_under_the_same_kid_is_refused_generically() {
      var envelope = bulla(hsm.config("hsm")).sealer(Kind.raw()).seal(CTX, PLAINTEXT);
      var other = bulla(hsm.config("hsm", SoftHsm.OTHER_KEY, SoftHsm.PIN));

      var rawOpener = other.opener(Kind.raw());
      assertThatThrownBy(() -> rawOpener.openDetailed(CTX, envelope))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void parallel_opens() throws Exception {
      var bulla = bulla(hsm.config("hsm"));
      var envelopes =
          IntStream.range(0, 64)
              .mapToObj(i -> bulla.sealer(Kind.raw()).seal(CTX, new byte[] {(byte) i}).bytes())
              .toList();
      List<Callable<byte[]>> opens = new ArrayList<>();
      var rawOpener = bulla.opener(Kind.raw());
      for (int round = 0; round < 4; round++) {
        envelopes.forEach(envelope ->
            opens.add(() -> rawOpener.openDetailed(CTX, Envelope.fromBytes(envelope)).value()));
      }

      List<Future<byte[]>> results;
      try (ExecutorService pool = Executors.newFixedThreadPool(16)) {
        results = pool.invokeAll(opens);
      }

      for (int i = 0; i < results.size(); i++) {
        assertThat(results.get(i).get()).containsExactly((byte) (i % envelopes.size()));
      }
    }
  }

  @Nested
  class Provider_isolation {

    @Test
    void the_provider_is_never_registered() {
      var before = List.of(Security.getProviders());

      var bulla = bulla(hsm.config("isolated"));
      bulla
          .opener(Kind.raw())
          .openDetailed(
              CTX, Envelope.fromBytes(bulla.sealer(Kind.raw()).seal(CTX, PLAINTEXT).bytes()));

      assertThat(List.of(Security.getProviders())).isEqualTo(before);
      assertThat(Security.getProvider("SunPKCS11-Bulla")).isNull();
    }
  }

  @Nested
  class Startup {

    @Test
    void a_wrong_key_label_is_a_clear_startup_error() {
      var config = hsm.config("hsm", "no-such-key", SoftHsm.PIN);

      assertThatThrownBy(() -> bulla(config))
          .isInstanceOf(ConfigurationException.class)
          .hasMessage("key 'hsm': the token has no secret key with the key-label");
    }

    @Test
    void a_wrong_pin_is_a_clear_startup_error_without_the_pin() {
      var wrongPin = "wrong-pin-90210";
      var config = hsm.config("hsm", hsm.pinTestSlot, SoftHsm.KEY, wrongPin);

      assertThatThrownBy(() -> bulla(config))
          .isInstanceOf(ConfigurationException.class)
          .hasMessage("key 'hsm': the token refused the pin")
          .satisfies(e -> assertThat(stackTrace(e)).doesNotContain(wrongPin, SoftHsm.PIN));
    }

    @Test
    void a_key_that_cannot_hmac_is_a_clear_startup_error() {
      var config = hsm.config("hsm", SoftHsm.AES_KEY, SoftHsm.PIN);

      assertThatThrownBy(() -> bulla(config))
          .isInstanceOf(ConfigurationException.class)
          .hasMessageStartingWith("key 'hsm': the token refused HMAC-SHA256 with the key-label key")
          .hasStackTraceContaining("CKR_KEY_TYPE_INCONSISTENT");
    }

    @Test
    void a_key_too_short_for_hmac_sha384_is_a_clear_startup_error() {
      var settings = hsm.config("hsm", SoftHsm.KEY, SoftHsm.PIN).settings();
      var config =
          new KeyConfig(
              "hsm",
              SoftHsm.ALG_384,
              "hsm-kid",
              KeyState.ACTIVE,
              Optional.empty(),
              List.of(),
              settings);

      assertThatThrownBy(() -> bulla(config))
          .isInstanceOf(ConfigurationException.class)
          .hasMessageStartingWith(
              "key 'hsm': the token refused HMAC-SHA384 with the key-label key: the token must"
                  + " offer CKM_SHA384_HMAC");
    }

    @Test
    void a_slot_without_a_token_is_a_clear_startup_error() {
      var settings = new HashMap<>(hsm.settings(SoftHsm.KEY, SoftHsm.PIN));
      settings.put("slot", "4242");
      var ref = new KeyRef("hsm", SoftHsm.ALG, "hsm-kid", KeySettings.of(settings));

      assertThatThrownBy(() -> TokenKey.open(ref, Prf.HMAC_SHA256))
          .isInstanceOf(ConfigurationException.class)
          .hasMessage("the PKCS#11 library could not be loaded, or its slot 4242 opened");
    }
  }

  @Nested
  class Token_state {

    @Test
    void logouts_are_unavailable_then_recover_on_the_same_provider() throws LoginException {
      var before = List.of(Security.getProviders());
      var opened = new ArrayList<TokenKey>();
      var wrapper =
          new Pkcs11KeyWrapper.Sha256(
              ref -> {
                var key = TokenKey.open(ref, Prf.HMAC_SHA256);
                opened.add(key);
                return key;
              },
              new SecureRandom());
      var ref = ref(SoftHsm.KEY);
      var bind = BindHash.of(SoftHsm.range(0x20));
      wrapper.validate(ref);
      var created = wrapper.newKwk(ref, bind);
      Fields fields = created.fields();
      var provider = (AuthProvider) opened.getFirst().provider();

      for (int cycle = 0; cycle < 200; cycle++) {
        provider.logout();

        assertThatThrownBy(() -> wrapper.recoverKwk(ref, fields, bind))
            .isExactlyInstanceOf(KeyServiceUnavailableException.class);
        assertThat(wrapper.recoverKwk(ref, fields, bind).kwk().bytes())
            .isEqualTo(created.kwk().bytes());
      }

      assertThat(opened)
          .singleElement()
          .satisfies(key -> assertThat(key.provider()).isSameAs(provider));
      assertThat(List.of(Security.getProviders())).isEqualTo(before);
    }

    @Test
    void a_pin_the_token_refuses_after_a_logout_is_never_tried_again()
        throws GeneralSecurityException {
      var good = TokenKey.open(ref(SoftHsm.KEY), Prf.HMAC_SHA256);
      // The token is logged in, so a wrong pin passes startup (see the docs): PKCS#11 login
      // belongs to the process. It is first checked when the login is lost.
      var stale =
          TokenKey.open(
              new KeyRef(
                  "stale",
                  SoftHsm.ALG,
                  "stale-kid",
                  KeySettings.of(hsm.settings(SoftHsm.KEY, "stale-pin-1999"))),
              Prf.HMAC_SHA256);
      var message = new byte[1];
      ((AuthProvider) good.provider()).logout();

      assertThatThrownBy(() -> stale.hmac(message)).isInstanceOf(GeneralSecurityException.class);
      assertThatThrownBy(() -> stale.hmac(message))
          .hasMessage("the key could not be found again on the token")
          .hasRootCauseMessage("CKR_PIN_INCORRECT");
      assertThatThrownBy(() -> stale.hmac(message))
          .hasMessage("the token refused the pin; fix it and restart");
      assertThatThrownBy(() -> good.hmac(message)).isInstanceOf(GeneralSecurityException.class);
      assertThat(good.hmac(message)).hasSize(32);
    }
  }

  @Nested
  class Known_answer {

    @Test
    void the_token_derives_the_same_kwk_as_the_jdk() {
      var salt = SoftHsm.range(0x40);
      var bind = BindHash.of(SoftHsm.range(0xb0));
      var fields = Fields.of(Map.of("salt", salt));
      var ref = ref(SoftHsm.KAT_KEY);
      var token = new Pkcs11KeyWrapper.Sha256();
      token.validate(ref);
      var jdk =
          new Pkcs11KeyWrapper.Sha256(
              _ -> Pkcs11KeyWrapperTest.localKey(SoftHsm.KAT_KEY_BYTES), new SecureRandom());
      jdk.validate(ref);
      var onToken = token.recoverKwk(ref, fields, bind).kwk().bytes();
      var local = jdk.recoverKwk(ref, fields, bind).kwk().bytes();

      assertThat(onToken).isEqualTo(local);
      assertThat(HexFormat.of().formatHex(onToken)).isEqualTo(Pkcs11KeyWrapperTest.KAT_KWK);
    }

    @Test
    void the_token_derives_the_sha384_kwk_the_jdk_hmac_sha384_computes()
        throws GeneralSecurityException {
      var salt = SoftHsm.range(0x40);
      var bind = new byte[48];
      Arrays.fill(bind, (byte) 0xb0);
      var fields = Fields.of(Map.of("salt", salt));
      var ref =
          new KeyRef(
              "hsm",
              SoftHsm.ALG_384,
              "hsm-kid",
              KeySettings.of(hsm.settings(SoftHsm.KAT_KEY_384, SoftHsm.PIN)));
      var token = new Pkcs11KeyWrapper.Sha384();
      token.validate(ref);

      var onToken = token.recoverKwk(ref, fields, BindHash.of(bind)).kwk().bytes();

      assertThat(onToken)
          .isEqualTo(Pkcs11KeyWrapperTest.expectedSha384Kwk(SoftHsm.KAT_KEY_384_BYTES, salt, bind));
    }
  }

  private static String stackTrace(Throwable e) {
    var text = new StringWriter();
    e.printStackTrace(new PrintWriter(text));
    return text.toString();
  }

  private static byte[] tail(byte[] bytes, int length) {
    return Arrays.copyOfRange(bytes, bytes.length - length, bytes.length);
  }

  private static int indexOf(byte[] haystack, byte[] needle) {
    for (int i = 0; i + needle.length <= haystack.length; i++) {
      if (Arrays.equals(haystack, i, i + needle.length, needle, 0, needle.length)) {
        return i;
      }
    }
    return -1;
  }
}
