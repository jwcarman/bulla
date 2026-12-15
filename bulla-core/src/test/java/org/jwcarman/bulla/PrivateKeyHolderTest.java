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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.jwcarman.bulla.ConfigFixtures.pair;
import static org.jwcarman.bulla.ConfigFixtures.rawPublic;
import static org.jwcarman.bulla.ConfigFixtures.seed;
import static org.jwcarman.bulla.ConfigFixtures.verifyOnly;

import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import org.jwcarman.bulla.spi.SignatureScheme;

/** Keys and signers whose private key a {@code PrivateKeyHolder} holds, end to end. */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class PrivateKeyHolderTest {

  private static final Context CTX = Context.of("table", "t");
  private static final byte[] PLAINTEXT = "held".getBytes(UTF_8);
  private static final KeyPair KEM = pair("ML-KEM-768");
  private static final KeyPair DSA = pair("ML-DSA-65");
  private static final String KEM_REF = "local:kem";
  private static final String DSA_REF = "local:dsa";

  private final LocalKeyHolder holder = new LocalKeyHolder().hold(KEM_REF, KEM).hold(DSA_REF, DSA);

  private static String b64(byte[] bytes) {
    return Base64.getEncoder().encodeToString(bytes);
  }

  private static KeyConfig writerOnlyKem() {
    return KeyConfig.mlKemWriterOnly("kem", KeyAlgs.ML_KEM_768, "kem-1", b64(rawPublic(KEM)));
  }

  private static KeyConfig heldKem() {
    return KeyConfig.mlKemHeld("kem", KeyAlgs.ML_KEM_768, "kem-1", b64(rawPublic(KEM)), KEM_REF);
  }

  private static Identity heldSigner(Optional<byte[]> privateKey) {
    return Identity.of(
        "writer",
        new IdentityKey(
            "writer-sid", "ML-DSA-65", rawPublic(DSA), privateKey, Optional.of(DSA_REF)));
  }

  private BullaBuilder sealer() {
    return Bulla.builder()
        .deployment("prod")
        .key(writerOnlyKem())
        .signer(heldSigner(Optional.empty()))
        .sealSigner("writer")
        .privateKeyHolder(holder);
  }

  private BullaBuilder reader(KeyConfig key) {
    return Bulla.builder()
        .deployment("prod")
        .openOnly()
        .key(key)
        .verifier(verifyOnly("writer", "writer-sid", "ML-DSA-65", DSA))
        .privateKeyHolder(holder);
  }

  @Test
  void a_held_signer_and_a_writer_only_key_seal_what_a_held_key_opens() {
    var envelope = Ops.seal(sealer().build(), PLAINTEXT, CTX).bytes();

    var opened = Ops.open(reader(heldKem()).build(), Envelope.fromBytes(envelope), CTX);

    assertThat(opened.value()).isEqualTo(PLAINTEXT);
  }

  @Test
  void a_keys_holder_is_resolved_once_at_startup_and_not_again_on_open() {
    var envelope = Ops.seal(sealer().build(), PLAINTEXT, CTX).bytes();
    var counting = new CountingHolder(holder);
    var reader =
        Bulla.builder()
            .deployment("prod")
            .openOnly()
            .key(heldKem())
            .verifier(verifyOnly("writer", "writer-sid", "ML-DSA-65", DSA))
            .privateKeyHolder(counting)
            .build();
    var lookups = counting.lookups.get();

    Ops.open(reader, Envelope.fromBytes(envelope), CTX);
    Ops.open(reader, Envelope.fromBytes(envelope), CTX);

    assertThat(lookups).isEqualTo(1);
    assertThat(counting.lookups).hasValue(1);
  }

  @Test
  void a_key_reference_no_holder_holds_is_refused_naming_the_key() {
    var builder = Bulla.builder().deployment("prod").openOnly().key(heldKem());

    assertThatThrownBy(builder::build)
        .isExactlyInstanceOf(ConfigurationException.class)
        .hasMessageStartingWith("key 'kem': private-key-ref is not held");
  }

  @Test
  void an_add_on_key_wrapper_is_handed_the_holder_of_its_keys_reference() {
    var described = new ArrayList<KeyRef>();
    var wrapper =
        StubKeyWrapper.describing(
            "ADD-ON",
            ref -> {
              described.add(ref);
              return "";
            });
    var key =
        new KeyConfig(
            "add-on",
            "ADD-ON",
            "add-on-1",
            KeyState.ACTIVE,
            Optional.empty(),
            List.of(),
            KeySettings.of(Map.of("private-key-ref", KEM_REF)));
    var bulla =
        Bulla.builder()
            .deployment("prod")
            .openOnly()
            .keyWrapper(wrapper)
            .key(key)
            .privateKeyHolder(holder)
            .build();

    bulla.summary();

    assertThat(wrapper.validated().getFirst().privateKeyHolder()).containsSame(holder);
    assertThat(described.getFirst().privateKeyHolder()).containsSame(holder);
  }

  @Test
  void a_key_without_a_reference_is_handed_no_holder() {
    var wrapper = new StubKeyWrapper("ADD-ON");
    var key =
        new KeyConfig(
            "add-on",
            "ADD-ON",
            "add-on-1",
            KeyState.ACTIVE,
            Optional.empty(),
            List.of(),
            KeySettings.of(Map.of()));

    Bulla.builder()
        .deployment("prod")
        .openOnly()
        .keyWrapper(wrapper)
        .key(key)
        .privateKeyHolder(holder)
        .build();

    assertThat(wrapper.validated().getFirst().privateKeyHolder()).isEmpty();
  }

  @Test
  void a_local_private_key_opens_what_a_held_signer_signed() {
    var envelope = Ops.seal(sealer().build(), PLAINTEXT, CTX).bytes();
    var local =
        KeyConfig.mlKem(
            "kem",
            KeyAlgs.ML_KEM_768,
            "kem-1",
            b64(rawPublic(KEM)),
            b64(KEM.getPrivate().getEncoded()));

    assertThat(Ops.open(reader(local).build(), Envelope.fromBytes(envelope), CTX).value())
        .isEqualTo(PLAINTEXT);
  }

  @Test
  void a_signer_with_both_private_key_settings_is_refused() {
    var builder =
        Bulla.builder()
            .deployment("prod")
            .key(ConfigFixtures.local("a"))
            .signer(heldSigner(Optional.of(seed(DSA))))
            .privateKeyHolder(holder);

    assertThatThrownBy(builder::build)
        .isInstanceOf(ConfigurationException.class)
        .hasMessage(
            "signer 'writer': key 'writer-sid': set private-key or private-key-ref, not both");
  }

  @Test
  void a_signer_reference_no_holder_holds_is_refused_naming_the_signer() {
    var builder =
        Bulla.builder()
            .deployment("prod")
            .key(ConfigFixtures.local("a"))
            .signer(heldSigner(Optional.empty()));

    assertThatThrownBy(builder::build)
        .isInstanceOf(ConfigurationException.class)
        .hasMessageStartingWith("signer 'writer': key 'writer-sid': private-key-ref is not held");
  }

  @Test
  void a_holder_that_cannot_sign_with_the_alg_is_refused() {
    var signer =
        Identity.of(
            "toy",
            new IdentityKey(
                "toy-sid", "TOY", new byte[32], Optional.empty(), Optional.of(DSA_REF)));
    var builder =
        Bulla.builder()
            .deployment("prod")
            .key(ConfigFixtures.local("a"))
            .signatureScheme(new ToyScheme("TOY", 64))
            .signer(signer)
            .privateKeyHolder(holder);

    assertThatThrownBy(builder::build)
        .isInstanceOf(ConfigurationException.class)
        .hasMessage("signer 'toy': key 'toy-sid': private-key-ref cannot sign with TOY")
        .cause()
        .hasMessage("cannot sign with TOY");
  }

  @Test
  void a_key_service_unreachable_when_the_signer_is_made_is_reported_as_such_with_its_cause() {
    var failure = new KeyServiceUnavailableException("writer", new IllegalStateException("down"));
    holder.failSigner(failure);
    var builder = sealer();

    assertThatThrownBy(builder::build)
        .isExactlyInstanceOf(ConfigurationException.class)
        .hasMessage(
            "signer 'writer': key 'writer-sid': private-key-ref could not be checked: the key service was"
                + " unreachable at startup")
        .hasCause(failure);
  }

  @Test
  void a_held_signing_key_of_another_pair_is_refused() {
    var other = new LocalKeyHolder().hold(DSA_REF, pair("ML-DSA-65"));
    var builder =
        Bulla.builder()
            .deployment("prod")
            .key(ConfigFixtures.local("a"))
            .signer(heldSigner(Optional.empty()))
            .privateKeyHolder(other);

    assertThatThrownBy(builder::build)
        .isInstanceOf(ConfigurationException.class)
        .hasMessage("signer 'writer': key 'writer-sid': private-key-ref does not match public-key")
        .hasNoCause();
  }

  @Test
  void a_key_service_unreachable_at_startup_is_reported_as_such_with_its_cause() {
    var failure = new KeyServiceUnavailableException("writer", new IllegalStateException("down"));
    holder.fail(failure);
    var builder = sealer();

    assertThatThrownBy(builder::build)
        .isExactlyInstanceOf(ConfigurationException.class)
        .hasMessage(
            "signer 'writer': key 'writer-sid': private-key-ref could not be checked: the key service was"
                + " unreachable at startup")
        .hasCause(failure);
  }

  @Test
  void a_holder_refusing_to_sign_at_startup_is_named_with_its_cause() {
    var failure = new KeyUnusableException("writer", new IllegalStateException("denied"));
    holder.fail(failure);
    var builder = sealer();

    assertThatThrownBy(builder::build)
        .isExactlyInstanceOf(ConfigurationException.class)
        .hasMessage(
            "signer 'writer': key 'writer-sid': private-key-ref could not be checked: KeyUnusableException")
        .hasCause(failure);
  }

  @Test
  void a_holder_failing_to_sign_reaches_the_sealer() {
    var bulla = sealer().build();
    var failure = new KeyServiceUnavailableException("writer", new IllegalStateException("down"));
    holder.fail(failure);

    assertThatThrownBy(() -> Ops.seal(bulla, PLAINTEXT, CTX).bytes()).isSameAs(failure);
  }

  @Test
  void a_null_holder_is_refused() {
    var builder = Bulla.builder();

    assertThatThrownBy(() -> builder.privateKeyHolder(null))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("holder");
  }

  /** Counts the lookups of a reference; serves them from {@code delegate}. */
  private static final class CountingHolder implements PrivateKeyHolder {

    private final PrivateKeyHolder delegate;
    private final AtomicInteger lookups = new AtomicInteger();

    private CountingHolder(PrivateKeyHolder delegate) {
      this.delegate = delegate;
    }

    @Override
    public boolean holds(String ref) {
      lookups.incrementAndGet();
      return delegate.holds(ref);
    }

    @Override
    public byte[] decapsulate(String keyName, String ref, byte[] ciphertext) {
      return delegate.decapsulate(keyName, ref, ciphertext);
    }

    @Override
    public SignatureScheme.Signer signer(
        String signerName, String ref, String alg, byte[] publicKey) {
      return delegate.signer(signerName, ref, alg, publicKey);
    }
  }
}
