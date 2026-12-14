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
package org.jwcarman.bulla.internal.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.GeneralSecurityException;
import java.util.Iterator;
import java.util.List;
import java.util.ServiceConfigurationError;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.Sneaky;
import org.jwcarman.bulla.StubKeyWrapper;
import org.jwcarman.bulla.ToyCipher;
import org.jwcarman.bulla.ToyScheme;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.crypto.JcaHash;
import org.jwcarman.bulla.spi.DataCipher;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.SignatureScheme;
import org.jwcarman.bulla.spi.SuiteHash;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class AlgorithmsTest {

  private static final Algorithms.Catalog NONE =
      new Algorithms.Catalog(List.of(), List.of(), List.of());
  private static final Algorithms.Names NAMED_NOTHING =
      new Algorithms.Names(Set.of(), Set.of(), Set.of());

  private static Algorithms.Discovery discovered(
      List<KeyWrapper> wrappers, List<DataCipher> ciphers, List<SignatureScheme> schemes) {
    return new Algorithms.Discovery(() -> wrappers, () -> ciphers, () -> schemes);
  }

  private static final Algorithms.Discovery NOTHING_DISCOVERED =
      discovered(List.of(), List.of(), List.of());

  private static Algorithms explicit(Algorithms.Catalog explicit) {
    return Algorithms.of(Algorithms.builtins(), NOTHING_DISCOVERED, explicit, NAMED_NOTHING);
  }

  private static Algorithms.Catalog ciphers(DataCipher... ciphers) {
    return new Algorithms.Catalog(List.of(), List.of(ciphers), List.of());
  }

  private static Algorithms.Names namedCiphers(String... ids) {
    return new Algorithms.Names(Set.of(), Set.of(ids), Set.of());
  }

  private static Algorithms.Discovery discoveredCiphers(DataCipher... ciphers) {
    return discovered(List.of(), List.of(ciphers), List.of());
  }

  @Nested
  class Built_ins {

    private final Algorithms algorithms = Algorithms.load(NONE, NAMED_NOTHING);

    /** Core never parses an id; this keeps the names honest about the hash each declares. */
    @Test
    void every_built_in_id_ends_in_the_hash_it_declares() {
      var builtins = Algorithms.builtins();

      assertThat(builtins.wrappers())
          .allSatisfy(wrapper -> assertThat(wrapper.alg()).endsWith(suffix(wrapper.hash())));
      assertThat(builtins.ciphers())
          .allSatisfy(cipher -> assertThat(cipher.id()).endsWith(suffix(cipher.hash())));
    }

    private static String suffix(SuiteHash hash) {
      return "-" + hash.name().replace("_", "");
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
          "LOCAL-HKDF-SHA256",
          "LOCAL-HKDF-SHA384",
          "ML-KEM-768-SHA256",
          "ML-KEM-1024-SHA256",
          "ML-KEM-1024-SHA384"
        })
    void key_wrappers_are_constructed_by_core(String alg) {
      assertThat(algorithms.wrapper(alg)).get().extracting(KeyWrapper::alg).isEqualTo(alg);
    }

    @ParameterizedTest
    @ValueSource(strings = {"AES-256-GCM-SHA256", "AES-256-GCM-SHA384", "ChaCha20-Poly1305-SHA256"})
    void data_ciphers_are_constructed_by_core(String id) {
      assertThat(algorithms.cipher(id)).get().extracting(CheckedCipher::id).isEqualTo(id);
      assertThat(algorithms.builtinCipher(id)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
    void signature_schemes_are_constructed_by_core(String alg) {
      assertThat(algorithms.scheme(alg)).get().extracting(SignatureScheme::alg).isEqualTo(alg);
    }

    @Test
    void the_built_in_cipher_ids_are_listed() {
      assertThat(algorithms.builtinCiphers())
          .containsExactlyInAnyOrder(
              "AES-256-GCM-SHA256", "AES-256-GCM-SHA384", "ChaCha20-Poly1305-SHA256");
      assertThat(algorithms.builtinCipher("XChaCha20-Poly1305")).isFalse();
    }

    @Test
    void unknown_ids_are_absent() {
      assertThat(algorithms.wrapper("AWS-KMS-AES-256-GCM-SHA256")).isEmpty();
      assertThat(algorithms.cipher("XChaCha20-Poly1305")).isEmpty();
      assertThat(algorithms.scheme("SLH-DSA-SHA2-128s")).isEmpty();
    }
  }

  @Nested
  class Optional_modules {

    @ParameterizedTest
    @CsvSource({
      "AWS-KMS-AES-256-GCM-SHA256, bulla-aws-kms",
      "AWS-KMS-AES-256-GCM-SHA384, bulla-aws-kms",
      "GCP-KMS-AES-256-GCM-SHA256, bulla-gcp-kms",
      "GCP-KMS-AES-256-GCM-SHA384, bulla-gcp-kms",
      "AZURE-KV-AES-256-GCM-SHA256, bulla-azure-keyvault",
      "AZURE-KV-AES-256-GCM-SHA384, bulla-azure-keyvault",
      "OPENBAO-AES-256-GCM-SHA256, bulla-openbao",
      "OPENBAO-AES-256-GCM-SHA384, bulla-openbao",
      "OPENBAO-CHACHA20-POLY1305-SHA256, bulla-openbao",
      "X-WING-DRAFT-11-SHA256, bulla-bouncycastle",
      "HQC-128-20261012-SHA256, bulla-bouncycastle",
      "HQC-192-20261012-SHA256, bulla-bouncycastle",
      "HQC-256-20261012-SHA256, bulla-bouncycastle",
      "PKCS11-SP800-108-HMAC-SHA256, bulla-pkcs11",
      "PKCS11-SP800-108-HMAC-SHA384, bulla-pkcs11"
    })
    void are_named_for_their_algs(String alg, String module) {
      assertThat(Algorithms.moduleFor(alg)).contains(module);
    }

    @Test
    void core_algs_need_no_module() {
      assertThat(Algorithms.moduleFor("LOCAL-HKDF-SHA256")).isEmpty();
    }

    @Test
    void slh_dsa_schemes_are_named_for_their_module() {
      assertThat(Algorithms.schemeModuleFor("SLH-DSA-SHAKE-256f")).contains("bulla-bouncycastle");
    }

    @Test
    void scheme_modules_are_kept_apart_from_key_algs() {
      assertThat(Algorithms.schemeModuleFor("ML-DSA-65")).isEmpty();
      assertThat(Algorithms.schemeModuleFor("AWS-KMS-AES-256-GCM-SHA256")).isEmpty();
      assertThat(Algorithms.moduleFor("SLH-DSA-SHA2-128s")).isEmpty();
    }
  }

  @Nested
  class Explicit_registration {

    @Test
    void supplies_an_add_on_of_each_kind() {
      var wrapper = new StubKeyWrapper("AWS-KMS-AES-256-GCM-SHA256");
      var cipher = ToyCipher.wide("TOY-CIPHER");
      var scheme = new ToyScheme("TOY-SIG", 100);
      var algorithms =
          explicit(new Algorithms.Catalog(List.of(wrapper), List.of(cipher), List.of(scheme)));

      assertThat(algorithms.wrapper("AWS-KMS-AES-256-GCM-SHA256")).containsSame(wrapper);
      assertThat(algorithms.cipher("TOY-CIPHER"))
          .get()
          .extracting(CheckedCipher::cipher)
          .isSameAs(cipher);
      assertThat(algorithms.scheme("TOY-SIG")).containsSame(scheme);
      assertThat(algorithms.builtinCipher("TOY-CIPHER")).isFalse();
    }

    @Test
    void a_wrapper_hash_is_read_once_at_registration() {
      var wrapper = StubKeyWrapper.hashing("AWS-KMS-AES-256-GCM-SHA256", SuiteHash.SHA_384);
      var algorithms = explicit(new Algorithms.Catalog(List.of(wrapper), List.of(), List.of()));

      assertThat(algorithms.wrapperHash("AWS-KMS-AES-256-GCM-SHA256")).isEqualTo(JcaHash.SHA_384);
      assertThat(algorithms.wrapperHash("LOCAL-HKDF-SHA256")).isEqualTo(JcaHash.SHA_256);
      assertThat(algorithms.wrapperHash("NONE")).isNull();
    }

    @Test
    void a_wrapper_that_declares_no_hash_is_refused() {
      var catalog =
          new Algorithms.Catalog(
              List.of(StubKeyWrapper.hashing("AWS-KMS-AES-256-GCM-SHA256", null)),
              List.of(),
              List.of());
      var builtins = Algorithms.builtins();

      assertThatThrownBy(() -> Algorithms.of(builtins, NOTHING_DISCOVERED, catalog, NAMED_NOTHING))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "key wrapper AWS-KMS-AES-256-GCM-SHA256 ("
                  + StubKeyWrapper.class.getName()
                  + "): hash must not be null")
          .hasNoCause();
    }

    @Test
    void two_with_one_id_are_refused() {
      var catalog = ciphers(ToyCipher.wide("TOY"), ToyCipher.wide("TOY"));
      var builtins = Algorithms.builtins();

      assertThatThrownBy(() -> Algorithms.of(builtins, NOTHING_DISCOVERED, catalog, NAMED_NOTHING))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "data cipher TOY is registered twice (org.jwcarman.bulla.ToyCipher and"
                  + " org.jwcarman.bulla.ToyCipher)")
          .hasNoCause();
    }

    @ParameterizedTest
    @CsvSource({
      "id, id",
      "sneaky-id, id",
      "key, key length",
      "hash, hash",
      "sneaky-key, key length",
      "nonce, nonce length",
      "tag, tag length"
    })
    void a_cipher_getter_that_throws_is_refused_naming_the_class(String getter, String what) {
      var catalog = ciphers(new Broken(getter));
      var builtins = Algorithms.builtins();

      assertThatThrownBy(() -> Algorithms.of(builtins, NOTHING_DISCOVERED, catalog, NAMED_NOTHING))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("data cipher " + Broken.class.getName() + " failed to report its " + what)
          .hasNoCause();
    }

    @Test
    void a_cipher_that_declares_no_hash_is_refused() {
      var catalog = ciphers(new Broken("null-hash"));
      var builtins = Algorithms.builtins();

      assertThatThrownBy(() -> Algorithms.of(builtins, NOTHING_DISCOVERED, catalog, NAMED_NOTHING))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("data cipher BROKEN (" + Broken.class.getName() + "): hash must not be null")
          .hasNoCause();
    }

    @Test
    void a_scheme_whose_maximum_signature_length_throws_is_refused_naming_the_class() {
      var catalog = new Algorithms.Catalog(List.of(), List.of(), List.of(new BrokenScheme()));
      var builtins = Algorithms.builtins();

      assertThatThrownBy(() -> Algorithms.of(builtins, NOTHING_DISCOVERED, catalog, NAMED_NOTHING))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "signature scheme "
                  + BrokenScheme.class.getName()
                  + " failed to report its maximum signature length")
          .hasNoCause();
    }

    @Test
    void a_scheme_maximum_signature_length_is_read_once() {
      var scheme = new CountingScheme();
      var algorithms = explicit(new Algorithms.Catalog(List.of(), List.of(), List.of(scheme)));

      assertThat(algorithms.maxSignatureLength("COUNTED")).isEqualTo(10);
      assertThat(algorithms.maxSignatureLength("COUNTED")).isEqualTo(10);
      assertThat(scheme.reads).hasValue(1);
    }

    @Test
    void settles_two_discovered_add_ons_with_one_id() {
      var chosen = ToyCipher.wide("TOY");
      var algorithms =
          Algorithms.of(
              Algorithms.builtins(),
              discoveredCiphers(ToyCipher.wide("TOY"), ToyCipher.wide("TOY")),
              ciphers(chosen),
              namedCiphers("TOY"));

      assertThat(algorithms.cipher("TOY")).get().extracting(CheckedCipher::cipher).isSameAs(chosen);
    }
  }

  @Nested
  class Lazy_discovery {

    @Test
    void a_named_add_on_is_discovered() {
      var found = ToyCipher.wide("TOY");
      var algorithms =
          Algorithms.of(Algorithms.builtins(), discoveredCiphers(found), NONE, namedCiphers("TOY"));

      assertThat(algorithms.cipher("TOY")).get().extracting(CheckedCipher::cipher).isSameAs(found);
    }

    @Test
    void a_discovered_add_on_that_is_not_named_is_not_registered() {
      var algorithms =
          Algorithms.of(
              Algorithms.builtins(),
              discoveredCiphers(ToyCipher.wide("TOY"), ToyCipher.wide("OTHER")),
              NONE,
              namedCiphers("TOY"));

      assertThat(algorithms.cipher("OTHER")).isEmpty();
    }

    @Test
    void a_named_id_that_nobody_provides_is_absent() {
      var algorithms =
          Algorithms.of(Algorithms.builtins(), NOTHING_DISCOVERED, NONE, namedCiphers("NOPE"));

      assertThat(algorithms.cipher("NOPE")).isEmpty();
    }

    @Test
    void unnamed_add_on_is_never_instantiated() {
      var loads = new AtomicInteger();
      Supplier<Iterable<DataCipher>> failing =
          () -> {
            loads.incrementAndGet();
            return Lazy_discovery::failingIterator;
          };
      var discovery = new Algorithms.Discovery(List::of, failing, List::of);
      var builtins = Algorithms.builtins();
      var named =
          new Algorithms.Names(
              Set.of("LOCAL-HKDF-SHA256"), Set.of("AES-256-GCM-SHA256"), Set.of("ML-DSA-65"));

      assertThatCode(() -> Algorithms.of(builtins, discovery, NONE, named))
          .doesNotThrowAnyException();
      assertThat(loads).hasValue(0);
    }

    @Test
    void a_provider_that_cannot_be_loaded_fails_only_when_its_kind_is_needed() {
      Supplier<Iterable<DataCipher>> failing = () -> Lazy_discovery::failingIterator;
      var discovery = new Algorithms.Discovery(List::of, failing, List::of);
      var builtins = Algorithms.builtins();
      var named = namedCiphers("TOY");

      assertThatThrownBy(() -> Algorithms.of(builtins, discovery, NONE, named))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage("a data cipher could not be loaded")
          .hasNoCause();
    }

    private static Iterator<DataCipher> failingIterator() {
      throw new ServiceConfigurationError("constructor failed");
    }

    @Test
    void duplicate_add_on_fails_only_when_named() {
      var discovery =
          discoveredCiphers(ToyCipher.wide("TOY"), ToyCipher.wide("TOY"), ToyCipher.wide("OTHER"));
      var builtins = Algorithms.builtins();
      var named = namedCiphers("TOY");
      var namedOther = namedCiphers("OTHER");

      assertThatCode(() -> Algorithms.of(builtins, discovery, NONE, namedOther))
          .doesNotThrowAnyException();
      assertThatThrownBy(() -> Algorithms.of(builtins, discovery, NONE, named))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "more than one data cipher provides TOY; register one with dataCipher(...) to choose")
          .hasNoCause();
    }

    @Test
    void each_kind_is_discovered_when_named() {
      var wrapper = new StubKeyWrapper("AWS-KMS-AES-256-GCM-SHA256");
      var scheme = new ToyScheme("TOY-SIG", 10);
      var discovery = discovered(List.of(wrapper), List.of(), List.of(scheme));
      var named =
          new Algorithms.Names(Set.of("AWS-KMS-AES-256-GCM-SHA256"), Set.of(), Set.of("TOY-SIG"));

      var algorithms = Algorithms.of(Algorithms.builtins(), discovery, NONE, named);

      assertThat(algorithms.wrapper("AWS-KMS-AES-256-GCM-SHA256")).containsSame(wrapper);
      assertThat(algorithms.scheme("TOY-SIG")).containsSame(scheme);
    }
  }

  @Nested
  class Id_rules {

    static Stream<Arguments> builtinClaims() {
      return Stream.of(
          Arguments.of(
              new Algorithms.Catalog(
                  List.of(new StubKeyWrapper("LOCAL-HKDF-SHA256")), List.of(), List.of()),
              "key wrapper LOCAL-HKDF-SHA256 (org.jwcarman.bulla.StubKeyWrapper) clashes with the"
                  + " built-in LOCAL-HKDF-SHA256"),
          Arguments.of(
              ciphers(ToyCipher.wide("AES-256-GCM-SHA256")),
              "data cipher AES-256-GCM-SHA256 (org.jwcarman.bulla.ToyCipher) clashes with the built-in"
                  + " AES-256-GCM-SHA256"),
          Arguments.of(
              ciphers(ToyCipher.wide("aes-256-gcm-sha256")),
              "data cipher aes-256-gcm-sha256 (org.jwcarman.bulla.ToyCipher) clashes with the built-in"
                  + " AES-256-GCM-SHA256"),
          Arguments.of(
              ciphers(ToyCipher.wide("ML-DSA-65")),
              "data cipher ML-DSA-65 (org.jwcarman.bulla.ToyCipher) clashes with the built-in"
                  + " ML-DSA-65"),
          Arguments.of(
              new Algorithms.Catalog(List.of(), List.of(), List.of(new ToyScheme("ML-DSA-44", 10))),
              "signature scheme ML-DSA-44 (org.jwcarman.bulla.ToyScheme) clashes with the built-in"
                  + " ML-DSA-44"));
    }

    /** Built-in claims, and case-insensitive clashes between explicit add-ons. */
    @ParameterizedTest
    @MethodSource({"builtinClaims", "clashes"})
    void an_explicit_add_on_whose_id_clashes_is_refused(
        Algorithms.Catalog catalog, String message) {
      var builtins = Algorithms.builtins();

      assertThatThrownBy(() -> Algorithms.of(builtins, NOTHING_DISCOVERED, catalog, NAMED_NOTHING))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(message)
          .hasNoCause();
    }

    @Test
    void a_discovered_add_on_claiming_a_built_in_id_is_ignored_unless_named() {
      var builtins = Algorithms.builtins();
      var claim = ToyCipher.wide("chacha20-poly1305-sha256");
      var discovery =
          discoveredCiphers(
              ToyCipher.wide("ChaCha20-Poly1305-SHA256"), claim, ToyCipher.wide("TOY"));
      var named = namedCiphers("TOY");

      var algorithms = Algorithms.of(builtins, discovery, NONE, named);

      assertThat(algorithms.cipher("TOY")).isPresent();
      assertThat(algorithms.cipher("ChaCha20-Poly1305-SHA256"))
          .get()
          .extracting(CheckedCipher::cipher)
          .isNotSameAs(claim);
      assertThat(algorithms.cipher("chacha20-poly1305-sha256")).isEmpty();
    }

    @Test
    void a_discovered_add_on_claiming_a_built_in_id_is_refused_when_named() {
      var builtins = Algorithms.builtins();
      var discovery = discoveredCiphers(ToyCipher.wide("chacha20-poly1305-sha256"));
      var named = namedCiphers("chacha20-poly1305-sha256");

      assertThatThrownBy(() -> Algorithms.of(builtins, discovery, NONE, named))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "data cipher chacha20-poly1305-sha256 (org.jwcarman.bulla.ToyCipher) clashes with the"
                  + " built-in ChaCha20-Poly1305-SHA256")
          .hasNoCause();
    }

    @Test
    void an_unnamed_invalid_add_on_in_a_loaded_kind_is_ignored() {
      var builtins = Algorithms.builtins();
      var discovery =
          discoveredCiphers(
              ToyCipher.wide("has space"),
              ToyCipher.wide(null),
              new ToyCipher("SHORT", 1, 1, 1),
              new Broken("id"),
              new Broken("sneaky-id"),
              ToyCipher.wide("TOY"));
      var named = namedCiphers("TOY");

      var algorithms = Algorithms.of(builtins, discovery, NONE, named);

      assertThat(algorithms.cipher("TOY")).isPresent();
      assertThat(algorithms.cipher("SHORT")).isEmpty();
    }

    @Test
    void a_named_discovered_add_on_with_an_invalid_id_is_refused_naming_its_class() {
      var builtins = Algorithms.builtins();
      var discovery = discoveredCiphers(ToyCipher.wide("has space"));
      var named = namedCiphers("has space");

      assertThatThrownBy(() -> Algorithms.of(builtins, discovery, NONE, named))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "data cipher org.jwcarman.bulla.ToyCipher has an id that is not 1 to 64 characters"
                  + " of [A-Za-z0-9._+-]")
          .hasNoCause();
    }

    @Test
    void a_named_discovered_add_on_with_bad_lengths_is_refused() {
      var builtins = Algorithms.builtins();
      var discovery = discoveredCiphers(new ToyCipher("SHORT", 1, 12, 16));
      var named = namedCiphers("SHORT");

      assertThatThrownBy(() -> Algorithms.of(builtins, discovery, NONE, named))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "data cipher SHORT (org.jwcarman.bulla.ToyCipher): key length must be from 32 to 64 bytes")
          .hasNoCause();
    }

    static Stream<Arguments> clashes() {
      return Stream.of(
          Arguments.of(
              new Algorithms.Catalog(
                  List.of(), List.of(ToyCipher.wide("Toy")), List.of(new ToyScheme("TOY", 10))),
              "algorithm id TOY clashes with Toy; ids must be unique"),
          Arguments.of(
              ciphers(ToyCipher.wide("Toy"), ToyCipher.wide("TOY")),
              "algorithm id TOY clashes with Toy; ids must be unique"),
          Arguments.of(
              new Algorithms.Catalog(
                  List.of(new StubKeyWrapper("SAME")), List.of(ToyCipher.wide("SAME")), List.of()),
              "algorithm id SAME clashes with SAME; ids must be unique"));
    }

    static Stream<String> invalidIds() {
      return Stream.of("", "has space", "slash/no", "\u00E9", "x".repeat(65), null);
    }

    @ParameterizedTest
    @MethodSource("invalidIds")
    void an_id_outside_the_charset_or_length_is_refused(String id) {
      var catalog = ciphers(ToyCipher.wide(id));
      var builtins = Algorithms.builtins();

      assertThatThrownBy(() -> Algorithms.of(builtins, NOTHING_DISCOVERED, catalog, NAMED_NOTHING))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "data cipher org.jwcarman.bulla.ToyCipher has an id that is not 1 to 64 characters"
                  + " of [A-Za-z0-9._+-]")
          .hasNoCause();
    }

    @ParameterizedTest
    @ValueSource(strings = {"a", "A-z_0.9+x", "AEGIS-256"})
    void ids_in_the_charset_are_accepted(String id) {
      var catalog = ciphers(ToyCipher.wide(id));

      assertThat(explicit(catalog).cipher(id)).isPresent();
    }

    @Test
    void a_64_character_id_is_accepted() {
      var id = "x".repeat(64);

      assertThat(explicit(ciphers(ToyCipher.wide(id))).cipher(id)).isPresent();
    }
  }

  @Nested
  class Length_rules {

    @ParameterizedTest
    @CsvSource({"32, 12, 16", "64, 32, 32"})
    void lengths_at_the_bounds_are_accepted(int key, int nonce, int tag) {
      var catalog = ciphers(new ToyCipher("TOY", key, nonce, tag));

      assertThat(explicit(catalog).cipher("TOY"))
          .get()
          .extracting(CheckedCipher::tagLength)
          .isEqualTo(tag);
    }

    @ParameterizedTest
    @CsvSource({
      "31, 12, 16, 'data cipher TOY (org.jwcarman.bulla.ToyCipher): key length must be from 32 to 64 bytes'",
      "65, 12, 16, 'data cipher TOY (org.jwcarman.bulla.ToyCipher): key length must be from 32 to 64 bytes'",
      "32, 11, 16, 'data cipher TOY (org.jwcarman.bulla.ToyCipher): nonce length must be from 12 to 32 bytes'",
      "32, 33, 16, 'data cipher TOY (org.jwcarman.bulla.ToyCipher): nonce length must be from 12 to 32 bytes'",
      "32, 12, 15, 'data cipher TOY (org.jwcarman.bulla.ToyCipher): tag length must be from 16 to 32 bytes'",
      "32, 12, 33, 'data cipher TOY (org.jwcarman.bulla.ToyCipher): tag length must be from 16 to 32 bytes'"
    })
    void cipher_lengths_out_of_range_are_refused(int key, int nonce, int tag, String message) {
      var catalog = ciphers(new ToyCipher("TOY", key, nonce, tag));
      var builtins = Algorithms.builtins();

      assertThatThrownBy(() -> Algorithms.of(builtins, NOTHING_DISCOVERED, catalog, NAMED_NOTHING))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(message)
          .hasNoCause();
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 65518})
    void a_maximum_signature_length_out_of_range_is_refused(int length) {
      var catalog =
          new Algorithms.Catalog(List.of(), List.of(), List.of(new ToyScheme("TOY", length)));
      var builtins = Algorithms.builtins();

      assertThatThrownBy(() -> Algorithms.of(builtins, NOTHING_DISCOVERED, catalog, NAMED_NOTHING))
          .isExactlyInstanceOf(BullaConfigurationException.class)
          .hasMessage(
              "signature scheme TOY (org.jwcarman.bulla.ToyScheme): maximum signature length must be from 1 to 65517 bytes")
          .hasNoCause();
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 65517})
    void a_maximum_signature_length_in_range_is_accepted(int length) {
      var catalog =
          new Algorithms.Catalog(List.of(), List.of(), List.of(new ToyScheme("TOY", length)));

      assertThat(explicit(catalog).scheme("TOY")).isPresent();
    }
  }

  /** A cipher whose named getter throws; it is never asked to seal or open. */
  private record Broken(String failing) implements DataCipher {

    /** Fails as named: {@code getter} throws unchecked, {@code sneaky-getter} throws checked. */
    private <R> R report(String getter, R value) {
      if (failing.equals(getter)) {
        throw new IllegalStateException("broken");
      }
      if (failing.equals("sneaky-" + getter)) {
        return Sneaky.raise(new GeneralSecurityException("broken"));
      }
      return value;
    }

    private int length(String getter, int value) {
      return report(getter, value);
    }

    @Override
    public String id() {
      return report("id", "BROKEN");
    }

    @Override
    public SuiteHash hash() {

      return failing.equals("null-hash") ? null : report("hash", SuiteHash.SHA_256);
    }

    @Override
    public int keyLength() {
      return length("key", 32);
    }

    @Override
    public int nonceLength() {
      return length("nonce", 12);
    }

    @Override
    public int tagLength() {
      return length("tag", 16);
    }

    @Override
    public byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
      throw new UnsupportedOperationException();
    }

    @Override
    public byte[] open(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad) {
      throw new UnsupportedOperationException();
    }
  }

  /** A scheme whose maximum signature length throws. */
  private static final class BrokenScheme extends CountingScheme {

    @Override
    public int maxSignatureLength() {
      throw new IllegalStateException("broken");
    }
  }

  /** A scheme that counts reads of its maximum signature length. */
  private static class CountingScheme implements SignatureScheme {

    final AtomicInteger reads = new AtomicInteger();

    @Override
    public String alg() {
      return "COUNTED";
    }

    @Override
    public int maxSignatureLength() {
      reads.incrementAndGet();
      return 10;
    }

    @Override
    public Signer signer(byte[] encodedPrivateKey) {
      throw new UnsupportedOperationException();
    }

    @Override
    public Verifier verifier(byte[] encodedPublicKey) {
      throw new UnsupportedOperationException();
    }
  }
}
