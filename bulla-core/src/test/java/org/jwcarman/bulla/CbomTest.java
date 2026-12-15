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
import static org.jwcarman.bulla.EngineFixtures.DSA_44;
import static org.jwcarman.bulla.EngineFixtures.DSA_65;
import static org.jwcarman.bulla.EngineFixtures.KEM_1024;
import static org.jwcarman.bulla.EngineFixtures.KEM_768;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.kem;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import javax.crypto.KEM;
import org.cyclonedx.Version;
import org.cyclonedx.exception.ParseException;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.BomReference;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.crypto.RelatedCryptoMaterialProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.cyclonedx.model.component.crypto.enums.RelatedCryptoMaterialType;
import org.cyclonedx.model.component.crypto.enums.State;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.jwcarman.bulla.config.CbomOption;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.PrivateKeyHolder;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * {@link Bulla#cbom} is valid CycloneDX 1.6 and lists what the instance uses, in CycloneDX's terms,
 * with no key material and no key reference unless asked.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class CbomTest {

  private static final String HELD_REF =
      "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
  private static final String CURRENT_SECRET = secret(1);
  private static final String OLD_SECRET = secret(2);
  private static final String GONE_SECRET = secret(3);
  private static final KeyPair HELD_PAIR = ConfigFixtures.pair("ML-KEM-768");
  private static final KeyPair DSA_87 = ConfigFixtures.pair("ML-DSA-87");
  private static final String USE = "bulla:use";

  private static final KeyConfig CURRENT =
      KeyConfig.local("current", "kid-current", CURRENT_SECRET);
  private static final KeyConfig OLD =
      KeyConfig.local("old", "kid-old", OLD_SECRET).withState(KeyState.DECRYPT_ONLY);
  private static final KeyConfig GONE = KeyConfig.local("gone", "kid-gone", GONE_SECRET);
  private static final KeyConfig KEM_KEY = kem("kem", KeyAlgs.ML_KEM_768, KEM_768);
  private static final KeyConfig HELD =
      KeyConfig.mlKemHeld(
          "held",
          KeyAlgs.ML_KEM_768,
          "kid-held",
          Base64.getEncoder().encodeToString(ConfigFixtures.rawPublic(HELD_PAIR)),
          HELD_REF);
  private static final Identity WRITER =
      ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-65", DSA_65);

  private static String secret(int fill) {
    var bytes = new byte[32];
    Arrays.fill(bytes, (byte) fill);
    return Base64.getEncoder().encodeToString(bytes);
  }

  /** Holds the AWS KMS key the held ML-KEM key names, as {@link LocalKeyHolder} holds its own. */
  private static final PrivateKeyHolder AWS_HOLDER =
      new PrivateKeyHolder() {
        @Override
        public boolean holds(String ref) {
          return ref.startsWith("arn:aws:kms:");
        }

        @Override
        public byte[] decapsulate(String keyName, String ref, byte[] ciphertext) {
          try {
            return KEM.getInstance("ML-KEM")
                .newDecapsulator(HELD_PAIR.getPrivate())
                .decapsulate(ciphertext)
                .getEncoded();
          } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
          }
        }

        @Override
        public SignatureScheme.Signer signer(
            String signerName, String ref, String alg, byte[] publicKey) {
          throw new UnsupportedOperationException();
        }
      };

  /** Local keys (current, retired, forbidden), an ML-KEM key, a held one, and a signer. */
  private static Bulla full() {
    return builder()
        .key(CURRENT)
        .key(OLD)
        .key(GONE)
        .key(KEM_KEY)
        .key(HELD)
        .forbidKid("kid-gone")
        .sealKeys("current", "kem")
        .signer(WRITER)
        .sealSigner("writer")
        .privateKeyHolder(AWS_HOLDER)
        .build();
  }

  private static Bom parse(String json) throws ParseException {
    return new JsonParser().parse(json.getBytes(UTF_8));
  }

  private static List<ParseException> schemaErrors(String json) throws IOException {
    return new JsonParser().validate(json.getBytes(UTF_8), Version.VERSION_16);
  }

  private static Component component(Bom bom, String ref) {
    return bom.getComponents().stream()
        .filter(component -> component.getBomRef().equals(ref))
        .findFirst()
        .orElseThrow(() -> new AssertionError("no component " + ref));
  }

  private static List<String> refs(Bom bom) {
    return bom.getComponents().stream().map(Component::getBomRef).toList();
  }

  private static List<String> property(Component component, String name) {
    return component.getProperties().stream()
        .filter(property -> property.getName().equals(name))
        .map(Property::getValue)
        .toList();
  }

  private static RelatedCryptoMaterialProperties material(Component component) {
    return component.getCryptoProperties().getRelatedCryptoMaterialProperties();
  }

  private static List<String> dependsOn(Bom bom, String ref) {
    return dependency(bom, ref).getDependencies().stream().map(Dependency::getRef).toList();
  }

  private static Dependency dependency(Bom bom, String ref) {
    return bom.getDependencies().stream()
        .filter(dependency -> dependency.getRef().equals(ref))
        .findFirst()
        .orElseThrow(() -> new AssertionError("no dependency " + ref));
  }

  @Nested
  class The_document {

    @Test
    void validates_against_the_cyclonedx_1_6_schema() throws IOException {
      var bulla = full();

      assertThat(schemaErrors(bulla.cbom(CbomOption.INCLUDE_KEY_REFS))).isEmpty();
      assertThat(schemaErrors(bulla.cbom())).isEmpty();
    }

    @Test
    void has_the_metadata_and_the_dependency_graph() throws ParseException {
      var json = full().cbom();
      var bom = parse(json);

      assertThat(bom.getSpecVersion()).isEqualTo("1.6");
      assertThat(bom.getSerialNumber())
          .matches("urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}");
      assertThat(json)
          .containsPattern("\"timestamp\":\"\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ\"");
      var metadata = bom.getMetadata();
      var tool = metadata.getToolChoice().getComponents().getFirst();
      assertThat(tool.getName()).isEqualTo("bulla-core");
      assertThat(tool.getVersion()).isNotBlank();
      assertThat(metadata.getComponent().getName()).isEqualTo(EngineFixtures.DEPLOYMENT);
      assertThat(dependsOn(bom, "application")).containsExactly("bulla-core");
      assertThat(dependency(bom, "bulla-core").getProvides())
          .extracting(BomReference::getRef)
          .contains("algorithm:" + KeyAlgs.LOCAL_HKDF_SHA256, "algorithm:AES-256-GCM");
      assertThat(dependsOn(bom, "key:current"))
          .containsExactly("algorithm:" + KeyAlgs.LOCAL_HKDF_SHA256);
      assertThat(dependsOn(bom, "signer:writer-sid")).containsExactly("algorithm:ML-DSA-65");
    }

    @Test
    void an_instance_without_a_deployment_names_its_subject_application() throws ParseException {
      var bom = parse(Bulla.builder().key(CURRENT).build().cbom());

      assertThat(bom.getMetadata().getComponent().getName()).isEqualTo("application");
    }
  }

  @Nested
  class Algorithms {

    @Test
    void lists_each_algorithm_with_its_use() throws ParseException {
      var bom = parse(full().cbom());

      assertThat(property(component(bom, "algorithm:" + Ciphers.AES_256_GCM), USE))
          .containsExactly("data");
      assertThat(property(component(bom, "algorithm:" + KeyAlgs.LOCAL_HKDF_SHA256), USE))
          .containsExactly("key-wrapping");
      assertThat(property(component(bom, "algorithm:" + KeyAlgs.ML_KEM_768), USE))
          .containsExactly("key-wrapping");
      assertThat(property(component(bom, "algorithm:ML-DSA-65"), USE)).containsExactly("signature");
      for (String format : List.of("AES-256-GCM", "HKDF-SHA256", "HMAC-SHA256")) {
        assertThat(property(component(bom, "algorithm:" + format), USE)).containsExactly("format");
      }
      var kem = component(bom, "algorithm:" + KeyAlgs.ML_KEM_768).getCryptoProperties();
      assertThat(kem.getAssetType()).isEqualTo(AssetType.ALGORITHM);
      assertThat(kem.getAlgorithmProperties().getPrimitive()).isEqualTo(Primitive.KEM);
      assertThat(kem.getOid()).isEqualTo("2.16.840.1.101.3.4.4.2");
    }

    @Test
    void a_sha384_profile_lists_no_sha256_format_algorithms() throws ParseException {
      var bulla =
          builder()
              .key(
                  KeyConfig.local(
                      "local384", KeyAlgs.LOCAL_HKDF_SHA384, "local384-kid", CURRENT_SECRET))
              .key(kem("kem384", KeyAlgs.ML_KEM_1024_SHA384, KEM_1024))
              .sealKeys("local384", "kem384")
              .sealCipher(Ciphers.AES_256_GCM_SHA384)
              .signer(ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-87", DSA_87))
              .sealSigner("writer")
              .build();

      var refs = refs(parse(bulla.cbom()));

      assertThat(refs)
          .contains("algorithm:AES-256-GCM", "algorithm:HKDF-SHA384", "algorithm:HMAC-SHA384")
          .noneMatch(ref -> ref.endsWith("SHA256"));
    }

    @Test
    void an_unknown_algorithm_is_listed_without_facts() throws IOException, ParseException {
      var acme =
          new KeyConfig(
              "acme",
              "ACME-WRAP",
              "acme-kid",
              KeyState.ACTIVE,
              Optional.empty(),
              List.of(),
              KeySettings.of(Map.of()));
      var bulla = builder().keyWrapper(new StubKeyWrapper("ACME-WRAP")).key(acme).build();

      var json = bulla.cbom();
      var bom = parse(json);

      var algorithm = component(bom, "algorithm:ACME-WRAP");
      assertThat(algorithm.getName()).isEqualTo("ACME-WRAP");
      assertThat(property(algorithm, USE)).containsExactly("key-wrapping");
      assertThat(algorithm.getCryptoProperties().getAlgorithmProperties().getPrimitive())
          .isEqualTo(Primitive.UNKNOWN);
      assertThat(property(component(bom, "key:acme"), "bulla:custody")).containsExactly("unknown");
      assertThat(schemaErrors(json)).isEmpty();
    }

    @Test
    void bulla_core_provides_only_what_it_implements() throws ParseException {
      var acme =
          new KeyConfig(
              "acme",
              "ACME-WRAP",
              "acme-kid",
              KeyState.ACTIVE,
              Optional.empty(),
              List.of(),
              KeySettings.of(Map.of()));
      var bulla =
          builder()
              .keyWrapper(new StubKeyWrapper("ACME-WRAP"))
              .key(acme)
              .key(CURRENT)
              .sealKeys("current")
              .build();

      var bom = parse(bulla.cbom());

      assertThat(refs(bom)).contains("algorithm:ACME-WRAP");
      assertThat(dependency(bom, "bulla-core").getProvides())
          .extracting(BomReference::getRef)
          .containsExactlyInAnyOrder(
              "algorithm:" + Ciphers.AES_256_GCM,
              "algorithm:" + KeyAlgs.LOCAL_HKDF_SHA256,
              "algorithm:AES-256-GCM",
              "algorithm:HKDF-SHA256",
              "algorithm:HMAC-SHA256");
    }
  }

  @Nested
  class Keys {

    @Test
    void keys_have_state_and_custody() throws ParseException {
      var bulla = full();
      var bom = parse(bulla.cbom());

      var old = component(bom, "key:old");
      assertThat(material(old).getState()).isEqualTo(State.DEACTIVATED);
      assertThat(property(old, "bulla:role")).containsExactly("decrypt-only");
      var current = component(bom, "key:current");
      assertThat(material(current).getState()).isEqualTo(State.ACTIVE);
      assertThat(material(current).getType()).isEqualTo(RelatedCryptoMaterialType.SECRET_KEY);
      assertThat(property(current, "bulla:custody")).containsExactly("local");
      assertThat(property(component(bom, "key:kem"), "bulla:custody")).containsExactly("local");
      assertThat(property(component(bom, "key:held"), "bulla:custody")).containsExactly("aws-kms");
      assertThat(material(component(bom, "key:kem")).getType())
          .isEqualTo(RelatedCryptoMaterialType.PRIVATE_KEY);
      var writer = component(bom, "signer:writer-sid");
      assertThat(property(writer, "bulla:public-key"))
          .containsExactly(bulla.summary().signers().getFirst().publicKey());
      assertThat(property(writer, "bulla:custody")).containsExactly("local");
      assertThat(material(writer).getId()).isEqualTo("writer-sid");
    }

    @Test
    void writer_only_keys_and_verifying_signers_are_public_keys() throws ParseException {
      var held = new LocalKeyHolder().hold("local:dsa", DSA_44);
      var bulla =
          builder()
              .key(EngineFixtures.kemWriterOnly("intake", KeyAlgs.ML_KEM_768, KEM_768))
              .signer(
                  Identity.of(
                      "writer",
                      new IdentityKey(
                          "writer-sid",
                          "ML-DSA-44",
                          ConfigFixtures.rawPublic(DSA_44),
                          Optional.empty(),
                          Optional.of("local:dsa"))))
              .sealSigner("writer")
              .verifier(ConfigFixtures.verifyOnly("partner", "partner-sid", "ML-DSA-65", DSA_65))
              .verifier(ConfigFixtures.verifyOnly("revoked", "revoked-sid", "ML-DSA-87", DSA_87))
              .forbidAlg("ML-DSA-87")
              .privateKeyHolder(held)
              .build();

      var json = bulla.cbom(CbomOption.INCLUDE_KEY_REFS);
      var bom = parse(json);

      assertThat(material(component(bom, "key:intake")).getType())
          .isEqualTo(RelatedCryptoMaterialType.PUBLIC_KEY);
      var writer = component(bom, "signer:writer-sid");
      assertThat(material(writer).getType()).isEqualTo(RelatedCryptoMaterialType.PRIVATE_KEY);
      assertThat(property(writer, "bulla:custody")).containsExactly("unknown");
      assertThat(property(writer, "bulla:identity")).containsExactly("writer");
      assertThat(property(writer, "bulla:private-key-ref")).containsExactly("local:dsa");
      assertThat(material(component(bom, "signer:partner-sid")).getType())
          .isEqualTo(RelatedCryptoMaterialType.PUBLIC_KEY);
      assertThat(refs(bom)).doesNotContain("signer:revoked-sid", "algorithm:ML-DSA-87");
      assertThat(bulla.cbom()).doesNotContain("local:dsa");
    }

    @Test
    void forbidden_keys_are_left_out() throws ParseException {
      var refs = refs(parse(full().cbom(CbomOption.INCLUDE_KEY_REFS)));

      assertThat(refs).contains("key:current").doesNotContain("key:gone");
    }

    @Test
    void no_kid_without_the_option() {
      var json = full().cbom();

      assertThat(json)
          .doesNotContain("kid-current", "kid-old", "kid-gone", "kem-kid", "kid-held", HELD_REF);
    }

    @Test
    void every_kid_with_the_option() {
      var json = full().cbom(CbomOption.INCLUDE_KEY_REFS);

      assertThat(json)
          .contains("kid-current", "kid-old", "kem-kid", "kid-held", HELD_REF)
          .doesNotContain("kid-gone");
    }

    @Test
    void no_key_material() {
      var json = full().cbom(CbomOption.INCLUDE_KEY_REFS);

      var encoder = Base64.getEncoder();
      assertThat(json)
          .doesNotContain(
              CURRENT_SECRET,
              OLD_SECRET,
              GONE_SECRET,
              encoder.encodeToString(KEM_768.getPrivate().getEncoded()),
              encoder.encodeToString(ConfigFixtures.seed(DSA_65)),
              encoder.encodeToString(ConfigFixtures.rawPublic(DSA_65)),
              encoder.encodeToString(ConfigFixtures.rawPublic(HELD_PAIR)));
    }
  }

  @Nested
  class Open_only {

    @Test
    void an_open_only_instance_has_a_cbom() throws IOException, ParseException {
      var bulla = builder().openOnly().key(OLD).build();

      var json = bulla.cbom();
      var refs = refs(parse(json));

      assertThat(refs)
          .containsExactlyInAnyOrder(
              "bulla-core",
              "algorithm:" + KeyAlgs.LOCAL_HKDF_SHA256,
              "algorithm:AES-256-GCM",
              "algorithm:HKDF-SHA256",
              "algorithm:HMAC-SHA256",
              "key:old");
      assertThat(schemaErrors(json)).isEmpty();
    }
  }

  @Nested
  class Custody {

    @ParameterizedTest
    @CsvSource({
      "LOCAL-HKDF-SHA256, , local",
      "ML-KEM-768-SHA256, , local",
      "X-WING-DRAFT-11-SHA256, , local",
      "HQC-128-20261012-SHA256, , local",
      "AWS-KMS-AES-256-GCM-SHA256, , aws-kms",
      "GCP-KMS-AES-256-GCM-SHA256, , gcp-kms",
      "AZURE-KV-AES-256-GCM-SHA256, , azure-key-vault",
      "OPENBAO-AES-256-GCM-SHA256, , openbao",
      "PKCS11-SP800-108-HMAC-SHA256, , pkcs11",
      "ACME-WRAP, , unknown",
      "ML-KEM-768-SHA256, arn:aws:kms:us-east-1:111122223333:key/abc, aws-kms",
      "ML-KEM-768-SHA256, arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/abc, aws-kms",
      "X-WING-DRAFT-11-SHA256, projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1,"
          + " gcp-kms",
      "ML-KEM-768-SHA256, openbao:transit/keys/k/versions/1, openbao",
      "ML-KEM-768-SHA256, local:kem, unknown",
      "ML-KEM-768-SHA256, arn:aws:secretsmanager:us-east-1:111122223333:secret:k, unknown",
      "ML-KEM-768-SHA256, projects/p/secrets/k/versions/1, unknown"
    })
    void comes_from_the_ref_or_else_the_algorithm(String alg, String ref, String custody) {
      assertThat(Cbom.custody(alg, Optional.ofNullable(ref))).isEqualTo(custody);
    }
  }
}
