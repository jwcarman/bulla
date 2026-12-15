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
package org.jwcarman.bulla.example.cli;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.cyclonedx.Version;
import org.cyclonedx.exception.ParseException;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The CBOM is valid CycloneDX 1.6 (checked against the schema cyclonedx-core-java bundles) and says
 * what the configuration and the stored headers say, in CycloneDX's terms.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class CbomTest {

  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final String KEM_768 = "ML-KEM-768-SHA256";

  @TempDir Path dir;
  private Driver driver;

  @BeforeEach
  void start() throws IOException, GeneralSecurityException {
    driver = Driver.in(dir);
  }

  private String cbom() throws IOException {
    driver.run("cbom");
    return Files.readString(dir.resolve(CbomCommand.FILE), UTF_8);
  }

  /** The bom-ref of the ML-DSA-65 demo signer's key: signers are listed by sid. */
  private String dsa65() {
    return "signer:" + driver.workspace().keys().signingKeyFor("ML-DSA-65").orElseThrow().sid();
  }

  private static List<ParseException> schemaErrors(String json) throws IOException {
    return new JsonParser().validate(json, Version.VERSION_16);
  }

  private static JsonNode component(JsonNode bom, String ref) {
    for (JsonNode component : bom.get("components")) {
      if (component.get("bom-ref").asString().equals(ref)) {
        return component;
      }
    }
    throw new AssertionError("no component " + ref);
  }

  private static JsonNode dependency(JsonNode bom, String ref) {
    for (JsonNode dependency : bom.get("dependencies")) {
      if (dependency.get("ref").asString().equals(ref)) {
        return dependency;
      }
    }
    throw new AssertionError("no dependency " + ref);
  }

  private static String property(JsonNode component, String name) {
    for (JsonNode property : component.get("properties")) {
      if (property.get("name").asString().equals(name)) {
        return property.get("value").asString();
      }
    }
    throw new AssertionError("no " + name);
  }

  @Nested
  class Schema {

    @Test
    void an_empty_store_gives_a_valid_cbom() throws IOException {
      assertThat(schemaErrors(cbom())).isEmpty();
    }

    @Test
    void a_migrated_store_gives_a_valid_cbom() throws IOException {
      driver.run(
          "write one",
          "sign ML-DSA-65",
          "use " + KEM_768,
          "use ChaCha20-Poly1305-SHA256",
          "write two",
          "retire ML-KEM-1024-SHA256");

      assertThat(schemaErrors(cbom())).isEmpty();
    }

    @Test
    void a_store_with_an_unreadable_record_gives_a_valid_cbom() throws IOException {
      driver.run("write one", "write two");
      Files.writeString(dir.resolve("envelopes/record-0001.bulla"), "not an envelope", UTF_8);

      assertThat(schemaErrors(cbom())).isEmpty();
    }

    @Test
    void the_check_itself_catches_an_invalid_document() throws IOException {
      String broken = cbom().replace("\"cryptographic-asset\"", "\"crypto-asset\"");

      assertThat(schemaErrors(broken)).isNotEmpty();
    }
  }

  @Nested
  class Contents {

    @Test
    void names_the_format_and_a_fresh_serial_number() throws IOException {
      JsonNode bom = JSON.readTree(cbom());

      assertThat(bom.get("bomFormat").asString()).isEqualTo("CycloneDX");
      assertThat(bom.get("specVersion").asString()).isEqualTo("1.6");
      assertThat(bom.get("serialNumber").asString()).startsWith("urn:uuid:");
      assertThat(bom.at("/metadata/component/name").asString()).isEqualTo(Workspace.DEPLOYMENT);
      assertThat(bom.at("/metadata/tools/components/0/name").asString()).isEqualTo(Cbom.BULLA_CORE);
      JsonNode core = component(bom, Cbom.BULLA_CORE);
      assertThat(core.get("type").asString()).isEqualTo("library");
      assertThat(core.get("version").asString()).isEqualTo(Cbom.VERSION).isNotBlank();
      assertThat(core.get("purl").asString())
          .isEqualTo("pkg:maven/org.jwcarman.bulla/bulla-core@" + Cbom.VERSION);
    }

    @Test
    void the_configuration_part_comes_from_the_library() throws IOException {
      driver.run("sign ML-DSA-65", "use " + KEM_768, "write one");
      JsonNode library = JSON.readTree(driver.workspace().bulla().cbom());
      JsonNode bom = JSON.readTree(cbom());

      for (JsonNode expected : library.get("components")) {
        JsonNode actual = component(bom, expected.get("bom-ref").asString());
        assertThat(actual.get("type")).isEqualTo(expected.get("type"));
        assertThat(actual.get("name")).isEqualTo(expected.get("name"));
        assertThat(actual.path("cryptoProperties")).isEqualTo(expected.path("cryptoProperties"));
      }
      assertThat(bom.at("/metadata/component")).isEqualTo(library.at("/metadata/component"));
      assertThat(bom.at("/metadata/tools")).isEqualTo(library.at("/metadata/tools"));
    }

    @Test
    void says_bulla_core_provides_every_algorithm_it_implements() throws IOException {
      // ML-DSA-65 is in use once the writer has a key for it.
      driver.run("sign ML-DSA-65");
      JsonNode bom = JSON.readTree(cbom());

      JsonNode core = dependency(bom, Cbom.BULLA_CORE);
      List<String> provided = new ArrayList<>();
      core.get("provides").forEach(ref -> provided.add(ref.asString()));
      assertThat(provided)
          .contains(
              "algorithm:" + KEM_768,
              "algorithm:LOCAL-HKDF-SHA256",
              "algorithm:AES-256-GCM-SHA256",
              "algorithm:HMAC-SHA256",
              "algorithm:ML-DSA-65");
      List<String> app = new ArrayList<>();
      dependency(bom, Cbom.APPLICATION).get("dependsOn").forEach(ref -> app.add(ref.asString()));
      assertThat(app).containsExactly(Cbom.ENVELOPES, Cbom.BULLA_CORE);
    }

    @Test
    void points_keys_at_their_algorithms_not_the_other_way_round() throws IOException {
      driver.run("sign ML-DSA-65", "use " + KEM_768, "write one");
      JsonNode bom = JSON.readTree(cbom());

      assertThat(dependency(bom, "key:kem768").get("dependsOn").get(0).asString())
          .isEqualTo("algorithm:" + KEM_768);
      assertThat(dependency(bom, dsa65()).get("dependsOn").get(0).asString())
          .isEqualTo("algorithm:ML-DSA-65");
      assertThat(dependency(bom, "algorithm:" + KEM_768).has("dependsOn")).isFalse();
      List<String> stored = new ArrayList<>();
      dependency(bom, Cbom.ENVELOPES).get("dependsOn").forEach(ref -> stored.add(ref.asString()));
      assertThat(stored).contains("key:kem768", dsa65(), "algorithm:" + KEM_768);
    }

    @Test
    void describes_each_algorithm_with_its_strength_and_oid() throws IOException {
      JsonNode bom = JSON.readTree(cbom());

      JsonNode kem = component(bom, "algorithm:" + KEM_768);
      assertThat(kem.at("/cryptoProperties/assetType").asString()).isEqualTo("algorithm");
      assertThat(kem.at("/cryptoProperties/algorithmProperties/primitive").asString())
          .isEqualTo("kem");
      assertThat(kem.at("/cryptoProperties/algorithmProperties/nistQuantumSecurityLevel").asInt())
          .isEqualTo(3);
      assertThat(kem.at("/cryptoProperties/oid").asString()).isEqualTo("2.16.840.1.101.3.4.4.2");
      JsonNode hmac = component(bom, "algorithm:HMAC-SHA256");
      assertThat(property(hmac, "bulla:use")).isEqualTo("format");
    }

    @Test
    void maps_retirement_onto_key_states_and_leaves_forbidden_keys_out() throws IOException {
      driver.run(
          "write one",
          "sign ML-DSA-65",
          "use " + KEM_768,
          "retire LOCAL-HKDF-SHA256",
          "retire ML-KEM-1024-SHA256");
      JsonNode bom = JSON.readTree(cbom());

      assertThat(state(bom, "key:local")).isEqualTo("deactivated");
      assertThat(hasComponent(bom, "key:kem1024")).isFalse();
      assertThat(state(bom, "key:kem768")).isEqualTo("active");
      assertThat(state(bom, dsa65())).isEqualTo("active");
      assertThat(
              component(bom, "key:local")
                  .at("/cryptoProperties/relatedCryptoMaterialProperties/type")
                  .asString())
          .isEqualTo("secret-key");
    }

    @Test
    void counts_the_records_each_algorithm_and_key_protects() throws IOException {
      driver.run("sign ML-DSA-65", "use " + KEM_768, "write one", "write two");
      JsonNode bom = JSON.readTree(cbom());

      assertThat(records(component(bom, "algorithm:" + KEM_768))).isEqualTo("2");
      assertThat(records(component(bom, "key:kem768"))).isEqualTo("2");
      assertThat(records(component(bom, dsa65()))).isEqualTo("2");
      assertThat(records(component(bom, Cbom.ENVELOPES))).isEqualTo("2");
      assertThat(records(component(bom, "algorithm:LOCAL-HKDF-SHA256"))).isEqualTo("0");
    }

    @Test
    void counts_every_record_for_the_algorithms_in_the_format_itself() throws IOException {
      driver.run("use ChaCha20-Poly1305-SHA256", "write one", "write two");
      JsonNode bom = JSON.readTree(cbom());

      assertThat(records(component(bom, "algorithm:HKDF-SHA256"))).isEqualTo("2");
      assertThat(records(component(bom, "algorithm:HMAC-SHA256"))).isEqualTo("2");
      assertThat(records(component(bom, "algorithm:AES-256-GCM"))).isEqualTo("2");
      assertThat(records(component(bom, "algorithm:ChaCha20-Poly1305-SHA256"))).isEqualTo("2");
    }

    @Test
    void leaves_unreadable_records_out_of_the_counts_and_says_how_many() throws IOException {
      driver.run("write one", "write two");
      Files.writeString(dir.resolve("envelopes/record-0001.bulla"), "not an envelope", UTF_8);
      JsonNode bom = JSON.readTree(cbom());

      JsonNode envelopes = component(bom, Cbom.ENVELOPES);
      assertThat(records(envelopes)).isEqualTo("1");
      assertThat(property(envelopes, "bulla:unreadable")).isEqualTo("1");
      assertThat(records(component(bom, "algorithm:HMAC-SHA256"))).isEqualTo("1");
    }

    @Test
    void lists_an_algorithm_only_the_store_has_with_its_count() throws IOException {
      driver.run(
          "sign ML-DSA-65",
          "use " + KEM_768,
          "write one",
          "write two",
          "use LOCAL-HKDF-SHA256",
          "retire " + KEM_768 + " --force");
      JsonNode bom = JSON.readTree(cbom());

      JsonNode kem = component(bom, "algorithm:" + KEM_768);
      assertThat(records(kem)).isEqualTo("2");
      assertThat(property(kem, "bulla:use")).isEqualTo("stored");
      assertThat(kem.at("/cryptoProperties/assetType").asString()).isEqualTo("algorithm");
      List<String> stored = new ArrayList<>();
      dependency(bom, Cbom.ENVELOPES).get("dependsOn").forEach(ref -> stored.add(ref.asString()));
      assertThat(stored).contains("algorithm:" + KEM_768);
    }

    @Test
    void every_dependency_names_components_that_exist() throws IOException {
      driver.run("write one", "sign ML-DSA-65", "use " + KEM_768, "write two");
      JsonNode bom = JSON.readTree(cbom());
      Set<String> refs = new HashSet<>();
      bom.get("components").forEach(component -> refs.add(component.get("bom-ref").asString()));
      refs.add(Cbom.APPLICATION);

      List<String> named = new ArrayList<>();
      for (JsonNode dependency : bom.get("dependencies")) {
        named.add(dependency.get("ref").asString());
        for (String field : List.of("dependsOn", "provides")) {
          if (dependency.has(field)) {
            dependency.get(field).forEach(ref -> named.add(ref.asString()));
          }
        }
      }

      assertThat(refs).containsAll(named);
      assertThat(named).contains("key:local", "key:kem768", dsa65());
    }

    @Test
    void holds_no_secret_from_the_key_file() throws IOException {
      driver.run("write one");

      String json = cbom();

      assertThat(KeyFile.leaks(dir, json)).isEmpty();
    }

    private boolean hasComponent(JsonNode bom, String ref) {
      for (JsonNode component : bom.get("components")) {
        if (component.get("bom-ref").asString().equals(ref)) {
          return true;
        }
      }
      return false;
    }

    private String state(JsonNode bom, String ref) {
      return component(bom, ref)
          .at("/cryptoProperties/relatedCryptoMaterialProperties/state")
          .asString();
    }

    private String records(JsonNode component) {
      return property(component, "bulla:records");
    }
  }
}
