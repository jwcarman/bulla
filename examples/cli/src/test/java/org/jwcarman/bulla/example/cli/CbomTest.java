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
  private static final String KEM_768 = "ML-KEM-768";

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
          "use ChaCha20-Poly1305",
          "write two",
          "retire ML-KEM-1024");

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
      assertThat(bom.at("/metadata/tools/components/0/name").asString()).isEqualTo("bulla-core");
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
      assertThat(hmac.at("/properties/0/value").asString()).isEqualTo("format");
    }

    @Test
    void maps_retirement_onto_key_states() throws IOException {
      driver.run(
          "write one",
          "sign ML-DSA-65",
          "use " + KEM_768,
          "retire LOCAL-HKDF-SHA256",
          "retire ML-KEM-1024");
      JsonNode bom = JSON.readTree(cbom());

      assertThat(state(bom, "key:local")).isEqualTo("deactivated");
      assertThat(state(bom, "key:kem1024")).isEqualTo("suspended");
      assertThat(state(bom, "key:kem768")).isEqualTo("active");
      assertThat(state(bom, "signer:dsa65")).isEqualTo("active");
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
      assertThat(records(component(bom, "signer:dsa65"))).isEqualTo("2");
      assertThat(records(component(bom, Cbom.ENVELOPES))).isEqualTo("2");
      assertThat(records(component(bom, "algorithm:LOCAL-HKDF-SHA256"))).isEqualTo("0");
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
        if (dependency.has("dependsOn")) {
          dependency.get("dependsOn").forEach(ref -> named.add(ref.asString()));
        }
      }

      assertThat(refs).containsAll(named);
      assertThat(named).contains("key:local", "key:kem768", "signer:dsa65");
    }

    @Test
    void holds_no_secret_from_the_key_file() throws IOException {
      driver.run("write one");

      String json = cbom();

      for (String secret : KeyFile.secrets(dir)) {
        assertThat(json).doesNotContain(secret);
      }
    }

    private String state(JsonNode bom, String ref) {
      return component(bom, ref)
          .at("/cryptoProperties/relatedCryptoMaterialProperties/state")
          .asString();
    }

    private String records(JsonNode component) {
      for (JsonNode property : component.get("properties")) {
        if (property.get("name").asString().equals("bulla:records")) {
          return property.get("value").asString();
        }
      }
      throw new AssertionError("no bulla:records");
    }
  }
}
