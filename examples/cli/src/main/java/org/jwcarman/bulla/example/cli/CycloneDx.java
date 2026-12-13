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

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import tools.jackson.databind.ObjectWriter;
import tools.jackson.databind.json.JsonMapper;

/**
 * The slice of CycloneDX 1.6 JSON a cryptographic bill of materials (CBOM) needs here. Each record
 * is one object of the format, its components named after the schema's fields, and empty fields are
 * left out of the JSON. The tests validate what is written against the 1.6 schema with the official
 * cyclonedx-core-java library, which models the whole format.
 *
 * @see <a href="https://cyclonedx.org/docs/1.6/json/">CycloneDX 1.6 JSON reference</a>
 */
final class CycloneDx {

  static final String SPEC_VERSION = "1.6";
  static final String CRYPTOGRAPHIC_ASSET = "cryptographic-asset";

  private CycloneDx() {}

  /**
   * A whole document: the fixed format fields, then what it describes.
   *
   * @param schema the JSON schema the document follows
   * @param bomFormat always {@code CycloneDX}
   * @param specVersion always {@value #SPEC_VERSION}
   * @param serialNumber a {@code urn:uuid:} naming this document
   * @param version the document's revision, always 1 here: every run writes a new document
   * @param metadata when, with what, and of what
   * @param components the components
   * @param dependencies how the components depend on, and provide, each other
   */
  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  record Bom(
      @JsonProperty("$schema") String schema,
      String bomFormat,
      String specVersion,
      String serialNumber,
      int version,
      Metadata metadata,
      List<Component> components,
      List<Dependency> dependencies) {

    /** A new document, taken at {@code now} (to the second) and named by {@code serial}. */
    static Bom of(
        UUID serial,
        Instant now,
        Tools tools,
        Component subject,
        List<Component> components,
        List<Dependency> dependencies) {
      return new Bom(
          "http://cyclonedx.org/schema/bom-" + SPEC_VERSION + ".schema.json",
          "CycloneDX",
          SPEC_VERSION,
          "urn:uuid:" + serial,
          1,
          new Metadata(now.truncatedTo(ChronoUnit.SECONDS).toString(), tools, subject),
          components,
          dependencies);
    }

    /** The document as indented JSON, ending in a newline. */
    String toJson() {
      ObjectWriter pretty = JsonMapper.builder().build().writerWithDefaultPrettyPrinter();
      return pretty.writeValueAsString(this) + System.lineSeparator();
    }
  }

  /** When the inventory was taken, with what, and of what. */
  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  record Metadata(String timestamp, Tools tools, Component component) {}

  /** The tools that made the document. */
  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  record Tools(List<Component> components) {}

  /** An application, a library, a data store or a cryptographic asset. */
  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  record Component(
      String type,
      @JsonProperty("bom-ref") String bomRef,
      String group,
      String name,
      String version,
      String description,
      String purl,
      CryptoProperties cryptoProperties,
      List<Property> properties) {

    /** A software component: an application or a library. */
    static Component software(
        String type, String bomRef, String group, String name, String version, String purl) {
      return new Component(type, bomRef, group, name, version, null, purl, null, List.of());
    }

    /** A cryptographic asset: an algorithm, or related material such as a key. */
    static Component asset(
        String bomRef,
        String name,
        String description,
        CryptoProperties crypto,
        List<Property> properties) {
      return new Component(
          CRYPTOGRAPHIC_ASSET, bomRef, null, name, null, description, null, crypto, properties);
    }
  }

  /** What a cryptographic asset is: an algorithm, or related material such as a key. */
  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  record CryptoProperties(
      String assetType,
      AlgorithmProperties algorithmProperties,
      RelatedCryptoMaterialProperties relatedCryptoMaterialProperties,
      String oid) {}

  /** An algorithm's kind and strength. */
  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  record AlgorithmProperties(
      String primitive,
      String parameterSetIdentifier,
      String mode,
      List<String> cryptoFunctions,
      Integer classicalSecurityLevel,
      Integer nistQuantumSecurityLevel) {}

  /** A key: its type, its id, its state, and the algorithm component it belongs to. */
  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  record RelatedCryptoMaterialProperties(
      String type, String id, String state, String algorithmRef) {}

  /** A name and value for what the schema has no field for. */
  record Property(String name, String value) {}

  /**
   * One component's place in the graph, by bom-ref: what it depends on, and, for a library, the
   * algorithms it implements.
   */
  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  record Dependency(String ref, List<String> dependsOn, List<String> provides) {

    /** A component that depends on others and provides nothing. */
    static Dependency on(String ref, List<String> dependsOn) {
      return new Dependency(ref, dependsOn, List.of());
    }
  }
}
