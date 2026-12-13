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
import java.util.List;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * The part of the CycloneDX 1.6 JSON format that a cryptographic bill of materials (CBOM) needs
 * here, as records whose components are named as the schema names its fields. Empty fields are left
 * out. The full format is far larger; the official library, cyclonedx-core-java, models all of it,
 * and this module's tests use it to validate what is written against the 1.6 schema.
 *
 * @see <a href="https://cyclonedx.org/docs/1.6/json/">CycloneDX 1.6 JSON reference</a>
 */
final class CycloneDx {

  static final String SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json";
  static final String SPEC_VERSION = "1.6";
  static final String CRYPTOGRAPHIC_ASSET = "cryptographic-asset";

  private static final JsonMapper MAPPER =
      JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).build();

  private CycloneDx() {}

  /** The document as indented JSON, with a final newline. */
  static String toJson(Bom bom) {
    return MAPPER.writeValueAsString(bom) + "\n";
  }

  /** The document. */
  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  record Bom(
      @JsonProperty("$schema") String schema,
      String bomFormat,
      String specVersion,
      String serialNumber,
      int version,
      Metadata metadata,
      List<Component> components,
      List<Dependency> dependencies) {}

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
      String description,
      CryptoProperties cryptoProperties,
      List<Property> properties) {}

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

  /** One component's dependencies on others, by bom-ref. */
  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  record Dependency(String ref, List<String> dependsOn) {}
}
