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

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.Set;
import java.util.stream.Stream;
import org.jwcarman.bulla.config.ConfigurationSummary;
import org.jwcarman.bulla.config.KeyConfig;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The CLI's CBOM: the document {@code Bulla.cbom()} writes, plus what only the store knows. The
 * library describes the configuration (algorithms, keys, signers, {@code bulla-core}); this adds
 * the component for the stored envelopes, the dependency edges from them to what their headers use,
 * and a {@code bulla:records} count on each algorithm, key and signer saying how many readable
 * stored records use it.
 */
final class Cbom {

  static final String APPLICATION = "application";
  static final String ENVELOPES = "envelopes";
  static final String BULLA_CORE = "bulla-core";

  /** Bulla's version, which this example is built and released with. */
  static final String VERSION =
      ResourceBundle.getBundle("org.jwcarman.bulla.example.cli.version").getString("version");

  static final String RECORDS = "bulla:records";

  private static final JsonMapper JSON = JsonMapper.builder().build();
  private static final String ALGORITHM = "algorithm:";
  private static final String KEY = "key:";
  private static final String SIGNER = "signer:";
  private static final String FORMAT = "format";
  private static final String BOM_REF = "bom-ref";
  private static final String NAME = "name";
  private static final String VALUE = "value";
  private static final String PROPERTIES = "properties";
  private static final String DEPENDS_ON = "dependsOn";

  private Cbom() {}

  /**
   * The library's document with the store added.
   *
   * @param library what {@code Bulla.cbom()} returned
   * @param summary the configuration, to match each key and signer to its stored records
   * @param inventory what the stored headers say
   * @param keys the key ids behind the configuration's keys
   */
  static ObjectNode build(
      String library, ConfigurationSummary summary, Inventory inventory, DemoKeys keys) {
    var bom = (ObjectNode) JSON.readTree(library);
    Map<String, Integer> recordsByRef = new LinkedHashMap<>();
    summary
        .keys()
        .forEach(key -> recordsByRef.put(KEY + key.name(), inventory.withKey(kid(keys, key))));
    summary
        .signers()
        .forEach(
            signer -> recordsByRef.put(SIGNER + signer.sid(), inventory.signedBy(signer.sid())));

    var stored = JSON.createArrayNode();
    var components = (ArrayNode) bom.get("components");
    Set<String> listed = new HashSet<>();
    for (JsonNode component : components) {
      String ref = component.get(BOM_REF).asString();
      listed.add(ref);
      Integer records = recordsByRef.get(ref);
      if (ref.startsWith(ALGORITHM)) {
        records = algorithmRecords(component, ref.substring(ALGORITHM.length()), inventory);
      }
      if (records != null) {
        property((ObjectNode) component, RECORDS, String.valueOf(records));
        if (records > 0) {
          stored.add(ref);
        }
      }
    }

    // Records sealed under an algorithm the configuration no longer lists are still in the store.
    Stream.of(inventory.keyAlgs(), inventory.ciphers(), inventory.schemes())
        .flatMap(counts -> counts.entrySet().stream())
        .filter(entry -> listed.add(ALGORITHM + entry.getKey()))
        .forEach(entry -> storedOnly(components, entry.getKey(), entry.getValue(), stored));

    var envelopes = components.addObject();
    envelopes.put("type", "data");
    envelopes.put(BOM_REF, ENVELOPES);
    envelopes.put(NAME, "stored envelopes");
    envelopes.put("description", Text.count(inventory.records(), "record") + " sealed with Bulla");
    property(envelopes, RECORDS, String.valueOf(inventory.readable()));
    property(envelopes, "bulla:unreadable", String.valueOf(inventory.unreadable()));

    var dependencies = (ArrayNode) bom.get("dependencies");
    for (JsonNode dependency : dependencies) {
      if (dependency.get("ref").asString().equals(APPLICATION)) {
        var dependsOn =
            dependency.has(DEPENDS_ON)
                ? (ArrayNode) dependency.get(DEPENDS_ON)
                : ((ObjectNode) dependency).putArray(DEPENDS_ON);
        dependsOn.insert(0, ENVELOPES);
      }
    }
    var edges = dependencies.addObject().put("ref", ENVELOPES);
    if (!stored.isEmpty()) {
      edges.set(DEPENDS_ON, stored);
    }
    return bom;
  }

  /** An algorithm only the stored headers name: nothing is known of it but its id and count. */
  private static void storedOnly(ArrayNode components, String alg, int records, ArrayNode stored) {
    var component = components.addObject();
    component.put("type", "cryptographic-asset");
    component.put(BOM_REF, ALGORITHM + alg);
    component.put(NAME, alg);
    component.putObject("cryptoProperties").put("assetType", "algorithm");
    property(component, "bulla:use", "stored");
    property(component, RECORDS, String.valueOf(records));
    stored.add(ALGORITHM + alg);
  }

  /** What the format itself uses is in every readable envelope, whatever its header names. */
  private static int algorithmRecords(JsonNode component, String alg, Inventory inventory) {
    for (JsonNode property : component.path(PROPERTIES)) {
      if (property.get(NAME).asString().equals("bulla:use")
          && property.get(VALUE).asString().equals(FORMAT)) {
        return inventory.readable();
      }
    }
    return inventory.using(alg);
  }

  private static void property(ObjectNode component, String name, String value) {
    ArrayNode properties =
        component.has(PROPERTIES)
            ? (ArrayNode) component.get(PROPERTIES)
            : component.putArray(PROPERTIES);
    properties.addObject().put(NAME, name).put(VALUE, value);
  }

  private static String kid(DemoKeys keys, ConfigurationSummary.Key key) {
    return keys.keyFor(key.alg()).map(KeyConfig::kid).orElseThrow();
  }
}
