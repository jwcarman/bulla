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

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.ResourceBundle;
import org.jwcarman.bulla.ConfigurationSummary;
import org.jwcarman.bulla.KeyConfig;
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
    Map<String, Integer> signedAndKeyed = new LinkedHashMap<>();
    summary
        .keys()
        .forEach(key -> signedAndKeyed.put(KEY + key.name(), inventory.withKey(kid(keys, key))));
    summary
        .signers()
        .forEach(
            signer -> signedAndKeyed.put(SIGNER + signer.name(), inventory.signedBy(signer.sid())));

    var stored = JSON.createArrayNode();
    var components = (ArrayNode) bom.get("components");
    for (JsonNode component : components) {
      String ref = component.get(BOM_REF).asString();
      Integer records = signedAndKeyed.get(ref);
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
        ((ArrayNode) dependency.get(DEPENDS_ON)).insert(0, ENVELOPES);
      }
    }
    var edges = dependencies.addObject().put("ref", ENVELOPES);
    if (!stored.isEmpty()) {
      edges.set(DEPENDS_ON, stored);
    }
    return bom;
  }

  /** What the format itself uses is in every readable envelope, whatever its header names. */
  private static int algorithmRecords(JsonNode component, String alg, Inventory inventory) {
    for (JsonNode property : component.get(PROPERTIES)) {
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
