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

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;
import org.jwcarman.bulla.Ciphers;
import org.jwcarman.bulla.ConfigurationSummary;
import org.jwcarman.bulla.ConfigurationSummary.Key;
import org.jwcarman.bulla.ConfigurationSummary.Signer;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.example.cli.CycloneDx.AlgorithmProperties;
import org.jwcarman.bulla.example.cli.CycloneDx.Bom;
import org.jwcarman.bulla.example.cli.CycloneDx.Component;
import org.jwcarman.bulla.example.cli.CycloneDx.CryptoProperties;
import org.jwcarman.bulla.example.cli.CycloneDx.Dependency;
import org.jwcarman.bulla.example.cli.CycloneDx.Metadata;
import org.jwcarman.bulla.example.cli.CycloneDx.Property;
import org.jwcarman.bulla.example.cli.CycloneDx.RelatedCryptoMaterialProperties;
import org.jwcarman.bulla.example.cli.CycloneDx.Tools;

/**
 * Builds the CBOM: every algorithm the configuration uses or a stored header names, every key and
 * signer (from {@code Bulla.configurationSummary()}, so no secret and public keys only as
 * fingerprints), and the store of envelopes, with dependencies between them. Properties in the
 * {@code bulla:} namespace carry what the schema has no field for: how each is used, its role, and
 * how many stored records use it.
 */
final class Cbom {

  static final String APPLICATION = "application";
  static final String ENVELOPES = "envelopes";

  private static final String ALGORITHM = "algorithm:";
  private static final String KEY = "key:";
  private static final String SIGNER = "signer:";
  private static final String USE = "bulla:use";
  private static final String ROLE = "bulla:role";
  private static final String RECORDS = "bulla:records";
  private static final String DATA = "data";

  private Cbom() {}

  /** The whole document. */
  static Bom build(
      ConfigurationSummary summary,
      Inventory inventory,
      DemoKeys keys,
      Instant now,
      UUID serialNumber) {
    Map<String, Set<String>> uses = uses(summary, inventory);
    var components = new ArrayList<Component>();
    uses.forEach((alg, use) -> components.add(algorithm(alg, use, inventory)));
    summary.keys().forEach(key -> components.add(key(key, kid(keys, key), inventory)));
    summary.signers().forEach(signer -> components.add(signer(signer, inventory)));
    components.add(
        new Component(
            DATA,
            ENVELOPES,
            null,
            "stored envelopes",
            Text.count(inventory.records(), "record") + " sealed with Bulla",
            null,
            List.of(new Property(RECORDS, String.valueOf(inventory.records())))));
    return new Bom(
        CycloneDx.SCHEMA,
        "CycloneDX",
        CycloneDx.SPEC_VERSION,
        "urn:uuid:" + serialNumber,
        1,
        new Metadata(
            now.truncatedTo(ChronoUnit.SECONDS).toString(),
            new Tools(
                List.of(
                    new Component(
                        "library",
                        null,
                        "org.jwcarman.bulla",
                        "bulla-core",
                        null,
                        null,
                        List.of()))),
            new Component(
                "application",
                APPLICATION,
                null,
                Workspace.DEPLOYMENT,
                "the Bulla CLI example",
                null,
                List.of())),
        components,
        dependencies(summary, inventory, keys, uses.keySet()));
  }

  /**
   * Each algorithm and how it is used: wrapping keys, encrypting data, signing, or as part of the
   * format itself (the key layer's AES-256-GCM, HKDF-SHA256 and HMAC-SHA256 are in every envelope).
   */
  private static Map<String, Set<String>> uses(ConfigurationSummary summary, Inventory inventory) {
    Map<String, Set<String>> uses = new LinkedHashMap<>();
    summary.keys().forEach(key -> use(uses, key.alg(), "key-wrapping"));
    inventory.keyAlgs().keySet().forEach(alg -> use(uses, alg, "key-wrapping"));
    use(uses, summary.header().cipher(), DATA);
    inventory.ciphers().keySet().forEach(cipher -> use(uses, cipher, DATA));
    summary.signers().forEach(signer -> use(uses, signer.alg(), "signature"));
    inventory.schemes().keySet().forEach(scheme -> use(uses, scheme, "signature"));
    Stream.of(Ciphers.AES_256_GCM, AlgorithmFacts.HKDF_SHA256, AlgorithmFacts.HMAC_SHA256)
        .forEach(alg -> use(uses, alg, "format"));
    return uses;
  }

  private static void use(Map<String, Set<String>> uses, String alg, String use) {
    uses.computeIfAbsent(alg, _ -> new LinkedHashSet<>()).add(use);
  }

  private static Component algorithm(String alg, Set<String> uses, Inventory inventory) {
    AlgorithmFacts facts = AlgorithmFacts.of(alg);
    var properties = new ArrayList<Property>();
    uses.forEach(use -> properties.add(new Property(USE, use)));
    properties.add(new Property(RECORDS, String.valueOf(inventory.using(alg))));
    return new Component(
        CycloneDx.CRYPTOGRAPHIC_ASSET,
        ALGORITHM + alg,
        null,
        alg,
        null,
        new CryptoProperties(
            "algorithm",
            new AlgorithmProperties(
                facts.primitive(),
                facts.parameterSet(),
                facts.mode(),
                facts.functions(),
                facts.classicalLevel(),
                facts.quantumLevel()),
            null,
            facts.oid()),
        properties);
  }

  private static Component key(Key key, String kid, Inventory inventory) {
    String type = AlgorithmFacts.of(key.alg()).postQuantum() ? "private-key" : "secret-key";
    return new Component(
        CycloneDx.CRYPTOGRAPHIC_ASSET,
        KEY + key.name(),
        null,
        key.name(),
        key.description(),
        new CryptoProperties(
            "related-crypto-material",
            null,
            new RelatedCryptoMaterialProperties(
                type, kid, state(key.role()), ALGORITHM + key.alg()),
            null),
        List.of(
            new Property(ROLE, key.role()),
            new Property(RECORDS, String.valueOf(inventory.withKey(kid)))));
  }

  private static Component signer(Signer signer, Inventory inventory) {
    return new Component(
        CycloneDx.CRYPTOGRAPHIC_ASSET,
        SIGNER + signer.name(),
        null,
        signer.name(),
        "signer id " + signer.sid() + ", public-key " + signer.publicKey(),
        new CryptoProperties(
            "related-crypto-material",
            null,
            new RelatedCryptoMaterialProperties(
                "private-key", signer.sid(), state(signer.role()), ALGORITHM + signer.alg()),
            null),
        List.of(
            new Property(ROLE, signer.role()),
            new Property(RECORDS, String.valueOf(inventory.signedBy(signer.sid())))));
  }

  /**
   * NIST SP 800-57 key states, as CycloneDX names them: a decrypt-only key may still process (open)
   * but not apply protection, which is {@code deactivated}; a forbidden one is {@code suspended},
   * since {@code enable} brings it back.
   */
  private static String state(String role) {
    return switch (role) {
      case "decrypt-only" -> "deactivated";
      case "forbidden" -> "suspended";
      default -> "active";
    };
  }

  private static List<Dependency> dependencies(
      ConfigurationSummary summary, Inventory inventory, DemoKeys keys, Set<String> algs) {
    var dependencies = new ArrayList<Dependency>();
    var everything = new ArrayList<String>();
    everything.add(ENVELOPES);
    algs.forEach(alg -> everything.add(ALGORITHM + alg));
    dependencies.add(new Dependency(APPLICATION, everything));

    var stored = new ArrayList<String>();
    Stream.of(inventory.keyAlgs(), inventory.ciphers(), inventory.schemes())
        .flatMap(counts -> counts.keySet().stream())
        .forEach(alg -> stored.add(ALGORITHM + alg));
    summary.keys().stream()
        .filter(key -> inventory.withKey(kid(keys, key)) > 0)
        .forEach(key -> stored.add(KEY + key.name()));
    summary.signers().stream()
        .filter(signer -> inventory.signedBy(signer.sid()) > 0)
        .forEach(signer -> stored.add(SIGNER + signer.name()));
    dependencies.add(new Dependency(ENVELOPES, stored));

    for (String alg : algs) {
      var material = new ArrayList<String>();
      summary.keys().stream()
          .filter(key -> key.alg().equals(alg))
          .forEach(key -> material.add(KEY + key.name()));
      summary.signers().stream()
          .filter(signer -> signer.alg().equals(alg))
          .forEach(signer -> material.add(SIGNER + signer.name()));
      dependencies.add(new Dependency(ALGORITHM + alg, material));
    }
    summary.keys().forEach(key -> dependencies.add(new Dependency(KEY + key.name(), List.of())));
    summary
        .signers()
        .forEach(signer -> dependencies.add(new Dependency(SIGNER + signer.name(), List.of())));
    return dependencies;
  }

  private static String kid(DemoKeys keys, Key key) {
    return keys.keyFor(key.alg()).map(KeyConfig::kid).orElseThrow();
  }
}
