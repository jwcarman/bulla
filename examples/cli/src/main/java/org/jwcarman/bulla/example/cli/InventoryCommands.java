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

import java.io.IOException;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.jwcarman.bulla.Ciphers;
import org.jwcarman.bulla.ConfigurationSummary;
import org.jwcarman.bulla.ConfigurationSummary.Header;
import org.jwcarman.bulla.ConfigurationSummary.Key;
import org.jwcarman.bulla.ConfigurationSummary.Restrictions;
import org.jwcarman.bulla.ConfigurationSummary.Signer;

/**
 * {@code keys} and {@code algorithms}: what the current {@code Bulla} uses, from {@code
 * Bulla.configurationSummary()}, which is already redacted (no secret, and public keys only as
 * fingerprints), with a count of the stored records that use each one.
 */
final class InventoryCommands {

  private static final String RECORDS = "records";
  private static final String NONE = "none";
  private static final String KIND = "kind";

  private final Workspace ws;
  private final PrintWriter out;
  private final Paint paint;

  InventoryCommands(Workspace ws, PrintWriter out, Paint paint) {
    this.ws = ws;
    this.out = out;
    this.paint = paint;
  }

  /** The configured keys and signers, their roles, and how many records use each. */
  void keys() throws IOException {
    ConfigurationSummary summary = ws.bulla().configurationSummary();
    Inventory inventory = Inventory.of(ws.records().all());
    var keys = new ArrayList<List<String>>();
    keys.add(List.of("key", "alg", "role", RECORDS, "details"));
    for (Key key : summary.keys()) {
      String kid = ws.keys().keyFor(key.alg()).orElseThrow().kid();
      keys.add(
          List.of(
              Text.safe(key.name()),
              Text.safe(key.alg()),
              key.role(),
              String.valueOf(inventory.withKey(kid)),
              Text.safe(String.valueOf(key.description()))));
    }
    var signers = new ArrayList<List<String>>();
    signers.add(List.of("signer", "alg", "role", RECORDS, "sid", "public key"));
    for (Signer signer : summary.signers()) {
      signers.add(
          List.of(
              Text.safe(signer.name()),
              Text.safe(signer.alg()),
              signer.role(),
              String.valueOf(inventory.signedBy(signer.sid())),
              Text.safe(signer.sid()),
              Text.safe(signer.publicKey())));
    }
    out.println(paint.faint("  from Bulla.configurationSummary(): secrets are never shown"));
    print(keys);
    out.println();
    print(signers);
  }

  /** Every algorithm this instance can use, its role, how safe it is, and the records using it. */
  void algorithms() throws IOException {
    ConfigurationSummary summary = ws.bulla().configurationSummary();
    Inventory inventory = Inventory.of(ws.records().all());
    Header header = summary.header();
    out.println(
        "  deployment "
            + Text.safe(header.deployment())
            + ", mode "
            + header.mode()
            + ", cipher "
            + Text.safe(header.cipher())
            + ", "
            + Text.number(header.frameSize())
            + "-byte frames");
    out.println();

    var keys = new ArrayList<List<String>>();
    keys.add(List.of("key algorithm", "role", "signatures", RECORDS, KIND));
    for (Key key : summary.keys()) {
      keys.add(
          List.of(
              Text.safe(key.alg()),
              key.role(),
              key.signatures(),
              String.valueOf(inventory.using(key.alg())),
              AlgorithmFacts.of(key.alg()).note()));
    }
    print(keys);
    out.println();

    var ciphers = new ArrayList<List<String>>();
    ciphers.add(List.of("data cipher", "role", RECORDS, KIND));
    for (String cipher : ciphers(summary)) {
      ciphers.add(
          List.of(
              Text.safe(cipher),
              cipherRole(summary, cipher),
              String.valueOf(inventory.using(cipher)),
              AlgorithmFacts.of(cipher).note()));
    }
    print(ciphers);
    out.println();

    var schemes = new ArrayList<List<String>>();
    schemes.add(List.of("signature scheme", "role", RECORDS, KIND));
    for (Signer signer : summary.signers()) {
      schemes.add(
          List.of(
              Text.safe(signer.alg()),
              signer.role(),
              String.valueOf(inventory.using(signer.alg())),
              AlgorithmFacts.of(signer.alg()).note()));
    }
    print(schemes);
    out.println();
    Restrictions restrictions = summary.restrictions();
    out.println(
        "  forbidden: algorithms "
            + list(restrictions.forbidAlgs())
            + "; ciphers "
            + list(restrictions.forbidCiphers())
            + "; signers "
            + list(restrictions.forbidSigners()));
    out.println(
        "  "
            + AlgorithmFacts.HKDF_SHA256
            + ", "
            + AlgorithmFacts.HMAC_SHA256
            + " and the key layer's AES-256-GCM are part of the format, in every envelope");
    inventory.uncounted().ifPresent(line -> out.println(paint.yellow("  " + line)));
  }

  /** The built-in ciphers, then the add-ons allowed and the seal cipher if it is neither. */
  private static Set<String> ciphers(ConfigurationSummary summary) {
    Set<String> ciphers = new LinkedHashSet<>();
    ciphers.add(Ciphers.AES_256_GCM);
    ciphers.add(Ciphers.CHACHA20_POLY1305);
    ciphers.addAll(summary.restrictions().allowCiphers());
    ciphers.add(summary.header().cipher());
    return ciphers;
  }

  /** This demo never forbids a cipher, so a cipher seals new envelopes or only opens old ones. */
  private static String cipherRole(ConfigurationSummary summary, String cipher) {
    return cipher.equals(summary.header().cipher()) ? "seal" : "open";
  }

  private static String list(List<String> values) {
    return values.isEmpty() ? NONE : Text.safe(String.join(", ", values));
  }

  private void print(List<List<String>> rows) {
    var lines = Text.table(rows);
    out.println(paint.faint("  " + lines.getFirst()));
    lines.stream().skip(1).forEach(line -> out.println("  " + line));
  }
}
