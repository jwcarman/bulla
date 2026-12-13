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

import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.Ciphers;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.SignatureSchemes;
import org.jwcarman.bulla.SignerConfig;

/**
 * {@code use} and {@code sign}: the one-line configuration changes. Each builds a new {@code Bulla}
 * from the changed {@link Setup}; if Bulla refuses it, its message is shown and nothing changes.
 * Envelopes sealed before keep opening, because every key that sealed them is still configured.
 */
final class SetupCommands {

  /** {@code sign off}. */
  static final String OFF = "off";

  /** The data ciphers {@code use} offers: Bulla's built-in ones. */
  static final List<String> CIPHERS = List.of(Ciphers.AES_256_GCM, Ciphers.CHACHA20_POLY1305);

  private final Workspace ws;
  private final PrintWriter out;
  private final Paint paint;

  SetupCommands(Workspace ws, PrintWriter out, Paint paint) {
    this.ws = ws;
    this.out = out;
    this.paint = paint;
  }

  /** Everything {@code use} accepts: key algorithms, then data ciphers. */
  List<String> useChoices() {
    var choices = new ArrayList<>(ws.keys().keyAlgs());
    choices.addAll(CIPHERS);
    return choices;
  }

  /** Everything {@code sign} accepts. */
  List<String> signChoices() {
    var choices = new ArrayList<>(ws.keys().schemes());
    choices.add(OFF);
    return choices;
  }

  /** {@code ML-KEM-768}, then {@code + ChaCha20-Poly1305} and {@code + ML-DSA-65} if chosen. */
  String promptLabel() {
    Setup setup = ws.setup();
    String label = setup.sealAlg();
    if (!setup.cipher().equals(Ciphers.AES_256_GCM)) {
      label += " + " + setup.cipher();
    }
    return label + setup.signScheme().map(scheme -> " + " + scheme).orElse("");
  }

  void use(String name) {
    Setup setup = ws.setup();
    if (name.isEmpty()) {
      describe(setup);
    } else if (CIPHERS.contains(name)) {
      ws.apply(setup.withCipher(name));
      out.println(
          "  new envelopes are encrypted with "
              + paint.bold(name)
              + "; old ones keep opening, and refresh re-encrypts them");
    } else if (ws.keys().keyAlgs().contains(name)) {
      useKey(setup, name);
    } else {
      throw new UsageException(
          "no key algorithm or cipher " + Text.safe(name) + "; use one of " + useChoices());
    }
  }

  void sign(String name) {
    Setup setup = ws.setup();
    if (name.isEmpty()) {
      out.println(
          "  "
              + setup.signScheme().map(this::signing).orElse("not signing")
              + "; choose one of "
              + signChoices());
    } else if (name.equals(OFF)) {
      ws.apply(setup.withSignScheme(Optional.empty()));
      out.println("  new envelopes are not signed");
    } else if (ws.keys().schemes().contains(name)) {
      ws.apply(setup.withSignScheme(Optional.of(name)));
      out.println("  new envelopes are " + signing(name));
      out.println("  a reader now learns who wrote each record, not only which key opens it");
    } else {
      throw new UsageException(
          "no signature scheme " + Text.safe(name) + "; sign with one of " + signChoices());
    }
  }

  private void useKey(Setup setup, String alg) {
    try {
      ws.apply(setup.withSealAlg(alg));
    } catch (BullaConfigurationException e) {
      if (!e.getMessage().contains("requires signatures")) {
        throw e;
      }
      out.println(paint.red("  refused by Bulla: " + e.getMessage()));
      out.println(
          "  "
              + alg
              + " seals with a public key, so anyone holding it could write an envelope."
              + " Bulla wants a writer signature to say who did. Try: sign "
              + SignatureSchemes.ML_DSA_65);
      return;
    }
    out.println(
        "  new envelopes get a "
            + paint.bold(alg)
            + " slot (kid "
            + kid(alg)
            + "); old ones keep opening, and refresh moves them");
  }

  private void describe(Setup setup) {
    out.println(
        "  sealing with      "
            + paint.bold(setup.sealAlg())
            + " (kid "
            + kid(setup.sealAlg())
            + ")");
    out.println("  encrypting with   " + paint.bold(setup.cipher()));
    out.println("  signing           " + setup.signScheme().map(this::signing).orElse("off"));
    out.println("  key algorithms    " + String.join(", ", ws.keys().keyAlgs()));
    out.println("  data ciphers      " + String.join(", ", CIPHERS));
  }

  private String signing(String scheme) {
    String sid = ws.keys().signerFor(scheme).map(SignerConfig::sid).orElseThrow();
    return "signed with " + scheme + " by " + sid + " (deployment " + Workspace.DEPLOYMENT + ")";
  }

  private String kid(String alg) {
    return ws.keys().keyFor(alg).map(KeyConfig::kid).orElseThrow();
  }
}
