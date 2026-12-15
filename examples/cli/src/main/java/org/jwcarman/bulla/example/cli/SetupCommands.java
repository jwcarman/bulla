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
import java.util.List;
import java.util.Optional;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.SignatureSchemes;
import org.jwcarman.bulla.error.ConfigurationException;

/**
 * {@code use} and {@code sign}: the one-line configuration changes. Each builds a new {@code Bulla}
 * from the changed {@link Setup}; if Bulla refuses it, its message is shown and nothing changes.
 * Envelopes sealed before keep opening, because every key that sealed them is still configured.
 *
 * <p>{@code sign} chooses the writer identity's signing key: a scheme it has no key for yet adds
 * one, and the key that signed before stays as an earlier key, so the records it signed are
 * signer-stale until {@code refresh} re-signs them. It is one writer throughout, rotating its key.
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

  /**
   * {@code ML-KEM-768-SHA256}, then {@code + ChaCha20-Poly1305-SHA256} and {@code + ML-DSA-65} if
   * chosen.
   */
  String promptLabel() {
    return Workspace.label(ws.setup());
  }

  void use(String name) throws IOException {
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

  void sign(String name) throws IOException {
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
      if (!setup.signKeys().isEmpty()) {
        out.println(
            "  "
                + DemoKeys.WRITER
                + " is only verified now: its records still open, but nothing here can sign as it");
        out.println("  a cipher change cannot re-encrypt them until you sign again");
      }
    } else if (ws.keys().schemes().contains(name)) {
      Setup next = setup.withSignScheme(Optional.of(name));
      ws.apply(next);
      out.println("  new envelopes are " + signing(name));
      if (next.earlierKeys().isEmpty()) {
        out.println("  a reader now learns who wrote each record, not only which key opens it");
      } else {
        List<String> earlier = next.earlierKeys().stream().map(this::sid).toList();
        out.println(
            "  "
                + DemoKeys.WRITER
                + " keeps "
                + String.join(", ", earlier)
                + (earlier.size() == 1 ? " as an earlier key" : " as earlier keys"));
        out.println(
            "  records signed with an earlier key still open, and are signer-stale until refresh"
                + " re-signs them with "
                + sid(name));
      }
    } else {
      throw new UsageException(
          "no signature scheme " + Text.safe(name) + "; sign with one of " + signChoices());
    }
  }

  private void useKey(Setup setup, String alg) throws IOException {
    try {
      ws.apply(setup.withSealAlg(alg));
    } catch (ConfigurationException e) {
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
        "  new envelopes get a slot for "
            + paint.bold(alg)
            + " (kid "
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
    return "signed with "
        + scheme
        + " by "
        + sid(scheme)
        + " ("
        + DemoKeys.WRITER
        + ", deployment "
        + Workspace.DEPLOYMENT
        + ")";
  }

  private String sid(String scheme) {
    return ws.keys().signingKeyFor(scheme).map(IdentityKey::sid).orElseThrow();
  }

  private String kid(String alg) {
    return ws.keys().keyFor(alg).map(KeyConfig::kid).orElseThrow();
  }
}
