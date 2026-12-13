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
package org.jwcarman.bulla;

import java.lang.System.Logger.Level;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import org.jwcarman.bulla.internal.crypto.Fingerprint;
import org.jwcarman.bulla.internal.engine.Algorithms;
import org.jwcarman.bulla.internal.engine.Forbidden;
import org.jwcarman.bulla.internal.engine.Policy;
import org.jwcarman.bulla.internal.engine.TrustedSigner;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;

/**
 * The one {@code INFO} record a successful {@link BullaBuilder#build()} logs on the {@value
 * #LOGGER} logger: what the instance uses, one line per item. Silence it by setting that logger's
 * level above {@code INFO}; nothing is computed then.
 *
 * <p>It never shows a secret or anything derived from one: no master key, private key, seed or
 * credential, and no hash or fingerprint of one. Public keys appear only as a short fingerprint,
 * and each key's backend details come from {@link KeyWrapper#describe(KeyRef)}. Forbidden key ids
 * are counted, not listed, since an id can be a full AWS key ARN. Free text is escaped so that no
 * value can start a line of its own.
 */
final class StartupSummary {

  /** The logger the summary is written to. */
  static final String LOGGER = "org.jwcarman.bulla.config";

  private static final System.Logger SUMMARY = System.getLogger(LOGGER);
  private static final String LINE = "\n  ";
  private static final String ROLE = "': role ";

  private StartupSummary() {}

  /** The configuration of one build, already validated. */
  record Built(
      Policy policy,
      Algorithms algorithms,
      List<KeyConfig> keys,
      List<TrustedSigner> signers,
      Set<String> allowCiphers,
      Forbidden forbidden) {}

  /** Logs the summary of a successful build, unless the logger is above {@code INFO}. */
  static void log(Built built) {
    if (SUMMARY.isLoggable(Level.INFO)) {
      SUMMARY.log(Level.INFO, text(built));
    }
  }

  private static String text(Built built) {
    var policy = built.policy();
    var out = new StringBuilder("Bulla configuration: deployment ").append(deployment(policy));
    if (policy.openOnly()) {
      out.append(", mode open-only");
    } else {
      out.append(", mode sealing, cipher ")
          .append(policy.sealCipher().id())
          .append(", frame-size ")
          .append(policy.frameSize());
    }
    for (KeyConfig key : built.keys()) {
      out.append(LINE).append(key(policy, built.algorithms(), key));
    }
    for (TrustedSigner signer : built.signers()) {
      out.append(LINE).append(signer(policy, signer));
    }
    list(out, "allow.ciphers", built.allowCiphers());
    var forbidden = built.forbidden();
    if (!forbidden.kids().isEmpty()) {
      out.append(LINE)
          .append("forbid.keys: ")
          .append(forbidden.kids().size())
          .append(" (kids not shown)");
    }
    list(out, "forbid.algs", forbidden.algs());
    list(out, "forbid.ciphers", forbidden.ciphers());
    list(out, "forbid.signers", forbidden.sids());
    return out.toString();
  }

  private static String deployment(Policy policy) {
    var deployment = policy.deployment();
    return deployment.isEmpty() ? "(none)" : "'" + Identifiers.escapeText(deployment) + "'";
  }

  private static String key(Policy policy, Algorithms algorithms, KeyConfig key) {
    return "key '"
        + key.name()
        + ROLE
        + role(policy, key)
        + ", alg "
        + key.alg()
        + ", signatures "
        + policy.signaturesFor(key).name().toLowerCase(Locale.ROOT)
        + describe(algorithms.wrapper(key.alg()).orElseThrow(), key);
  }

  private static String role(Policy policy, KeyConfig key) {
    if (policy.slotForbidden(key.alg(), key.kid())) {
      return "forbidden";
    }
    if (!policy.openOnly() && policy.sealKeys().contains(key)) {
      return "seal";
    }
    return key.state() == KeyState.DECRYPT_ONLY ? "decrypt-only" : "open";
  }

  /** The wrapper's description after a comma; a failing add-on never fails the build. */
  private static String describe(KeyWrapper wrapper, KeyConfig key) {
    String text;
    try {
      text = wrapper.describe(new KeyRef(key.name(), key.alg(), key.kid(), key.settings()));
    } catch (RuntimeException _) {
      return ", description unavailable";
    }
    return text == null || text.isEmpty() ? "" : ", " + Identifiers.escapeText(text);
  }

  private static String signer(Policy policy, TrustedSigner signer) {
    return "signer '"
        + signer.config().name()
        + ROLE
        + role(policy, signer)
        + ", sid "
        + signer.sid()
        + ", alg "
        + signer.alg()
        + ", public-key "
        + Fingerprint.of(signer.config().publicKey());
  }

  private static String role(Policy policy, TrustedSigner signer) {
    var name = signer.config().name();
    if (!policy.openOnly()
        && policy.sealSigner().filter(seal -> seal.config().name().equals(name)).isPresent()) {
      return "seal";
    }
    return policy.trustedSigner(signer.sid()).isEmpty() ? "forbidden" : "verify";
  }

  private static void list(StringBuilder out, String setting, Set<String> ids) {
    if (!ids.isEmpty()) {
      out.append(LINE).append(setting).append(": ").append(String.join(", ", new TreeSet<>(ids)));
    }
  }
}
