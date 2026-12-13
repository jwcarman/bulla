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
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import org.jwcarman.bulla.ConfigurationSummary.Header;
import org.jwcarman.bulla.ConfigurationSummary.Key;
import org.jwcarman.bulla.ConfigurationSummary.Restrictions;
import org.jwcarman.bulla.ConfigurationSummary.Signer;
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
 * <p>The text is rendered from a {@link ConfigurationSummary}, the same redacted model {@link
 * Bulla#configurationSummary()} returns, so neither can show something the other leaves out. It
 * never shows a secret or anything derived from one. The model holds raw strings; only this
 * rendering escapes them. Free text is escaped so that no value can start a line of its own, and
 * every name, {@code sid}, deployment and wrapper description is quoted, with its own quotes
 * escaped, so that no value can forge a field.
 */
final class StartupSummary {

  /** The logger the summary is written to. */
  static final String LOGGER = "org.jwcarman.bulla.config";

  private static final System.Logger SUMMARY = System.getLogger(LOGGER);
  private static final String LINE = "\n  ";
  private static final String ROLE = ": role ";

  private StartupSummary() {}

  /**
   * The configuration of one build, already validated, and the logger its warnings go to. Never
   * leaves this package.
   */
  record Built(
      Policy policy,
      Algorithms algorithms,
      List<KeyConfig> keys,
      List<TrustedSigner> signers,
      Set<String> allowCiphers,
      Forbidden forbidden,
      System.Logger warnings) {}

  /**
   * The model of a build, computed on first use and then shared: by the startup summary and by
   * every call to {@link Bulla#configurationSummary()}. The configuration never changes, so each
   * wrapper is asked for its description once.
   */
  static Supplier<ConfigurationSummary> lazy(Built built) {
    return new Lazy(built);
  }

  /** Logs the summary of a successful build, unless the logger is above {@code INFO}. */
  static void log(Supplier<ConfigurationSummary> summary) {
    if (SUMMARY.isLoggable(Level.INFO)) {
      SUMMARY.log(Level.INFO, text(summary.get()));
    }
  }

  /** The redacted model of a build; it asks each key's wrapper for its description. */
  static ConfigurationSummary model(Built built) {
    var policy = built.policy();
    var header =
        policy.openOnly()
            ? new Header(policy.deployment(), "open-only", null, null)
            : new Header(
                policy.deployment(), "sealing", policy.sealCipher().id(), policy.frameSize());
    var keys =
        built.keys().stream()
            .map(key -> key(policy, built.algorithms(), key, built.warnings()))
            .toList();
    var signers = built.signers().stream().map(signer -> signer(policy, signer)).toList();
    var forbidden = built.forbidden();
    var restrictions =
        new Restrictions(
            sorted(built.allowCiphers()),
            forbidden.kids().size(),
            sorted(forbidden.algs()),
            sorted(forbidden.ciphers()),
            sorted(forbidden.sids()));
    return new ConfigurationSummary(header, keys, signers, restrictions);
  }

  /** The log text of a model: a header line, then one indented line per item. */
  static String text(ConfigurationSummary summary) {
    var header = summary.header();
    var out =
        new StringBuilder("Bulla configuration: deployment ")
            .append(header.deployment().isEmpty() ? "(none)" : quoteText(header.deployment()))
            .append(", mode ")
            .append(header.mode());
    if (header.cipher() != null) {
      out.append(", cipher ")
          .append(header.cipher())
          .append(", frame-size ")
          .append(header.frameSize());
    }
    for (Key key : summary.keys()) {
      out.append(LINE).append(line(key));
    }
    for (Signer signer : summary.signers()) {
      out.append(LINE).append(line(signer));
    }
    var restrictions = summary.restrictions();
    list(out, "allow.ciphers", restrictions.allowCiphers());
    if (restrictions.forbiddenKeys() > 0) {
      out.append(LINE)
          .append("forbid.keys: ")
          .append(restrictions.forbiddenKeys())
          .append(" (kids not shown)");
    }
    list(out, "forbid.algs", restrictions.forbidAlgs());
    list(out, "forbid.ciphers", restrictions.forbidCiphers());
    if (!restrictions.forbidSigners().isEmpty()) {
      out.append(LINE)
          .append("forbid.signers: ")
          .append(
              restrictions.forbidSigners().stream()
                  .map(StartupSummary::quote)
                  .collect(Collectors.joining(", ")));
    }
    return out.toString();
  }

  private static Key key(
      Policy policy, Algorithms algorithms, KeyConfig key, System.Logger warnings) {
    return new Key(
        key.name(),
        role(policy, key),
        key.alg(),
        policy.signaturesFor(key).name().toLowerCase(Locale.ROOT),
        describe(algorithms.wrapper(key.alg()).orElseThrow(), key, warnings));
  }

  private static String line(Key key) {
    var line =
        "key "
            + quote(key.name())
            + ROLE
            + key.role()
            + ", alg "
            + key.alg()
            + ", signatures "
            + key.signatures();
    if (key.description() == null) {
      return line + ", description unavailable";
    }
    return key.description().isEmpty()
        ? line
        : line + ", description " + quoteText(key.description());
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

  /**
   * The wrapper's description, raw but cut to {@link ConfigurationSummary#MAX_DESCRIPTION_LENGTH}
   * code points; {@code null} if asking failed, which is warned about naming the key but never the
   * failure's message. A failing add-on never fails the build.
   */
  private static String describe(KeyWrapper wrapper, KeyConfig key, System.Logger warnings) {
    String text;
    try {
      text = wrapper.describe(new KeyRef(key.name(), key.alg(), key.kid(), key.settings()));
    } catch (Exception _) {
      // Exception, not only RuntimeException: an add-on compiled elsewhere may throw an
      // undeclared checked one, and its message may hold anything.
      warnings.log(
          Level.WARNING,
          "key '"
              + key.name()
              + "': its key wrapper failed to describe it; the configuration summary leaves its"
              + " description out");
      return null;
    }
    return text == null ? "" : cut(text);
  }

  private static String cut(String text) {
    int max = ConfigurationSummary.MAX_DESCRIPTION_LENGTH;
    return text.codePointCount(0, text.length()) <= max
        ? text
        : text.substring(0, text.offsetByCodePoints(0, max));
  }

  private static Signer signer(Policy policy, TrustedSigner signer) {
    return new Signer(
        signer.config().name(),
        role(policy, signer),
        signer.sid(),
        signer.alg(),
        Fingerprint.of(signer.config().publicKey()));
  }

  private static String line(Signer signer) {
    return "signer "
        + quote(signer.name())
        + ROLE
        + signer.role()
        + ", sid "
        + quote(signer.sid())
        + ", alg "
        + signer.alg()
        + ", public-key "
        + signer.publicKey();
  }

  private static String role(Policy policy, TrustedSigner signer) {
    var name = signer.config().name();
    if (!policy.openOnly()
        && policy.sealSigner().filter(seal -> seal.config().name().equals(name)).isPresent()) {
      return "seal";
    }
    return policy.trustedSigner(signer.sid()).isEmpty() ? "forbidden" : "verify";
  }

  private static List<String> sorted(Collection<String> ids) {
    return ids.stream().sorted().toList();
  }

  private static void list(StringBuilder out, String setting, List<String> ids) {
    if (!ids.isEmpty()) {
      out.append(LINE).append(setting).append(": ").append(String.join(", ", ids));
    }
  }

  /** A raw identifier in single quotes: escaped, with its own quotes escaped too. */
  private static String quote(String raw) {
    return quoteEscaped(Identifiers.escape(raw));
  }

  /** Raw free text, escaped with its spaces kept, in single quotes. */
  private static String quoteText(String raw) {
    return quoteEscaped(Identifiers.escapeText(raw));
  }

  /**
   * Already escaped text in single quotes. Its backslashes are already doubled, so a quote escaped
   * as {@code \'} can't be confused with text.
   */
  private static String quoteEscaped(String escaped) {
    return "'" + escaped.replace("'", "\\'") + "'";
  }

  /** Computes the model once, on first use, for every thread. */
  private static final class Lazy implements Supplier<ConfigurationSummary> {

    private final Built built;
    private ConfigurationSummary summary;

    private Lazy(Built built) {
      this.built = built;
    }

    @Override
    public synchronized ConfigurationSummary get() {
      if (summary == null) {
        summary = model(built);
      }
      return summary;
    }
  }
}
