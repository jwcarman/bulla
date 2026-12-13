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
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaBuilder;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyState;
import org.jwcarman.bulla.SignerConfig;
import org.jwcarman.bulla.example.cli.Setup.Retirement;

/**
 * What the commands share: the keys, the stored envelopes, the current {@link Setup} and the {@link
 * Bulla} built from it. A {@code Bulla} is immutable, so every change of setup builds a new one; if
 * Bulla refuses the new configuration, the old one stays.
 */
final class Workspace {

  /** Bound into every signature, so a signature from another deployment never verifies here. */
  static final String DEPLOYMENT = "bulla-cli-demo";

  /**
   * Bulla logs a configuration summary each time an instance is built, and this demo builds one on
   * every change of setup. The {@code algorithms} and {@code keys} commands show the same summary
   * on request, so only its warnings are logged. Held here so the setting is never lost to garbage
   * collection.
   */
  static final Logger SUMMARY_LOG = level(Logger.getLogger("org.jwcarman.bulla.config"));

  /**
   * Bulla's audit log, where {@code attest} records who vouched for what. Bulla refuses to attest
   * unless it records {@code INFO}. Its records go to {@link AttestCommand}, which shows them,
   * rather than to standard error.
   */
  static final Logger AUDIT_LOG = audit(Logger.getLogger("org.jwcarman.bulla.audit"));

  private final Path dir;
  private final DemoKeys keys;
  private final RecordStore records;
  private Setup setup;
  private Bulla bulla;

  private Workspace(Path dir, DemoKeys keys, RecordStore records) {
    this.dir = dir;
    this.keys = keys;
    this.records = records;
    apply(Setup.START);
  }

  /** Opens the data directory, generating the keys on the first run. */
  static Workspace open(Path dir) throws IOException, GeneralSecurityException {
    return new Workspace(
        dir, DemoKeys.loadOrGenerate(dir), new RecordStore(dir.resolve("envelopes")));
  }

  private static Logger level(Logger logger) {
    logger.setLevel(Level.WARNING);
    return logger;
  }

  private static Logger audit(Logger logger) {
    logger.setLevel(Level.INFO);
    logger.setUseParentHandlers(false);
    return logger;
  }

  /** A record's context: an envelope opens only under the id it was sealed for. */
  static Context context(String id) {
    return Context.of("record", id);
  }

  Path dir() {
    return dir;
  }

  DemoKeys keys() {
    return keys;
  }

  RecordStore records() {
    return records;
  }

  Setup setup() {
    return setup;
  }

  Bulla bulla() {
    return bulla;
  }

  /**
   * Switches to a new setup.
   *
   * @throws BullaConfigurationException if Bulla refuses it; the current setup stays
   */
  void apply(Setup next) {
    bulla = build(next);
    setup = next;
  }

  /** Builds the {@code Bulla} a setup describes, without switching to it. */
  Bulla build(Setup next) {
    BullaBuilder builder =
        Bulla.builder()
            .deployment(DEPLOYMENT)
            .sealCipher(next.cipher())
            .sealKeys(keys.keyFor(next.sealAlg()).map(KeyConfig::name).orElseThrow());
    for (KeyConfig key : keys.keys()) {
      builder.key(
          next.retirement(key.alg()).orElse(null) == Retirement.DECRYPT_ONLY
              ? key.withState(KeyState.DECRYPT_ONLY)
              : key);
    }
    next.forbidden().forEach(builder::forbidAlg);
    keys.signers().forEach(builder::signer);
    next.signScheme()
        .flatMap(keys::signerFor)
        .map(SignerConfig::name)
        .ifPresent(builder::sealSigner);
    return builder.build();
  }
}
