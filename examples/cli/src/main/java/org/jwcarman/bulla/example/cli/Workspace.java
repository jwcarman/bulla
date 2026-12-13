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

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Reader;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.Optional;
import java.util.Properties;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.BullaBuilder;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.Ciphers;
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

  /** Bulla's audit log, where {@code attest} records who vouched for what. */
  static final String AUDIT_LOGGER = "org.jwcarman.bulla.audit";

  /**
   * Bulla's two loggers, set once and held here so the settings are never lost to garbage
   * collection. The configuration summary logs only warnings: this demo builds an instance on every
   * change of setup, and the {@code algorithms} and {@code keys} commands show the same summary on
   * request. The audit log records {@code INFO}, since Bulla refuses to attest otherwise, and sends
   * its records to {@link AttestCommand}, which shows them, rather than to standard error.
   */
  static final List<Logger> BULLA_LOGS =
      List.of(
          level(Logger.getLogger("org.jwcarman.bulla.config")),
          audit(Logger.getLogger(AUDIT_LOGGER)));

  /**
   * Where the setup is kept between sessions: names of algorithms and how far each is retired,
   * nothing secret. Without it, every session would start over on the local key, unsigned, and a
   * {@code refresh} would quietly move every record back.
   */
  static final String SETUP_FILE = "setup.properties";

  private static final String SETUP_HEADER =
      "The Bulla CLI example's setup, kept for the next session. Delete it to start over.";

  private final Path dir;
  private final DemoKeys keys;
  private final RecordStore records;
  private final Optional<String> notice;
  private Setup setup;
  private Bulla bulla;

  private Workspace(Path dir, DemoKeys keys) throws IOException {
    this.dir = dir;
    this.keys = keys;
    this.records = new RecordStore(dir.resolve("envelopes"));
    this.notice = resume();
  }

  /**
   * Opens the data directory, generating the keys on the first run, and picks up the setup the last
   * session left.
   */
  static Workspace open(Path dir) throws IOException, GeneralSecurityException {
    return new Workspace(dir, DemoKeys.loadOrGenerate(dir));
  }

  /** Something to say when a session starts: the setup it resumes, or why it could not. */
  Optional<String> notice() {
    return notice;
  }

  /**
   * Switches to the setup in {@link #SETUP_FILE}, or the starting one; says which, if it matters.
   */
  private Optional<String> resume() {
    Path file = dir.resolve(SETUP_FILE);
    if (Files.notExists(file)) {
      switchTo(Setup.START);
      return Optional.empty();
    }
    var properties = new Properties();
    try (Reader reader = Files.newBufferedReader(file, UTF_8)) {
      properties.load(reader);
      switchTo(checked(Setup.fromProperties(properties)));
    } catch (IOException | IllegalArgumentException | BullaConfigurationException e) {
      switchTo(Setup.START);
      return Optional.of(
          SETUP_FILE
              + " could not be used ("
              + Text.safe(String.valueOf(e.getMessage()))
              + "); starting on "
              + Setup.START.sealAlg()
              + " with "
              + Setup.START.cipher()
              + ", unsigned");
    }
    if (setup.equals(Setup.START)) {
      return Optional.empty();
    }
    return Optional.of(
        "resuming from " + SETUP_FILE + ": new envelopes are sealed as [" + label(setup) + "]");
  }

  /** Refuses a setup naming anything this example has no key, signer or cipher for. */
  private Setup checked(Setup candidate) {
    require(keys.keyAlgs().contains(candidate.sealAlg()), "no key for " + candidate.sealAlg());
    require(SetupCommands.CIPHERS.contains(candidate.cipher()), "no cipher " + candidate.cipher());
    candidate
        .signScheme()
        .ifPresent(scheme -> require(keys.schemes().contains(scheme), "no signer for " + scheme));
    candidate
        .retired()
        .keySet()
        .forEach(alg -> require(keys.keyAlgs().contains(alg), "no key for " + alg));
    return candidate;
  }

  private static void require(boolean condition, String problem) {
    if (!condition) {
      throw new IllegalArgumentException(problem);
    }
  }

  /**
   * {@code ML-KEM-768-SHA256 + ChaCha20-Poly1305-SHA256 + ML-DSA-65}: the seal algorithm, then any
   * choices.
   */
  static String label(Setup setup) {
    String label = setup.sealAlg();
    if (!setup.cipher().equals(Ciphers.AES_256_GCM)) {
      label += " + " + setup.cipher();
    }
    return label + setup.signScheme().map(scheme -> " + " + scheme).orElse("");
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
   * Switches to a new setup, and keeps it for the next session. Bulla builds the new instance
   * first, then the file is replaced in one step, and only then does the workspace switch: if
   * either fails, memory and disk both stay as they were.
   *
   * @throws BullaConfigurationException if Bulla refuses it; the current setup stays
   * @throws IOException if the setup cannot be written; the current setup stays
   */
  void apply(Setup next) throws IOException {
    Bulla built = build(next);
    FileCommands.replace(
        dir.resolve(SETUP_FILE),
        file -> {
          Writer writer = new OutputStreamWriter(file, UTF_8);
          next.toProperties().store(writer, SETUP_HEADER);
        });
    bulla = built;
    setup = next;
  }

  private void switchTo(Setup next) {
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
