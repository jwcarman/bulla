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
package org.jwcarman.bulla.internal.wrappers;

import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyAlgs;
import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.internal.crypto.Hkdf;
import org.jwcarman.bulla.internal.crypto.JcaHash;
import org.jwcarman.bulla.internal.format.Labels;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * The {@code LOCAL-HKDF-SHA256} and {@code LOCAL-HKDF-SHA384} key wrappers: a locally held 32-byte
 * master secret from which every envelope derives its own key-wrapping key.
 *
 * <p>Configure a key with one setting, {@code secret}: the base64 encoding of exactly 32 bytes.
 * Passwords are not accepted. Any other setting is refused at startup, so a misspelt name fails
 * early. Each slot stores a random 32-byte {@code salt}, and the KWK is {@code HKDF-SHA256(ikm =
 * secret, salt, info = label(key1/local))}, or HKDF-SHA384 for {@code LOCAL-HKDF-SHA384}, whose
 * slot hash is SHA-384 too. The bind hash is not used.
 *
 * <p>Instances are stateless and thread-safe.
 */
public final class LocalHkdfKeyWrapper implements KeyWrapper {

  private static final String SECRET = "secret";
  private static final String SALT = "salt";
  private static final int SECRET_LENGTH = 32;
  private static final int SALT_LENGTH = 32;
  private static final byte[] INFO = Labels.label("key1/local");

  private final String alg;
  private final SuiteHash hash;

  /** The hash of this suite's own KWK derivation, as the id's suffix names it. */
  private final JcaHash kwkKdfHash;

  private final Entropy entropy;

  /**
   * Creates the {@code LOCAL-HKDF-SHA256} wrapper, which draws salts from the platform's secure
   * random source.
   */
  public LocalHkdfKeyWrapper() {
    this(Entropy.secure());
  }

  LocalHkdfKeyWrapper(Entropy entropy) {
    this(KeyAlgs.LOCAL_HKDF_SHA256, SuiteHash.SHA_256, JcaHash.SHA_256, entropy);
  }

  private LocalHkdfKeyWrapper(String alg, SuiteHash hash, JcaHash kwkKdfHash, Entropy entropy) {
    this.alg = alg;
    this.hash = hash;
    this.kwkKdfHash = kwkKdfHash;
    this.entropy = entropy;
  }

  /**
   * Returns the {@code LOCAL-HKDF-SHA384} wrapper, which draws salts from the platform's secure
   * random source.
   *
   * @return the wrapper
   */
  public static LocalHkdfKeyWrapper sha384() {
    return sha384(Entropy.secure());
  }

  static LocalHkdfKeyWrapper sha384(Entropy entropy) {
    return new LocalHkdfKeyWrapper(
        KeyAlgs.LOCAL_HKDF_SHA384, SuiteHash.SHA_384, JcaHash.SHA_384, entropy);
  }

  @Override
  public String alg() {
    return alg;
  }

  @Override
  public SuiteHash hash() {
    return hash;
  }

  /** The {@code kid}: a local key's id is a name chosen in the configuration, never a secret. */
  @Override
  public String describe(KeyRef key) {
    return "kid " + key.kid();
  }

  /** Looks up the JDK's HKDF of the KWK derivation, the only algorithm this wrapper uses itself. */
  @Override
  public void checkAvailable() {
    Hkdf.checkAvailable(kwkKdfHash);
  }

  @Override
  public NewKwk newKwk(KeyRef key, BindHash bind) {
    var salt = new byte[SALT_LENGTH];
    entropy.nextBytes(salt);
    try {
      var kwk = derive(key, salt);
      return new NewKwk(kwk, Fields.of(Map.of(SALT, salt)), Optional.empty());
    } finally {
      Arrays.fill(salt, (byte) 0);
    }
  }

  @Override
  public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
    validateFields(fields);
    var salt = fields.require(SALT);
    try {
      return new RecoveredKwk(derive(key, salt), Optional.empty());
    } finally {
      Arrays.fill(salt, (byte) 0);
    }
  }

  @Override
  public void validate(KeyRef key) {
    for (var name : key.settings().names()) {
      if (!SECRET.equals(name)) {
        throw new BullaConfigurationException(
            "unknown setting for key " + key.name() + ": " + name);
      }
    }
    Arrays.fill(decodeSecret(key), (byte) 0);
  }

  @Override
  public void validateFields(Fields fields) {
    if (!Set.of(SALT).equals(fields.names()) || fields.require(SALT).length != SALT_LENGTH) {
      throw new EnvelopeOpenException();
    }
  }

  private Kwk derive(KeyRef key, byte[] salt) {
    var secret = decodeSecret(key);
    try {
      var derived = Hkdf.derive(kwkKdfHash, secret, salt, INFO, Kwk.LENGTH);
      try {
        return Kwk.of(derived);
      } finally {
        Arrays.fill(derived, (byte) 0);
      }
    } finally {
      Arrays.fill(secret, (byte) 0);
    }
  }

  private static byte[] decodeSecret(KeyRef key) {
    var secret = key.settings().requireBase64(SECRET);
    if (secret.length != SECRET_LENGTH) {
      Arrays.fill(secret, (byte) 0);
      throw new BullaConfigurationException(
          "key setting must decode to exactly 32 bytes: " + SECRET);
    }
    return secret;
  }
}
