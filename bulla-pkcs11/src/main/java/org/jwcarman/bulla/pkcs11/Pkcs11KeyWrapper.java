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
package org.jwcarman.bulla.pkcs11;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.jwcarman.bulla.pkcs11.TokenKey.KEY_LABEL;
import static org.jwcarman.bulla.pkcs11.TokenKey.LIBRARY;
import static org.jwcarman.bulla.pkcs11.TokenKey.PIN;
import static org.jwcarman.bulla.pkcs11.TokenKey.SLOT;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * The {@code PKCS11-SP800-108-HMAC-SHA256} key wrapper: an HMAC-SHA256 key held in an HSM, reached
 * through PKCS#11, derives each slot's key-wrapping key. The key never leaves the token.
 *
 * <p><b>Derivation.</b> Each slot stores one field, {@code salt}: 32 random bytes. The KWK is the
 * NIST SP 800-108 KDF in counter mode with HMAC-SHA256 as the PRF and one block ({@code L = 256}),
 * computed by the token as a single {@code CKM_SHA256_HMAC} over exactly
 *
 * <pre>{@code [1]_32 || Label || 0x00 || Context || [256]_32}</pre>
 *
 * where {@code [i]_32} is a 32-bit big-endian integer, {@code Label} the ASCII {@code
 * bulla/key1/pkcs11-sp800-108}, and {@code Context = str8(alg) || salt || bindHash} ({@code str8}:
 * a one-byte length, then the ASCII id). The binding hash is an input to the token's operation, so
 * a slot moved to another envelope derives another KWK and the open is refused generically. Core
 * wraps the data key under the KWK, as for every backend.
 *
 * <p><b>Configuration</b> (key settings): {@code library} (the vendor's PKCS#11 library file),
 * {@code slot} (the PKCS#11 slot id, a decimal number; SunPKCS11 cannot select a token by label),
 * {@code key-label} (the key's {@code CKA_LABEL}) and {@code pin} (the user PIN). Any other setting
 * is refused. {@link #validate(KeyRef)} loads the library, logs in, finds the key and computes one
 * probe HMAC, and refuses the key with a message naming the step at fault. The pin never appears in
 * a message, {@code toString} or {@link #describe}, and this module logs nothing.
 *
 * <p><b>Provider.</b> Each configured key gets its own instance of the JDK's SunPKCS11 provider
 * from {@code Security.getProvider("SunPKCS11").configure(...)}, passed explicitly to every JCA
 * call. It is never registered with {@code Security}, so no other code in the JVM can reach the
 * token through it. SunPKCS11 pools the token sessions, and each call uses its own {@code Mac}, so
 * concurrent seals and opens are safe.
 *
 * <p><b>Errors.</b> A token that fails or refuses a call (a device error, a lost session, a logout
 * or a token reset) is {@link KeyServiceUnavailableException}; the key is then opened again, login
 * and lookup included, on its next use, and a failure to do so is also {@link
 * KeyServiceUnavailableException}. A wrong key or an edited slot derives a different KWK, which
 * core refuses with the generic {@link EnvelopeOpenException}.
 *
 * <p>Instances are thread-safe.
 */
public final class Pkcs11KeyWrapper implements KeyWrapper {

  private static final String ALG = "PKCS11-SP800-108-HMAC-SHA256";
  private static final String SALT = "salt";
  private static final int SALT_LENGTH = 32;
  private static final int COUNTER = 1;
  private static final int OUTPUT_BITS = 256;
  private static final Set<String> SETTINGS = Set.of(LIBRARY, SLOT, KEY_LABEL, PIN);

  /** {@code [1]_32 || Label || 0x00 || str8(alg)}: the fixed start of every KDF input. */
  private static final byte[] PREFIX = prefix();

  private final Function<KeyRef, HsmKey> opener;
  private final SecureRandom random;
  private final Map<KeyRef, HsmKey> keys = new ConcurrentHashMap<>();

  /** Creates the wrapper over SunPKCS11. This is the constructor {@code ServiceLoader} uses. */
  public Pkcs11KeyWrapper() {
    this(TokenKey::open, new SecureRandom());
  }

  /**
   * Creates a wrapper over another way to reach the token, and another salt source; for tests.
   *
   * @param opener opens a configured key, throwing {@link BullaConfigurationException} if it can't
   * @param random draws the salts
   */
  Pkcs11KeyWrapper(Function<KeyRef, HsmKey> opener, SecureRandom random) {
    this.opener = Objects.requireNonNull(opener, "opener");
    this.random = Objects.requireNonNull(random, "random");
  }

  @Override
  public String alg() {
    return ALG;
  }

  @Override
  public SuiteHash hash() {
    return SuiteHash.SHA_256;
  }

  @Override
  public NewKwk newKwk(KeyRef key, BindHash bind) {
    var salt = new byte[SALT_LENGTH];
    random.nextBytes(salt);
    return new NewKwk(derive(key, salt, bind), Fields.of(Map.of(SALT, salt)), Optional.empty());
  }

  @Override
  public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
    validateFields(fields);
    return new RecoveredKwk(derive(key, fields.require(SALT), bind), Optional.empty());
  }

  @Override
  public void validate(KeyRef key) {
    for (var name : key.settings().names()) {
      if (!SETTINGS.contains(name)) {
        throw new BullaConfigurationException(
            "unknown setting for key " + key.name() + ": " + name);
      }
    }
    keys.computeIfAbsent(key, opener);
  }

  /** The {@code kid}, slot id and key label of a validated key. Never the library path or pin. */
  @Override
  public String describe(KeyRef key) {
    var settings = key.settings();
    return "kid "
        + key.kid()
        + ", slot "
        + settings.require(SLOT)
        + ", key-label "
        + settings.require(KEY_LABEL);
  }

  @Override
  public void validateFields(Fields fields) {
    if (!Set.of(SALT).equals(fields.names()) || fields.require(SALT).length != SALT_LENGTH) {
      throw new EnvelopeOpenException();
    }
  }

  private Kwk derive(KeyRef key, byte[] salt, BindHash bind) {
    var hsm = hsmKey(key);
    byte[] derived;
    try {
      derived = hsm.hmacSha256(kdfInput(salt, bind));
    } catch (GeneralSecurityException | ProviderException e) {
      keys.remove(key, hsm);
      throw new KeyServiceUnavailableException(key.name(), e);
    }
    try {
      return Kwk.of(derived);
    } finally {
      Arrays.fill(derived, (byte) 0);
    }
  }

  /** The open key, opening it first if it was never opened or failed since. */
  private HsmKey hsmKey(KeyRef key) {
    try {
      return keys.computeIfAbsent(key, opener);
    } catch (BullaConfigurationException e) {
      throw new KeyServiceUnavailableException(key.name(), e);
    }
  }

  private static byte[] kdfInput(byte[] salt, BindHash bind) {
    var hash = bind.bytes();
    return ByteBuffer.allocate(PREFIX.length + salt.length + hash.length + Integer.BYTES)
        .put(PREFIX)
        .put(salt)
        .put(hash)
        .putInt(OUTPUT_BITS)
        .array();
  }

  private static byte[] prefix() {
    var label = "bulla/key1/pkcs11-sp800-108".getBytes(US_ASCII);
    var alg = ALG.getBytes(US_ASCII);
    return ByteBuffer.allocate(Integer.BYTES + label.length + 2 + alg.length)
        .putInt(COUNTER)
        .put(label)
        .put((byte) 0)
        .put((byte) alg.length)
        .put(alg)
        .array();
  }

  @Override
  public String toString() {
    return "Pkcs11KeyWrapper[" + keys.size() + " keys]";
  }
}
