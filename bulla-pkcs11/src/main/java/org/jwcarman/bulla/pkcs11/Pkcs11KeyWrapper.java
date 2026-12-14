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
import org.jwcarman.bulla.KeyAlgs;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * The {@code PKCS11-SP800-108-HMAC-SHA256} and {@code PKCS11-SP800-108-HMAC-SHA384} key wrappers:
 * an HMAC key held in an HSM, reached through PKCS#11, derives each slot's key-wrapping key. The
 * key never leaves the token. Use {@link Sha256} or {@link Sha384}.
 *
 * <p><b>Derivation.</b> Each slot stores one field, {@code salt}: 32 random bytes. The KWK is the
 * NIST SP 800-108 KDF in counter mode with one block ({@code L = 256}), computed by the token as a
 * single HMAC over exactly
 *
 * <pre>{@code [1]_32 || Label || 0x00 || Context || [256]_32}</pre>
 *
 * The PRF is HMAC-SHA256 ({@code CKM_SHA256_HMAC}) for the SHA-256 id, whose slot hash is SHA-256.
 * For the SHA-384 id, for CNSA 2.0, it is HMAC-SHA384 ({@code CKM_SHA384_HMAC}) and the KWK is the
 * leftmost 256 bits of the block; the slot hash is SHA-384 too.
 *
 * <p>where {@code [i]_32} is a 32-bit big-endian integer, {@code Label} the ASCII {@code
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
 * or a token reset) is {@link KeyServiceUnavailableException}. The key's own provider instance then
 * logs in and finds the key again on its next use; a failed attempt is remembered and tried again
 * at most every 30 seconds, and a refused pin never (see {@code TokenKey}). A key that never passed
 * {@link #validate} is {@link KeyUnusableException}. A wrong key or an edited slot derives a
 * different KWK, which core refuses with the generic {@link EnvelopeOpenException}.
 *
 * <p>Instances are thread-safe.
 */
public abstract sealed class Pkcs11KeyWrapper implements KeyWrapper
    permits Pkcs11KeyWrapper.Sha256, Pkcs11KeyWrapper.Sha384 {

  private static final String SALT = "salt";
  private static final int SALT_LENGTH = 32;
  private static final int COUNTER = 1;
  private static final int OUTPUT_BITS = 256;
  private static final Set<String> SETTINGS = Set.of(LIBRARY, SLOT, KEY_LABEL, PIN);

  private final String alg;
  private final SuiteHash hash;

  /** {@code [1]_32 || Label || 0x00 || str8(alg)}: the fixed start of every KDF input. */
  private final byte[] prefix;

  private final Function<KeyRef, HsmKey> opener;
  private final SecureRandom random;
  private final Map<KeyRef, HsmKey> keys = new ConcurrentHashMap<>();

  private Pkcs11KeyWrapper(
      String alg, SuiteHash hash, Function<KeyRef, HsmKey> opener, SecureRandom random) {
    this.alg = alg;
    this.hash = hash;
    this.prefix = prefix(alg);
    this.opener = Objects.requireNonNull(opener, "opener");
    this.random = Objects.requireNonNull(random, "random");
  }

  /** The {@code PKCS11-SP800-108-HMAC-SHA256} key wrapper. */
  public static final class Sha256 extends Pkcs11KeyWrapper {

    /** Creates the wrapper over SunPKCS11. This is the constructor {@code ServiceLoader} uses. */
    public Sha256() {
      this(ref -> TokenKey.open(ref, Prf.HMAC_SHA256), new SecureRandom());
    }

    /**
     * Creates a wrapper over another way to reach the token, and another salt source; for tests.
     *
     * @param opener opens a configured key at startup, throwing {@link BullaConfigurationException}
     *     if it can't; called once per key
     * @param random draws the salts
     */
    Sha256(Function<KeyRef, HsmKey> opener, SecureRandom random) {
      super(KeyAlgs.PKCS11_SP800_108_HMAC_SHA256, SuiteHash.SHA_256, opener, random);
    }
  }

  /** The {@code PKCS11-SP800-108-HMAC-SHA384} key wrapper, for CNSA 2.0. */
  public static final class Sha384 extends Pkcs11KeyWrapper {

    /** Creates the wrapper over SunPKCS11. This is the constructor {@code ServiceLoader} uses. */
    public Sha384() {
      this(ref -> TokenKey.open(ref, Prf.HMAC_SHA384), new SecureRandom());
    }

    /**
     * Creates a wrapper over another way to reach the token, and another salt source; for tests.
     *
     * @param opener opens a configured key at startup, throwing {@link BullaConfigurationException}
     *     if it can't; called once per key
     * @param random draws the salts
     */
    Sha384(Function<KeyRef, HsmKey> opener, SecureRandom random) {
      super(KeyAlgs.PKCS11_SP800_108_HMAC_SHA384, SuiteHash.SHA_384, opener, random);
    }
  }

  @Override
  public String alg() {
    return alg;
  }

  @Override
  public SuiteHash hash() {
    return hash;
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
    var hsm = keys.get(key);
    if (hsm == null) {
      throw new KeyUnusableException(key.name(), null);
    }
    byte[] derived;
    try {
      derived = hsm.hmac(kdfInput(salt, bind));
    } catch (GeneralSecurityException | ProviderException e) {
      throw new KeyServiceUnavailableException(key.name(), e);
    }
    if (derived.length != hash.length()) {
      var length = derived.length;
      Arrays.fill(derived, (byte) 0);
      throw new KeyServiceUnavailableException(
          key.name(),
          new GeneralSecurityException(
              "the token returned a " + length + "-byte HMAC, not " + hash.length() + " bytes"));
    }
    // The leftmost 256 bits: all of an HMAC-SHA256 block, the start of an HMAC-SHA384 one.
    var kwk = Arrays.copyOf(derived, Kwk.LENGTH);
    try {
      return Kwk.of(kwk);
    } finally {
      Arrays.fill(derived, (byte) 0);
      Arrays.fill(kwk, (byte) 0);
    }
  }

  private byte[] kdfInput(byte[] salt, BindHash bind) {
    var hash = bind.bytes();
    return ByteBuffer.allocate(prefix.length + salt.length + hash.length + Integer.BYTES)
        .put(prefix)
        .put(salt)
        .put(hash)
        .putInt(OUTPUT_BITS)
        .array();
  }

  private static byte[] prefix(String alg) {
    var label = "bulla/key1/pkcs11-sp800-108".getBytes(US_ASCII);
    var id = alg.getBytes(US_ASCII);
    return ByteBuffer.allocate(Integer.BYTES + label.length + 2 + id.length)
        .putInt(COUNTER)
        .put(label)
        .put((byte) 0)
        .put((byte) id.length)
        .put(id)
        .array();
  }

  @Override
  public String toString() {
    return "Pkcs11KeyWrapper[" + keys.size() + " keys]";
  }
}
