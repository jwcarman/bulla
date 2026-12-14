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

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.InvalidParameterException;
import java.security.KeyStore;
import java.security.Provider;
import java.security.ProviderException;
import java.security.Security;
import java.time.Duration;
import java.util.Arrays;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.spi.KeyRef;

/**
 * A key on a PKCS#11 token, reached through one private instance of the JDK's SunPKCS11 provider
 * for the life of the key. The instance comes from {@link Provider#configure(String)} and is never
 * added to {@link Security}, so no other code in the JVM sees the token.
 *
 * <p><b>Recovery.</b> When an HMAC call fails (a device error, a lost session, a logout or a token
 * reset), the key is marked lost and the call fails. The next call logs in again and looks the key
 * up again on the same provider instance; no new instance is ever made. If that fails, the failure
 * is remembered and calls fail at once, without touching the token, for {@link #RETRY_AFTER} before
 * one more attempt. A login refused for its pin ({@code CKR_PIN_INCORRECT} or {@code
 * CKR_PIN_LOCKED}) is never tried again, so a stale pin can't lock the token: the key stays failed
 * until restart.
 */
final class TokenKey implements HsmKey {

  static final String LIBRARY = "library";
  static final String SLOT = "slot";
  static final String KEY_LABEL = "key-label";
  static final String PIN = "pin";

  /** How long a failed login is remembered before one more attempt. */
  static final Duration RETRY_AFTER = Duration.ofSeconds(30);

  private static final String SUN_PKCS11 = "SunPKCS11";
  private static final Pattern SLOT_ID = Pattern.compile("\\d{1,10}");

  /** Control characters, and what SunPKCS11's config syntax would read as more than a path. */
  private static final Pattern UNSAFE = Pattern.compile("[\\p{Cntrl}$\"#]");

  private static final Pattern PIN_REFUSED = Pattern.compile("CKR_PIN_(INCORRECT|LOCKED)");

  /** Logs in to the token and finds the key. */
  @FunctionalInterface
  interface Finder {

    /**
     * @return the key
     * @throws BullaConfigurationException naming the step that failed, never the pin
     */
    SecretKey find();
  }

  private final Provider provider;
  private final Prf prf;
  private final Finder finder;
  private final LongSupplier nanoTime;

  private SecretKey key;
  private BullaConfigurationException failure;
  private boolean pinRefused;
  private long failedAt;

  /**
   * @param provider computes the HMACs
   * @param prf the HMAC it computes
   * @param finder logs in and finds the key, now and after every failure
   * @param nanoTime the clock for {@link #RETRY_AFTER}
   */
  TokenKey(Provider provider, Prf prf, Finder finder, LongSupplier nanoTime) {
    this.provider = provider;
    this.prf = prf;
    this.finder = finder;
    this.nanoTime = nanoTime;
    this.key = finder.find();
  }

  /**
   * Loads the library, logs in to the slot's token, finds the key by label and computes one probe
   * HMAC with it.
   *
   * @param ref the configured key
   * @param prf the HMAC the key computes
   * @return the key
   * @throws BullaConfigurationException naming the setting or step at fault, never the pin
   */
  static TokenKey open(KeyRef ref, Prf prf) {
    return open(ref, prf, SUN_PKCS11);
  }

  /** {@link #open(KeyRef, Prf)} with the name of the provider to configure; for tests. */
  static TokenKey open(KeyRef ref, Prf prf, String template) {
    var settings = ref.settings();
    var library = settings.require(LIBRARY);
    var slot = settings.require(SLOT);
    var label = settings.require(KEY_LABEL);
    var pin = settings.require(PIN);
    if (UNSAFE.matcher(library).find()) {
      throw new BullaConfigurationException(
          "key setting library contains a control character, $, \" or #");
    }
    if (!SLOT_ID.matcher(slot).matches()) {
      throw new BullaConfigurationException(
          "key setting slot must be a PKCS#11 slot id: a decimal number");
    }
    var base = Security.getProvider(template);
    if (base == null) {
      throw new BullaConfigurationException(
          "the JDK has no " + template + " provider (module jdk.crypto.cryptoki)");
    }
    Provider provider;
    try {
      provider = base.configure("--name = Bulla\nlibrary = " + library + "\nslot = " + slot + "\n");
    } catch (InvalidParameterException | ProviderException e) {
      throw new BullaConfigurationException(
          "the PKCS#11 library could not be loaded, or its slot " + slot + " opened", e);
    }
    var tokenKey = new TokenKey(provider, prf, () -> find(provider, label, pin), System::nanoTime);
    try {
      tokenKey.hmac(new byte[0]);
    } catch (GeneralSecurityException | ProviderException e) {
      throw new BullaConfigurationException(
          "the token refused "
              + prf.label
              + " with the key-label key: the token must offer "
              + prf.mechanism
              + ", and the key must be an "
              + prf.label
              + " or generic secret key with CKA_SIGN",
          e);
    }
    return tokenKey;
  }

  /** Logs in (unless the token is already logged in) and finds the key by label. */
  static SecretKey find(Provider provider, String label, String configuredPin) {
    var pin = configuredPin.toCharArray();
    try {
      var store = KeyStore.getInstance("PKCS11", provider);
      store.load(null, pin);
      if (store.getKey(label, null) instanceof SecretKey secret) {
        return secret;
      }
    } catch (IOException | GeneralSecurityException | ProviderException e) {
      throw new BullaConfigurationException(
          pinRefused(e)
              ? "the token refused the pin"
              : "could not log in to the token or read its keys",
          e);
    } finally {
      Arrays.fill(pin, '\0');
    }
    throw new BullaConfigurationException("the token has no secret key with the key-label");
  }

  @Override
  public byte[] hmac(byte[] message) throws GeneralSecurityException {
    var current = current();
    try {
      var mac = Mac.getInstance(prf.jca, provider);
      mac.init(current);
      return mac.doFinal(message);
    } catch (GeneralSecurityException | ProviderException e) {
      lost(current);
      throw e;
    }
  }

  /** The key, found again first if it was lost; fails fast while a failed login is remembered. */
  private synchronized SecretKey current() throws GeneralSecurityException {
    if (key != null) {
      return key;
    }
    if (pinRefused) {
      throw new GeneralSecurityException("the token refused the pin; fix it and restart", failure);
    }
    if (failure != null && nanoTime.getAsLong() - failedAt < RETRY_AFTER.toNanos()) {
      throw new GeneralSecurityException(
          "the key could not be found again on the token; next attempt within "
              + RETRY_AFTER.toSeconds()
              + " s",
          failure);
    }
    try {
      key = finder.find();
      failure = null;
      return key;
    } catch (BullaConfigurationException e) {
      failure = e;
      pinRefused = pinRefused(e);
      failedAt = nanoTime.getAsLong();
      throw new GeneralSecurityException("the key could not be found again on the token", e);
    }
  }

  private synchronized void lost(SecretKey failed) {
    if (key == failed) {
      key = null;
    }
  }

  /** Whether the failure, or anything that caused it, is the token refusing the pin. */
  private static boolean pinRefused(Throwable failure) {
    for (var cause = failure; cause != null; cause = cause.getCause()) {
      if (cause.getMessage() != null && PIN_REFUSED.matcher(cause.getMessage()).find()) {
        return true;
      }
    }
    return false;
  }

  /** The private provider instance; for tests. */
  Provider provider() {
    return provider;
  }
}
