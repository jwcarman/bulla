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
import java.util.Arrays;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.spi.KeyRef;

/**
 * A key on a PKCS#11 token, reached through a private instance of the JDK's SunPKCS11 provider. The
 * instance comes from {@link Provider#configure(String)} and is never added to {@link Security}, so
 * no other code in the JVM sees the token.
 */
final class TokenKey implements HsmKey {

  static final String LIBRARY = "library";
  static final String SLOT = "slot";
  static final String KEY_LABEL = "key-label";
  static final String PIN = "pin";

  private static final String SUN_PKCS11 = "SunPKCS11";
  private static final String MAC = "HmacSHA256";
  private static final Pattern SLOT_ID = Pattern.compile("\\d{1,10}");
  private static final Pattern CONTROL = Pattern.compile("\\p{Cntrl}");

  private final Provider provider;
  private final SecretKey key;

  private TokenKey(Provider provider, SecretKey key) {
    this.provider = provider;
    this.key = key;
  }

  /**
   * Loads the library, logs in to the slot's token, finds the key by label and computes one probe
   * HMAC with it.
   *
   * @param ref the configured key
   * @return the key
   * @throws BullaConfigurationException naming the setting or step at fault, never the pin
   */
  static TokenKey open(KeyRef ref) {
    return open(ref, SUN_PKCS11);
  }

  /** {@link #open(KeyRef)} with the name of the provider to configure; for tests. */
  static TokenKey open(KeyRef ref, String template) {
    var settings = ref.settings();
    var library = settings.require(LIBRARY);
    var slot = settings.require(SLOT);
    var label = settings.require(KEY_LABEL);
    if (CONTROL.matcher(library).find()) {
      throw new BullaConfigurationException("key setting library contains a control character");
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
    var tokenKey = new TokenKey(provider, find(provider, label, settings.require(PIN)));
    try {
      tokenKey.hmacSha256(new byte[0]);
    } catch (GeneralSecurityException | ProviderException e) {
      throw new BullaConfigurationException(
          "the token refused HMAC-SHA256 with the key-label key: the token must offer"
              + " CKM_SHA256_HMAC, and the key must be an HMAC-SHA256 or generic secret key with"
              + " CKA_SIGN",
          e);
    }
    return tokenKey;
  }

  private static SecretKey find(Provider provider, String label, String configuredPin) {
    var pin = configuredPin.toCharArray();
    try {
      var store = KeyStore.getInstance("PKCS11", provider);
      store.load(null, pin);
      if (store.getKey(label, null) instanceof SecretKey secret) {
        return secret;
      }
    } catch (IOException | GeneralSecurityException e) {
      throw new BullaConfigurationException(
          "could not log in to the token and read its keys; check the pin", e);
    } finally {
      Arrays.fill(pin, '\0');
    }
    throw new BullaConfigurationException("the token has no secret key with the key-label");
  }

  @Override
  public byte[] hmacSha256(byte[] message) throws GeneralSecurityException {
    var mac = Mac.getInstance(MAC, provider);
    mac.init(key);
    return mac.doFinal(message);
  }

  /** The private provider instance; for tests. */
  Provider provider() {
    return provider;
  }
}
