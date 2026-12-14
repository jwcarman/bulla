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
package org.jwcarman.bulla.spi;

import java.util.ServiceLoader;
import org.jwcarman.bulla.BullaConfigurationException;

/**
 * A nonce-based AEAD that encrypts the data frames of an envelope.
 *
 * <p>Implementations are discovered with {@link ServiceLoader} or registered explicitly, and an
 * add-on cipher is usable only once configuration allows its id (or names it as the seal cipher):
 * adding a jar never widens what a service accepts. The built-in {@code AES-256-GCM-SHA256} and
 * {@code ChaCha20-Poly1305-SHA256} are part of core and cannot be replaced.
 *
 * <p>Contract:
 *
 * <ul>
 *   <li>Secure for arbitrary distinct nonces, including predictable and adjacent ones, for up to
 *       2<sup>32</sup> messages per key, each up to 4 MiB of plaintext and about 200 bytes of AAD;
 *       empty plaintext with non-empty AAD must work. Schemes that need random or unpredictable
 *       IVs, or that use the nonce directly as a block counter, must not be exposed. Misuse
 *       resistance and key commitment are not required: core guarantees nonce uniqueness per key
 *       and commits the key itself.
 *   <li>{@link #seal} returns exactly {@code plaintext.length + tagLength()} bytes, in the cipher's
 *       own layout; {@link #open} takes that output and returns exactly {@code ciphertext.length -
 *       tagLength()} bytes.
 *   <li>{@link #open} throws {@link AuthenticationException} on any authentication failure and on a
 *       ciphertext shorter than the tag. A key or nonce of the wrong length is a core bug and may
 *       be an {@link IllegalArgumentException}.
 *   <li>An algorithm the cipher needs that this runtime lacks (a provider without it) is a {@link
 *       BullaConfigurationException} naming it, never an {@link AuthenticationException}. From
 *       {@link #checkAvailable} it refuses startup. From {@link #seal} it reaches the caller
 *       unchanged. From {@link #open} it reaches the caller only if {@link #checkAvailable}, which
 *       takes no arguments, also throws one, and then as that report; otherwise it is the generic
 *       open failure. A cipher that keeps the retention contract below therefore cannot make an
 *       envelope a distinguishable error: the check that decides is given no envelope data. The
 *       startup self-test refuses a cipher that throws, naming only its id.
 *   <li>Retention contract: never keeps a call's arguments (key, nonce, plaintext, ciphertext,
 *       AAD), or anything derived from them, beyond the call; never logs them and never mutates
 *       them. Stateless and thread-safe.
 *   <li>Never registers JCE providers globally ({@code Security.addProvider} or {@code
 *       insertProviderAt}), anywhere; use a provider instance or a non-JCE API.
 *   <li>The lengths are constants of the instance. They are checked once at registration: key 32 to
 *       64 bytes, nonce 12 to 32, tag 16 to 32; out of range is a {@link
 *       BullaConfigurationException} naming the id.
 * </ul>
 *
 * <p>The id names the whole data cipher suite, as a slot algorithm id names its key-layer suite:
 * the AEAD and also the hash H, which {@link #hash()} declares and the id names by convention
 * ({@code -SHA256}, {@code -SHA384}). Core uses H for every derivation from the data key, the
 * header MAC and the signature's body hash; it fixes the length of the header's {@code commit} and
 * {@code hdrMac}, and an envelope whose fields are any other length is refused. The hash is never
 * configured or negotiated separately.
 *
 * <p>Core derives the key, builds every nonce and the AAD, passes fresh copies on each call, checks
 * every output length and runs no cipher code before the header MAC of an envelope verifies. An
 * add-on cipher is used only once {@code allow.ciphers} lists it, and must then pass a startup
 * self-test.
 *
 * <p><b>Provisional.</b> No add-on data cipher ships yet, so this SPI may change when the first one
 * is written. The {@code KeyWrapper} and {@code SignatureScheme} SPIs each have add-on
 * implementations.
 */
public interface DataCipher {

  /**
   * The id written into the envelope header as {@code enc}: characters {@code [A-Za-z0-9._+-]}, 1
   * to 64 bytes, unique across every kind of algorithm. An id permanently fixes the algorithm, its
   * parameters, its hash and all of its lengths.
   *
   * @return the id
   */
  String id();

  /**
   * The suite's hash H. A constant of the instance, never null.
   *
   * @return the hash
   */
  SuiteHash hash();

  /**
   * The key length.
   *
   * @return bytes, 32 to 64
   */
  int keyLength();

  /**
   * The nonce length.
   *
   * @return bytes, 12 to 32
   */
  int nonceLength();

  /**
   * The tag length: how much longer a sealed frame is than its plaintext.
   *
   * @return bytes, 16 to 32
   */
  int tagLength();

  /**
   * Encrypts and authenticates.
   *
   * @param key the key, {@link #keyLength()} bytes
   * @param nonce the nonce, {@link #nonceLength()} bytes, never reused under one key
   * @param plaintext the plaintext, possibly empty
   * @param aad the additional authenticated data
   * @return exactly {@code plaintext.length + tagLength()} bytes
   */
  byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad);

  /**
   * Authenticates and decrypts.
   *
   * @param key the key, {@link #keyLength()} bytes
   * @param nonce the nonce, {@link #nonceLength()} bytes
   * @param ciphertext the output of {@link #seal}
   * @param aad the additional authenticated data
   * @return exactly {@code ciphertext.length - tagLength()} bytes
   * @throws AuthenticationException if the input does not authenticate or is shorter than the tag
   * @throws BullaConfigurationException if an algorithm the cipher needs is missing from this
   *     runtime
   */
  byte[] open(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad)
      throws AuthenticationException;

  /**
   * Checks that every algorithm the cipher needs is available in this runtime. Core calls it once
   * at startup for each enabled cipher, before the self-test. It looks the algorithms up and does
   * nothing more: no key material, no I/O. The default accepts, for a cipher that needs no
   * provider. On open, core calls it again to confirm a configuration error from {@link #open}.
   *
   * <p>Throw a {@link BullaConfigurationException} naming the missing algorithm; startup refuses
   * the configuration with that message. A {@link LinkageError} (a class or native library that
   * will not link) is refused as unavailable, without its message; anything else is refused as a
   * failed check, also without its message.
   *
   * @throws BullaConfigurationException naming the missing algorithm
   */
  default void checkAvailable() {}
}
