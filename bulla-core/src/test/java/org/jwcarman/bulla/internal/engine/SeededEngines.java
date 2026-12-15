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
package org.jwcarman.bulla.internal.engine;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Optional;
import java.util.SequencedMap;
import java.util.Set;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.internal.crypto.TestCiphers;
import org.jwcarman.bulla.internal.sig.MlDsaScheme;
import org.jwcarman.bulla.internal.wrappers.SeededWrappers;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.SignatureScheme;

/**
 * Sealing engines whose every random input comes from test entropy, for the reproducible format
 * test vectors in other test packages. Only the built-in algorithms are available.
 */
public final class SeededEngines {

  /**
   * Where each random input comes from.
   *
   * @param engine the DEK, the nonce prefix and the signature salt, in that order
   * @param wrappers each slot's random bytes (LOCAL salt, ML-KEM encapsulation), in slot order
   * @param signing the ML-DSA hedged-signing randomness
   */
  public record Seeds(Entropy engine, Entropy wrappers, Entropy signing) {}

  /**
   * The sealing settings.
   *
   * @param deployment the deployment name
   * @param enc the built-in data cipher id
   * @param frameSize the frame size
   * @param sealKeys the keys that get a slot, in slot order
   * @param sealSigner the writer signer identity, if any; its one key must hold its private key
   */
  public record Sealing(
      String deployment,
      String enc,
      int frameSize,
      List<KeyConfig> sealKeys,
      Optional<Identity> sealSigner) {}

  private SeededEngines() {}

  public static Engine engine(Sealing sealing, Seeds seeds) {
    List<SignatureScheme> schemes =
        List.of(
            MlDsaScheme.mlDsa44(seeds.signing()),
            MlDsaScheme.mlDsa65(seeds.signing()),
            MlDsaScheme.mlDsa87(seeds.signing()));
    var builtins =
        new Algorithms.Catalog(
            List.of(
                SeededWrappers.local(seeds.wrappers()),
                SeededWrappers.localSha384(seeds.wrappers()),
                SeededWrappers.kem768(seeds.wrappers()),
                SeededWrappers.kem1024(seeds.wrappers()),
                SeededWrappers.kem1024Sha384(seeds.wrappers())),
            List.of(
                TestCiphers.AES.cipher(),
                TestCiphers.AES_SHA384.cipher(),
                TestCiphers.CHACHA.cipher()),
            schemes);
    var algorithms =
        Algorithms.of(
            builtins,
            new Algorithms.Discovery(List::of, List::of, List::of),
            new Algorithms.Catalog(List.of(), List.of(), List.of()),
            new Algorithms.Names(Set.of(), Set.of(), Set.of()));
    Optional<TrustedSigner> signer =
        sealing.sealSigner().map(config -> trusted(config, algorithms));
    var policy =
        new Policy(
            sealing.deployment(),
            refs(sealing.sealKeys()),
            signer.stream().toList(),
            new Seal(
                TestCiphers.of(sealing.enc()), sealing.frameSize(), sealing.sealKeys(), signer),
            new Forbidden(Set.of(), Set.of()),
            List.of(TestCiphers.AES, TestCiphers.AES_SHA384, TestCiphers.CHACHA),
            algorithms::wrapper);
    return new Engine(policy, algorithms, seeds.engine());
  }

  private static TrustedSigner trusted(Identity identity, Algorithms algorithms) {
    var config = identity.keys().getFirst();
    SignatureScheme scheme = algorithms.scheme(config.alg()).orElseThrow();
    return new TrustedSigner(
        identity.name(),
        true,
        true,
        config,
        scheme.maxSignatureLength(),
        scheme.verifier(config.publicKey()),
        Optional.of(scheme.signer(config.privateKey().orElseThrow())));
  }

  /** The keys, in order, each with a reference that has no private key holder. */
  static SequencedMap<KeyConfig, KeyRef> refs(List<KeyConfig> keys) {
    var refs = new LinkedHashMap<KeyConfig, KeyRef>();
    keys.forEach(
        key -> refs.put(key, new KeyRef(key.name(), key.alg(), key.kid(), key.settings())));
    return refs;
  }
}
