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

import static org.jwcarman.bulla.internal.crypto.AddOns.className;
import static org.jwcarman.bulla.internal.crypto.AddOns.report;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.internal.crypto.AesGcm256Cipher;
import org.jwcarman.bulla.internal.crypto.ChaCha20Poly1305Cipher;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.crypto.JcaHash;
import org.jwcarman.bulla.internal.sig.MlDsaScheme;
import org.jwcarman.bulla.internal.wrappers.LocalHkdfKeyWrapper;
import org.jwcarman.bulla.internal.wrappers.MlKemKeyWrapper;
import org.jwcarman.bulla.spi.DataCipher;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.SignatureScheme;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * The key wrappers, data ciphers and signature schemes available to one {@code Bulla}, found by id.
 *
 * <p>Built-ins of all three kinds are constructed directly by core and can never be replaced: an
 * add-on may not use a built-in id. Add-ons come from explicit registration or from {@link
 * ServiceLoader}. Discovery is lazy: the providers of a kind are loaded only when configuration
 * names an id of that kind that is neither built-in nor registered explicitly, so unused jars are
 * never instantiated. A discovered add-on is checked only if configuration names its id; any other
 * is ignored, even if it is broken. Two discovered add-ons with one named id are refused; an
 * explicit registration settles it. Two explicit registrations with one id are refused.
 *
 * <p>Ids use {@code [A-Za-z0-9._+-]}, 1 to 64 bytes, and are unique across the three kinds; an id
 * differing only by case from another is refused. An add-on cipher's lengths must be in range (key
 * 32 to 64, nonce 12 to 32, tag 16 to 32) and an add-on scheme's maximum signature length 1 to
 * 65517.
 *
 * <p>Immutable once built, so the open path never loads anything.
 */
public final class Algorithms {

  private static final Pattern ID = Pattern.compile("[A-Za-z0-9._+-]{1,64}");
  private static final int MAX_SIGNATURE_LENGTH = 65517;
  private static final String BOUNCY_CASTLE_MODULE = "bulla-bouncycastle";
  private static final Map<String, String> OPTIONAL_MODULES =
      Map.of(
          "AWS-KMS-SHA256",
          "bulla-aws-kms",
          "GCP-KMS-SHA256",
          "bulla-gcp-kms",
          "AZURE-KV-AES-GCM-SHA256",
          "bulla-azure-keyvault",
          "OPENBAO-TRANSIT-SHA256",
          "bulla-openbao",
          "X-WING-DRAFT-11-SHA256",
          BOUNCY_CASTLE_MODULE,
          "HQC-128-20261012-SHA256",
          BOUNCY_CASTLE_MODULE,
          "HQC-192-20261012-SHA256",
          BOUNCY_CASTLE_MODULE,
          "HQC-256-20261012-SHA256",
          BOUNCY_CASTLE_MODULE,
          "PKCS11-SP800-108-HMAC-SHA256",
          "bulla-pkcs11");
  private static final Set<String> BOUNCY_CASTLE_SCHEMES =
      Set.of(
          "SLH-DSA-SHA2-128s",
          "SLH-DSA-SHA2-128f",
          "SLH-DSA-SHA2-192s",
          "SLH-DSA-SHA2-192f",
          "SLH-DSA-SHA2-256s",
          "SLH-DSA-SHA2-256f",
          "SLH-DSA-SHAKE-128s",
          "SLH-DSA-SHAKE-128f",
          "SLH-DSA-SHAKE-192s",
          "SLH-DSA-SHAKE-192f",
          "SLH-DSA-SHAKE-256s",
          "SLH-DSA-SHAKE-256f");

  private static final Kind<KeyWrapper> WRAPPER_KIND =
      new Kind<>("key wrapper", "keyWrapper", KeyWrapper::alg);
  private static final Kind<DataCipher> CIPHER_KIND =
      new Kind<>("data cipher", "dataCipher", DataCipher::id);
  private static final Kind<SignatureScheme> SCHEME_KIND =
      new Kind<>("signature scheme", "signatureScheme", SignatureScheme::alg);

  /**
   * Algorithms of each kind.
   *
   * @param wrappers key wrappers
   * @param ciphers data ciphers
   * @param schemes signature schemes
   */
  public record Catalog(
      List<KeyWrapper> wrappers, List<DataCipher> ciphers, List<SignatureScheme> schemes) {

    /** Copies the lists. */
    public Catalog {
      wrappers = List.copyOf(wrappers);
      ciphers = List.copyOf(ciphers);
      schemes = List.copyOf(schemes);
    }
  }

  /**
   * The ids that configuration names, of each kind.
   *
   * @param wrappers key algorithm ids
   * @param ciphers data cipher ids
   * @param schemes signature scheme ids
   */
  public record Names(Set<String> wrappers, Set<String> ciphers, Set<String> schemes) {

    /** Copies the sets. */
    public Names {
      wrappers = Set.copyOf(wrappers);
      ciphers = Set.copyOf(ciphers);
      schemes = Set.copyOf(schemes);
    }
  }

  /** Where add-ons of each kind are discovered; each supplier is called only when needed. */
  record Discovery(
      Supplier<Iterable<KeyWrapper>> wrappers,
      Supplier<Iterable<DataCipher>> ciphers,
      Supplier<Iterable<SignatureScheme>> schemes) {}

  private record Kind<T>(String noun, String method, Function<T, String> id) {}

  private record Entry<T>(String id, T value) {}

  private final Map<String, KeyWrapper> wrappers;
  private final Map<String, JcaHash> wrapperHashes;
  private final Map<String, CheckedCipher> ciphers;
  private final Map<String, SignatureScheme> schemes;
  private final Map<String, Integer> maxSignatureLengths;
  private final Set<String> builtinCiphers;

  private Algorithms(
      Map<String, KeyWrapper> wrappers,
      Map<String, JcaHash> wrapperHashes,
      Map<String, CheckedCipher> ciphers,
      Map<String, SignatureScheme> schemes,
      Map<String, Integer> maxSignatureLengths,
      Set<String> builtinCiphers) {
    this.wrappers = Map.copyOf(wrappers);
    this.wrapperHashes = Map.copyOf(wrapperHashes);
    this.ciphers = Map.copyOf(ciphers);
    this.schemes = Map.copyOf(schemes);
    this.maxSignatureLengths = Map.copyOf(maxSignatureLengths);
    this.builtinCiphers = Set.copyOf(builtinCiphers);
  }

  /**
   * Builds the registry from the built-ins, the explicit registrations and, for named ids that
   * neither provides, {@link ServiceLoader}.
   *
   * @param explicit add-ons registered on the builder
   * @param named the ids configuration names
   * @return the registry
   * @throws BullaConfigurationException if an add-on breaks an id or length rule, a needed provider
   *     cannot be loaded, or two discovered add-ons provide a named id
   */
  public static Algorithms load(Catalog explicit, Names named) {
    return load(explicit, named, PrivateKeyHolders.none());
  }

  /**
   * As {@link #load(Catalog, Names)}, with built-in ML-KEM wrappers whose keys may name a held
   * private key.
   *
   * @param explicit add-ons registered on the builder
   * @param named the ids configuration names
   * @param held the private key holders
   * @return the registry
   * @throws BullaConfigurationException as for {@link #load(Catalog, Names)}
   */
  public static Algorithms load(Catalog explicit, Names named, PrivateKeyHolders held) {
    return of(
        builtins(held),
        new Discovery(
            () -> ServiceLoader.load(KeyWrapper.class),
            () -> ServiceLoader.load(DataCipher.class),
            () -> ServiceLoader.load(SignatureScheme.class)),
        explicit,
        named);
  }

  /** The algorithms core ships. */
  static Catalog builtins() {
    return builtins(PrivateKeyHolders.none());
  }

  private static Catalog builtins(PrivateKeyHolders held) {
    return new Catalog(
        List.of(
            new LocalHkdfKeyWrapper(),
            LocalHkdfKeyWrapper.sha384(),
            new MlKemKeyWrapper.Kem768(held),
            new MlKemKeyWrapper.Kem1024(held),
            new MlKemKeyWrapper.Kem1024Sha384(held)),
        List.of(new AesGcm256Cipher(), AesGcm256Cipher.sha384(), new ChaCha20Poly1305Cipher()),
        List.of(MlDsaScheme.mlDsa44(), MlDsaScheme.mlDsa65(), MlDsaScheme.mlDsa87()));
  }

  /** Test seam: the built-ins and the discovery are supplied. */
  static Algorithms of(Catalog builtins, Discovery discovery, Catalog explicit, Names named) {
    var reserved = new HashMap<String, String>();
    builtins.wrappers().forEach(wrapper -> reserve(reserved, wrapper.alg()));
    builtins.ciphers().forEach(cipher -> reserve(reserved, cipher.id()));
    builtins.schemes().forEach(scheme -> reserve(reserved, scheme.alg()));
    var wrapperMap =
        resolve(
            WRAPPER_KIND,
            new Sources<>(builtins.wrappers(), explicit.wrappers(), discovery.wrappers()),
            named.wrappers(),
            reserved);
    var cipherMap =
        resolve(
            CIPHER_KIND,
            new Sources<>(builtins.ciphers(), explicit.ciphers(), discovery.ciphers()),
            named.ciphers(),
            reserved);
    var schemeMap =
        resolve(
            SCHEME_KIND,
            new Sources<>(builtins.schemes(), explicit.schemes(), discovery.schemes()),
            named.schemes(),
            reserved);
    requireUnique(List.of(wrapperMap.keySet(), cipherMap.keySet(), schemeMap.keySet()));
    var wrapperHashes = new HashMap<String, JcaHash>();
    wrapperMap.forEach((alg, wrapper) -> wrapperHashes.put(alg, wrapperHash(alg, wrapper)));
    var builtinCipherIds =
        builtins.ciphers().stream().map(DataCipher::id).collect(Collectors.toSet());
    var checked = new LinkedHashMap<String, CheckedCipher>();
    cipherMap.forEach((id, cipher) -> checked.put(id, checked(id, cipher, builtinCipherIds)));
    var builtinSchemeIds =
        builtins.schemes().stream().map(SignatureScheme::alg).collect(Collectors.toSet());
    var maxLengths = new HashMap<String, Integer>();
    schemeMap.forEach(
        (id, scheme) -> maxLengths.put(id, maxSignatureLength(id, scheme, builtinSchemeIds)));
    return new Algorithms(
        wrapperMap, wrapperHashes, checked, schemeMap, maxLengths, builtinCipherIds);
  }

  private record Sources<T>(List<T> builtins, List<T> explicit, Supplier<Iterable<T>> discovered) {}

  private static void reserve(Map<String, String> reserved, String id) {
    reserved.put(id.toLowerCase(Locale.ROOT), id);
  }

  private static <T> Map<String, T> resolve(
      Kind<T> kind, Sources<T> sources, Set<String> named, Map<String, String> reserved) {
    var result = new LinkedHashMap<String, T>();
    sources.builtins().forEach(builtin -> result.put(kind.id().apply(builtin), builtin));
    var registered = new HashMap<String, T>();
    for (T add : sources.explicit()) {
      var id = addOnId(kind, add, reserved);
      var previous = registered.put(id, add);
      if (previous != null) {
        throw new BullaConfigurationException(
            kind.noun()
                + " "
                + id
                + " is registered twice ("
                + className(previous)
                + " and "
                + className(add)
                + ")");
      }
    }
    result.putAll(registered);
    var missing = named.stream().filter(id -> !result.containsKey(id)).sorted().toList();
    if (missing.isEmpty()) {
      return result;
    }
    var found = new ArrayList<Entry<T>>();
    for (T add : drain(kind, sources.discovered().get())) {
      idOf(kind, add).ifPresent(id -> found.add(new Entry<>(id, add)));
    }
    for (String id : missing) {
      var matches = found.stream().filter(entry -> entry.id().equals(id)).toList();
      if (matches.size() > 1) {
        throw new BullaConfigurationException(
            "more than one "
                + kind.noun()
                + " provides "
                + id
                + "; register one with "
                + kind.method()
                + "(...) to choose");
      }
      matches.forEach(
          entry -> result.put(checkId(kind, entry.value(), id, reserved), entry.value()));
    }
    return result;
  }

  private static <T> List<T> drain(Kind<T> kind, Iterable<T> discovered) {
    var found = new ArrayList<T>();
    try {
      discovered.forEach(found::add);
    } catch (ServiceConfigurationError _) {
      throw new BullaConfigurationException("a " + kind.noun() + " could not be loaded");
    }
    return found;
  }

  // A discovered add-on whose id cannot be read cannot be named, so it is ignored.
  private static <T> Optional<String> idOf(Kind<T> kind, T add) {
    try {
      return Optional.ofNullable(kind.id().apply(add));
    } catch (Exception _) {
      // Exception, not only RuntimeException: an unrelated jar's add-on may throw an undeclared
      // checked one, and must not stop startup.
      return Optional.empty();
    }
  }

  private static <T> String addOnId(Kind<T> kind, T add, Map<String, String> reserved) {
    return checkId(kind, add, report(kind.noun(), add, "id", () -> kind.id().apply(add)), reserved);
  }

  /**
   * Whether {@code id} has the form of an algorithm id: 1 to 64 characters of {@code
   * [A-Za-z0-9._+-]}.
   *
   * @param id the candidate
   * @return whether it has that form
   */
  public static boolean isId(String id) {
    return ID.matcher(id).matches();
  }

  private static <T> String checkId(Kind<T> kind, T add, String id, Map<String, String> reserved) {
    if (id == null || !isId(id)) {
      throw new BullaConfigurationException(
          kind.noun()
              + " "
              + className(add)
              + " has an id that is not 1 to 64 characters of [A-Za-z0-9._+-]");
    }
    var builtin = reserved.get(id.toLowerCase(Locale.ROOT));
    if (builtin != null) {
      throw new BullaConfigurationException(
          kind.noun()
              + " "
              + id
              + " ("
              + className(add)
              + ") clashes with the built-in "
              + builtin);
    }
    return id;
  }

  private static void requireUnique(List<Set<String>> kinds) {
    var seen = new HashMap<String, String>();
    for (Set<String> ids : kinds) {
      for (String id : ids) {
        var previous = seen.put(id.toLowerCase(Locale.ROOT), id);
        if (previous != null) {
          throw new BullaConfigurationException(
              "algorithm id " + id + " clashes with " + previous + "; ids must be unique");
        }
      }
    }
  }

  // Read once, so a wrapper cannot vary it per call; a null hash is refused for any wrapper.
  private static JcaHash wrapperHash(String alg, KeyWrapper wrapper) {
    SuiteHash hash = report(WRAPPER_KIND.noun(), wrapper, "hash", wrapper::hash);
    if (hash == null) {
      throw new BullaConfigurationException(
          describe(WRAPPER_KIND, alg, wrapper) + ": hash must not be null");
    }
    return JcaHash.of(hash);
  }

  private static CheckedCipher checked(String id, DataCipher cipher, Set<String> builtins) {
    var checked = new CheckedCipher(cipher);
    if (!builtins.contains(id)) {
      var who = describe(CIPHER_KIND, id, cipher);
      if (checked.hash() == null) {
        throw new BullaConfigurationException(who + ": hash must not be null");
      }
      requireRange(who, "key length", checked.keyLength(), 32, 64);
      requireRange(who, "nonce length", checked.nonceLength(), 12, 32);
      requireRange(who, "tag length", checked.tagLength(), 16, 32);
    }
    return checked;
  }

  private static int maxSignatureLength(String id, SignatureScheme scheme, Set<String> builtins) {
    int length =
        report(SCHEME_KIND.noun(), scheme, "maximum signature length", scheme::maxSignatureLength);
    if (!builtins.contains(id)) {
      requireRange(
          describe(SCHEME_KIND, id, scheme),
          "maximum signature length",
          length,
          1,
          MAX_SIGNATURE_LENGTH);
    }
    return length;
  }

  private static String describe(Kind<?> kind, String id, Object add) {
    return kind.noun() + " " + id + " (" + className(add) + ")";
  }

  private static void requireRange(String who, String what, int value, int min, int max) {
    if (value < min || value > max) {
      throw new BullaConfigurationException(
          who + ": " + what + " must be from " + min + " to " + max + " bytes");
    }
  }

  /**
   * Returns the key wrapper for an algorithm id.
   *
   * @param alg the id
   * @return the wrapper, if built-in, registered or discovered for a named id
   */
  public Optional<KeyWrapper> wrapper(String alg) {
    return Optional.ofNullable(wrappers.get(alg));
  }

  /**
   * Returns the hash of a key algorithm's slot suite, as its wrapper declared it at registration.
   *
   * @param alg the id of a registered wrapper
   * @return the hash, or null if no wrapper is registered for {@code alg}
   */
  public JcaHash wrapperHash(String alg) {
    return wrapperHashes.get(alg);
  }

  /**
   * Returns the data cipher for an id, inside core's guard.
   *
   * @param id the id
   * @return the cipher, if built-in, registered or discovered for a named id
   */
  public Optional<CheckedCipher> cipher(String id) {
    return Optional.ofNullable(ciphers.get(id));
  }

  /**
   * Returns the signature scheme for an id.
   *
   * @param alg the id
   * @return the scheme, if built-in, registered or discovered for a named id
   */
  public Optional<SignatureScheme> scheme(String alg) {
    return Optional.ofNullable(schemes.get(alg));
  }

  /**
   * Returns a registered scheme's maximum signature length, read once when the registry was built.
   *
   * @param alg the id of a registered scheme
   * @return the length
   */
  public int maxSignatureLength(String alg) {
    return maxSignatureLengths.get(alg);
  }

  /**
   * Returns whether a cipher id is built in; built-in ciphers are allowed when allow.ciphers is
   * unset.
   *
   * @param id the id
   * @return true for a built-in cipher
   */
  public boolean builtinCipher(String id) {
    return builtinCiphers.contains(id);
  }

  /**
   * Returns the built-in data cipher ids.
   *
   * @return the ids
   */
  public Set<String> builtinCiphers() {
    return builtinCiphers;
  }

  /**
   * Returns every data cipher id this registry knows: the built-ins and the loaded add-ons.
   *
   * @return the ids
   */
  public Set<String> cipherIds() {
    return ciphers.keySet();
  }

  /**
   * Returns every key-wrapping and signature algorithm id this registry knows (they share one
   * namespace): the built-ins, the loaded add-ons and the ids of the modules Bulla ships outside
   * core, whether or not they are on the class path.
   *
   * @return the ids
   */
  public Set<String> algIds() {
    var ids = new HashSet<>(wrappers.keySet());
    ids.addAll(schemes.keySet());
    ids.addAll(OPTIONAL_MODULES.keySet());
    return Set.copyOf(ids);
  }

  /**
   * Returns the optional module that provides a key wrapper for {@code alg}, if it is one Bulla
   * ships outside core.
   *
   * @param alg the algorithm id
   * @return the module's artifact id
   */
  public static Optional<String> moduleFor(String alg) {
    return Optional.ofNullable(OPTIONAL_MODULES.get(alg));
  }

  /**
   * Returns the optional module that provides a signature scheme for {@code alg}, if it is one
   * Bulla ships outside core.
   *
   * @param alg the signature scheme id
   * @return the module's artifact id
   */
  public static Optional<String> schemeModuleFor(String alg) {
    return BOUNCY_CASTLE_SCHEMES.contains(alg)
        ? Optional.of(BOUNCY_CASTLE_MODULE)
        : Optional.empty();
  }
}
