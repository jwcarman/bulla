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

import java.util.ArrayList;
import java.util.List;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.spi.PrivateKeyHolder;

/**
 * The private key holders of one {@code Bulla}: the explicitly registered ones, then, only when
 * none of them holds a reference, those {@link ServiceLoader} finds, loaded once. Every reference
 * is first looked up at startup, single-threaded, so the open path never loads anything and only
 * reads the loaded list. Thread-safe once built.
 */
public final class PrivateKeyHolders {

  private final List<PrivateKeyHolder> explicit;
  private final Supplier<Iterable<PrivateKeyHolder>> discovery;
  private final AtomicReference<List<PrivateKeyHolder>> discovered = new AtomicReference<>();

  /**
   * Holders registered explicitly, then discovered with {@link ServiceLoader}.
   *
   * @param explicit the registered holders
   * @return the holders
   */
  public static PrivateKeyHolders load(List<PrivateKeyHolder> explicit) {
    return new PrivateKeyHolders(explicit, () -> ServiceLoader.load(PrivateKeyHolder.class));
  }

  /**
   * No holders at all, for a wrapper built outside a {@code Bulla}.
   *
   * @return holders that hold nothing
   */
  public static PrivateKeyHolders none() {
    return new PrivateKeyHolders(List.of(), List::of);
  }

  /** Test seam: the discovery is supplied. */
  static PrivateKeyHolders of(
      List<PrivateKeyHolder> explicit, Supplier<Iterable<PrivateKeyHolder>> discovery) {
    return new PrivateKeyHolders(explicit, discovery);
  }

  private PrivateKeyHolders(
      List<PrivateKeyHolder> explicit, Supplier<Iterable<PrivateKeyHolder>> discovery) {
    this.explicit = List.copyOf(explicit);
    this.discovery = discovery;
  }

  /**
   * The one holder that holds a reference: an explicit one, else a discovered one.
   *
   * @param ref the {@code private-key-ref}
   * @return the holder
   * @throws BullaConfigurationException if no holder holds it, or two do at the same level; the
   *     message names the setting, never the reference
   */
  public PrivateKeyHolder holder(String ref) {
    var found = holding(explicit, ref);
    if (found.size() > 1) {
      throw new BullaConfigurationException(
          "private-key-ref is held by more than one registered private key holder; register"
              + " only one of them");
    }
    if (found.isEmpty()) {
      found = holding(discovered(), ref);
    }
    if (found.size() > 1) {
      throw new BullaConfigurationException(
          "private-key-ref is held by more than one discovered private key holder; register one"
              + " with privateKeyHolder(...) to choose");
    }
    if (found.isEmpty()) {
      throw new BullaConfigurationException(
          "private-key-ref is not held by any private key holder (an AWS KMS reference must be a"
              + " key ARN, never an alias, and needs bulla-aws-kms; a Cloud KMS reference must be a"
              + " crypto key version name and needs bulla-gcp-kms)");
    }
    return found.getFirst();
  }

  /**
   * The startup error for a held key whose holder failed while it was being checked: it names the
   * failure, not a mismatch, and keeps it as the cause. Startup errors reach operators only, and
   * the check uses Bulla's own probe data, never an envelope.
   *
   * @param label the prefix naming the entry, such as {@code "signer 'x': "}, or empty
   * @param failure what the holder threw
   * @return the exception to throw
   */
  public static BullaConfigurationException uncheckable(String label, Exception failure) {
    var reason =
        failure instanceof KeyServiceUnavailableException
            ? "the key service was unreachable at startup"
            : failure.getClass().getSimpleName();
    return new BullaConfigurationException(
        label + "private-key-ref could not be checked: " + reason, failure);
  }

  private static List<PrivateKeyHolder> holding(List<PrivateKeyHolder> holders, String ref) {
    return holders.stream().filter(holder -> holder.holds(ref)).toList();
  }

  private List<PrivateKeyHolder> discovered() {
    var loaded = discovered.get();
    if (loaded == null) {
      var found = new ArrayList<PrivateKeyHolder>();
      try {
        discovery.get().forEach(found::add);
      } catch (ServiceConfigurationError _) {
        throw new BullaConfigurationException("a private key holder could not be loaded");
      }
      loaded = List.copyOf(found);
      discovered.set(loaded);
    }
    return loaded;
  }
}
