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
import java.util.function.Supplier;
import org.jwcarman.bulla.BullaConfigurationException;
import org.jwcarman.bulla.spi.PrivateKeyHolder;

/**
 * The private key holders of one {@code Bulla}: the explicitly registered ones, then, only when
 * none of them holds a reference, those {@link ServiceLoader} finds, loaded once. Every reference
 * is first looked up at startup, so the open path never loads anything. Thread-safe.
 */
public final class PrivateKeyHolders {

  private final List<PrivateKeyHolder> explicit;
  private final Supplier<Iterable<PrivateKeyHolder>> discovery;
  private List<PrivateKeyHolder> discovered;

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
    if (found.isEmpty()) {
      found = holding(discovered(), ref);
    }
    if (found.size() == 1) {
      return found.getFirst();
    }
    throw new BullaConfigurationException(
        found.isEmpty()
            ? "private-key-ref is not held by any private key holder (for an AWS KMS key ARN,"
                + " add bulla-aws-kms)"
            : "private-key-ref is held by more than one private key holder; register one with"
                + " privateKeyHolder(...) to choose");
  }

  private static List<PrivateKeyHolder> holding(List<PrivateKeyHolder> holders, String ref) {
    return holders.stream().filter(holder -> holder.holds(ref)).toList();
  }

  private synchronized List<PrivateKeyHolder> discovered() {
    if (discovered == null) {
      var found = new ArrayList<PrivateKeyHolder>();
      try {
        discovery.get().forEach(found::add);
      } catch (ServiceConfigurationError _) {
        throw new BullaConfigurationException("a private key holder could not be loaded");
      }
      discovered = List.copyOf(found);
    }
    return discovered;
  }
}
