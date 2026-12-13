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

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceLoader;
import org.jwcarman.bulla.spi.KeyWrapper;

/** The key wrappers available to one {@code Bulla}, found by algorithm id. */
public final class KeyWrapperRegistry {

  private static final Map<String, String> OPTIONAL_MODULES =
      Map.of("AWS-KMS", "bulla-aws-kms", "OPENBAO-TRANSIT", "bulla-openbao");

  private final Map<String, KeyWrapper> wrappers;

  private KeyWrapperRegistry(Map<String, KeyWrapper> wrappers) {
    this.wrappers = wrappers;
  }

  /**
   * Discovers wrappers with {@link ServiceLoader}, then registers {@code explicit} ones, which
   * replace a discovered wrapper of the same algorithm id.
   *
   * @param explicit wrappers registered by the caller
   * @return the registry
   */
  public static KeyWrapperRegistry load(List<KeyWrapper> explicit) {
    var found = new HashMap<String, KeyWrapper>();
    for (KeyWrapper wrapper : ServiceLoader.load(KeyWrapper.class)) {
      found.put(wrapper.alg(), wrapper);
    }
    for (KeyWrapper wrapper : explicit) {
      found.put(wrapper.alg(), wrapper);
    }
    return new KeyWrapperRegistry(Map.copyOf(found));
  }

  /**
   * Returns the wrapper for an algorithm id, if one is present.
   *
   * @param alg the algorithm id
   * @return the wrapper
   */
  public Optional<KeyWrapper> forAlg(String alg) {
    return Optional.ofNullable(wrappers.get(alg));
  }

  /**
   * Returns the optional module that provides a wrapper for {@code alg}, if it is one Bulla ships
   * outside core.
   *
   * @param alg the algorithm id
   * @return the module's artifact id
   */
  public static Optional<String> moduleFor(String alg) {
    return Optional.ofNullable(OPTIONAL_MODULES.get(alg));
  }
}
