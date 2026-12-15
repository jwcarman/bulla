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
package org.jwcarman.bulla.config;

import java.util.List;
import java.util.Objects;
import org.jwcarman.bulla.BullaBuilder;

/**
 * Who signs, or who is trusted: a name and its keys. Configured with {@link
 * BullaBuilder#signer(Identity)}, it is an identity this service signs as, whose keys are its
 * lineage: exactly one key carries private material and signs, and the others are earlier keys
 * whose values are re-signed with it. Configured with {@link BullaBuilder#verifier(Identity)}, it
 * is an identity whose signatures this service accepts, with public keys only.
 *
 * <p>Identity names are a contract shared across services (the writer's signer and the readers'
 * verifier of the same name), so qualified names such as {@code acme.pricing-svc} are recommended
 * for identities used across teams.
 *
 * @param name the identity's name
 * @param keys its keys, at least one
 */
public record Identity(String name, List<IdentityKey> keys) {

  /**
   * Copies the keys.
   *
   * @throws NullPointerException if the name, the list or any key is null
   * @throws IllegalArgumentException if the list is empty
   */
  public Identity {
    Objects.requireNonNull(name, "name");
    keys = List.copyOf(Objects.requireNonNull(keys, "keys"));
    if (keys.isEmpty()) {
      throw new IllegalArgumentException("identity '" + name + "' has no keys");
    }
  }

  /**
   * An identity with the keys given.
   *
   * @param name the identity's name
   * @param keys its keys, at least one
   * @return the identity
   * @throws NullPointerException if the name or any key is null
   * @throws IllegalArgumentException if no key is given
   */
  public static Identity of(String name, IdentityKey... keys) {
    return new Identity(name, List.of(keys));
  }
}
