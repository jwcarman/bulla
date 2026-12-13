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
package org.jwcarman.bulla;

import org.jwcarman.bulla.internal.engine.KeyWrapperRegistry;
import org.jwcarman.bulla.internal.engine.Policy;

/**
 * Envelope encryption under a configured policy. Create one with {@link #builder()}; an instance is
 * immutable and safe to share between threads.
 */
public final class Bulla {

  private final Policy policy;
  private final KeyWrapperRegistry registry;

  Bulla(Policy policy, KeyWrapperRegistry registry) {
    this.policy = policy;
    this.registry = registry;
  }

  /**
   * Starts configuring a new instance.
   *
   * @return a builder with the safe defaults: AES-256-GCM and 64 KiB frames
   */
  public static BullaBuilder builder() {
    return new BullaBuilder(System.getLogger(Bulla.class.getName()));
  }

  Policy policy() {
    return policy;
  }

  KeyWrapperRegistry registry() {
    return registry;
  }
}
