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

import java.util.Objects;
import org.jwcarman.bulla.internal.engine.Engine;
import org.jwcarman.bulla.internal.engine.KeyWrapperRegistry;
import org.jwcarman.bulla.internal.engine.Policy;

/**
 * Envelope encryption under a configured policy. Create one with {@link #builder()}; an instance is
 * immutable and safe to share between threads.
 */
public final class Bulla {

  private final Policy policy;
  private final KeyWrapperRegistry registry;
  private final Engine engine;

  Bulla(Policy policy, KeyWrapperRegistry registry) {
    this.policy = policy;
    this.registry = registry;
    this.engine = new Engine(policy, registry);
  }

  /**
   * Starts configuring a new instance.
   *
   * @return a builder with the safe defaults: AES-256-GCM and 64 KiB frames
   */
  public static BullaBuilder builder() {
    return new BullaBuilder(System.getLogger(Bulla.class.getName()));
  }

  /**
   * Seals a value: a fresh data key, one slot per sealing key, a writer signature if a signer is
   * configured, and a header MAC that binds the whole header to {@code ctx}.
   *
   * @param plaintext the value
   * @param ctx what the value belongs to; it must be supplied again to open the envelope
   * @return the envelope
   * @throws KeyServiceUnavailableException if a sealing key's service is unavailable (retryable)
   * @throws KeyUnusableException if a sealing key cannot be used
   */
  public byte[] seal(byte[] plaintext, Context ctx) {
    Objects.requireNonNull(plaintext, "plaintext");
    Objects.requireNonNull(ctx, "ctx");
    return engine.seal(plaintext, ctx);
  }

  /**
   * Opens and fully verifies an envelope: header, context, commitment, signature policy and every
   * frame are checked before anything is returned.
   *
   * @param envelope the envelope
   * @param ctx the context it was sealed with
   * @return the plaintext with who wrote it, which key opened it and whether it is stale
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope, or a wrong
   *     context; it carries no detail
   * @throws KeyServiceUnavailableException if every usable slot failed and the last one tried was
   *     unavailable, with no slot failing for any other reason (retryable)
   * @throws KeyUnusableException if every usable slot failed and the last one tried was unusable,
   *     with no slot failing for any other reason
   */
  public Opened open(byte[] envelope, Context ctx) {
    Objects.requireNonNull(envelope, "envelope");
    Objects.requireNonNull(ctx, "ctx");
    return engine.open(envelope, ctx);
  }

  Policy policy() {
    return policy;
  }

  KeyWrapperRegistry registry() {
    return registry;
  }
}
