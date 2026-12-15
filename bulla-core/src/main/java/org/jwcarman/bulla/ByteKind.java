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

import java.util.UUID;
import java.util.function.Function;
import java.util.function.ToIntFunction;
import java.util.function.ToLongFunction;
import org.jwcarman.bulla.config.ValueCodec;

/**
 * A kind of raw {@code byte[]} values, with no codec between the caller and the plaintext, so its
 * values stream: {@link Bulla#sealer(ByteKind)} gives a {@link ByteSealer} and {@link
 * Bulla#opener(ByteKind)} a {@link ByteOpener}, which add streamed {@code seal} and {@code open} to
 * everything a {@link Sealer} and an {@link Opener} do. Create one with {@link Kind#ofBytes(String,
 * Class)}; every builder returns a {@code ByteKind}.
 *
 * <pre>{@code
 * static final ByteKind<UUID> SCANS = Kind.ofBytes("acme.document-scan", UUID.class)
 *     .contextUuid("scan_id", id -> id);
 *
 * Header header = bulla.sealer(SCANS).seal(id, out, body -> Files.copy(source, body));
 * }</pre>
 *
 * <p>It resolves the same purpose and context as the {@code Kind<R, byte[]>} built with {@link
 * ValueCodec#bytes()} and the same declarations, so the envelopes are identical, and it equals that
 * kind.
 *
 * @param <R> the reference: the identity of what a value belongs to
 */
public final class ByteKind<R> extends Kind<R, byte[]> {

  ByteKind(Kind<R, byte[]> kind) {
    super(kind);
  }

  @Override
  public ByteKind<R> context(String key, String value) {
    return new ByteKind<>(super.context(key, value));
  }

  @Override
  public ByteKind<R> context(String key, Function<R, String> value) {
    return new ByteKind<>(super.context(key, value));
  }

  @Override
  public ByteKind<R> contextUuid(String key, Function<R, UUID> value) {
    return new ByteKind<>(super.contextUuid(key, value));
  }

  @Override
  public ByteKind<R> contextLong(String key, ToLongFunction<R> value) {
    return new ByteKind<>(super.contextLong(key, value));
  }

  @Override
  public ByteKind<R> contextInt(String key, ToIntFunction<R> value) {
    return new ByteKind<>(super.contextInt(key, value));
  }

  @Override
  public ByteKind<R> writtenBy(String... identities) {
    return new ByteKind<>(super.writtenBy(identities));
  }

  @Override
  public ByteKind<R> unsigned() {
    return new ByteKind<>(super.unsigned());
  }

  @Override
  public ByteKind<R> previously(Function<R, Context> previous) {
    return new ByteKind<>(super.previously(previous));
  }
}
