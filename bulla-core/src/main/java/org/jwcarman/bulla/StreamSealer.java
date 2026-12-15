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

import java.io.OutputStream;
import java.util.Objects;
import org.jwcarman.bulla.internal.engine.Engine;
import org.jwcarman.bulla.internal.engine.Handoff;
import org.jwcarman.bulla.internal.engine.SignAs;

/**
 * Seals values of one byte kind in the forms that don't fit a single value in memory: as a stream,
 * and detached. Create one with {@link Bulla#streamSealer(Kind)} or {@link
 * Bulla#streamSealer(RawKind)}. It signs as the kind's writer, resolved when it was created, as a
 * {@link Sealer} does, and bypasses the codec: the bytes written are the value. It is immutable and
 * thread-safe; the streams it returns are not.
 *
 * @param <R> the reference type
 */
public final class StreamSealer<R> {

  private final Binding<R, byte[]> binding;
  private final Engine engine;
  private final SignAs signAs;

  StreamSealer(Binding<R, byte[]> binding, Engine engine, SignAs signAs) {
    this.binding = binding;
    this.engine = engine;
    this.signAs = signAs;
  }

  /**
   * Seals a value as it is written into an attached envelope. Every key service call happens here,
   * before the stream is returned; nothing reaches {@code target} until the first frame is sealed.
   *
   * <p><strong>Only {@link SealingStream#finish()} completes the envelope.</strong> Closing the
   * stream without it abandons the envelope, so a value whose source fails part-way (an exception
   * inside try-with-resources) never becomes a truncated envelope that opens:
   *
   * <pre>{@code
   * try (SealingStream out = sealer.sealing(ref, Files.newOutputStream(path))) {
   *   value.transferTo(out);
   *   out.finish();
   * }
   * }</pre>
   *
   * @param ref what the value belongs to; the same reference opens it
   * @param target where the envelope goes; this method takes it over: it is closed when the
   *     returned stream is finished or closed, or at once if this method throws
   * @return the stream to write the value to
   * @throws IllegalArgumentException if a context function returns {@code null} or a blank string,
   *     or the context is too large
   * @throws KeyServiceUnavailableException if a sealing key's service is unavailable (retryable)
   * @throws KeyUnusableException if a sealing key cannot be used
   */
  public SealingStream sealing(R ref, OutputStream target) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(target, "target");
    Context context = Handoff.closingOnFailure(target, () -> binding.context().apply(ref));
    return engine.sealing(target, context, signAs);
  }

  /**
   * Seals a value into a detached header and body, to be stored apart.
   *
   * @param ref what the value belongs to; the same reference opens it
   * @param body the value
   * @return the detached header and body
   * @throws IllegalArgumentException as for {@link #sealing}
   * @throws KeyServiceUnavailableException as for {@link #sealing}
   * @throws KeyUnusableException as for {@link #sealing}
   */
  public DetachedEnvelope sealDetached(R ref, byte[] body) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(body, "body");
    return engine.sealDetached(body, binding.context().apply(ref), signAs);
  }

  /**
   * Seals a value as it is written into a detached envelope: the header comes back at once, and the
   * body is written to {@code bodyTarget} as the value is. As with {@link #sealing}, only {@link
   * SealingStream#finish()} completes the body, and the header opens nothing until it has; see
   * {@link DetachedSealing}.
   *
   * @param ref what the value belongs to; the same reference opens it
   * @param bodyTarget where the detached body goes; this method takes it over: it is closed when
   *     the body stream is finished or closed, or at once if this method throws
   * @return the header and the body stream
   * @throws IllegalArgumentException as for {@link #sealing}
   * @throws KeyServiceUnavailableException as for {@link #sealing}
   * @throws KeyUnusableException as for {@link #sealing}
   */
  public DetachedSealing sealingDetached(R ref, OutputStream bodyTarget) {
    Objects.requireNonNull(ref, "ref");
    Objects.requireNonNull(bodyTarget, "bodyTarget");
    Context context = Handoff.closingOnFailure(bodyTarget, () -> binding.context().apply(ref));
    return engine.sealingDetached(bodyTarget, context, signAs);
  }

  /** Names the kind; never anything else. */
  @Override
  public String toString() {
    return "StreamSealer[" + binding.label() + "]";
  }
}
