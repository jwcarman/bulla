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

import java.io.IOException;
import java.io.OutputStream;

/**
 * A value being sealed as it is written. Only {@link #finish()} completes the envelope: it seals
 * the final frame and any writer signature, then closes the stream. {@link #close()} without {@code
 * finish()} abandons it: no final frame and no signature are written, so what already reached the
 * target is not an envelope and never opens. Either way the target is closed and the keys are
 * wiped. A stream whose write, flush or finish fails is abandoned the same way. Once {@code
 * finish()} has succeeded the envelope is complete: closing is a no-op, and writing or finishing
 * again throws {@link IllegalStateException}.
 *
 * <p>So a value whose source fails part-way can never be sealed as a truncated envelope, as long as
 * {@code finish()} is called only once the whole value is written:
 *
 * <pre>{@code
 * try (SealingStream out = bulla.sealing(Files.newOutputStream(path), ctx)) {
 *   value.transferTo(out);
 *   out.finish();
 * }
 * }</pre>
 *
 * <p>Code that closes the stream it writes to, as some serializers do, abandons the envelope; call
 * {@code finish()} instead of letting it close the stream. With a wrapper such as a {@code Writer},
 * flush the wrapper, then call {@code finish()}; closing the wrapper afterwards is harmless.
 */
public abstract class SealingStream extends OutputStream {

  /** For Bulla's own sealing streams. */
  protected SealingStream() {}

  /**
   * Completes the envelope: seals the final frame (the empty frame 0 if nothing was written) and
   * any writer signature after it, then closes the target and wipes the keys. The stream is closed
   * afterwards, also when this fails, and what reached the target may then be incomplete; treat it
   * as not written.
   *
   * @throws IOException if the stream was closed without finishing or has failed, or the target
   *     cannot be written or closed
   * @throws IllegalStateException if the envelope is already finished, or the seal signer's scheme
   *     misbehaves
   */
  public abstract void finish() throws IOException;

  /**
   * Closes the target and wipes the keys. Without a successful {@link #finish()} first, this
   * abandons the envelope: nothing written so far will ever open; it never completes one. After
   * {@code finish()}, and on a second call, it does nothing.
   *
   * @throws IOException if the target cannot be closed
   */
  @Override
  public abstract void close() throws IOException;
}
