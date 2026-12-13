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
package org.jwcarman.bulla.internal.frame;

/**
 * What follows the final frame of a body: nothing for an unsigned envelope, or the encrypted writer
 * signature over every frame (spec section 9). The body bytes before it are fed in as they are
 * stored. Closing wipes any key it holds and may be repeated.
 */
public interface Trailer extends AutoCloseable {

  /** Feeds body bytes that precede the trailer, in order, exactly as stored. */
  void update(byte[] bytes, int offset, int length);

  /** Wipes any key material; idempotent. */
  @Override
  void close();
}
