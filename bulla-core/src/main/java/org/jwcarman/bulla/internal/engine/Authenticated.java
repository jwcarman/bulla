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

/**
 * A header that authenticated under one of the candidate contexts.
 *
 * @param unwrapped what was unwrapped; closing this closes it
 * @param candidate the index, in the candidates given, of the context the header MAC verified under
 */
record Authenticated(Unwrapped unwrapped, int candidate) implements AutoCloseable {

  @Override
  public void close() {
    unwrapped.close();
  }
}
