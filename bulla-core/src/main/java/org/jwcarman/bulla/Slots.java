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

/** What {@code rewrap} and {@code reencrypt} do with slots for keys not configured here. */
public enum Slots implements RewrapOption {
  /**
   * Drops slots for keys not configured here (foreign slots, such as a disaster-recovery key
   * another team holds) instead of keeping them. Without it, {@code rewrap} keeps them unchanged
   * and {@code reencrypt}, which cannot recreate them, refuses.
   */
  DROP_FOREIGN
}
