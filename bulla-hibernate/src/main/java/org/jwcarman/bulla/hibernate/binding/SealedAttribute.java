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
package org.jwcarman.bulla.hibernate.binding;

import java.util.List;

/**
 * A sealed attribute of an entity.
 *
 * @param attribute the attribute's name
 * @param purpose its purpose
 * @param writtenBy the identities allowed to write it; empty for the Bulla's default signer
 */
public record SealedAttribute(String attribute, String purpose, List<String> writtenBy) {

  /**
   * Copies the writer identities.
   *
   * @param attribute the attribute's name
   * @param purpose its purpose
   * @param writtenBy the identities allowed to write it
   */
  public SealedAttribute {
    writtenBy = List.copyOf(writtenBy);
  }
}
