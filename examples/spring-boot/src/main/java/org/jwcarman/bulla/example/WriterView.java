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
package org.jwcarman.bulla.example;

import org.jwcarman.bulla.Provenance;

/**
 * Who wrote an envelope, as JSON: {@code {"signed":true,"sid":...,"scheme":...}}, or {@code
 * {"signed":false}}.
 *
 * @param signed whether there is a writer signature
 * @param sid the signer id, when signed
 * @param scheme the signature scheme, such as {@code ML-DSA-65}, when signed
 */
record WriterView(boolean signed, String sid, String scheme) {

  static final WriterView UNSIGNED = new WriterView(false, null, null);

  /** The verified writer of an opened envelope. */
  static WriterView of(Provenance writer) {
    return switch (writer) {
      case Provenance.Signed(_, var sid, var alg) -> new WriterView(true, sid, alg);
      case Provenance.Unsigned() -> UNSIGNED;
    };
  }
}
