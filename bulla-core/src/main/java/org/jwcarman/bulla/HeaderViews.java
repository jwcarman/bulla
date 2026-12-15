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

import java.util.Optional;
import org.jwcarman.bulla.HeaderView.FieldView;
import org.jwcarman.bulla.HeaderView.SignerView;
import org.jwcarman.bulla.HeaderView.SlotView;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.SignatureSection;

/** Builds the key-less {@link HeaderView} from a parsed header. */
final class HeaderViews {

  private HeaderViews() {}

  static HeaderView of(Header header) {
    var slots =
        header.slots().stream()
            .map(slot ->
                new SlotView(
                    slot.alg(),
                    slot.kid(),
                    slot.keyVersion(),
                    slot.fields().stream()
                        .map(field -> new FieldView(field.name(), field.value().length))
                        .toList(),
                    slot.ek().length))
            .toList();
    Optional<SignerView> signer =
        header.signature() instanceof SignatureSection.Present present
            ? Optional.of(new SignerView(present.sid(), present.sigAlg(), present.encSigLength()))
            : Optional.empty();
    return new HeaderView(
        header.headerVersion(),
        header.data().dataVersion(),
        header.data().enc(),
        header.data().frameSize(),
        slots,
        signer);
  }
}
