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
package org.jwcarman.bulla.hibernate.support;

import jakarta.persistence.Column;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;
import org.jwcarman.bulla.hibernate.Sealed;

/** {@link OrderLine} after renaming its key parts without {@code @BindAs}. */
@Entity
@Table(name = "OrderLine")
public class CarelessOrderLine {

  @EmbeddedId private CarelessOrderLineId id;

  @Sealed("order-line.note")
  @Column(length = 1000)
  private String note;

  protected CarelessOrderLine() {}

  public String note() {
    return note;
  }
}
