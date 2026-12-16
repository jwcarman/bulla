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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.error.ConfigurationException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class LayoutTest {

  private static final SealedAttribute SSN = new SealedAttribute("ssn", "customer.ssn", List.of());

  private static EntityBinding customer(boolean tenant, SealedAttribute... sealed) {
    return new EntityBinding(
        "Customer", List.of(new KeyPart("id", UUID.class)), tenant, List.of(sealed));
  }

  @Test
  void a_single_id_line() {
    assertThat(Layout.line(customer(true, SSN), SSN)).isEqualTo("customer.ssn  id:UUID  tenant");
  }

  @Test
  void no_tenant_means_no_tenant_entry() {
    assertThat(Layout.line(customer(false, SSN), SSN)).isEqualTo("customer.ssn  id:UUID");
  }

  @Test
  void composite_parts_sort_by_name() {
    var note = new SealedAttribute("note", "order.card-note", List.of());
    var line =
        new EntityBinding(
            "OrderLine",
            List.of(new KeyPart("id.orderId", UUID.class), new KeyPart("id.lineNo", int.class)),
            true,
            List.of(note));
    assertThat(Layout.line(line, note))
        .isEqualTo("order.card-note  id.lineNo:int  id.orderId:UUID  tenant");
  }

  @Test
  void wrappers_are_written_like_their_primitives() {
    var a = new EntityBinding("A", List.of(new KeyPart("id", Long.class)), false, List.of(SSN));
    var b = new EntityBinding("B", List.of(new KeyPart("id", long.class)), false, List.of(SSN));
    assertThat(Layout.line(a, SSN))
        .isEqualTo(Layout.line(b, SSN))
        .isEqualTo("customer.ssn  id:long");
  }

  @Test
  void lines_sort_by_purpose() {
    var tax = new SealedAttribute("taxId", "customer.tax-id", List.of());
    var note = new SealedAttribute("note", "customer.note", List.of());
    assertThat(Layout.of(List.of(customer(false, tax, SSN, note))))
        .isEqualTo("customer.note  id:UUID\ncustomer.ssn  id:UUID\ncustomer.tax-id  id:UUID\n");
  }

  @Test
  void one_purpose_bound_the_same_way_twice_is_one_line() {
    assertThat(Layout.of(List.of(customer(false, SSN), customer(false, SSN))))
        .isEqualTo("customer.ssn  id:UUID\n");
  }

  @Test
  void one_purpose_bound_two_ways_is_refused() {
    var bindings = List.of(customer(false, SSN), customer(true, SSN));
    assertThatThrownBy(() -> Layout.of(bindings))
        .isInstanceOf(ConfigurationException.class)
        .hasMessageContaining("customer.ssn  id:UUID  tenant")
        .hasMessageContaining("customer.ssn  id:UUID\n");
  }
}
