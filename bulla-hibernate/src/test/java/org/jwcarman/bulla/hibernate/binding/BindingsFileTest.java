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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class BindingsFileTest {

  private static final String LINE = "order.note  id.lineNo:int  id.orderId:UUID  tenant\n";

  @TempDir Path dir;

  private Path recorded(String layout) throws IOException {
    var file = dir.resolve("bulla-bindings.txt");
    Files.writeString(file, layout);
    return file;
  }

  @Test
  void a_missing_file_is_written_and_fails() throws IOException {
    var file = dir.resolve("nested/bulla-bindings.txt");
    assertThatThrownBy(() -> BindingsFile.assertUnchanged(LINE, file))
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("wrote")
        .hasMessageContaining("commit");
    assertThat(Files.readString(file)).isEqualTo(LINE);
  }

  @Test
  void a_matching_file_passes() throws IOException {
    BindingsFile.assertUnchanged(LINE, recorded(LINE));
  }

  @Test
  void a_renamed_key_part_suggests_bind_as() throws IOException {
    var file = recorded(LINE);
    var current = "order.note  id.line:int  id.orderId:UUID  tenant\n";
    assertThatThrownBy(() -> BindingsFile.assertUnchanged(current, file))
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("@BindAs(\"lineNo\")")
        .hasMessageContaining("line")
        .hasMessageContaining(LINE.strip())
        .hasMessageContaining(current.strip());
    assertThat(Files.readString(file)).isEqualTo(LINE);
  }

  @Test
  void a_changed_purpose_says_change_it_back() throws IOException {
    var file = recorded(LINE);
    var current = "order.notes  id.lineNo:int  id.orderId:UUID  tenant\n";
    assertThatThrownBy(() -> BindingsFile.assertUnchanged(current, file))
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("'order.note'")
        .hasMessageContaining("'order.notes'")
        .hasMessageContaining("change it back");
  }

  @Test
  void a_changed_key_type_says_rows_must_be_resealed() throws IOException {
    var file = recorded("customer.ssn  id:UUID\n");
    assertThatThrownBy(() -> BindingsFile.assertUnchanged("customer.ssn  id:long\n", file))
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("customer.ssn")
        .hasMessageContaining("migrat");
  }

  @Test
  void a_removed_tenant_says_rows_must_be_resealed() throws IOException {
    var file = recorded("customer.ssn  id:UUID  tenant\n");
    assertThatThrownBy(() -> BindingsFile.assertUnchanged("customer.ssn  id:UUID\n", file))
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("tenant")
        .hasMessageContaining("migrat");
  }

  @Test
  void a_removed_purpose_says_to_delete_its_line_if_intended() throws IOException {
    var file = recorded("a.x  id:UUID\nb.y  id:UUID\n");
    assertThatThrownBy(() -> BindingsFile.assertUnchanged("a.x  id:UUID\n", file))
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("'b.y'")
        .hasMessageContaining("no longer");
  }

  @Test
  void a_new_purpose_is_added_to_the_file_and_fails_until_committed() throws IOException {
    var file = recorded("a.x  id:UUID\n");
    var current = "a.x  id:UUID\nb.y  id:UUID\n";
    assertThatThrownBy(() -> BindingsFile.assertUnchanged(current, file))
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("b.y  id:UUID")
        .hasMessageContaining("commit");
    assertThat(Files.readString(file)).isEqualTo(current);
  }
}
