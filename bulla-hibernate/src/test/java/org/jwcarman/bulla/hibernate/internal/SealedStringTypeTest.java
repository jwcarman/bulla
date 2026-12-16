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
package org.jwcarman.bulla.hibernate.internal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.lang.reflect.Proxy;
import java.sql.PreparedStatement;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;
import org.hibernate.type.descriptor.WrapperOptions;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.hibernate.Sealed;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SealedStringTypeTest {

  private static final WrapperOptions NO_OPTIONS = null;

  @Sealed("test.value")
  private String annotated;

  private final SealedStringType type = new SealedStringType(sealed(), null);

  private static Sealed sealed() {
    try {
      return SealedStringTypeTest.class.getDeclaredField("annotated").getAnnotation(Sealed.class);
    } catch (NoSuchFieldException e) {
      throw new IllegalStateException(e);
    }
  }

  @Test
  void binding_a_value_with_no_row_being_written_is_refused_without_naming_it() {
    var statement = recordingStatement(new ArrayList<>());
    assertThatIllegalArgumentException()
        .isThrownBy(() -> type.nullSafeSet(statement, "123-45-6789", 1, NO_OPTIONS))
        .withMessageContaining("plaintext")
        .withMessageNotContaining("123-45-6789");
  }

  @Test
  void binding_null_is_allowed_anywhere() throws Exception {
    var calls = new ArrayList<String>();
    type.nullSafeSet(recordingStatement(calls), null, 1, NO_OPTIONS);
    assertThat(calls).containsExactly("setNull");
  }

  @Test
  void it_is_an_immutable_varchar_string() {
    assertThat(type.isMutable()).isFalse();
    assertThat(type.getSqlType()).isEqualTo(Types.VARCHAR);
    assertThat(type.returnedClass()).isEqualTo(String.class);
    var value = new String("v");
    assertThat(type.deepCopy(value)).isSameAs(value);
  }

  private static PreparedStatement recordingStatement(List<String> calls) {
    return (PreparedStatement)
        Proxy.newProxyInstance(
            SealedStringTypeTest.class.getClassLoader(),
            new Class<?>[] {PreparedStatement.class},
            (proxy, method, args) -> {
              calls.add(method.getName());
              return null;
            });
  }
}
