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

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import org.hibernate.type.descriptor.WrapperOptions;
import org.hibernate.usertype.AnnotationBasedUserType;
import org.hibernate.usertype.UserTypeCreationContext;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.hibernate.Sealed;

/**
 * The type of every sealed field. Like an attribute converter, it leaves plaintext in the entity
 * and in Hibernate's snapshot, and seals the value as it is bound: with the key of the row being
 * written (see {@link RowWrite}). A value bound with no row being written is refused, so plaintext
 * never reaches the database and sealed fields can't be queried. The column's envelope is opened by
 * the post-load hook, which knows the row.
 */
public final class SealedStringType implements AnnotationBasedUserType<Sealed, String> {

  static final String PLAINTEXT_REFUSED =
      "A sealed field can't be sent to the database as plaintext: it can't be searched, and writes"
          + " must go through the entity";

  private String purpose;

  @Override
  public void initialize(Sealed sealed, UserTypeCreationContext context) {
    this.purpose = sealed.value();
  }

  /**
   * Gives a copy of this type made without its annotation (Envers' audit columns) the purpose of
   * the attribute it copies.
   *
   * @param purpose the audited attribute's purpose
   */
  void adopt(String purpose) {
    if (this.purpose == null) {
      this.purpose = purpose;
    }
  }

  @Override
  public int getSqlType() {
    return Types.VARCHAR;
  }

  @Override
  public Class<String> returnedClass() {
    return String.class;
  }

  @Override
  public String nullSafeGet(ResultSet rs, int position, WrapperOptions options)
      throws SQLException {
    return rs.getString(position);
  }

  @Override
  public void nullSafeSet(PreparedStatement st, String value, int position, WrapperOptions options)
      throws SQLException {
    if (value == null) {
      st.setNull(position, Types.VARCHAR);
      return;
    }
    var write = options == null ? null : RowWrite.current(options.getSession());
    if (write == null) {
      throw new IllegalArgumentException(PLAINTEXT_REFUSED);
    }
    if (write.key() == null) {
      Envelope.fromText(value);
      st.setString(position, value);
      return;
    }
    st.setString(position, write.registry().seal(purpose, write.key(), value));
  }

  @Override
  public String deepCopy(String value) {
    return value;
  }

  @Override
  public boolean isMutable() {
    return false;
  }
}
