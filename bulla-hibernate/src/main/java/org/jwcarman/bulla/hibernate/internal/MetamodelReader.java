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

import jakarta.persistence.Convert;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Version;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import org.hibernate.annotations.NaturalId;
import org.hibernate.annotations.TenantId;
import org.hibernate.boot.Metadata;
import org.hibernate.engine.OptimisticLockStyle;
import org.hibernate.mapping.Collection;
import org.hibernate.mapping.Component;
import org.hibernate.mapping.PersistentClass;
import org.hibernate.mapping.Property;
import org.hibernate.mapping.Value;
import org.hibernate.type.CustomType;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.hibernate.BindAs;
import org.jwcarman.bulla.hibernate.Sealed;
import org.jwcarman.bulla.hibernate.binding.EntityBinding;
import org.jwcarman.bulla.hibernate.binding.KeyPart;
import org.jwcarman.bulla.hibernate.binding.Layout;
import org.jwcarman.bulla.hibernate.binding.SealedAttribute;
import org.jwcarman.bulla.hibernate.binding.TextForms;

/**
 * Reads every entity with sealed fields from Hibernate's mapping, and refuses mappings that can't
 * be sealed safely.
 */
public final class MetamodelReader {

  /** The shortest column an envelope of a short value fits in. */
  static final long MINIMUM_COLUMN_LENGTH = 512;

  /** The shortest column an envelope signed with ML-DSA fits in (ML-DSA-65 seals to ~4,900). */
  static final long MINIMUM_SIGNED_COLUMN_LENGTH = 8192;

  /** Hibernate's column length when none is given. */
  private static final String AUDIT_PREFIX = "org.hibernate.envers.audit_table_prefix";

  private static final String AUDIT_SUFFIX = "org.hibernate.envers.audit_table_suffix";

  private static final long DEFAULT_COLUMN_LENGTH = 255;

  /** Context entries a row key may have: Bulla's limit of 32, less the purpose. */
  private static final int MAXIMUM_KEY_ENTRIES = 31;

  private MetamodelReader() {}

  /**
   * The plans of every entity with sealed fields.
   *
   * @param metadata Hibernate's mapping
   * @param tenantPerConnection whether the factory hands out connections per tenant (schema or
   *     database per tenant), which binds every entity to the session's tenant
   * @param signsByDefault whether the Bulla signs every new envelope, which makes every envelope
   *     the larger, signed size
   * @return the plans
   * @throws ConfigurationException if a mapping can't be sealed safely
   */
  static List<EntityPlan> read(
      Metadata metadata, boolean tenantPerConnection, boolean signsByDefault) {
    var plans = new ArrayList<EntityPlan>();
    for (var entity : metadata.getEntityBindings()) {
      var plan = plan(entity, tenantPerConnection, signsByDefault);
      if (plan != null) {
        plans.add(plan);
      }
    }
    Layout.of(plans.stream().map(EntityPlan::binding).toList());
    return plans;
  }

  /**
   * The Envers audit entities of entities with sealed fields, named as Envers names them: the audit
   * table prefix, the entity's name and the audit table suffix. Their rows are bound like the
   * audited entity's.
   *
   * @param metadata Hibernate's mapping
   * @param settings Hibernate's settings, for Envers' prefix and suffix
   * @param plans the plans of the entities with sealed fields
   * @return the audit plans
   * @throws ConfigurationException if an audited entity has a composite id
   */
  static List<AuditPlan> readAudits(
      Metadata metadata, Map<String, Object> settings, List<EntityPlan> plans) {
    var prefix = String.valueOf(settings.getOrDefault(AUDIT_PREFIX, ""));
    var suffix = String.valueOf(settings.getOrDefault(AUDIT_SUFFIX, "_AUD"));
    var audits = new ArrayList<AuditPlan>();
    for (var plan : plans) {
      var audit = metadata.getEntityBinding(prefix + plan.entityName() + suffix);
      if (audit == null) {
        continue;
      }
      if (!plan.keyParts().keySet().equals(Set.of("id"))) {
        throw refused(
            plan.entityName(),
            "it is audited and has a composite id; auditing sealed fields of entities with"
                + " composite ids isn't supported yet");
      }
      audits.add(new AuditPlan(audit.getEntityName(), plan));
    }
    return audits;
  }

  private static EntityPlan plan(
      PersistentClass entity, boolean tenantPerConnection, boolean signsByDefault) {
    var type = entity.getMappedClass();
    var name = entity.getEntityName();
    var sealed = new ArrayList<SealedAttribute>();
    String tenantAttribute = null;
    for (var property : entity.getPropertyClosure()) {
      refuseNested(name + "." + property.getName(), property.getValue());
      var field = field(type, property.getName());
      if (field == null) {
        continue;
      }
      if (field.isAnnotationPresent(TenantId.class)) {
        tenantAttribute = property.getName();
        requireTextForm(name, "the tenant", field.getType());
      }
      var annotation = field.getAnnotation(Sealed.class);
      if (annotation != null) {
        checkSealed(name, field, property, signsByDefault);
        sealed.add(
            new SealedAttribute(
                property.getName(), annotation.value(), Arrays.asList(annotation.writtenBy())));
      }
    }
    refuseSealedId(entity);
    if (sealed.isEmpty()) {
      return null;
    }
    checkEntity(entity);
    var keyParts = new LinkedHashMap<String, Function<Object, Object>>();
    var key = new ArrayList<KeyPart>();
    readKey(entity, key, keyParts);
    var tenant = tenantAttribute != null || tenantPerConnection;
    checkWidth(name, key.size() + (tenant ? 1 : 0));
    var singleId = entity.getIdentifierMapper() == null ? entity.getIdentifierProperty() : null;
    return new EntityPlan(
        type,
        name,
        new EntityBinding(name, key, tenant, sealed),
        keyParts,
        tenantAttribute,
        singleId == null ? null : singleId.getName());
  }

  private static void readKey(
      PersistentClass entity, List<KeyPart> key, Map<String, Function<Object, Object>> keyParts) {
    var name = entity.getEntityName();
    var type = entity.getMappedClass();
    var mapper = entity.getIdentifierMapper();
    var idProperty = entity.getIdentifierProperty();
    if (mapper == null && !(idProperty.getValue() instanceof Component)) {
      var idField = field(type, idProperty.getName());
      var generated = idField.getAnnotation(GeneratedValue.class);
      if (generated != null && generated.strategy() == GenerationType.IDENTITY) {
        throw refused(
            name,
            "its id is generated by the database on insert; a sealed value needs the id before"
                + " the row is written (assign it in Java, or use a sequence or UUID generator)");
      }
      var idType = idField.getType();
      requireTextForm(name, "its id", idType);
      key.add(new KeyPart("id", idType));
      keyParts.put("id", Function.identity());
      return;
    }
    var component = (Component) entity.getIdentifier();
    var idClass = component.getComponentClass();
    var parts = mapper != null ? mapper.getProperties() : component.getProperties();
    for (var part : parts) {
      var partField = field(idClass, part.getName());
      var entityField = mapper != null ? field(type, part.getName()) : null;
      var bindAs = bindAs(partField, entityField);
      var partName = "id." + (bindAs != null ? bindAs : part.getName());
      requireTextForm(name, "the id part " + part.getName(), partField.getType());
      key.add(new KeyPart(partName, partField.getType()));
      keyParts.put(partName, reader(partField));
    }
  }

  /**
   * Reads an id part through a {@link java.lang.invoke.VarHandle} on its field.
   *
   * @param field the id part's field
   * @return a function from the id to the part's value
   * @throws ConfigurationException if bulla-hibernate isn't allowed to read the field
   */
  static Function<Object, Object> reader(Field field) {
    try {
      var handle =
          MethodHandles.privateLookupIn(field.getDeclaringClass(), MethodHandles.lookup())
              .unreflectVarHandle(field);
      return id -> handle.get(id);
    } catch (IllegalAccessException e) {
      throw new ConfigurationException(
          "bulla-hibernate can't read the id part "
              + field.getDeclaringClass().getName()
              + "."
              + field.getName()
              + ": open its package to bulla-hibernate",
          e);
    }
  }

  private static String bindAs(Field partField, Field entityField) {
    var annotation = partField.getAnnotation(BindAs.class);
    if (annotation == null && entityField != null) {
      annotation = entityField.getAnnotation(BindAs.class);
    }
    return annotation == null ? null : annotation.value();
  }

  private static void checkSealed(
      String entity, Field field, Property property, boolean signsByDefault) {
    var where = entity + "." + field.getName();
    if (field.getType() != String.class) {
      throw refused(where, "a sealed field must be a String");
    }
    if (field.isAnnotationPresent(NaturalId.class)) {
      throw refused(where, "a @NaturalId can't be @Sealed: it would be looked up by plaintext");
    }
    if (field.isAnnotationPresent(Version.class)) {
      throw refused(where, "a @Version can't be @Sealed");
    }
    if (field.isAnnotationPresent(Convert.class)) {
      throw refused(where, "a @Sealed field can't also have its own @Convert");
    }
    if (!hasSealedType(property)) {
      throw refused(
          where,
          "Hibernate doesn't read @Sealed here, so it would write the plaintext: the entity uses"
              + " property access (its @Id is on a getter); put @Id on a field");
    }
    var signed = signsByDefault || field.getAnnotation(Sealed.class).writtenBy().length > 0;
    var minimum = signed ? MINIMUM_SIGNED_COLUMN_LENGTH : MINIMUM_COLUMN_LENGTH;
    for (var column : property.getColumns()) {
      var length = column.getLength() == null ? DEFAULT_COLUMN_LENGTH : column.getLength();
      if (length < minimum) {
        throw refused(
            where,
            "its column holds "
                + length
                + " characters; "
                + (signed ? "a signed envelope" : "an envelope")
                + " needs at least "
                + minimum);
      }
    }
  }

  private static void checkEntity(PersistentClass entity) {
    var name = entity.getEntityName();
    var lockStyle = entity.getOptimisticLockStyle();
    if (lockStyle == OptimisticLockStyle.ALL || lockStyle == OptimisticLockStyle.DIRTY) {
      throw refused(
          name,
          "version-less optimistic locking (ALL or DIRTY) would put sealed values in an UPDATE's"
              + " WHERE clause; use a @Version attribute");
    }
    if (entity.isCached()) {
      throw refused(
          name,
          "an entity with sealed fields can't be in the second-level cache, which would"
              + " hold plaintext");
    }
  }

  static void checkWidth(String entity, int entries) {
    if (entries > MAXIMUM_KEY_ENTRIES) {
      throw refused(
          entity,
          "its key has "
              + entries
              + " parts, more than the "
              + MAXIMUM_KEY_ENTRIES
              + " a sealed value's context can hold");
    }
  }

  private static void requireTextForm(String entity, String what, Class<?> type) {
    if (!TextForms.supports(type)) {
      throw refused(
          entity,
          what
              + " is a "
              + type.getSimpleName()
              + "; sealed values can only be bound to a String, UUID, int, long or short");
    }
  }

  /**
   * Refuses a sealed field inside an embeddable or an element collection: it has no row of its own
   * to be bound to, and this reader only follows an entity's own fields.
   */
  private static void refuseNested(String path, Value value) {
    var element = value instanceof Collection collection ? collection.getElement() : value;
    if (!(element instanceof Component component)) {
      return;
    }
    for (var part : component.getProperties()) {
      var partPath = path + "." + part.getName();
      if (hasSealedType(part)) {
        throw refused(
            partPath,
            "a @Sealed field inside an embeddable or element collection isn't supported yet; seal"
                + " a field of the entity itself");
      }
      refuseNested(partPath, part.getValue());
    }
  }

  private static void refuseSealedId(PersistentClass entity) {
    var idProperty = entity.getIdentifierProperty();
    if (idProperty == null) {
      return;
    }
    var idField = field(entity.getMappedClass(), idProperty.getName());
    if (idField != null && idField.isAnnotationPresent(Sealed.class)) {
      throw refused(entity.getEntityName() + "." + idProperty.getName(), "an @Id can't be @Sealed");
    }
  }

  private static boolean hasSealedType(Property property) {
    var userType = property.getType() instanceof CustomType<?> custom ? custom.getUserType() : null;
    return userType instanceof SealedStringType;
  }

  private static Field field(Class<?> type, String name) {
    for (var current = type; current != null; current = current.getSuperclass()) {
      try {
        return current.getDeclaredField(name);
      } catch (NoSuchFieldException _) {
        // look in the superclass
      }
    }
    return null;
  }

  private static ConfigurationException refused(String where, String why) {
    return new ConfigurationException("bulla-hibernate refuses " + where + ": " + why);
  }
}
