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

import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;
import org.hibernate.Session;
import org.hibernate.SessionFactory;
import org.hibernate.boot.registry.BootstrapServiceRegistryBuilder;
import org.hibernate.cfg.Configuration;
import org.hibernate.engine.spi.SessionFactoryImplementor;
import org.hibernate.event.service.spi.EventListenerRegistry;
import org.hibernate.event.spi.EventType;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.hibernate.BullaHibernate;
import org.jwcarman.mimeo.Mimeo;

/** A Hibernate factory on a fresh Postgres database, with bulla-hibernate installed. */
public final class Databases implements AutoCloseable {

  private final SessionFactory factory;
  private final BullaHibernate bullaHibernate;
  private final Snooper snooper = new Snooper();

  private Databases(SessionFactory factory, BullaHibernate bullaHibernate) {
    this.factory = factory;
    this.bullaHibernate = bullaHibernate;
    var registry =
        factory
            .unwrap(SessionFactoryImplementor.class)
            .getServiceRegistry()
            .requireService(EventListenerRegistry.class);
    registry.appendListeners(EventType.POST_INSERT, snooper);
    registry.appendListeners(EventType.POST_UPDATE, snooper);
    registry.appendListeners(EventType.POST_DELETE, snooper);
  }

  public static Databases open(Bulla bulla, Class<?>... entities) {
    return open(bulla, Map.of(), entities);
  }

  public static Databases open(Bulla bulla, Map<String, Object> settings, Class<?>... entities) {
    var bullaHibernate = BullaHibernate.create(bulla);
    var registry =
        new BootstrapServiceRegistryBuilder().applyIntegrator(bullaHibernate.integrator()).build();
    var configuration = new Configuration(registry);
    for (var entity : entities) {
      configuration.addAnnotatedClass(entity);
    }
    var db = Mimeo.newDatabase();
    configuration.setProperty("jakarta.persistence.jdbc.url", db.url());
    configuration.setProperty("jakarta.persistence.jdbc.user", db.username());
    configuration.setProperty("jakarta.persistence.jdbc.password", db.password());
    configuration.setProperty("hibernate.hbm2ddl.auto", "create-drop");
    configuration.setProperty("hibernate.generate_statistics", "true");
    settings.forEach((key, value) -> configuration.getProperties().put(key, value));
    return new Databases(configuration.buildSessionFactory(), bullaHibernate);
  }

  public SessionFactory factory() {
    return factory;
  }

  public BullaHibernate bullaHibernate() {
    return bullaHibernate;
  }

  public Snooper snooper() {
    return snooper;
  }

  public long updates() {
    return factory.getStatistics().getEntityUpdateCount();
  }

  public void clearStatistics() {
    factory.getStatistics().clear();
  }

  public <T> T in(Function<Session, T> work) {
    try (var session = factory.openSession()) {
      var tx = session.beginTransaction();
      var result = work.apply(session);
      tx.commit();
      return result;
    }
  }

  public void run(Consumer<Session> work) {
    in(session -> {
      work.accept(session);
      return null;
    });
  }

  /** The raw column value, read with native SQL. */
  public String column(String table, String column, Object id) {
    return in(s ->
        s.createNativeQuery("select " + column + " from " + table + " where id = :id", String.class)
            .setParameter("id", id)
            .getSingleResult());
  }

  /** Overwrites the raw column value with native SQL. */
  public void setColumn(String table, String column, Object id, String value) {
    run(s ->
        s.createNativeMutationQuery("update " + table + " set " + column + " = :v where id = :id")
            .setParameter("v", value)
            .setParameter("id", id)
            .executeUpdate());
  }

  @Override
  public void close() {
    factory.close();
  }
}
