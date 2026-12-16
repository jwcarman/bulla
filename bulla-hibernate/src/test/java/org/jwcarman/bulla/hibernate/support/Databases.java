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

import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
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
import org.hibernate.integrator.spi.Integrator;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.hibernate.BullaHibernate;
import org.jwcarman.mimeo.Mimeo;

/** A Hibernate factory on a fresh Postgres database, with bulla-hibernate installed. */
public final class Databases implements AutoCloseable {

  private final SessionFactory factory;
  private final BullaHibernate bullaHibernate;
  private final Snooper snooper = new Snooper();
  private final Mimeo.Database db;
  private final Bulla bulla;

  private Databases(
      SessionFactory factory, BullaHibernate bullaHibernate, Mimeo.Database db, Bulla bulla) {
    this.factory = factory;
    this.bulla = bulla;
    this.db = db;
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
    return open(bulla, db -> settings, entities);
  }

  public static Databases open(
      Bulla bulla, Function<Mimeo.Database, Map<String, Object>> settings, Class<?>... entities) {
    return open(BullaHibernate.create(bulla), bulla, settings, List.of(), entities);
  }

  /** Opens a factory on a BullaHibernate another factory may share. */
  public static Databases openShared(
      BullaHibernate bullaHibernate, Bulla bulla, Class<?>... entities) {
    return open(bullaHibernate, bulla, db -> Map.of(), List.of(), entities);
  }

  /** Opens a factory with another integrator installed after bulla-hibernate's. */
  public static Databases openWith(Bulla bulla, Integrator after, Class<?>... entities) {
    return open(BullaHibernate.create(bulla), bulla, db -> Map.of(), List.of(after), entities);
  }

  private static Databases open(
      BullaHibernate bullaHibernate,
      Bulla bulla,
      Function<Mimeo.Database, Map<String, Object>> settings,
      List<Integrator> after,
      Class<?>... entities) {
    var builder =
        new BootstrapServiceRegistryBuilder().applyIntegrator(bullaHibernate.integrator());
    after.forEach(builder::applyIntegrator);
    var registry = builder.build();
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
    settings.apply(db).forEach((key, value) -> configuration.getProperties().put(key, value));
    return new Databases(configuration.buildSessionFactory(), bullaHibernate, db, bulla);
  }

  public SessionFactory factory() {
    return factory;
  }

  public Bulla bulla() {
    return bulla;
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

  public <T> T inTenant(Object tenant, Function<Session, T> work) {
    try (var session = factory.withOptions().tenantIdentifier(tenant).openSession()) {
      var tx = session.beginTransaction();
      var result = work.apply(session);
      tx.commit();
      return result;
    }
  }

  public void runInTenant(Object tenant, Consumer<Session> work) {
    inTenant(
        tenant,
        session -> {
          work.accept(session);
          return null;
        });
  }

  public void run(Consumer<Session> work) {
    in(session -> {
      work.accept(session);
      return null;
    });
  }

  /** One string from a query, over plain JDBC. */
  public String queryString(String sql, Object... params) {
    try (var connection = DriverManager.getConnection(db.url(), db.username(), db.password());
        var statement = connection.prepareStatement(sql)) {
      for (int i = 0; i < params.length; i++) {
        statement.setObject(i + 1, params[i]);
      }
      try (var rows = statement.executeQuery()) {
        rows.next();
        return rows.getString(1);
      }
    } catch (SQLException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Every string from a query's first column, over plain JDBC. */
  public List<String> queryStrings(String sql, Object... params) {
    try (var connection = DriverManager.getConnection(db.url(), db.username(), db.password());
        var statement = connection.prepareStatement(sql)) {
      for (int i = 0; i < params.length; i++) {
        statement.setObject(i + 1, params[i]);
      }
      var values = new ArrayList<String>();
      try (var rows = statement.executeQuery()) {
        while (rows.next()) {
          values.add(rows.getString(1));
        }
      }
      return values;
    } catch (SQLException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Runs a statement over plain JDBC. */
  public void execute(String sql, Object... params) {
    try (var connection = DriverManager.getConnection(db.url(), db.username(), db.password());
        var statement = connection.prepareStatement(sql)) {
      for (int i = 0; i < params.length; i++) {
        statement.setObject(i + 1, params[i]);
      }
      statement.executeUpdate();
    } catch (SQLException e) {
      throw new IllegalStateException(e);
    }
  }

  /** The raw column value, read over plain JDBC. */
  public String column(String table, String column, Object id) {
    try (var connection = DriverManager.getConnection(db.url(), db.username(), db.password());
        var statement =
            connection.prepareStatement("select " + column + " from " + table + " where id = ?")) {
      statement.setObject(1, id);
      try (var rows = statement.executeQuery()) {
        rows.next();
        return rows.getString(1);
      }
    } catch (SQLException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Overwrites the raw column value over plain JDBC. */
  public void setColumn(String table, String column, Object id, String value) {
    try (var connection = DriverManager.getConnection(db.url(), db.username(), db.password());
        var statement =
            connection.prepareStatement(
                "update " + table + " set " + column + " = ? where id = ?")) {
      statement.setString(1, value);
      statement.setObject(2, id);
      statement.executeUpdate();
    } catch (SQLException e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public void close() {
    factory.close();
  }
}
