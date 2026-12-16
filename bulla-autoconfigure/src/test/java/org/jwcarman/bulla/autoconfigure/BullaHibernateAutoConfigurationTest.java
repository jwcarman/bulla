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
package org.jwcarman.bulla.autoconfigure;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.persistence.EntityManagerFactory;
import java.sql.DriverManager;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.hibernate.integrator.spi.Integrator;
import org.hibernate.jpa.boot.spi.IntegratorProvider;
import org.hibernate.jpa.boot.spi.JpaSettings;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.autoconfigure.hibernate.Letter;
import org.jwcarman.bulla.autoconfigure.hibernate.Note;
import org.jwcarman.bulla.hibernate.BullaHibernate;
import org.jwcarman.mimeo.Mimeo;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration;
import org.springframework.boot.hibernate.autoconfigure.HibernatePropertiesCustomizer;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class BullaHibernateAutoConfigurationTest {

  private static final String[] LOCAL_KEY = {
    "bulla.deployment=prod",
    "bulla.keys.main.alg=LOCAL-HKDF-SHA256",
    "bulla.keys.main.kid=main-2026",
    "bulla.keys.main.secret=" + TestKeys.localSecret()
  };

  private final ApplicationContextRunner runner =
      new ApplicationContextRunner()
          .withConfiguration(
              AutoConfigurations.of(
                  BullaAutoConfiguration.class, BullaHibernateAutoConfiguration.class))
          .withBean(OpenBaoAutoConfiguration.class, () -> new OpenBaoAutoConfiguration(Map.of()))
          .withPropertyValues(LOCAL_KEY);

  @Configuration(proxyBeanMethods = false)
  @EntityScan(basePackageClasses = Note.class)
  static class Entities {}

  @Test
  void the_beans_exist_with_bulla_and_hibernate() {
    runner.run(context -> {
      assertThat(context).hasSingleBean(BullaHibernate.class);
      assertThat(context).hasSingleBean(HibernatePropertiesCustomizer.class);
    });
  }

  @Test
  void an_integrator_provider_the_application_set_is_kept() {
    runner.run(context -> {
      var theirs = new Integrator() {};
      var properties = new HashMap<String, Object>();
      properties.put(JpaSettings.INTEGRATOR_PROVIDER, (IntegratorProvider) () -> List.of(theirs));
      context.getBean(HibernatePropertiesCustomizer.class).customize(properties);
      var provider = (IntegratorProvider) properties.get(JpaSettings.INTEGRATOR_PROVIDER);
      assertThat(provider.getIntegrators()).hasSize(2).first().isSameAs(theirs);
    });
  }

  @Test
  void nothing_without_bulla_hibernate_on_the_class_path() {
    runner
        .withClassLoader(new FilteredClassLoader(BullaHibernate.class))
        .run(context -> assertThat(context).doesNotHaveBean("bullaHibernate"));
  }

  @Test
  void a_user_bean_wins() {
    runner
        .withBean("mine", BullaHibernate.class, () -> BullaHibernate.create(null))
        .run(context ->
            assertThat(context.getBean(BullaHibernate.class)).isSameAs(context.getBean("mine")));
  }

  @Test
  void an_entity_saved_through_jpa_holds_an_envelope() {
    var db = Mimeo.newDatabase();
    runner
        .withConfiguration(
            AutoConfigurations.of(
                DataSourceAutoConfiguration.class, HibernateJpaAutoConfiguration.class))
        .withUserConfiguration(Entities.class)
        .withPropertyValues(
            "spring.datasource.url=" + db.url(),
            "spring.datasource.username=" + db.username(),
            "spring.datasource.password=" + db.password(),
            "spring.jpa.hibernate.ddl-auto=create-drop")
        .run(context -> {
          var em = context.getBean(EntityManagerFactory.class).createEntityManager();
          var note = new Note("hello");
          em.getTransaction().begin();
          em.persist(note);
          em.getTransaction().commit();
          em.clear();
          assertThat(em.find(Note.class, note.id()).text()).isEqualTo("hello");
          em.close();
          try (var connection =
                  DriverManager.getConnection(db.url(), db.username(), db.password());
              var statement = connection.prepareStatement("select text from Note where id = ?")) {
            statement.setObject(1, note.id());
            try (var rows = statement.executeQuery()) {
              rows.next();
              assertThat(rows.getString(1)).startsWith("bulla").doesNotContain("hello");
            }
          }
          assertThat(context.getBean(Bulla.class)).isNotNull();
        });
  }

  @Test
  void every_sealed_field_of_every_entity_round_trips_under_spring() {
    var db = Mimeo.newDatabase();
    runner
        .withConfiguration(
            AutoConfigurations.of(
                DataSourceAutoConfiguration.class, HibernateJpaAutoConfiguration.class))
        .withUserConfiguration(Entities.class)
        .withPropertyValues(
            "spring.datasource.url=" + db.url(),
            "spring.datasource.username=" + db.username(),
            "spring.datasource.password=" + db.password(),
            "spring.jpa.hibernate.ddl-auto=create-drop")
        .run(context -> {
          var em = context.getBean(EntityManagerFactory.class).createEntityManager();
          var note = new Note("hello");
          var letter = new Letter("greetings", "dear reader");
          em.getTransaction().begin();
          em.persist(note);
          em.persist(letter);
          em.getTransaction().commit();
          em.clear();
          assertThat(em.find(Note.class, note.id()).text()).isEqualTo("hello");
          var loaded = em.find(Letter.class, letter.id());
          assertThat(loaded.subject()).isEqualTo("greetings");
          assertThat(loaded.body()).isEqualTo("dear reader");
          em.close();
        });
  }
}
