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
package org.jwcarman.bulla.example;

import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.simple.JdbcClient;

/** Starts the application through its own {@code main}, as a deployment would run it. */
final class Apps {

  private Apps() {}

  /**
   * Starts the application on any free port against an in-memory database. Two applications started
   * with one database name share it while either is running. Arguments set properties, such as the
   * profiles or the {@code BULLA_MAIN_SECRET} a deployment takes from its environment.
   */
  static ConfigurableApplicationContext start(String database, String... more) {
    List<String> args = new ArrayList<>();
    args.add("--server.port=0");
    args.add("--spring.datasource.url=jdbc:h2:mem:" + database);
    args.addAll(List.of(more));
    return SpringApplication.from(ExampleApplication::main)
        .run(args.toArray(String[]::new))
        .getApplicationContext();
  }

  /**
   * Starts the application on any free port with its own configured database, for the tests of a
   * profile's datasource itself.
   */
  static ConfigurableApplicationContext startWithItsOwnDatabase(String... more) {
    List<String> args = new ArrayList<>();
    args.add("--server.port=0");
    args.addAll(List.of(more));
    return SpringApplication.from(ExampleApplication::main)
        .run(args.toArray(String[]::new))
        .getApplicationContext();
  }

  /** Every stored token, in id order, in text form. */
  static List<String> storedTokens(ConfigurableApplicationContext app) {
    return app.getBean(JdbcClient.class)
        .sql("select access_token from connection order by id")
        .query(String.class)
        .list();
  }
}
