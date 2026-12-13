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
package org.jwcarman.bulla.example.pqintake;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.jwcarman.bulla.example.pqintake.intake.IntakeApplication;
import org.jwcarman.bulla.example.pqintake.reader.ReaderApplication;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.test.web.servlet.client.RestTestClient;

/** Starts the two applications through their own {@code main}, as a deployment would run them. */
final class Apps {

  private Apps() {}

  /** The intake, on any free port, against the given OpenBao and store. */
  static ConfigurableApplicationContext intake(
      String openbao, String token, Path store, String... more) {
    return SpringApplication.from(IntakeApplication::main)
        .run(args(openbao, token, store, more))
        .getApplicationContext();
  }

  /** The reader, on any free port, against the given OpenBao and store. */
  static ConfigurableApplicationContext reader(
      String openbao, String token, Path store, String... more) {
    return SpringApplication.from(ReaderApplication::main)
        .run(args(openbao, token, store, more))
        .getApplicationContext();
  }

  /** A client for a running application, on the loopback address it listens on. */
  static RestTestClient http(ConfigurableApplicationContext app) {
    var port = app.getEnvironment().getProperty("local.server.port");
    return RestTestClient.bindToServer().baseUrl("http://127.0.0.1:" + port).build();
  }

  private static String[] args(String openbao, String token, Path store, String... more) {
    List<String> args = new ArrayList<>();
    args.add("--server.port=0");
    args.add("--spring.cloud.vault.uri=" + openbao);
    args.add("--VAULT_TOKEN=" + token);
    args.add("--pq-intake.store=" + store);
    args.addAll(List.of(more));
    return args.toArray(String[]::new);
  }
}
