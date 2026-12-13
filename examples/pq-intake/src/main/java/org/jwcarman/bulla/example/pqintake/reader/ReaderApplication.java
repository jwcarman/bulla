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
package org.jwcarman.bulla.example.pqintake.reader;

import org.jwcarman.bulla.example.pqintake.StoreConfiguration;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.annotation.Import;

/**
 * The reader: opens stored submissions. It holds the ML-KEM-768 private key and only the public key
 * of the intake's signer, runs open-only, and requires signatures, so it opens only what the intake
 * signed and can neither seal nor sign. Its configuration is reader.yml.
 */
@SpringBootApplication
@Import(StoreConfiguration.class)
public class ReaderApplication {

  public static void main(String[] args) {
    new SpringApplicationBuilder(ReaderApplication.class)
        .properties("spring.config.name=reader")
        .run(args);
  }
}
