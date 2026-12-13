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

import java.security.SecureRandom;
import java.util.Base64;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.autoconfigure.BullaBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

/**
 * The demo profile's key: a fresh random master key at every start, so the demo needs no setup and
 * no key is ever written down. Everything sealed with it is unreadable once the process ends, which
 * suits the demo's in-memory database.
 */
@Configuration(proxyBeanMethods = false)
@Profile("demo")
class DemoKeys {

  private static final SecureRandom RANDOM = new SecureRandom();

  @Bean
  BullaBuilderCustomizer demoKey() {
    byte[] secret = new byte[32];
    RANDOM.nextBytes(secret);
    var key = KeyConfig.local("main", "demo-main", Base64.getEncoder().encodeToString(secret));
    return builder -> builder.key(key);
  }
}
