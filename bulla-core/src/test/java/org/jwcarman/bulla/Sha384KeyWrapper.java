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
package org.jwcarman.bulla;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.internal.wrappers.LocalHkdfKeyWrapper;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * A test-only SHA-384 slot suite: the local wrapper's KWK under its own id, declaring SHA-384, so
 * core derives the slot's wrap key and nonce with HKDF-SHA384 over {@code SHA-384(slotId)} and
 * sends a 48-byte bind hash. It records every bind hash it is given. Not a production suite.
 */
final class Sha384KeyWrapper implements KeyWrapper {

  static final String ALG = "TEST-SLOT-SHA384";

  private final LocalHkdfKeyWrapper local = new LocalHkdfKeyWrapper();
  private final List<BindHash> binds = new CopyOnWriteArrayList<>();
  private final SuiteHash hash;

  Sha384KeyWrapper() {
    this(SuiteHash.SHA_384);
  }

  private Sha384KeyWrapper(SuiteHash hash) {
    this.hash = hash;
  }

  /**
   * The same suite under the same id, misdeclaring SHA-256: it cannot open what the real one
   * sealed.
   */
  static Sha384KeyWrapper declaring256() {
    return new Sha384KeyWrapper(SuiteHash.SHA_256);
  }

  /** A key of this suite, with the same secret as the fixtures' local keys. */
  static KeyConfig key(String name) {
    return ConfigFixtures.key(name, ALG, name + "-kid", KeyState.ACTIVE, Optional.empty());
  }

  List<BindHash> binds() {
    return binds;
  }

  @Override
  public String alg() {
    return ALG;
  }

  @Override
  public SuiteHash hash() {
    return hash;
  }

  @Override
  public NewKwk newKwk(KeyRef key, BindHash bind) {
    binds.add(bind);
    return local.newKwk(key, bind);
  }

  @Override
  public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
    binds.add(bind);
    return local.recoverKwk(key, fields, bind);
  }

  @Override
  public void validate(KeyRef key) {
    local.validate(key);
  }

  @Override
  public void validateFields(Fields fields) {
    local.validateFields(fields);
  }
}
