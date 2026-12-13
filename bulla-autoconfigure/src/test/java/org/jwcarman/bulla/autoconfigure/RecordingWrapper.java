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

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * Stands in for an add-on key wrapper: it accepts any settings and records what it was asked to
 * validate. Its keys never seal or open in these tests.
 *
 * @param alg the algorithm id it registers under
 * @param validated the settings of every key it validated
 */
record RecordingWrapper(String alg, List<KeySettings> validated) implements KeyWrapper {

  @Override
  public SuiteHash hash() {
    return SuiteHash.SHA_256;
  }

  RecordingWrapper(String alg) {
    this(alg, new CopyOnWriteArrayList<>());
  }

  @Override
  public NewKwk newKwk(KeyRef key, BindHash bind) {
    throw new UnsupportedOperationException();
  }

  @Override
  public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
    throw new UnsupportedOperationException();
  }

  @Override
  public void validate(KeyRef key) {
    validated.add(key.settings());
  }
}
