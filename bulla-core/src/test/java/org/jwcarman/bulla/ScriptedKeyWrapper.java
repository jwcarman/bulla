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

import static java.nio.charset.StandardCharsets.UTF_8;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.crypto.Sha256;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeySettings;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SuiteHash;

/**
 * A test backend (alg {@code TEST-SCRIPTED}) whose recoveries follow a script and are counted. The
 * KWK of a key is a hash of its kid, so separate instances recover each other's slots.
 */
public final class ScriptedKeyWrapper implements KeyWrapper {

  public static final String ALG = "TEST-SCRIPTED";

  private static final String FIELD = "id";
  private static final byte[] FIELD_VALUE = {1, 2, 3, 4};

  /** What {@link #recoverKwk} does for a key. */
  public enum Outcome {
    RECOVER,
    UNAVAILABLE,
    UNUSABLE,
    GENERIC,
    BROKEN,
    WRONG_KWK
  }

  private final Map<String, Outcome> outcomes = new ConcurrentHashMap<>();
  private final List<String> recoveries = new CopyOnWriteArrayList<>();
  private final AtomicInteger newKwkCalls = new AtomicInteger();
  private volatile Optional<String> sealVersion = Optional.empty();
  private volatile Optional<String> recoverVersion = Optional.empty();
  private volatile Outcome sealOutcome = Outcome.RECOVER;

  /** A configured key named {@code name} with kid {@code name-kid}. */
  public static KeyConfig key(String name) {
    return new KeyConfig(
        name,
        ALG,
        name + "-kid",
        KeyState.ACTIVE,
        Optional.empty(),
        List.of(),
        KeySettings.of(Map.of()));
  }

  /** Scripts what recovering with the key named {@code name} does. */
  public ScriptedKeyWrapper script(String name, Outcome outcome) {
    outcomes.put(name, outcome);
    return this;
  }

  /** Sets the key version reported on seal and on recover. */
  public ScriptedKeyWrapper versions(String onSeal, String onRecover) {
    sealVersion = Optional.of(onSeal);
    recoverVersion = Optional.of(onRecover);
    return this;
  }

  /** Makes every {@link #newKwk} call fail as unavailable. */
  public ScriptedKeyWrapper unavailableOnSeal() {
    return failOnSeal(Outcome.UNAVAILABLE);
  }

  /** Makes every {@link #newKwk} call fail as {@code UNAVAILABLE} or {@code UNUSABLE}. */
  public ScriptedKeyWrapper failOnSeal(Outcome outcome) {
    sealOutcome = outcome;
    return this;
  }

  /** The names of the keys recovery was attempted with, in call order. */
  public List<String> recoveries() {
    return List.copyOf(recoveries);
  }

  /** The number of {@link #newKwk} calls. */
  public int newKwkCalls() {
    return newKwkCalls.get();
  }

  @Override
  public String alg() {
    return ALG;
  }

  @Override
  public SuiteHash hash() {
    return SuiteHash.SHA_256;
  }

  @Override
  public NewKwk newKwk(KeyRef key, BindHash bind) {
    newKwkCalls.incrementAndGet();
    if (sealOutcome == Outcome.UNAVAILABLE) {
      throw new KeyServiceUnavailableException(key.name(), new IllegalStateException("x"));
    }
    if (sealOutcome == Outcome.UNUSABLE) {
      throw new KeyUnusableException(key.name(), new IllegalStateException("x"));
    }
    return new NewKwk(kwkFor(key), Fields.of(Map.of(FIELD, FIELD_VALUE)), sealVersion);
  }

  @Override
  public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
    recoveries.add(key.name());
    return switch (outcomes.getOrDefault(key.name(), Outcome.RECOVER)) {
      case RECOVER -> new RecoveredKwk(kwkFor(key), recoverVersion);
      case UNAVAILABLE ->
          throw new KeyServiceUnavailableException(key.name(), new IllegalStateException("x"));
      case UNUSABLE -> throw new KeyUnusableException(key.name(), new IllegalStateException("x"));
      case GENERIC -> throw new RefusedException();
      case BROKEN -> throw new IllegalStateException("a buggy backend");
      case WRONG_KWK -> new RecoveredKwk(Kwk.of(new byte[Kwk.LENGTH]), recoverVersion);
    };
  }

  @Override
  public void validateFields(Fields fields) {
    if (!Set.of(FIELD).equals(fields.names()) || fields.require(FIELD).length != 4) {
      throw new RefusedException();
    }
  }

  private static Kwk kwkFor(KeyRef key) {
    return Kwk.of(Sha256.digest(key.kid().getBytes(UTF_8)));
  }
}
