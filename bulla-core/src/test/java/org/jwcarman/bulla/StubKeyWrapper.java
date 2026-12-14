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

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Function;
import org.jwcarman.bulla.spi.BindHash;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyRef;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.NewKwk;
import org.jwcarman.bulla.spi.RecoveredKwk;
import org.jwcarman.bulla.spi.SuiteHash;

/** A wrapper that does no cryptography: it stands in for a backend and records validation. */
public final class StubKeyWrapper implements KeyWrapper {

  private final String alg;
  private final Consumer<KeyRef> onValidate;
  private final List<KeyRef> validated = new ArrayList<>();
  private boolean publicKey;
  private boolean equivalents;
  private Function<KeyRef, String> describer;
  private SuiteHash hash = SuiteHash.SHA_256;

  public StubKeyWrapper(String alg) {
    this(alg, _ -> {});
  }

  public StubKeyWrapper(String alg, Consumer<KeyRef> onValidate) {
    this.alg = alg;
    this.onValidate = onValidate;
  }

  /** A stand-in for an add-on public-key wrapper, such as a KEM other than ML-KEM. */
  public static StubKeyWrapper publicKey(String alg) {
    var stub = new StubKeyWrapper(alg);
    stub.publicKey = true;
    return stub;
  }

  /**
   * A stand-in for a wrapper whose keys may list equivalents, such as AWS-KMS-AES-256-GCM-SHA256.
   */
  public static StubKeyWrapper withEquivalents(String alg) {
    var stub = new StubKeyWrapper(alg);
    stub.equivalents = true;
    return stub;
  }

  /** A wrapper that declares {@code hash}, which may be null. */
  public static StubKeyWrapper hashing(String alg, SuiteHash hash) {
    var stub = new StubKeyWrapper(alg);
    stub.hash = hash;
    return stub;
  }

  /** A wrapper whose startup summary description is {@code describer}'s. */
  public static StubKeyWrapper describing(String alg, Function<KeyRef, String> describer) {
    var stub = new StubKeyWrapper(alg);
    stub.describer = describer;
    return stub;
  }

  @Override
  public String describe(KeyRef key) {
    return describer == null ? KeyWrapper.super.describe(key) : describer.apply(key);
  }

  @Override
  public boolean sealsWithPublicKey() {
    return publicKey;
  }

  @Override
  public boolean allowsEquivalents() {
    return equivalents;
  }

  public List<KeyRef> validated() {
    return validated;
  }

  @Override
  public String alg() {
    return alg;
  }

  @Override
  public SuiteHash hash() {
    return hash;
  }

  @Override
  public void validate(KeyRef key) {
    validated.add(key);
    onValidate.accept(key);
  }

  @Override
  public NewKwk newKwk(KeyRef key, BindHash bind) {
    throw new UnsupportedOperationException("stub");
  }

  @Override
  public RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind) {
    throw new UnsupportedOperationException("stub");
  }
}
