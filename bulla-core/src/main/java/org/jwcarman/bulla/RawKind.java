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
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.function.UnaryOperator;
import org.jwcarman.bulla.config.WriterRule;

/**
 * A kind for bytes sealed under a context the caller builds: the CLI, data sealed earlier with a
 * hand-built context, tools that open envelopes they didn't define. Its reference is the {@link
 * Context} itself and its value is {@code byte[]}, with no purpose added and no codec. Obtain one
 * from {@link Kind#raw()}.
 *
 * <p>It is labelled {@code raw} in errors, logs and metrics, and is not entered in the purpose
 * registry. It is immutable, and every builder method returns a new raw kind. Two raw kinds are
 * equal when their writer rules are equal and they have the same previous-context functions, in
 * order, compared by identity.
 */
public final class RawKind {

  private static final String LABEL = "raw";

  private final WriterRule writerRule;
  private final List<UnaryOperator<Context>> previous;

  RawKind() {
    this(new WriterRule.AnyTrusted(), List.of());
  }

  private RawKind(WriterRule writerRule, List<UnaryOperator<Context>> previous) {
    this.writerRule = writerRule;
    this.previous = previous;
  }

  /**
   * Declares the identities that write these values.
   *
   * @param identities the identity names, at least one, none blank or repeated
   * @return the new raw kind
   * @throws IllegalArgumentException if a writer rule is already declared or a name is invalid
   * @see Kind#writtenBy(String...)
   */
  public RawKind writtenBy(String... identities) {
    return new RawKind(WriterRules.writtenBy(writerRule, LABEL, identities), previous);
  }

  /**
   * Declares that the writer never signs.
   *
   * @return the new raw kind
   * @throws IllegalArgumentException if a writer rule is already declared
   * @see Kind#unsigned()
   */
  public RawKind unsigned() {
    return new RawKind(WriterRules.unsigned(writerRule, LABEL), previous);
  }

  /**
   * Declares a previous context, mapped from the current one. Earlier declarations are tried first;
   * a mapping that returns the current context is skipped for that context.
   *
   * @param previous maps the current context to a previous one; must not return {@code null}
   * @return the new raw kind
   */
  public RawKind previously(UnaryOperator<Context> previous) {
    Objects.requireNonNull(previous, "previous");
    List<UnaryOperator<Context>> functions = new ArrayList<>(this.previous);
    functions.add(previous);
    return new RawKind(writerRule, Collections.unmodifiableList(functions));
  }

  /**
   * Who writes these values.
   *
   * @return the writer rule
   */
  public WriterRule writerRule() {
    return writerRule;
  }

  /**
   * Whether any previous context is declared.
   *
   * @return {@code true} if {@link #previously(UnaryOperator)} was called
   */
  public boolean hasPrevious() {
    return !previous.isEmpty();
  }

  /**
   * The label naming raw kinds in errors, logs and metrics.
   *
   * @return {@code raw}
   */
  public String label() {
    return LABEL;
  }

  /**
   * The previous contexts for a current context, in declaration order.
   *
   * @throws IllegalArgumentException naming the label if a function returns {@code null}
   */
  List<Context> previousContextsFor(Context current) {
    Objects.requireNonNull(current, "current");
    List<Context> contexts = new ArrayList<>(previous.size());
    for (UnaryOperator<Context> function : previous) {
      Context context = function.apply(current);
      if (context == null) {
        throw new IllegalArgumentException(
            "kind '" + LABEL + "': a previous context function returned null");
      }
      contexts.add(context);
    }
    return List.copyOf(contexts);
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof RawKind that
        && writerRule.equals(that.writerRule)
        && previous.equals(that.previous);
  }

  @Override
  public int hashCode() {
    return Objects.hash(writerRule, previous);
  }

  @Override
  public String toString() {
    return "RawKind[" + LABEL + "]";
  }
}
