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

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.ToIntFunction;
import java.util.function.ToLongFunction;
import org.jwcarman.bulla.config.ValueCodec;
import org.jwcarman.bulla.config.WriterRule;

/**
 * What a value is: its purpose, the reference it belongs to, its codec, its context, who writes it
 * and which contexts it was sealed under before. A kind holds no keys and performs no operations;
 * writer and reader both build from it. It is immutable, and every builder method returns a new
 * kind.
 *
 * <p>The purpose names the kind of value ({@code plaid-access-token}). It goes into the context
 * under the key {@code purpose} and must never change once data exists, so write it by hand rather
 * than deriving it from a class, field or column name. Because it can't change later, it is checked
 * now: it must not be blank, must be printable (no whitespace, control, format, separator,
 * surrogate, unassigned or private-use characters, the rule every identifier follows), must be at
 * most {@value #MAX_PURPOSE_BYTES} bytes in UTF-8, and must not be {@code raw}, which labels raw
 * kinds.
 *
 * <p>Context comes only from the reference: no request-scoped, thread-local or ambient values.
 * Bulla can't enforce that, so keep context functions pure.
 *
 * <p>Two kinds are equal when they have the same purpose, reference class, writer rule, context
 * entries (each entry's key, type and static value or function), codec (by {@code equals}) and
 * previous-context functions (in order). Functions are compared by identity, and whether the JVM
 * reuses a lambda instance is not something to rely on, so declare kinds as constants: a kind
 * rebuilt inside a method may be refused as a duplicate purpose on its second use.
 *
 * <p>{@link #ofBytes(String, Class)} returns a {@link ByteKind}, the one kind whose values stream:
 * its sealer and opener are a {@link ByteSealer} and a {@link ByteOpener}.
 *
 * @param <R> the reference: the identity of what a value belongs to
 * @param <V> the value type
 */
public sealed class Kind<R, V> permits ByteKind {

  /** The most bytes a purpose may take in UTF-8. */
  public static final int MAX_PURPOSE_BYTES = 128;

  private static final String PURPOSE_KEY = "purpose";
  private static final String VALUE = "value";
  private static final RawKind RAW = new RawKind();

  private final String purpose;
  private final Class<R> referenceType;
  private final ValueCodec<V> codec;
  private final WriterRule writerRule;
  private final Map<String, Entry<R>> entries;
  private final List<Function<R, Context>> previous;

  private Kind(
      String purpose,
      Class<R> referenceType,
      ValueCodec<V> codec,
      WriterRule writerRule,
      Map<String, Entry<R>> entries,
      List<Function<R, Context>> previous) {
    this.purpose = purpose;
    this.referenceType = referenceType;
    this.codec = codec;
    this.writerRule = writerRule;
    this.entries = entries;
    this.previous = previous;
  }

  /** A copy of {@code kind}, for {@link ByteKind}. */
  Kind(Kind<R, V> kind) {
    this(
        kind.purpose, kind.referenceType, kind.codec, kind.writerRule, kind.entries, kind.previous);
  }

  /**
   * A kind with the codec given. A {@code byte[]} kind built this way, even with {@link
   * ValueCodec#bytes()}, is a value kind and does not stream; use {@link #ofBytes(String, Class)}
   * for that.
   *
   * @param purpose names the kind of value; printable, at most {@value #MAX_PURPOSE_BYTES} bytes in
   *     UTF-8, and not {@code raw}
   * @param referenceType the reference class, so chained calls infer {@code R}
   * @param codec turns values into bytes and back
   * @param <R> the reference type
   * @param <V> the value type
   * @return the kind, trusting any writer, with only {@code purpose} in its context
   * @throws IllegalArgumentException if the purpose is blank, not printable, longer than {@value
   *     #MAX_PURPOSE_BYTES} bytes in UTF-8, or {@code raw}
   */
  public static <R, V> Kind<R, V> of(String purpose, Class<R> referenceType, ValueCodec<V> codec) {
    Objects.requireNonNull(purpose, PURPOSE_KEY);
    Objects.requireNonNull(referenceType, "referenceType");
    Objects.requireNonNull(codec, "codec");
    checkPurpose(purpose);
    return new Kind<>(
        purpose, referenceType, codec, new WriterRule.AnyTrusted(), Map.of(), List.of());
  }

  /**
   * A kind of {@code String} values, stored as UTF-8 ({@link ValueCodec#utf8()}).
   *
   * @param purpose names the kind of value; printable, at most {@value #MAX_PURPOSE_BYTES} bytes in
   *     UTF-8, and not {@code raw}
   * @param referenceType the reference class, so chained calls infer {@code R}
   * @param <R> the reference type
   * @return the kind, trusting any writer, with only {@code purpose} in its context
   * @throws IllegalArgumentException if the purpose is refused, as {@link #of(String, Class,
   *     ValueCodec)} says
   * @see #of(String, Class, ValueCodec)
   */
  public static <R> Kind<R, String> ofString(String purpose, Class<R> referenceType) {
    return of(purpose, referenceType, ValueCodec.utf8());
  }

  /**
   * A kind of {@code byte[]} values ({@link ValueCodec#bytes()}), which stream: its sealer is a
   * {@link ByteSealer} and its opener a {@link ByteOpener}. A value too large to hold in memory is
   * declared this way from the start. It resolves the same context, and so seals the same
   * envelopes, as {@code Kind.of(purpose, referenceType, ValueCodec.bytes())} with the same
   * declarations.
   *
   * <pre>{@code
   * static final ByteKind<UUID> SCANS = Kind.ofBytes("acme.document-scan", UUID.class)
   *     .contextUuid("scan_id", id -> id);
   * }</pre>
   *
   * @param purpose names the kind of value; printable, at most {@value #MAX_PURPOSE_BYTES} bytes in
   *     UTF-8, and not {@code raw}
   * @param referenceType the reference class, so chained calls infer {@code R}
   * @param <R> the reference type
   * @return the kind, trusting any writer, with only {@code purpose} in its context
   * @throws IllegalArgumentException if the purpose is refused, as {@link #of(String, Class,
   *     ValueCodec)} says
   * @see #of(String, Class, ValueCodec)
   */
  public static <R> ByteKind<R> ofBytes(String purpose, Class<R> referenceType) {
    return new ByteKind<>(of(purpose, referenceType, ValueCodec.bytes()));
  }

  /**
   * A kind for bytes sealed under a context the caller builds.
   *
   * @return a raw kind trusting any writer, with no previous contexts
   */
  public static RawKind raw() {
    return RAW;
  }

  /**
   * Adds a static context entry.
   *
   * @param key the entry's key; not blank, not {@code purpose}, not already declared
   * @param value the entry's value; not blank
   * @return the new kind
   * @throws IllegalArgumentException if the key or value is invalid, or the context is full
   */
  public Kind<R, V> context(String key, String value) {
    Objects.requireNonNull(value, VALUE);
    if (value.isBlank()) {
      throw new IllegalArgumentException(
          "kind '" + purpose + "': context '" + key + "' has a blank value");
    }
    return withEntry(new Fixed<>(key, value));
  }

  /**
   * Adds a context entry read from the reference. A function returning {@code null} or a blank
   * string is refused when the context is built.
   *
   * @param key the entry's key; not blank, not {@code purpose}, not already declared
   * @param value reads the entry's value from the reference
   * @return the new kind
   * @throws IllegalArgumentException if the key is invalid or the context is full
   */
  public Kind<R, V> context(String key, Function<R, String> value) {
    return withEntry(new Text<>(key, Objects.requireNonNull(value, VALUE)));
  }

  /**
   * Adds a context entry holding a UUID from the reference, in its standard lowercase form.
   *
   * @param key the entry's key; not blank, not {@code purpose}, not already declared
   * @param value reads the UUID from the reference; must not return {@code null}
   * @return the new kind
   * @throws IllegalArgumentException if the key is invalid or the context is full
   */
  public Kind<R, V> contextUuid(String key, Function<R, UUID> value) {
    return withEntry(new UuidEntry<>(key, Objects.requireNonNull(value, VALUE)));
  }

  /**
   * Adds a context entry holding a {@code long} from the reference, in decimal.
   *
   * @param key the entry's key; not blank, not {@code purpose}, not already declared
   * @param value reads the number from the reference
   * @return the new kind
   * @throws IllegalArgumentException if the key is invalid or the context is full
   */
  public Kind<R, V> contextLong(String key, ToLongFunction<R> value) {
    return withEntry(new LongEntry<>(key, Objects.requireNonNull(value, VALUE)));
  }

  /**
   * Adds a context entry holding an {@code int} from the reference, in decimal.
   *
   * @param key the entry's key; not blank, not {@code purpose}, not already declared
   * @param value reads the number from the reference
   * @return the new kind
   * @throws IllegalArgumentException if the key is invalid or the context is full
   */
  public Kind<R, V> contextInt(String key, ToIntFunction<R> value) {
    return withEntry(new IntEntry<>(key, Objects.requireNonNull(value, VALUE)));
  }

  /**
   * Declares the identities that write this kind: the writer signs as one of them, and readers
   * accept only them.
   *
   * @param identities the identity names, at least one, none blank or repeated
   * @return the new kind
   * @throws IllegalArgumentException if a writer rule is already declared or a name is invalid
   */
  public Kind<R, V> writtenBy(String... identities) {
    return withWriterRule(WriterRules.writtenBy(writerRule, purpose, identities));
  }

  /**
   * Declares that this kind's writer never signs. Readers still accept signed values from any
   * trusted writer.
   *
   * @return the new kind
   * @throws IllegalArgumentException if a writer rule is already declared
   */
  public Kind<R, V> unsigned() {
    return withWriterRule(WriterRules.unsigned(writerRule, purpose));
  }

  /**
   * Declares a context this kind's values were sealed under before. Earlier declarations are tried
   * first.
   *
   * @param previous builds the previous context from the reference; must not return {@code null}
   * @return the new kind
   */
  public Kind<R, V> previously(Function<R, Context> previous) {
    Objects.requireNonNull(previous, "previous");
    List<Function<R, Context>> functions = new ArrayList<>(this.previous);
    functions.add(previous);
    return new Kind<>(
        purpose,
        referenceType,
        codec,
        writerRule,
        entries,
        Collections.unmodifiableList(functions));
  }

  /**
   * The purpose, which names this kind in the context, errors, logs and metrics.
   *
   * @return the purpose
   */
  public String purpose() {
    return purpose;
  }

  /**
   * The reference class.
   *
   * @return the class of {@code R}
   */
  public Class<R> referenceType() {
    return referenceType;
  }

  /**
   * The codec.
   *
   * @return the codec that turns values into bytes and back
   */
  public ValueCodec<V> codec() {
    return codec;
  }

  /**
   * Who writes this kind's values.
   *
   * @return the writer rule
   */
  public WriterRule writerRule() {
    return writerRule;
  }

  /**
   * Whether any previous context is declared.
   *
   * @return {@code true} if {@link #previously(Function)} was called
   */
  public boolean hasPrevious() {
    return !previous.isEmpty();
  }

  /**
   * The context for a reference: {@code purpose} and every entry.
   *
   * @throws IllegalArgumentException naming the purpose and key if a function returns {@code null}
   *     or a blank string, or if the context exceeds what {@link Context} allows
   */
  Context contextFor(R ref) {
    Objects.requireNonNull(ref, "ref");
    Map<String, String> map = new LinkedHashMap<>();
    map.put(PURPOSE_KEY, purpose);
    for (Entry<R> entry : entries.values()) {
      map.put(entry.key(), entry.resolve(ref, purpose));
    }
    return Context.of(map);
  }

  /**
   * The previous contexts for a reference, in declaration order.
   *
   * @throws IllegalArgumentException naming the purpose if a function returns {@code null}
   */
  List<Context> previousContextsFor(R ref) {
    Objects.requireNonNull(ref, "ref");
    List<Context> contexts = new ArrayList<>(previous.size());
    for (Function<R, Context> function : previous) {
      Context context = function.apply(ref);
      if (context == null) {
        throw new IllegalArgumentException(
            "kind '" + purpose + "': a previous context function returned null");
      }
      contexts.add(context);
    }
    return List.copyOf(contexts);
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof Kind<?, ?> that
        && purpose.equals(that.purpose)
        && referenceType.equals(that.referenceType)
        && codec.equals(that.codec)
        && writerRule.equals(that.writerRule)
        && entries.equals(that.entries)
        && previous.equals(that.previous);
  }

  @Override
  public int hashCode() {
    return Objects.hash(purpose, referenceType, codec, writerRule, entries, previous);
  }

  /** Names the purpose; never prints a context value. */
  @Override
  public String toString() {
    return "Kind[" + purpose + "]";
  }

  private Kind<R, V> withEntry(Entry<R> entry) {
    String key = Objects.requireNonNull(entry.key(), "key");
    if (key.isBlank()) {
      throw new IllegalArgumentException("kind '" + purpose + "': context key must not be blank");
    }
    if (key.equals(PURPOSE_KEY)) {
      throw new IllegalArgumentException(
          "kind '" + purpose + "': 'purpose' is reserved for the kind's purpose");
    }
    if (entries.containsKey(key)) {
      throw new IllegalArgumentException(
          "kind '" + purpose + "' declares context '" + key + "' twice");
    }
    if (entries.size() + 2 > Context.MAX_ENTRIES) {
      throw new IllegalArgumentException(
          "kind '"
              + purpose
              + "' has more context entries than a context allows ("
              + Context.MAX_ENTRIES
              + ", including purpose)");
    }
    Map<String, Entry<R>> added = new LinkedHashMap<>(entries);
    added.put(key, entry);
    return new Kind<>(
        purpose, referenceType, codec, writerRule, Collections.unmodifiableMap(added), previous);
  }

  /** Refuses a purpose that is blank, unprintable, too long or {@code raw}, never echoing it. */
  private static void checkPurpose(String purpose) {
    if (purpose.isBlank()) {
      throw new IllegalArgumentException("kind purpose must not be blank");
    }
    if (!Identifiers.isPrintable(purpose)) {
      throw new IllegalArgumentException("kind purpose " + Identifiers.NOT_PRINTABLE);
    }
    if (purpose.getBytes(StandardCharsets.UTF_8).length > MAX_PURPOSE_BYTES) {
      throw new IllegalArgumentException(
          "kind purpose must be at most " + MAX_PURPOSE_BYTES + " bytes in UTF-8");
    }
    if (purpose.equals(RAW.label())) {
      throw new IllegalArgumentException("kind purpose must not be 'raw', which labels raw kinds");
    }
  }

  private Kind<R, V> withWriterRule(WriterRule rule) {
    return new Kind<>(purpose, referenceType, codec, rule, entries, previous);
  }

  private static IllegalArgumentException nullValue(String purpose, String key) {
    return new IllegalArgumentException(
        "kind '" + purpose + "': context '" + key + "' function returned null");
  }

  /**
   * One context entry. Each entry type is its own record, so the type takes part in equality, and
   * functions compare by identity.
   */
  private sealed interface Entry<R> {

    String key();

    /** The entry's value for a reference: never null or blank. */
    String resolve(R ref, String purpose);
  }

  private record Fixed<R>(String key, String value) implements Entry<R> {

    @Override
    public String resolve(R ref, String purpose) {
      return value;
    }
  }

  private record Text<R>(String key, Function<R, String> function) implements Entry<R> {

    @Override
    public String resolve(R ref, String purpose) {
      String value = function.apply(ref);
      if (value == null) {
        throw nullValue(purpose, key);
      }
      if (value.isBlank()) {
        throw new IllegalArgumentException(
            "kind '" + purpose + "': context '" + key + "' function returned a blank string");
      }
      return value;
    }
  }

  private record UuidEntry<R>(String key, Function<R, UUID> function) implements Entry<R> {

    @Override
    public String resolve(R ref, String purpose) {
      UUID value = function.apply(ref);
      if (value == null) {
        throw nullValue(purpose, key);
      }
      return value.toString();
    }
  }

  private record LongEntry<R>(String key, ToLongFunction<R> function) implements Entry<R> {

    @Override
    public String resolve(R ref, String purpose) {
      return Long.toString(function.applyAsLong(ref));
    }
  }

  private record IntEntry<R>(String key, ToIntFunction<R> function) implements Entry<R> {

    @Override
    public String resolve(R ref, String purpose) {
      return Integer.toString(function.applyAsInt(ref));
    }
  }
}
