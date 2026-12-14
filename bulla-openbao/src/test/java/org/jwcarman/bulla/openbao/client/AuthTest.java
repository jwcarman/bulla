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
package org.jwcarman.bulla.openbao.client;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.net.ConnectException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class AuthTest {

  private static final String ROLE_ID = "role-id-value";
  private static final String SECRET_ID = "secret-id-value";
  private static final String JWT = "eyJhbGciOiJSUzI1NiJ9.service-account.jwt";
  private static final String APPROLE_LOGIN = "/v1/auth/approle/login";
  private static final String KUBERNETES_LOGIN = "/v1/auth/kubernetes/login";

  @TempDir Path dir;

  private final MutableClock clock = new MutableClock(Instant.parse("2026-12-13T00:00:00Z"));
  private final FakeTransit bao =
      new FakeTransit(clock).key("bulla").appRole(ROLE_ID, SECRET_ID).kubernetesRole("app", JWT);

  /** The token source a client of {@link FakeTransit#ADDRESS} makes from these settings. */
  private static TokenSource auth(Map<String, String> settings) {
    var mount = settings.get("auth-mount");
    var auth =
        switch (settings.get("auth")) {
          case "token" ->
              settings.containsKey("token")
                  ? Auth.token(settings.get("token"))
                  : Auth.tokenFile(Path.of(settings.get("token-file")));
          case "approle" ->
              settings.containsKey("secret-id")
                  ? Auth.appRole(
                      mount == null ? Auth.APPROLE_MOUNT : mount,
                      settings.get("role-id"),
                      settings.get("secret-id"))
                  : Auth.appRoleSecretIdFile(
                      mount == null ? Auth.APPROLE_MOUNT : mount,
                      settings.get("role-id"),
                      Path.of(settings.get("secret-id-file")));
          default ->
              Auth.kubernetes(
                  mount == null ? Auth.KUBERNETES_MOUNT : mount,
                  settings.get("role"),
                  Path.of(
                      settings.getOrDefault(
                          "service-account-token-file", Auth.KUBERNETES_JWT_FILE.toString())));
        };
    var headers = new LinkedHashMap<String, String>();
    if (settings.containsKey("namespace")) {
      headers.put(OpenBaoClient.NAMESPACE_HEADER, settings.get("namespace"));
    }
    headers.put("Content-Type", "application/json");
    return auth.source(URI.create(FakeTransit.ADDRESS), headers);
  }

  private static TokenSource appRole() {
    return auth(Map.of("auth", "approle", "role-id", ROLE_ID, "secret-id", SECRET_ID));
  }

  private Path write(String name, String content) throws IOException {
    return Files.writeString(dir.resolve(name), content, UTF_8);
  }

  @Nested
  class Token {

    @Test
    void a_configured_token_is_used_as_is() {
      var auth = auth(Map.of("auth", "token", "token", "s.configured"));

      assertThat(auth.token(bao, clock)).isEqualTo("s.configured");
      assertThat(bao.requests()).isEmpty();
    }

    @Test
    void a_token_file_is_read_and_trimmed() throws IOException {
      var file = write("token", "  s.from-file\n");
      var auth = auth(Map.of("auth", "token", "token-file", file.toString()));

      assertThat(auth.token(bao, clock)).isEqualTo("s.from-file");
    }

    @Test
    void token_file_reread_when_changed() throws IOException {
      var file = write("token", "s.first\n");
      var auth = auth(Map.of("auth", "token", "token-file", file.toString()));
      var first = auth.token(bao, clock);
      write("token", "s.second\n");
      Files.setLastModifiedTime(file, FileTime.from(Instant.parse("2030-01-01T00:00:00Z")));

      assertThat(first).isEqualTo("s.first");
      assertThat(auth.token(bao, clock)).isEqualTo("s.second");
    }

    @Test
    void token_file_not_reread_while_its_modification_time_is_unchanged() throws IOException {
      var file = write("token", "s.first\n");
      var stamp = FileTime.from(Instant.parse("2029-01-01T00:00:00Z"));
      Files.setLastModifiedTime(file, stamp);
      var auth = auth(Map.of("auth", "token", "token-file", file.toString()));
      auth.token(bao, clock);
      write("token", "s.second\n");
      Files.setLastModifiedTime(file, stamp);

      assertThat(auth.token(bao, clock)).isEqualTo("s.first");
    }

    @Test
    void invalidating_the_token_rereads_the_file() throws IOException {
      var file = write("token", "s.first\n");
      var stamp = FileTime.from(Instant.parse("2029-01-01T00:00:00Z"));
      Files.setLastModifiedTime(file, stamp);
      var auth = auth(Map.of("auth", "token", "token-file", file.toString()));
      var first = auth.token(bao, clock);
      write("token", "s.second\n");
      Files.setLastModifiedTime(file, stamp);
      auth.invalidate(first, clock);

      assertThat(auth.token(bao, clock)).isEqualTo("s.second");
    }

    @Test
    void invalidating_a_configured_token_changes_nothing() {
      var auth = auth(Map.of("auth", "token", "token", "s.configured"));
      auth.invalidate("s.configured", clock);

      assertThat(auth.token(bao, clock)).isEqualTo("s.configured");
    }

    @Test
    void a_missing_token_file_is_service_unavailable() {
      var missing = dir.resolve("missing").toString();
      var auth = auth(Map.of("auth", "token", "token-file", missing));

      assertThatThrownBy(() -> auth.token(bao, clock))
          .isInstanceOfSatisfying(
              OpenBaoAuthException.class, e -> assertThat(e.retryable()).isTrue());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " \n", "s.with space", "s.\u0007bell", "s.caf" + (char) 0xE9})
    void an_empty_or_unprintable_token_file_is_service_unavailable(String content)
        throws IOException {
      var file = write("token", content);
      var auth = auth(Map.of("auth", "token", "token-file", file.toString()));

      assertThatThrownBy(() -> auth.token(bao, clock))
          .isInstanceOfSatisfying(
              OpenBaoAuthException.class, e -> assertThat(e.retryable()).isTrue())
          .satisfies(e -> assertThat(messages(e)).doesNotContain("with", "bell", "caf"));
    }
  }

  @Nested
  class AppRole {

    @Test
    void logs_in_with_role_id_and_secret_id() {
      var token = appRole().token(bao, clock);

      assertThat(bao.issuedTokens()).containsExactly(token);
      assertThat(bao.requests())
          .singleElement()
          .satisfies(r -> {
            assertThat(r.method()).isEqualTo("POST");
            assertThat(r.uri()).hasToString(FakeTransit.ADDRESS + APPROLE_LOGIN);
            assertThat(r.headers()).containsExactly(Map.entry("Content-Type", "application/json"));
            assertThat(r.body())
                .isEqualTo("{\"role_id\":\"" + ROLE_ID + "\",\"secret_id\":\"" + SECRET_ID + "\"}");
          });
    }

    @Test
    void approle_login_cached_and_renewed_before_expiry() {
      bao.leaseSeconds(3600);
      var auth = appRole();
      var first = auth.token(bao, clock);
      clock.advance(Duration.ofSeconds(3569));
      var cached = auth.token(bao, clock);
      clock.advance(Duration.ofSeconds(1));
      var renewed = auth.token(bao, clock);

      assertThat(cached).isEqualTo(first);
      assertThat(renewed).isNotEqualTo(first);
      assertThat(bao.logins()).isEqualTo(2);
    }

    @Test
    void a_token_without_a_lease_is_never_renewed() {
      bao.leaseSeconds(0);
      var auth = appRole();
      var first = auth.token(bao, clock);
      clock.advance(Duration.ofDays(3650));

      assertThat(auth.token(bao, clock)).isEqualTo(first);
      assertThat(bao.logins()).isEqualTo(1);
    }

    @Test
    void a_lease_shorter_than_the_margin_logs_in_every_time() {
      bao.leaseSeconds(20);
      var auth = appRole();
      auth.token(bao, clock);
      auth.token(bao, clock);

      assertThat(bao.logins()).isEqualTo(2);
    }

    @Test
    void invalidating_a_token_30_seconds_old_forces_a_new_login() {
      var auth = appRole();
      var first = auth.token(bao, clock);
      clock.advance(Duration.ofSeconds(30));
      auth.invalidate(first, clock);
      var second = auth.token(bao, clock);

      assertThat(second).isNotEqualTo(first);
      assertThat(bao.logins()).isEqualTo(2);
    }

    @Test
    void invalidating_a_younger_token_keeps_it_so_a_policy_denial_costs_no_logins() {
      var auth = appRole();
      var first = auth.token(bao, clock);
      clock.advance(Duration.ofSeconds(29));
      auth.invalidate(first, clock);

      assertThat(auth.token(bao, clock)).isEqualTo(first);
      assertThat(bao.logins()).isEqualTo(1);
    }

    @Test
    void concurrent_callers_share_one_login() {
      var auth = appRole();
      var threads = 16;
      var start = new CountDownLatch(1);
      var tokens = new ConcurrentLinkedQueue<String>();
      try (var pool = Executors.newFixedThreadPool(threads)) {
        for (int i = 0; i < threads; i++) {
          pool.execute(() -> {
            awaitQuietly(start);
            tokens.add(auth.token(bao, clock));
          });
        }
        start.countDown();
      }

      assertThat(tokens).hasSize(threads).containsOnly(tokens.peek());
      assertThat(bao.logins()).isEqualTo(1);
    }

    @Test
    void credentials_echoed_in_a_login_error_are_redacted() {
      var echo = "{\"errors\":[\"bad role " + ROLE_ID + " or secret " + SECRET_ID + "\"]}";
      bao.script(APPROLE_LOGIN, 400, echo);
      var auth = appRole();

      assertThatThrownBy(() -> auth.token(bao, clock))
          .isInstanceOfSatisfying(
              OpenBaoAuthException.class, e -> assertThat(e.retryable()).isFalse())
          .satisfies(e ->
              assertThat(messages(e)).doesNotContain(SECRET_ID, ROLE_ID).contains("[redacted]"));
    }

    @Test
    void invalidating_another_token_keeps_the_current_one() {
      var auth = appRole();
      var first = auth.token(bao, clock);
      auth.invalidate("s.stale", clock);

      assertThat(auth.token(bao, clock)).isEqualTo(first);
      assertThat(bao.logins()).isEqualTo(1);
    }

    @Test
    void invalidating_before_any_login_is_harmless() {
      var auth = appRole();
      auth.invalidate("s.any", clock);

      assertThat(bao.logins()).isZero();
    }

    @Test
    void secret_id_file_is_read_at_each_login() throws IOException {
      bao.leaseSeconds(0).appRole("role-2", "secret-2");
      var file = write("secret-id", SECRET_ID + "\n");
      var auth =
          auth(Map.of("auth", "approle", "role-id", "role-2", "secret-id-file", file.toString()));
      write("secret-id", "secret-2\n");
      var token = auth.token(bao, clock);

      assertThat(token).startsWith("s.fake-");
      assertThat(bao.requests().getFirst().body()).contains("secret-2");
    }

    @Test
    void a_missing_secret_id_file_is_service_unavailable() {
      var missing = dir.resolve("missing").toString();
      var auth = auth(Map.of("auth", "approle", "role-id", ROLE_ID, "secret-id-file", missing));

      assertThatThrownBy(() -> auth.token(bao, clock))
          .isInstanceOfSatisfying(
              OpenBaoAuthException.class, e -> assertThat(e.retryable()).isTrue());
      assertThat(bao.requests()).isEmpty();
    }

    @Test
    void a_custom_auth_mount_and_the_namespace_are_used() {
      bao.namespace("team-a/").script("/v1/auth/team/approle/login", 200, loginBody("s.t", 60));
      var auth =
          auth(
              Map.of(
                  "auth", "approle",
                  "role-id", ROLE_ID,
                  "secret-id", SECRET_ID,
                  "auth-mount", "team/approle",
                  "namespace", "team-a/"));

      assertThat(auth.token(bao, clock)).isEqualTo("s.t");
      assertThat(bao.requests())
          .singleElement()
          .satisfies(r -> {
            assertThat(r.uri()).hasToString(FakeTransit.ADDRESS + "/v1/auth/team/approle/login");
            assertThat(r.headers()).containsEntry("X-Vault-Namespace", "team-a/");
          });
    }

    @Test
    void a_refused_login_is_key_unusable() {
      var auth = auth(Map.of("auth", "approle", "role-id", ROLE_ID, "secret-id", "wrong"));

      assertThatThrownBy(() -> auth.token(bao, clock))
          .isInstanceOfSatisfying(
              OpenBaoAuthException.class, e -> assertThat(e.retryable()).isFalse());
    }

    @ParameterizedTest
    @ValueSource(ints = {429, 500, 503})
    void a_login_failing_with_a_non_4xx_status_is_service_unavailable(int status) {
      bao.script(APPROLE_LOGIN, status, "{\"errors\":[\"busy\"]}");
      var auth = appRole();

      assertThatThrownBy(() -> auth.token(bao, clock))
          .isInstanceOfSatisfying(
              OpenBaoAuthException.class, e -> assertThat(e.retryable()).isTrue());
    }

    @Test
    void a_login_connection_error_is_service_unavailable() {
      bao.fail(APPROLE_LOGIN, new ConnectException("refused"));
      var auth = appRole();

      assertThatThrownBy(() -> auth.token(bao, clock))
          .isInstanceOfSatisfying(
              OpenBaoAuthException.class, e -> assertThat(e.retryable()).isTrue())
          .hasCauseInstanceOf(ConnectException.class);
    }

    @Test
    void a_failed_login_is_retried_on_the_next_call() {
      bao.fail(APPROLE_LOGIN, new ConnectException("refused"));
      var auth = appRole();
      try {
        auth.token(bao, clock);
      } catch (OpenBaoAuthException _) {
        bao.heal(APPROLE_LOGIN);
      }

      assertThat(auth.token(bao, clock)).startsWith("s.fake-");
    }

    static Stream<Arguments> malformedLogins() {
      return Stream.of(
          Arguments.of("not JSON", "<html>"),
          Arguments.of("no auth", "{\"data\":null}"),
          Arguments.of("auth is null", "{\"auth\":null}"),
          Arguments.of("no client_token", "{\"auth\":{\"lease_duration\":60}}"),
          Arguments.of("empty client_token", loginBody("", 60)),
          Arguments.of("client_token with a space", loginBody("s.a b", 60)),
          Arguments.of("non-ASCII client_token", loginBody("s.caf" + (char) 0xE9, 60)),
          Arguments.of("no lease_duration", "{\"auth\":{\"client_token\":\"s.x\"}}"),
          Arguments.of(
              "string lease_duration",
              "{\"auth\":{\"client_token\":\"s.x\",\"lease_duration\":\"60\"}}"),
          Arguments.of("negative lease_duration", loginBody("s.x", -1)),
          Arguments.of("huge lease_duration", loginBody("s.x", 1L + Integer.MAX_VALUE)));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("malformedLogins")
    void a_malformed_login_response_is_service_unavailable(String name, String body) {
      bao.script(APPROLE_LOGIN, 200, body);
      var auth = appRole();

      assertThatThrownBy(() -> auth.token(bao, clock))
          .as(name)
          .isInstanceOfSatisfying(
              OpenBaoAuthException.class, e -> assertThat(e.retryable()).isTrue())
          .hasMessageNotContaining("s.x");
    }

    @Test
    void a_204_login_without_a_body_is_service_unavailable() {
      bao.script(APPROLE_LOGIN, 204, "");
      var auth = appRole();

      assertThatThrownBy(() -> auth.token(bao, clock))
          .isInstanceOfSatisfying(
              OpenBaoAuthException.class, e -> assertThat(e.retryable()).isTrue());
    }
  }

  @Nested
  class Kubernetes {

    @Test
    void logs_in_with_the_role_and_the_service_account_jwt() throws IOException {
      var file = write("sa-token", JWT + "\n");
      var auth =
          auth(
              Map.of("auth", "kubernetes", "role", "app", "service-account-token-file", file + ""));
      var token = auth.token(bao, clock);

      assertThat(bao.issuedTokens()).containsExactly(token);
      assertThat(bao.requests())
          .singleElement()
          .satisfies(r -> {
            assertThat(r.uri()).hasToString(FakeTransit.ADDRESS + KUBERNETES_LOGIN);
            assertThat(r.body()).isEqualTo("{\"role\":\"app\",\"jwt\":\"" + JWT + "\"}");
          });
    }

    @Test
    void the_standard_service_account_token_path_is_the_default_file() {
      assertThat(Path.of("/var/run/secrets/kubernetes.io/serviceaccount/token"))
          .isEqualTo(Auth.KUBERNETES_JWT_FILE);
    }

    @Test
    void the_jwt_is_reread_at_each_login() throws IOException {
      bao.leaseSeconds(20).kubernetesRole("app", "jwt-2");
      var file = write("sa-token", JWT);
      var auth =
          auth(
              Map.of("auth", "kubernetes", "role", "app", "service-account-token-file", file + ""));
      write("sa-token", "jwt-2");

      assertThat(auth.token(bao, clock)).startsWith("s.fake-");
      assertThat(bao.requests().getFirst().body()).contains("jwt-2");
    }

    @Test
    void invalidating_the_current_token_forces_a_new_login() throws IOException {
      var file = write("sa-token", JWT);
      var auth =
          auth(
              Map.of("auth", "kubernetes", "role", "app", "service-account-token-file", file + ""));
      var first = auth.token(bao, clock);
      clock.advance(Duration.ofSeconds(30));
      auth.invalidate(first, clock);

      assertThat(auth.token(bao, clock)).isNotEqualTo(first);
      assertThat(bao.logins()).isEqualTo(2);
    }

    @Test
    void a_missing_jwt_file_is_service_unavailable() {
      var missing = dir.resolve("missing").toString();
      var auth =
          auth(Map.of("auth", "kubernetes", "role", "app", "service-account-token-file", missing));

      assertThatThrownBy(() -> auth.token(bao, clock))
          .isInstanceOfSatisfying(
              OpenBaoAuthException.class, e -> assertThat(e.retryable()).isTrue());
    }

    @Test
    void a_refused_login_is_key_unusable() throws IOException {
      var file = write("sa-token", "not-the-jwt");
      var auth =
          auth(
              Map.of("auth", "kubernetes", "role", "app", "service-account-token-file", file + ""));

      assertThatThrownBy(() -> auth.token(bao, clock))
          .isInstanceOfSatisfying(
              OpenBaoAuthException.class, e -> assertThat(e.retryable()).isFalse());
    }
  }

  @Nested
  class Secrets {

    @Test
    void to_string_never_shows_secrets() throws IOException {
      var file = write("token", "s.file-token");
      var configured = auth(Map.of("auth", "token", "token", "s.configured-token"));
      var fromFile = auth(Map.of("auth", "token", "token-file", file.toString()));
      var approle = appRole();
      var kubernetes = auth(Map.of("auth", "kubernetes", "role", "app"));
      configured.token(bao, clock);
      fromFile.token(bao, clock);
      approle.token(bao, clock);

      assertThat(Stream.of(configured, fromFile, approle, kubernetes).map(Object::toString))
          .allSatisfy(text ->
              assertThat(text)
                  .doesNotContain("s.configured-token", "s.file-token", SECRET_ID, "s.fake-")
                  .doesNotContain(ROLE_ID));
    }
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await();
    } catch (InterruptedException _) {
      Thread.currentThread().interrupt();
    }
  }

  /** Every message in the cause chain, joined. */
  static String messages(Throwable e) {
    var text = new StringBuilder();
    for (var t = e; t != null; t = t.getCause()) {
      text.append(t).append('\n');
    }
    return text.toString();
  }

  static String loginBody(String token, long lease) {
    return "{\"auth\":{\"client_token\":\""
        + token
        + "\",\"lease_duration\":"
        + lease
        + ",\"renewable\":true}}";
  }
}
