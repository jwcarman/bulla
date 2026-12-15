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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Provenance;
import org.jwcarman.bulla.Sealer;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Both applications end to end, against a real OpenBao set up by this module's own
 * GenerateKeys.java and openbao-init.sh, each application with its own token, sharing one store.
 */
@Testcontainers
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class PqIntakeTest {

  private static final String KID = "submissions-2026";
  private static final String SID = "intake-2026";
  private static final String DEPLOYMENT = "pq-intake";
  private static final String SUBMISSIONS = "/submissions";
  private static final String SUBMISSION = "/submissions/{id}";
  private static final String ACTUATOR = "/actuator/bulla";
  private static final String MODE = "$.header.mode";
  private static final String REFUSAL = "envelope could not be opened";
  private static final String PERMISSION_DENIED = "permission denied";
  private static final String INTAKE_SECRET = "pq-intake/intake";
  private static final String READER_SECRET = "pq-intake/reader";
  private static final String TEXT = "Water main leaking under 4th and Elm since Monday";

  /**
   * The submission kind as a forger who doesn't sign would declare it: the same purpose and
   * context, so its envelopes are bound exactly as the intake's are, but unsigned.
   */
  private static final Kind<Long, String> UNSIGNED_SUBMISSION =
      Kind.ofString(SubmissionStore.SUBMISSION.purpose(), Long.class)
          .contextLong("submission", Long::longValue)
          .unsigned();

  @Container static final OpenBaoContainer OPENBAO = new OpenBaoContainer();

  @TempDir static Path keys;
  @TempDir static Path store;

  private static Map<String, String> intakeKeys;
  private static Map<String, String> readerKeys;
  private static ConfigurableApplicationContext intake;
  private static ConfigurableApplicationContext reader;

  @BeforeAll
  static void generateKeysInitOpenBaoAndStartBoth() throws IOException, InterruptedException {
    Keys.generate(keys);
    var init = OPENBAO.init(keys);
    assertThat(init.getExitCode()).as(init.getStderr()).isZero();
    intakeKeys = Keys.read(keys.resolve("intake.json"));
    readerKeys = Keys.read(keys.resolve("reader.json"));
    intake = Apps.intake(OPENBAO.address(), OpenBaoContainer.INTAKE_TOKEN, store);
    reader = Apps.reader(OPENBAO.address(), OpenBaoContainer.READER_TOKEN, store);
  }

  @AfterAll
  static void stop() {
    intake.close();
    reader.close();
  }

  private static long submit(String text) {
    return submit(Apps.http(intake), text);
  }

  private static long submit(RestTestClient http, String text) {
    var receipt =
        http.post()
            .uri(SUBMISSIONS)
            .contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("text", text))
            .exchange()
            .expectStatus()
            .isCreated()
            .returnResult(Receipt.class)
            .getResponseBody();
    assertThat(receipt).isNotNull();
    return receipt.id();
  }

  private static String stored(long id) throws IOException {
    return Files.readString(store.resolve(id + ".bulla"), UTF_8);
  }

  /** What the reader answers for a submission it refuses to open. */
  private static Refusal refused(long id) {
    return Apps.http(reader)
        .get()
        .uri(SUBMISSION, id)
        .exchange()
        .expectStatus()
        .isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT)
        .returnResult(Refusal.class)
        .getResponseBody();
  }

  /** Someone holding the ML-KEM public key, which is not secret, and nothing else. */
  private static KeyConfig publicKeyOnly() {
    return KeyConfig.mlKemWriterOnly(
        "submissions", KeyAlgs.ML_KEM_768, KID, intakeKeys.get(Keys.KEM_PUBLIC));
  }

  /** A forger that seals with the public key and signs, as "intake", with a key of its own. */
  private static long forgeSignedBy(Identity signer) throws IOException {
    var forger =
        Bulla.builder()
            .deployment(DEPLOYMENT)
            .key(publicKeyOnly())
            .signer(signer)
            .sealSigner("intake")
            .build();
    return forge(forger.sealer(SubmissionStore.SUBMISSION));
  }

  private static long forge(Sealer<Long, String> forger) throws IOException {
    var forgery = new SubmissionStore(store);
    return forgery.add(id -> forger.seal(id, TEXT).text());
  }

  record Receipt(long id) {}

  record Read(long id, String text, Provenance.Signed writer) {}

  record Refusal(String error) {}

  @Nested
  class The_intake {

    @Test
    void stores_each_submission_sealed_in_text_form() throws IOException {
      long id = submit(TEXT);

      var header = Envelope.fromText(stored(id)).header();

      assertThat(stored(id)).startsWith("bulla1.").doesNotContain(TEXT);
      assertThat(header.slots())
          .singleElement()
          .satisfies(slot -> {
            assertThat(slot.alg()).isEqualTo("ML-KEM-768-SHA256");
            assertThat(slot.kid()).isEqualTo(KID);
          });
      assertThat(header.signer())
          .hasValueSatisfying(signer -> {
            assertThat(signer.sid()).isEqualTo(SID);
            assertThat(signer.sigAlg()).isEqualTo("ML-DSA-65");
          });
    }

    @Test
    void can_not_open_what_it_wrote() throws IOException {
      long id = submit(TEXT);
      Envelope envelope = Envelope.fromText(stored(id));
      var opener = intake.getBean(Bulla.class).opener(SubmissionStore.SUBMISSION);

      assertThatThrownBy(() -> opener.open(id, envelope))
          .isInstanceOf(KeyUnusableException.class)
          .hasMessage("key 'submissions' is unusable");
    }

    @Test
    void has_no_endpoint_that_reads() {
      long id = submit(TEXT);

      Apps.http(intake).get().uri(SUBMISSION, id).exchange().expectStatus().isNotFound();
    }

    @Test
    void is_a_sealing_service() {
      Apps.http(intake)
          .get()
          .uri(ACTUATOR)
          .exchange()
          .expectStatus()
          .isOk()
          .expectBody()
          .jsonPath(MODE)
          .isEqualTo("sealing");
    }

    @Test
    void numbers_submissions_one_after_another() {
      long first = submit(TEXT);
      long second = submit(TEXT);

      assertThat(second).isEqualTo(first + 1);
    }

    @Test
    void refuses_a_blank_submission() {
      var http = Apps.http(intake);

      for (Map<String, String> body : List.of(Map.of("text", " "), Map.<String, String>of())) {
        http.post()
            .uri(SUBMISSIONS)
            .contentType(MediaType.APPLICATION_JSON)
            .body(body)
            .exchange()
            .expectStatus()
            .isBadRequest();
      }
    }
  }

  @Nested
  class The_reader {

    @Test
    void opens_what_the_intake_signed() {
      long id = submit(TEXT);

      var read =
          Apps.http(reader)
              .get()
              .uri(SUBMISSION, id)
              .exchange()
              .expectStatus()
              .isOk()
              .returnResult(Read.class)
              .getResponseBody();

      assertThat(read)
          .isEqualTo(new Read(id, TEXT, new Provenance.Signed("intake", SID, "ML-DSA-65")));
    }

    @Test
    void answers_404_for_a_submission_that_is_not_there() {
      Apps.http(reader).get().uri(SUBMISSION, 999_999).exchange().expectStatus().isNotFound();
    }

    @Test
    void is_open_only_and_can_not_seal() {
      var bulla = reader.getBean(Bulla.class);

      assertThatThrownBy(() -> bulla.sealer(SubmissionStore.SUBMISSION))
          .isInstanceOf(ConfigurationException.class)
          .hasMessage(
              "kind 'pq-intake.submission': a sealer cannot be created on an open-only Bulla");
      Apps.http(reader)
          .get()
          .uri(ACTUATOR)
          .exchange()
          .expectStatus()
          .isOk()
          .expectBody()
          .jsonPath(MODE)
          .isEqualTo("open-only");
    }

    @Test
    void refuses_an_unsigned_envelope_from_a_forger_holding_the_public_key() throws IOException {
      var forger =
          Bulla.builder().key(publicKeyOnly().withSignatures(SignaturePolicy.OPTIONAL)).build();
      long id = forge(forger.sealer(UNSIGNED_SUBMISSION));

      assertThat(refused(id)).isEqualTo(new Refusal(REFUSAL));
    }

    @Test
    void refuses_an_envelope_signed_by_anyone_but_the_intake()
        throws GeneralSecurityException, IOException {
      var strangers = List.of(Keys.stranger("mallory-2026"), Keys.stranger(SID));

      for (Identity stranger : strangers) {
        long id = forgeSignedBy(stranger);
        assertThat(refused(id))
            .as(stranger.keys().getFirst().sid())
            .isEqualTo(new Refusal(REFUSAL));
      }
    }

    @Test
    void refuses_a_submission_copied_onto_another_record() throws IOException {
      long a = submit(TEXT);
      var copier = new SubmissionStore(store);
      String envelope = stored(a);
      long b = copier.add(id -> envelope);

      assertThat(refused(b)).isEqualTo(new Refusal(REFUSAL));
    }
  }

  @Nested
  class Keys_in_openbao {

    @Test
    void each_application_holds_only_its_half_of_each_key_pair() {
      assertThat(intakeKeys)
          .containsOnlyKeys(Keys.KEM_PUBLIC, Keys.SIGNER_PUBLIC, Keys.SIGNER_PRIVATE);
      assertThat(readerKeys)
          .containsOnlyKeys(Keys.KEM_PUBLIC, Keys.KEM_PRIVATE, Keys.SIGNER_PUBLIC)
          .containsEntry(Keys.KEM_PUBLIC, intakeKeys.get(Keys.KEM_PUBLIC))
          .containsEntry(Keys.SIGNER_PUBLIC, intakeKeys.get(Keys.SIGNER_PUBLIC));
    }

    @Test
    void neither_token_can_read_the_other_applications_secret()
        throws IOException, InterruptedException {
      var intakeReadsReader = OPENBAO.kvGet(OpenBaoContainer.INTAKE_TOKEN, READER_SECRET);
      var readerReadsIntake = OPENBAO.kvGet(OpenBaoContainer.READER_TOKEN, INTAKE_SECRET);

      for (var result : List.of(intakeReadsReader, readerReadsIntake)) {
        assertThat(result.getExitCode()).isNotZero();
        assertThat(result.getStderr()).contains(PERMISSION_DENIED);
      }
    }

    @Test
    void each_token_reads_its_own_secret() throws IOException, InterruptedException {
      var intakeRead =
          OPENBAO.kvGet(
              OpenBaoContainer.INTAKE_TOKEN, INTAKE_SECRET, "-field=" + Keys.SIGNER_PUBLIC);
      var readerRead =
          OPENBAO.kvGet(OpenBaoContainer.READER_TOKEN, READER_SECRET, "-field=" + Keys.KEM_PUBLIC);

      assertThat(intakeRead.getStdout()).isEqualTo(intakeKeys.get(Keys.SIGNER_PUBLIC));
      assertThat(readerRead.getStdout()).isEqualTo(readerKeys.get(Keys.KEM_PUBLIC));
    }

    @Test
    void the_intake_pointed_at_the_readers_secret_fails_startup_with_403() {
      var address = OPENBAO.address();

      var failure =
          catchThrowable(() ->
              Apps.intake(
                  address,
                  OpenBaoContainer.INTAKE_TOKEN,
                  store,
                  "--spring.config.import=vault://secret/" + READER_SECRET));

      assertThat(failure)
          .hasMessageStartingWith("Status 403 Forbidden [secret/data/pq-intake/reader]")
          .hasMessageContaining(PERMISSION_DENIED);
    }

    @Test
    void the_init_step_is_safe_to_run_again() throws IOException, InterruptedException {
      var again = OPENBAO.init(keys);

      assertThat(again.getExitCode()).as(again.getStderr()).isZero();
      assertThat(again.getStdout())
          .contains(
              "KV secret/pq-intake/intake already exists; keeping it",
              "Token for intake already exists; keeping it",
              "KV secret/pq-intake/reader already exists; keeping it",
              "Token for reader already exists; keeping it");
    }
  }

  /** The failures README.md lists under "If it doesn't work". */
  @Nested
  class If_it_does_not_work {

    @Test
    void an_unknown_token_fails_startup_with_403() {
      var address = OPENBAO.address();

      var failure = catchThrowable(() -> Apps.intake(address, "not-a-token", store));

      assertThat(failure)
          .hasMessage("Status 403 Forbidden [secret/pq-intake/intake]: permission denied");
    }

    @Test
    void the_other_applications_token_fails_startup_with_403() {
      var address = OPENBAO.address();

      var failure =
          catchThrowable(() -> Apps.reader(address, OpenBaoContainer.INTAKE_TOKEN, store));

      assertThat(failure)
          .hasMessageStartingWith("Status 403 Forbidden [secret/data/pq-intake/reader]")
          .hasMessageContaining(PERMISSION_DENIED);
    }

    @Test
    void an_unreachable_openbao_fails_startup_naming_the_secret() throws IOException {
      int closedPort;
      try (var socket = new ServerSocket(0)) {
        closedPort = socket.getLocalPort();
      }
      var address = "http://127.0.0.1:" + closedPort;

      var failure =
          catchThrowable(() -> Apps.intake(address, OpenBaoContainer.INTAKE_TOKEN, store));

      assertThat(failure)
          .hasMessageContaining("Cannot determine MountInfo for path 'secret/pq-intake/intake'")
          .rootCause()
          .hasMessageContaining("Connection refused");
    }
  }

  @Nested
  class Configuration {

    @Test
    void holds_no_key_material() throws IOException {
      List<String> generated = new ArrayList<>(intakeKeys.values());
      generated.addAll(readerKeys.values());

      for (String file : List.of("intake.yml", "reader.yml")) {
        var yaml = new ClassPathResource(file).getContentAsString(UTF_8);
        assertThat(yaml).as(file).doesNotContain("secret:");
        assertThat(yaml.lines().filter(line -> line.contains("-key:")))
            .as(file)
            .isNotEmpty()
            .allSatisfy(line -> assertThat(line).contains("${intake-signer."));
        assertThat(generated)
            .isNotEmpty()
            .allSatisfy(value -> assertThat(yaml).doesNotContain(value));
      }
    }
  }

  @Nested
  @ExtendWith(OutputCaptureExtension.class)
  class Logs {

    @Test
    void never_hold_key_material_or_a_submission(CapturedOutput output) {
      var secret = "Report of a gas smell at the depot";
      var address = OPENBAO.address();
      try (var loggingIntake =
              Apps.intake(
                  address,
                  OpenBaoContainer.INTAKE_TOKEN,
                  store,
                  "--logging.level.org.jwcarman.bulla=TRACE");
          var loggingReader =
              Apps.reader(
                  address,
                  OpenBaoContainer.READER_TOKEN,
                  store,
                  "--logging.level.org.jwcarman.bulla=TRACE")) {
        long id = submit(Apps.http(loggingIntake), secret);
        Apps.http(loggingReader).get().uri(SUBMISSION, id).exchange().expectStatus().isOk();
      }

      assertThat(output)
          .contains(
              "Bulla configuration: deployment 'pq-intake', mode open-only",
              "Bulla configuration: deployment 'pq-intake', mode sealing");
      assertThat(output.getAll()).doesNotContain(secret);
      assertThat(forms(intakeKeys))
          .allSatisfy(form -> assertThat(output.getAll()).doesNotContain(form));
      assertThat(forms(readerKeys))
          .allSatisfy(form -> assertThat(output.getAll()).doesNotContain(form));
    }

    /** Each key as stored, and its bytes in hex, either case. */
    private static List<String> forms(Map<String, String> generated) {
      List<String> forms = new ArrayList<>();
      for (String value : generated.values()) {
        String hex = HexFormat.of().formatHex(Base64.getDecoder().decode(value));
        forms.addAll(List.of(value, hex, hex.toUpperCase(Locale.ROOT)));
      }
      return forms;
    }
  }
}
