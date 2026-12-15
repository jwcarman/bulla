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
import static org.assertj.core.api.Assertions.assertThat;
import static org.jwcarman.bulla.EngineFixtures.KEM_768;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.writer;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ConcurrencyTest {

  private static final int THREADS = 16;
  private static final int ROUNDS = 12;
  private static final long TIMEOUT_SECONDS = 120;

  @Test
  void sixteen_threads_seal_and_open_concurrently()
      throws InterruptedException, ExecutionException, TimeoutException {
    var bulla =
        builder()
            .key(ConfigFixtures.local("a"))
            .key(EngineFixtures.kem("kem", "ML-KEM-768-SHA256", KEM_768))
            .sealKeys("kem", "a")
            .signer(writer())
            .sealSigner("writer")
            .build();
    var sharedContext = Context.of("shared", "yes");
    byte[] sharedPlaintext = "shared".getBytes(UTF_8);
    byte[] shared = Ops.seal(bulla, sharedPlaintext, sharedContext).bytes();
    var start = new CountDownLatch(1);
    List<Callable<Integer>> tasks = new ArrayList<>();
    for (int t = 0; t < THREADS; t++) {
      String thread = Integer.toString(t);
      tasks.add(() -> {
        start.await();
        int successes = 0;
        for (int round = 0; round < ROUNDS; round++) {
          var ctx = Context.of("thread", thread, "round", Integer.toString(round));
          byte[] plaintext = ("value " + thread + "/" + round).getBytes(UTF_8);
          Opened<byte[]> own =
              Ops.open(bulla, Envelope.fromBytes(Ops.seal(bulla, plaintext, ctx).bytes()), ctx);
          Opened<byte[]> common = Ops.open(bulla, Envelope.fromBytes(shared), sharedContext);
          if (Arrays.equals(own.value(), plaintext)
              && Arrays.equals(common.value(), sharedPlaintext)
              && own.staleness() instanceof Staleness.Current
              && own.openedBy().keyName().equals("kem")
              && own.provenance() instanceof Provenance.Signed) {
            successes++;
          }
        }
        return successes;
      });
    }

    ExecutorService pool = Executors.newFixedThreadPool(THREADS);
    try {
      List<Future<Integer>> futures = tasks.stream().map(pool::submit).toList();
      start.countDown();
      List<Integer> results = new ArrayList<>();
      for (Future<Integer> future : futures) {
        results.add(future.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
      }

      assertThat(results).hasSize(THREADS).containsOnly(ROUNDS);
    } finally {
      pool.shutdownNow();
    }
  }
}
