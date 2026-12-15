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

import java.util.List;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.HeaderView;

/**
 * What a stored envelope's header says, read with {@link Envelope#header()} and without any key: no
 * key material and no plaintext. Like the header it comes from, it is unauthenticated until the
 * envelope is opened, which {@code authenticated: false} says in the JSON.
 *
 * @param id the record
 * @param format the text form's version prefix
 * @param headerVersion the header layout version
 * @param dataVersion the data format version
 * @param cipher the data cipher
 * @param frameSize the plaintext bytes per body frame
 * @param slots the key slots, primary first
 * @param writer the signer the header names
 * @param size the envelope's size in bytes
 * @param authenticated always false: nothing here is checked until the envelope is opened
 */
record EnvelopeView(
    long id,
    String format,
    int headerVersion,
    int dataVersion,
    String cipher,
    int frameSize,
    List<Slot> slots,
    WriterView writer,
    int size,
    boolean authenticated) {

  /** The prefix of the text form; {@link Envelope#fromText} accepts no other. */
  static final String FORMAT = "bulla1";

  /**
   * One key slot.
   *
   * @param alg the key wrapper algorithm
   * @param kid the key id
   * @param kind {@code post-quantum} for ML-KEM, {@code classical} for the rest
   */
  record Slot(String alg, String kid, String kind) {

    static Slot of(HeaderView.SlotView slot) {
      String kind = slot.alg().startsWith("ML-KEM-") ? "post-quantum" : "classical";
      return new Slot(slot.alg(), slot.kid(), kind);
    }
  }

  static EnvelopeView of(long id, Envelope envelope) {
    HeaderView header = envelope.header();
    return new EnvelopeView(
        id,
        FORMAT,
        header.headerVersion(),
        header.dataVersion(),
        header.cipher(),
        header.frameSize(),
        header.slots().stream().map(Slot::of).toList(),
        header
            .signer()
            .map(signer -> new WriterView(true, signer.sid(), signer.sigAlg()))
            .orElse(WriterView.UNSIGNED),
        envelope.bytes().length,
        false);
  }
}
