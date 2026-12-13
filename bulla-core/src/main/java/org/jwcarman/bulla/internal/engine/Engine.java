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
package org.jwcarman.bulla.internal.engine;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.jwcarman.bulla.Context;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.KeyConfig;
import org.jwcarman.bulla.KeyServiceUnavailableException;
import org.jwcarman.bulla.KeyUnusableException;
import org.jwcarman.bulla.Opened;
import org.jwcarman.bulla.SignaturePolicy;
import org.jwcarman.bulla.Writer;
import org.jwcarman.bulla.internal.crypto.AddOns;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.crypto.ConstantTime;
import org.jwcarman.bulla.internal.crypto.DataKeys;
import org.jwcarman.bulla.internal.crypto.Entropy;
import org.jwcarman.bulla.internal.frame.FrameOpener;
import org.jwcarman.bulla.internal.frame.FrameParams;
import org.jwcarman.bulla.internal.frame.FrameSealer;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.DataSection;
import org.jwcarman.bulla.internal.header.Field;
import org.jwcarman.bulla.internal.header.Form;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.HeaderCodec;
import org.jwcarman.bulla.internal.header.Parsed;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.Slot;
import org.jwcarman.bulla.internal.keylayer.HeaderMac;
import org.jwcarman.bulla.internal.keylayer.SlotCrypto;
import org.jwcarman.bulla.internal.sig.SigInput;
import org.jwcarman.bulla.internal.sig.SignatureBox;
import org.jwcarman.bulla.spi.Fields;
import org.jwcarman.bulla.spi.KeyWrapper;
import org.jwcarman.bulla.spi.Kwk;
import org.jwcarman.bulla.spi.NewKwk;

/**
 * Seals and opens whole envelopes in memory, owning the order of operations of spec section 6.4.
 *
 * <p>Seal: generate the DEK and nonce prefix; derive {@code encKey} and {@code commit}; sign if a
 * signer is configured; for each sealing key build {@code slotId}, call {@code newKwk(bindHash)},
 * build {@code slotAAD} from the returned key version and fields, wrap; serialize the header;
 * compute {@code hdrMac}; seal the frames.
 *
 * <p>Open: parse with limits; look up the cipher among the enabled ones; select a slot ({@code
 * recoverKwk}, unwrap); verify {@code hdrMac} with the caller's context; check {@code commit};
 * decrypt and verify the signature and apply signature policy; open the frames. No data cipher or
 * signature scheme code runs before the header MAC verifies: the cipher's lengths were read at
 * startup. Every failure is a bare {@link EnvelopeOpenException}, except that slot selection may
 * surface {@link KeyServiceUnavailableException} or {@link KeyUnusableException} when no slot
 * failed generically.
 *
 * <p>Stateless apart from immutable configuration, so one instance serves any number of threads.
 * Data keys and derived keys are wiped when no longer needed.
 */
public final class Engine {

  private static final int HEADER_VERSION = 1;
  private static final int DATA_VERSION = 1;
  private static final int DEK_LENGTH = 32;
  private static final int NONCE_PREFIX_LENGTH = 7;
  private static final int MAC_LENGTH = 32;
  private static final int EK_LENGTH = 48;
  private static final int BOX_TAG_LENGTH = 16;

  private final Policy policy;
  private final Algorithms algorithms;
  private final Entropy entropy;
  private final SlotSelector selector;

  /**
   * Creates an engine that draws every DEK, nonce prefix and signature salt from the platform's
   * secure random source.
   *
   * @param policy the validated policy
   * @param algorithms the key wrappers, data ciphers and signature schemes
   */
  public Engine(Policy policy, Algorithms algorithms) {
    this(policy, algorithms, Entropy.secure());
  }

  /** Test seam only: a deterministic {@code entropy} must never reach production. */
  Engine(Policy policy, Algorithms algorithms, Entropy entropy) {
    this.policy = policy;
    this.algorithms = algorithms;
    this.entropy = entropy;
    this.selector = new SlotSelector(policy, algorithms);
  }

  /**
   * Seals a value under the current policy.
   *
   * @param plaintext the value
   * @param ctx the context to bind
   * @return the attached envelope
   * @throws KeyServiceUnavailableException if a sealing key's backend is unavailable
   * @throws KeyUnusableException if a sealing key is unusable
   */
  public byte[] seal(byte[] plaintext, Context ctx) {
    byte[] dek = random(DEK_LENGTH);
    byte[] noncePrefix = random(NONCE_PREFIX_LENGTH);
    CheckedCipher cipher = policy.sealCipher();
    try (DataKeys keys = DataKeys.derive(dek, cipher.id(), cipher.keyLength())) {
      var data =
          new DataSection(
              DATA_VERSION, cipher.id(), policy.frameSize(), noncePrefix, keys.commit());
      byte[] ctxBytes = ctx.encoded();
      SignatureSection signature = sign(dek, data, ctxBytes);
      List<Slot> slots = new ArrayList<>();
      for (KeyConfig key : policy.sealKeys()) {
        slots.add(wrapSlot(key, dek, data));
      }
      byte[] headerBytes = sealHeader(keys, data, slots, signature, ctxBytes);
      return Containers.attached(headerBytes, sealFrames(cipher, keys, data, plaintext));
    } finally {
      Arrays.fill(dek, (byte) 0);
    }
  }

  /**
   * Opens and fully verifies an attached envelope.
   *
   * @param envelope the envelope bytes
   * @param ctx the context it was sealed with
   * @return the verified result
   * @throws EnvelopeOpenException for any malformed, unauthentic or refused envelope
   * @throws KeyServiceUnavailableException if no slot failed generically and the last slot tried
   *     was unavailable
   * @throws KeyUnusableException if no slot failed generically and the last slot tried was unusable
   */
  public Opened open(byte[] envelope, Context ctx) {
    Parsed parsed = Containers.parse(envelope);
    if (parsed.form() != Form.ATTACHED) {
      throw new EnvelopeOpenException();
    }
    try (Unwrapped unwrapped = authenticate(parsed, ctx)) {
      byte[] body = Arrays.copyOfRange(envelope, parsed.bodyOffset(), envelope.length);
      byte[] plaintext = openFrames(unwrapped, body);
      try {
        return new Opened(
            plaintext,
            unwrapped.writer(),
            unwrapped.openedWith().name(),
            unwrapped.keyVersion(),
            StaleCheck.check(policy, unwrapped.header(), unwrapped.writer()));
      } finally {
        Arrays.fill(plaintext, (byte) 0);
      }
    }
  }

  /**
   * Authenticates a parsed header: cipher enablement, slot selection and unwrap, header MAC,
   * commitment, then signature and signature policy. The body is not read.
   */
  Unwrapped authenticate(Parsed parsed, Context ctx) {
    Header header = parsed.header();
    DataSection data = header.data();
    CheckedCipher cipher = policy.cipher(data.enc()).orElseThrow(EnvelopeOpenException::new);
    byte[] ctxBytes = ctx.encoded();
    try (Selection selection = selector.select(header)) {
      try (DataKeys keys = selection.keys(cipher.id(), cipher.keyLength())) {
        verifyMac(keys, header, parsed.headerBytes(), ctxBytes);
        verifyCommit(keys, data);
      }
      Writer writer = verifySignature(selection, header, ctxBytes);
      return new Unwrapped(header, cipher, selection.copy(), writer);
    }
  }

  private byte[] random(int length) {
    byte[] bytes = new byte[length];
    entropy.nextBytes(bytes);
    return bytes;
  }

  private SignatureSection sign(byte[] dek, DataSection data, byte[] ctxBytes) {
    return policy
        .sealSigner()
        .<SignatureSection>map(signer -> signWith(signer, dek, data, ctxBytes))
        .orElseGet(SignatureSection.Absent::new);
  }

  private SignatureSection.Present signWith(
      TrustedSigner signer, byte[] dek, DataSection data, byte[] ctxBytes) {
    byte[] input = SigInput.build(policy.deployment(), signer.alg(), signer.sid(), data, ctxBytes);
    var signing = signer.signer().orElseThrow();
    byte[] sig =
        AddOns.onSeal(
            "signature scheme " + signer.alg() + " failed to sign", () -> signing.sign(input));
    if (sig == null || sig.length > signer.maxSignatureLength()) {
      throw new IllegalStateException(
          "signature scheme " + signer.alg() + " returned a signature of the wrong length");
    }
    try {
      return SignatureBox.seal(dek, signer.alg(), signer.sid(), sig, entropy);
    } finally {
      Arrays.fill(sig, (byte) 0);
    }
  }

  private Slot wrapSlot(KeyConfig key, byte[] dek, DataSection data) {
    KeyWrapper wrapper = algorithms.wrapper(key.alg()).orElseThrow();
    byte[] slotId = SlotCrypto.slotId(HEADER_VERSION, data, key.alg(), key.kid());
    NewKwk fresh =
        AddOns.onSeal(
            "key wrapper " + key.alg() + " failed to wrap",
            () -> wrapper.newKwk(SlotSelector.keyRef(key), SlotCrypto.bindHash(slotId)));
    try (Kwk kwk = fresh.kwk()) {
      List<Field> fields = fields(fresh.fields());
      var draft = new Slot(key.alg(), key.kid(), fresh.keyVersion(), fields, new byte[EK_LENGTH]);
      byte[] aad = SlotCrypto.slotAad(slotId, fresh.keyVersion(), draft.fieldBytes());
      byte[] ek = SlotCrypto.wrap(kwk, slotId, aad, dek);
      return new Slot(key.alg(), key.kid(), fresh.keyVersion(), fields, ek);
    }
  }

  private static List<Field> fields(Fields fields) {
    return fields.names().stream().map(name -> new Field(name, fields.require(name))).toList();
  }

  private static byte[] sealHeader(
      DataKeys keys,
      DataSection data,
      List<Slot> slots,
      SignatureSection signature,
      byte[] ctxBytes) {
    var draft = new Header(HEADER_VERSION, data, slots, signature, new byte[MAC_LENGTH]);
    byte[] hdrKey = keys.hdrKey();
    try {
      byte[] mac = HeaderMac.compute(hdrKey, HEADER_VERSION, draft.bytesBeforeMac(), ctxBytes);
      return HeaderCodec.encode(new Header(HEADER_VERSION, data, slots, signature, mac));
    } finally {
      Arrays.fill(hdrKey, (byte) 0);
    }
  }

  private static byte[] sealFrames(
      CheckedCipher cipher, DataKeys keys, DataSection data, byte[] plaintext) {
    byte[] encKey = keys.encKey();
    try {
      return FrameSealer.sealAll(frameParams(cipher, encKey, data), plaintext);
    } finally {
      Arrays.fill(encKey, (byte) 0);
    }
  }

  private static byte[] openFrames(Unwrapped unwrapped, byte[] body) {
    DataSection data = unwrapped.header().data();
    CheckedCipher cipher = unwrapped.cipher();
    try (DataKeys keys = unwrapped.selection().keys(cipher.id(), cipher.keyLength())) {
      byte[] encKey = keys.encKey();
      try {
        return FrameOpener.openAll(frameParams(cipher, encKey, data), body, Long.MAX_VALUE);
      } finally {
        Arrays.fill(encKey, (byte) 0);
      }
    }
  }

  private static FrameParams frameParams(CheckedCipher cipher, byte[] encKey, DataSection data) {
    byte[] dataAad =
        FrameSealer.dataAAD(
            data.dataVersion(), data.enc(), data.frameSize(), data.noncePrefix(), data.commit());
    return new FrameParams(cipher, encKey, data.noncePrefix(), data.frameSize(), dataAad);
  }

  /** Verifies the MAC over the header bytes exactly as stored, in constant time. */
  private static void verifyMac(DataKeys keys, Header header, byte[] headerBytes, byte[] ctx) {
    byte[] beforeMac = Arrays.copyOf(headerBytes, headerBytes.length - MAC_LENGTH);
    byte[] hdrKey = keys.hdrKey();
    try {
      HeaderMac.verify(hdrKey, header.headerVersion(), beforeMac, ctx, header.hdrMac());
    } finally {
      Arrays.fill(hdrKey, (byte) 0);
    }
  }

  /** Checks in constant time that the commitment belongs to this data key. */
  private static void verifyCommit(DataKeys keys, DataSection data) {
    byte[] commit = keys.commit();
    try {
      if (!ConstantTime.equals(commit, data.commit())) {
        throw new EnvelopeOpenException();
      }
    } finally {
      Arrays.fill(commit, (byte) 0);
    }
  }

  /**
   * Applies signature policy, which follows the key whose slot opened the envelope: an unsigned
   * envelope opens only under {@code OPTIONAL}; a signature must come from a trusted, non-forbidden
   * signer whose configured scheme is the header's {@code sigAlg}, fit that scheme's length limit,
   * decrypt under the DEK and verify over this deployment, data section and context, whatever the
   * key's policy. The scheme always comes from configuration, never from the header.
   */
  private Writer verifySignature(Selection selection, Header header, byte[] ctx) {
    return switch (header.signature()) {
      case SignatureSection.Absent _ -> unsigned(selection.key());
      case SignatureSection.Present present -> verified(present, header.data(), selection, ctx);
    };
  }

  private Writer unsigned(KeyConfig openedWith) {
    if (policy.signaturesFor(openedWith) == SignaturePolicy.REQUIRED) {
      throw new EnvelopeOpenException();
    }
    return new Writer.Unsigned();
  }

  private Writer verified(
      SignatureSection.Present present, DataSection data, Selection selection, byte[] ctx) {
    TrustedSigner signer =
        policy
            .trustedSigner(present.sid())
            .filter(candidate -> candidate.alg().equals(present.sigAlg()))
            .filter(candidate ->
                present.encSig().length <= candidate.maxSignatureLength() + BOX_TAG_LENGTH)
            .orElseThrow(EnvelopeOpenException::new);
    byte[] sig = selection.openSignature(present);
    try {
      byte[] input =
          SigInput.build(policy.deployment(), present.sigAlg(), present.sid(), data, ctx);
      if (!verifies(signer, input, sig)) {
        throw new EnvelopeOpenException();
      }
    } finally {
      Arrays.fill(sig, (byte) 0);
    }
    return new Writer.Signed(present.sid(), present.sigAlg());
  }

  /**
   * Any exception from a scheme's verifier counts as a failed verification, including an undeclared
   * checked one: letting its type escape would be an oracle.
   */
  private static boolean verifies(TrustedSigner signer, byte[] input, byte[] sig) {
    try {
      return signer.verifier().verify(input, sig);
    } catch (Exception _) {
      return false;
    }
  }
}
