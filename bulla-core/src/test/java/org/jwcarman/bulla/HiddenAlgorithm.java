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

import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;

/**
 * Test-only provider setup that makes one JCA service disappear, as on a runtime whose provider
 * lacks it (BC-FIPS in approved mode has no ChaCha20-Poly1305, no HKDF {@code KDF}, no ML-KEM and
 * no ML-DSA). Every installed provider that offers the service is swapped, at the same position,
 * for a copy of the same name offering all its other services; {@link #close()} puts the originals
 * back. Tests do not run in parallel, so the change to the global provider list is safe for the
 * duration of a test. The copies keep no aliases, which Bulla never uses.
 */
public final class HiddenAlgorithm implements AutoCloseable {

  private record Swap(Provider original, Provider copy, int position) {}

  private final List<Swap> swaps;

  private HiddenAlgorithm(List<Swap> swaps) {
    this.swaps = swaps;
  }

  /**
   * Hides a service from every installed provider.
   *
   * @param type the service type, such as {@code Cipher}
   * @param algorithm its standard name, such as {@code ChaCha20-Poly1305}
   * @return the handle that restores the providers when closed
   */
  public static HiddenAlgorithm hide(String type, String algorithm) {
    var swaps = new ArrayList<Swap>();
    Provider[] providers = Security.getProviders();
    for (int i = 0; i < providers.length; i++) {
      Provider original = providers[i];
      if (original.getService(type, algorithm) != null) {
        Provider copy = new Without(original, type, algorithm);
        Security.removeProvider(original.getName());
        Security.insertProviderAt(copy, i + 1);
        swaps.add(new Swap(original, copy, i + 1));
      }
    }
    if (swaps.isEmpty()) {
      throw new IllegalArgumentException("no provider offers " + type + " " + algorithm);
    }
    return new HiddenAlgorithm(swaps);
  }

  @Override
  public void close() {
    for (Swap swap : swaps.reversed()) {
      Security.removeProvider(swap.copy().getName());
      Security.insertProviderAt(swap.original(), swap.position());
    }
  }

  /** A copy of a provider without one service; every other service delegates to the original. */
  private static final class Without extends Provider {

    private static final long serialVersionUID = 1L;

    Without(Provider original, String type, String algorithm) {
      // The original's name: JDK code asks for some services by provider name (the SUN DRBG
      // looks up its digest in "SUN"), so the copy must answer to it.
      super(original.getName(), "1", "test copy without " + algorithm);
      for (Service service : original.getServices()) {
        if (!(service.getType().equals(type) && service.getAlgorithm().equals(algorithm))) {
          putService(new Delegating(this, service));
        }
      }
    }
  }

  /** A service of the copy that creates its instances through the original service. */
  private static final class Delegating extends Provider.Service {

    private final Provider.Service original;

    Delegating(Provider copy, Provider.Service original) {
      super(copy, original.getType(), original.getAlgorithm(), original.getClassName(), null, null);
      this.original = original;
    }

    @Override
    public Object newInstance(Object constructorParameter) throws NoSuchAlgorithmException {
      return original.newInstance(constructorParameter);
    }

    @Override
    public boolean supportsParameter(Object parameter) {
      return original.supportsParameter(parameter);
    }
  }
}
