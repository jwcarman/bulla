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

/**
 * Thrown when an envelope cannot be opened, for any reason: malformed bytes, failed authentication,
 * a wrong context, an unknown key. The message is fixed and there is no cause, so the failure
 * carries no detail an attacker could use as an oracle.
 */
public final class EnvelopeOpenException extends BullaException {

  private static final long serialVersionUID = 1L;

  private static final String MESSAGE = "envelope could not be opened";

  /** Creates the exception, always with the same message and no cause. */
  public EnvelopeOpenException() {
    super(MESSAGE, null);
  }
}
