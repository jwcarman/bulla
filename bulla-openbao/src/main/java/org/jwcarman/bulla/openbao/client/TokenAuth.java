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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.attribute.FileTime;
import java.time.Clock;

/**
 * A fixed token: inline, or read from a file that is re-read whenever its modification time changes
 * (a token rotated by an agent or a mounted secret is picked up without a restart). With no
 * credential at all, every call fails with "no OpenBao token".
 */
final class TokenAuth implements TokenSource {

  private final Credential credential;
  private FileTime readAt;
  private String current;

  /** A token from {@code credential}, or none when it is null. */
  TokenAuth(Credential credential) {
    this.credential = credential;
  }

  @Override
  public synchronized String token(HttpTransport transport, Clock clock) {
    if (credential == null) {
      throw OpenBaoAuthException.noToken();
    }
    if (credential.file() == null) {
      return credential.value();
    }
    try {
      var modified = Files.getLastModifiedTime(credential.file());
      if (!modified.equals(readAt)) {
        current = credential.read();
        readAt = modified;
      }
      return current;
    } catch (IOException e) {
      throw OpenBaoAuthException.unreadable(e);
    }
  }

  @Override
  public synchronized void invalidate(String token, Clock clock) {
    readAt = null;
  }

  @Override
  public String toString() {
    return "TokenAuth[" + (credential == null ? "none" : credential) + "]";
  }
}
