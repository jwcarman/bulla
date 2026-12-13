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

/**
 * A stored envelope's bytes in hex: ciphertext, wrapped keys and signature, exactly what the
 * database column holds (in text form). No key material and no plaintext.
 *
 * @param id the record
 * @param size the envelope's size in bytes
 * @param hex the bytes, two lower-case hex digits each
 */
record EnvelopeBytes(long id, int size, String hex) {}
