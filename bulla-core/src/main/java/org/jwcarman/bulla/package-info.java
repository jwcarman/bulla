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
/**
 * The front door: what an everyday seal or open touches. Build a {@link Bulla} with {@link
 * BullaBuilder}, declare each kind of value once as a {@link Kind} (a {@link ByteKind} for raw
 * bytes that stream, or a {@link RawKind}), and seal, open and refresh with the {@link Sealer},
 * {@link Opener} and {@link Refresher} it creates. An {@link Envelope} is what you store, whole or
 * as a {@link Header} and a {@link Body}; opening one gives an {@link Opened} value with its {@link
 * Provenance} and {@link Staleness}. Configuration lives in {@link org.jwcarman.bulla.config},
 * exceptions in {@link org.jwcarman.bulla.error}, refresh results and stale-read reporting in
 * {@link org.jwcarman.bulla.refresh}.
 */
package org.jwcarman.bulla;
