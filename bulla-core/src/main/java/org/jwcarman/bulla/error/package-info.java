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
 * The exceptions Bulla throws for data, settings and environment problems, all unchecked subclasses
 * of the sealed {@link BullaException}: an envelope that won't open ({@link RefusedException}), a
 * writer a kind does not accept ({@link RejectedWriterException}), a failing codec, a bad setting,
 * and a key or key service that can't be used. Programming errors stay {@code
 * IllegalArgumentException}, {@code IllegalStateException} and {@code NullPointerException}.
 */
package org.jwcarman.bulla.error;
