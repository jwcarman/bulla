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
 * What a refresh pass did.
 *
 * @param checked the connections whose tokens were opened and checked
 * @param rewrapped the ones moved onto the current sealing keys ({@code Fix.REWRAP})
 * @param reencrypted the ones re-encrypted under the current cipher ({@code Fix.REENCRYPT})
 * @param resigned the ones re-signed by the current signer ({@code Fix.RESIGN})
 * @param stillStale the ones that are stale even after their fix, and need another pass: a rewrap
 *     keeps the old signature, for example, so it can leave a resign to do
 */
public record RefreshReport(
    int checked, int rewrapped, int reencrypted, int resigned, int stillStale) {}
