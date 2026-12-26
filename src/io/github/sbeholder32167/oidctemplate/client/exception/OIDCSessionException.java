/*
 Copyright 2026 sbeholder6684@gmail.com

 Licensed under the Apache License, Version 2.0 (the "License");
 you may not use this file except in compliance with the License.
 You may obtain a copy of the License at
    http://www.apache.org/licenses/LICENSE-2.0
 Unless required by applicable law or agreed to in writing,
 software distributed under the License is distributed on an "AS IS" BASIS,
 WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 See the License for the specific language governing permissions and limitations under the License.
 */
package io.github.sbeholder32167.oidctemplate.client.exception;

import io.github.sbeholder32167.oidctemplate.core.exception.OIDCException;

/**
 * 세션 동작 중 예외 정의<br>
 *
 * <p>세션 처리 관련 동작 중 발생하는 예외에 대해 정의.</p>
 *
 * @author sbeholder6684
 * @version 1.0.0
 * @since 2026-10-10
 */
public class OIDCSessionException extends OIDCException {
    private final OIDCSessionException.Cause expCause;
    public OIDCSessionException(Cause expCause, String message) {
        super(OIDCException.Category.OIDC_SESSION, message);
        this.expCause = expCause;
    }
    public Cause getExpCause(){
        return this.expCause;
    }
    public enum Cause{
        DUPLICATE,
        TIMEOUT,
        NULL,
        NULL_TOKEN
    }
}
