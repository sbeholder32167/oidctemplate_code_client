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
package io.github.sbeholder32167.oidctemplate.client.rotator.impl;

import io.github.sbeholder32167.oidctemplate.client.rotator.WasSessionIdRotator;
import javax.servlet.http.HttpServletRequest;

/**
 * OIDC 인증 중 WAS Session ID 변경 동작 구현 Class.<br/>
 *
 * <p>OIDC 인증 중 WAS Session ID 변경 동작이 구현된 Class.<br/>
 * 세션 고정 공격에 대응하기 위해 WAS Session ID를 변경한다.<br/></p>
 *
 * @author sbeholder6684
 * @version 1.0.0
 * @since 2026-12-26
 */
//-- set in OIDCCommonConfig
public class DefaultWasSessionIdRotator implements WasSessionIdRotator {
    @Override
    public String changeWasSessionId(HttpServletRequest request) {
        return request.changeSessionId();
    }
}
