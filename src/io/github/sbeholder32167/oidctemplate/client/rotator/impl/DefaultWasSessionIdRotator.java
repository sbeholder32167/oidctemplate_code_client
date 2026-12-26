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
import io.github.sbeholder32167.oidctemplate.core.util.LogUtil;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Map;

/**
 * OIDC 인증 중 WAS Session ID 변경 동작 구현 Class.<br/>
 *
 * <p>OIDC 인증 중 WAS Session ID 변경 동작이 구현된 Class.<br/>
 * 세션 고정 공격에 대응하기 위해 WAS Session ID를 변경한다.<br/></p>
 *
 * 2026-12-26 v1.0.1 Servlet API 2.5 대응 코드 추가.
 *
 * @author sbeholder6684
 * @version 1.0.0
 * @since 2026-12-26
 */
//-- set in OIDCCommonConfig
public class DefaultWasSessionIdRotator implements WasSessionIdRotator {
    private static Method changeSessionIdMethod;
    private static volatile boolean methodResolved = false;

    @Override
    public String changeWasSessionId(HttpServletRequest request) {
        Method m = this.findChangeSessionIdMethod();
        if (m != null){
            try {
                return String.valueOf(m.invoke(request));
            } catch (IllegalAccessException | InvocationTargetException e) {
                LogUtil.error("Failed to change WAS Session ID:" + e.getMessage(), this);
                return null;
            }
        }else{
            return this.changeSessionId(request);
        }
    }

    /**
     * Servlet API에 changeSessionId 메서드가 있는지 확인한다.<br/>
     * Servlet API 3.0 미만일 경우 changeSessionId 메서드가 없다.<br/>
     * 그 메서드가 없어도 세션은 새로 작성되어야 한다.<br/>
     * @return changeSessionId Method.
     */
    private Method findChangeSessionIdMethod(){
        if (!methodResolved) {
            synchronized (DefaultWasSessionIdRotator.class) {
                if (!methodResolved) {
                    try {
                        changeSessionIdMethod = HttpServletRequest.class.getMethod("changeSessionId");
                    } catch (NoSuchMethodException e) {
                        changeSessionIdMethod = null;
                    }
                    methodResolved = true;
                }
            }
        }
        return changeSessionIdMethod;
    }

    /**
     * Servlet API 3.0 이하 대응.
     * @param request Http Servlet Request.
     * @return New Session ID.
     */
    private String changeSessionId(HttpServletRequest request) {
        HttpSession oldSession = request.getSession(false);
        if (oldSession == null) {
            return request.getSession(true).getId();
        }

        Map<String, Object> attributes = new HashMap<String, Object>();
        Enumeration<?> attrNames = oldSession.getAttributeNames();
        while (attrNames.hasMoreElements()) {
            String name = String.valueOf(attrNames.nextElement());
            attributes.put(name, oldSession.getAttribute(name));
        }
        oldSession.invalidate();

        HttpSession newSession = request.getSession(true);
        for (Map.Entry<String, Object> entry : attributes.entrySet()) {
            newSession.setAttribute(entry.getKey(), entry.getValue());
        }
        return newSession.getId();
    }
}