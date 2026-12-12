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
package io.github.sbeholder32167.oidctemplate.client.session;

import io.github.sbeholder32167.oidctemplate.OIDCConstants;
import io.github.sbeholder32167.oidctemplate.client.config.client.OIDCClientConfig;
import io.github.sbeholder32167.oidctemplate.client.exception.OIDCSessionTimeoutException;
import io.github.sbeholder32167.oidctemplate.client.session.storage.OIDCAuthParameterStorage;
import io.github.sbeholder32167.oidctemplate.util.LogUtil;
import io.github.sbeholder32167.oidctemplate.util.OIDCUtil;
import org.springframework.util.AntPathMatcher;
import org.springframework.util.PathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.IOException;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * OIDC Session Maintenance Filter.<br>
 *
 * <p>OIDC Session이 존재할 경우 세션 Timeout을 연장시켜주며, <br>
 * OIDC Session이 삭제되거나 만료될 경우 WAS Session의 상태를 무효처리 해준다.<br>
 * 명시적인 수동 IDP Logout 및 IDP에서의 FrontChannel / BackChannel Logout 처리에 따른 Lazy Invalidate 동작도 담당.<br>
 * OIDC Filter로 기능을 합치려 했으나, SRP를 고려하여 따로 작성함.<br>
 * OIDC Session Interceptor의 기능을 그대로 수행.<br/></p>
 *
 * @author sbeholder6684
 * @version 1.0.0
 * @since 2026-12-09
 */
//-- XML Bean 등록.
public class OIDCSessionMaintenanceFilter extends OncePerRequestFilter {
    private final PathMatcher pathMatcher = new AntPathMatcher();
    private final OIDCSessionManager oidcSessionManager;
    private final OIDCClientConfig oidcClientConfig;
    private final OIDCAuthParameterStorage requestParameterStorage;
    private final Set<String> exactPathSet = new HashSet<String>();
    private final Set<String> asteriskPathSet = new HashSet<String>();

    public OIDCSessionMaintenanceFilter(OIDCClientConfig oidcClientConfig,
                                        OIDCSessionManager oidcSessionManager,
                                        OIDCAuthParameterStorage requestParameterStorage,
                                        List<String> excludePathLst) {
        this.oidcSessionManager = oidcSessionManager;
        this.oidcClientConfig = oidcClientConfig;
        this.requestParameterStorage = requestParameterStorage;
        for (String excludePath : excludePathLst){
            if (excludePath.contains("*")){
                this.asteriskPathSet.add(excludePath.trim());
            }else{
                this.exactPathSet.add(excludePath.trim());
            }
        }
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        //-- bypass if enter request to exclude path.
        if (this.isExcludePath(request)){
            filterChain.doFilter(request, response);
            return;
        }
        //-- verify OIDC Session.
        String sessionId = OIDCUtil.getCookieValue(request, OIDCConstants.COOKIE_NAME);
        OIDCSession sObj = this.oidcSessionManager.getSessionBySessionID(sessionId);
        if (sObj == null){
            //-- in authentication process.
            if (this.requestParameterStorage.getRequestParameterAdapter(sessionId) != null) {
                HttpSession session = request.getSession(false);
                if (session != null) {
                    LogUtil.info("session lived :" + session.getId(), this);
                }
                filterChain.doFilter(request, response);
                return;
            }
            //-- access main or exception page.
            if (checkIfMainPage(request)) {
                LogUtil.info("Main or Exception page. Ignored.", this);
                filterChain.doFilter(request, response);
                return;
            }
            //-- lived in legacy session.
            Object legacySessionObj = this.oidcSessionManager.getLegacySession(request, response);
            if (legacySessionObj != null) {
                filterChain.doFilter(request, response);
            } else {
                this.clearWASSession(request);
                response.sendRedirect(request.getContextPath() + this.oidcClientConfig.getExceptionUri());
            }
            return;
        }
        if (sObj.isExpired()) {
            LogUtil.info("Session Invalidate:" + sessionId, this);
            this.oidcSessionManager.expireSession(request, response, sObj.getSid(), true);
            this.clearWASSession(request);
            response.sendRedirect(request.getContextPath() + this.oidcClientConfig.getExceptionUri());
            return;
        }
        try {
            this.oidcSessionManager.maintainSession(sObj);
        } catch (OIDCSessionTimeoutException oe) {
            LogUtil.error("Session time out:" + oe.getMessage(), this);
            response.sendRedirect(request.getContextPath() + this.oidcClientConfig.getExceptionUri());
            return;
        }
        filterChain.doFilter(request, response);
    }

    private void clearWASSession(HttpServletRequest request){
        HttpSession session = request.getSession(false);
        if (session != null){
            session.invalidate();
        }
    }

    private boolean checkIfMainPage(HttpServletRequest request){
        final String uriPath = this.extractURI(request);
        return uriPath.contains(this.oidcClientConfig.getMainUri()) || uriPath.contains(this.oidcClientConfig.getExceptionUri());
    }

    private boolean isExcludePath(HttpServletRequest request){
        String uriPath = this.extractURI(request);
        if (this.exactPathSet.contains(uriPath)){
            LogUtil.info("exact matched exclude Path:" + uriPath, this);
            return true;
        }
        for (String pattern : this.asteriskPathSet){
            if (this.pathMatcher.match(pattern, uriPath)){
                LogUtil.info("matched exclude Path:" + pattern + "/" + uriPath, this);
                return true;
            }
        }
        return false;
    }
    private String extractURI(HttpServletRequest request) {
        String uri = request.getRequestURI();
        String contextPath = request.getContextPath();
        if (contextPath != null && !contextPath.isEmpty()
             && uri.startsWith(contextPath)) {
            String path = uri.substring(contextPath.length());
            return path.isEmpty() ? "/" : path;
        }
        return uri;
    }
}