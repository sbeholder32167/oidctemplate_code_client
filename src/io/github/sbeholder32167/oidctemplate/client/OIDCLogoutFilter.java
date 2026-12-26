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
package io.github.sbeholder32167.oidctemplate.client;

import io.github.sbeholder32167.oidctemplate.client.adapter.ClientLogoutAdapter;
import io.github.sbeholder32167.oidctemplate.client.config.client.OIDCClientConfig;
import io.github.sbeholder32167.oidctemplate.client.exception.AuthenticationCodeFlowException;
import io.github.sbeholder32167.oidctemplate.client.adapter.ClientOIDCExceptionAdapter;
import io.github.sbeholder32167.oidctemplate.client.exception.OIDCLogoutException;
import io.github.sbeholder32167.oidctemplate.client.provider.OIDCProvider;
import io.github.sbeholder32167.oidctemplate.client.session.OIDCSessionManager;
import io.github.sbeholder32167.oidctemplate.core.util.LogUtil;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * OIDC Logout 처리 Filter Class.<br>
 *
 * <p>OIDC 로그아웃 동작을 처리하는 Logic이 구현된 Class.<br>
 * IDP에 동시 로그아웃을 요청하는 Logic과, IDP에서의 로그아웃 명령을 수행하는 Logic이 모두 포함됨.<br>
 * Spring Security 존재 여부에 관련없이 동작.<br></p>
 *
 * v1.1.0 OIDC Client Config 적용.  2026-12-09
 *
 * @author sbeholder6684
 * @version 1.1.0
 * @since 2026-07-13
 */
//-- set in OIDCCommonConfig.
public class OIDCLogoutFilter extends OncePerRequestFilter {
    private final OIDCClientConfig oidcClientConfig;
    private final OIDCProvider oidcProvider;
    private final OIDCSessionManager oidcSessionManager;
    private final ClientLogoutAdapter clientLogoutAdapter;
    public OIDCLogoutFilter(final OIDCClientConfig oidcClientConfig, final OIDCProvider oidcProvider,
                            final OIDCSessionManager oidcSessionManager, final ClientLogoutAdapter clientLogoutAdapter){
        this.oidcClientConfig = oidcClientConfig;
        this.oidcProvider = oidcProvider;
        this.oidcSessionManager = oidcSessionManager;
        this.clientLogoutAdapter = clientLogoutAdapter;
    }

    /**
     * 예외 처리 핸들러
     */
    private ClientOIDCExceptionAdapter exceptionHandler;
    public void setExceptionHandler(final ClientOIDCExceptionAdapter exceptionHandler){
        this.exceptionHandler = exceptionHandler;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        final String requestURI = request.getRequestURI();
        if (requestURI.contains(this.oidcClientConfig.getLogoutOutboundUri())) {
            try {
                this.oidcProvider.doOutboundIDPLogout(request, response, this.oidcSessionManager, this.clientLogoutAdapter);
            } catch (AuthenticationCodeFlowException acfe) {
                this.handleException(acfe, request, response);
            }catch (IOException e) {
                LogUtil.error("Exception while OIDC Logout:redirect Exception", this);
                OIDCLogoutException ole = new OIDCLogoutException(AuthenticationCodeFlowException.Cause.REDIRECT,
                        "Redirect Exception.");
                this.handleException(ole, request, response);
            }
        } else if (requestURI.contains(this.oidcClientConfig.getLogoutInboundUri())) {
            try{
                this.oidcProvider.doInboundIDPLogout(request, response, this.oidcSessionManager, this.clientLogoutAdapter);
            }catch (AuthenticationCodeFlowException acfe) {
                this.handleException(acfe, request, response);
            }
        }else{
            filterChain.doFilter(request, response);
        }
    }

    private void handleException(AuthenticationCodeFlowException oe, HttpServletRequest request, HttpServletResponse response) throws IOException {
        LogUtil.error("Exception while OIDC Logout:" + oe.getMessage(), this);
        if (this.exceptionHandler != null){
            this.exceptionHandler.handleException(oe, request, response);
        }else{
            response.sendRedirect("/");
        }
    }
}