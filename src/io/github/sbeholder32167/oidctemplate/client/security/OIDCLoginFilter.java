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
package io.github.sbeholder32167.oidctemplate.client.security;

import io.github.sbeholder32167.oidctemplate.client.config.client.OIDCClientConfig;
import io.github.sbeholder32167.oidctemplate.client.exception.AuthenticationCodeFlowException;
import io.github.sbeholder32167.oidctemplate.client.rotator.WasSessionIdRotator;
import io.github.sbeholder32167.oidctemplate.client.rotator.impl.DefaultWasSessionIdRotator;
import io.github.sbeholder32167.oidctemplate.client.OIDCDataTransferObject;
import io.github.sbeholder32167.oidctemplate.client.adapter.ClientOIDCExceptionAdapter;
import io.github.sbeholder32167.oidctemplate.client.provider.OIDCProvider;
import io.github.sbeholder32167.oidctemplate.core.util.LogUtil;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.AbstractAuthenticationProcessingFilter;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * OIDC Login Filter.<br>
 *
 * <p>Spring Security환경에서 사용되는 OIDC Login Filter 구현체<br>
 * OIDC Authentication Code Flow에 따른 동작을 여기서 진행한다.<br>
 * Authentication Manager의 {@link OIDCAuthenticationProvider}에서 후속 Logic이 진행된다.<br>
 * Bean으로 등록하여 사용<br></p>
 *
 * 2026-12-09 v1.1.0 Client Config 적용<br/>
 * 2026-12-26 v1.2.0 WAS Session ID 변경 기능 적용.<br/>
 *
 * @author sbeholder6684
 * @version 1.2.0
 * @since 2026-07-12
 * @see OIDCAuthenticationProvider
 */
//-- set in OIDCCoreConfig.
public class OIDCLoginFilter extends AbstractAuthenticationProcessingFilter{
    private final String entryUri;
    private final String redirectUri;
    private final OIDCProvider oidcProvider;

    public OIDCLoginFilter(final OIDCClientConfig oidcClientConfig,
                           final OIDCProvider oidcProvider){
        super(new OrRequestMatcher(
            new AntPathRequestMatcher(oidcClientConfig.getAuthUri()),
            new AntPathRequestMatcher(oidcClientConfig.getRedirectUri())
        ));
        this.entryUri = oidcClientConfig.getAuthUri();
        this.redirectUri = oidcClientConfig.getRedirectUri();
        this.oidcProvider = oidcProvider;
    }

    private ClientOIDCExceptionAdapter exceptionHandler;
    public void setExceptionHandler(final ClientOIDCExceptionAdapter exceptionHandler){
        this.exceptionHandler = exceptionHandler;
    }

    private WasSessionIdRotator wasSessionIdRotator = new DefaultWasSessionIdRotator();
    public void setWasSessionIdRotator(WasSessionIdRotator wasSessionIdRotator){
        this.wasSessionIdRotator = wasSessionIdRotator;
    }

    @Override
    public Authentication attemptAuthentication(HttpServletRequest request, HttpServletResponse response) throws AuthenticationException, IOException {
        //-- ensure Was Session.
        if(request.getSession(false) == null){
            request.getSession(true);
        }
        final String requestURI = request.getRequestURI();
        if (requestURI.contains(this.entryUri)) {
            //-- Entry Logic
            try {
                this.oidcProvider.redirectIDPAuthPage(request, response, this.redirectUri);
            }catch(AuthenticationCodeFlowException acfe){
                LogUtil.error(acfe.getLocalizedMessage(), this);
                if (this.exceptionHandler != null){
                    this.exceptionHandler.handleException(acfe, request, response);
                }
            }
            return null;
        }else if (requestURI.contains(this.redirectUri)) {
            //-- Redirect Logic
            OIDCDataTransferObject dto;
            try {
                dto = this.oidcProvider.checkParameters(request);
            }catch(AuthenticationCodeFlowException acfe){
                LogUtil.error(acfe.getLocalizedMessage(), this);
                if (this.exceptionHandler != null){
                    this.exceptionHandler.handleException(acfe, request, response);
                }
                return null;
            }
            //-- Session refresh section.
            //-- set Servlet request Session ID after refresh.
            String sessionId = this.wasSessionIdRotator.changeWasSessionId(request);
            dto.setSessionId(sessionId);
            //-- go to OIDC Authentication Provider by OIDCAuthentication Object.
            OIDCAuthenticationToken authRequest = new OIDCAuthenticationToken(dto.getCode(), dto);
            return this.getAuthenticationManager().authenticate(authRequest);
        }
        return null;
    }
}