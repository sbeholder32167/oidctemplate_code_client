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

import io.github.sbeholder32167.oidctemplate.client.adapter.ClientAuthConvertAdapter;
import io.github.sbeholder32167.oidctemplate.client.exception.*;
import io.github.sbeholder32167.oidctemplate.client.OIDCDataTransferObject;
import io.github.sbeholder32167.oidctemplate.client.OIDCTokenTransferObject;
import io.github.sbeholder32167.oidctemplate.client.provider.OIDCProvider;
import io.github.sbeholder32167.oidctemplate.client.tokens.OIDCTokens;
import io.github.sbeholder32167.oidctemplate.client.session.OIDCSessionManager;
import io.github.sbeholder32167.oidctemplate.core.util.LogUtil;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.session.SessionAuthenticationException;

/**
 * OIDC 인증 Provider.<br>
 *
 * <p>Spring Security의 Authentication Provider를 구현한 Class.<br>
 * {@link OIDCLoginFilter}에서 전달된 파라미터로 토큰을 취득하고 JWKS 검증을 진행한다.<br>
 * 검증이 완료된 후 OIDC 세션을 등록하고 {@link ClientAuthConvertAdapter} 구현체로 전달한다<br>
 * 그 구현체에서 리턴된 Authentication 객체가 Spring Security Session에 반영된다.<br></p>
 *
 * @author sbeholder6684
 * @version 1.0.0
 * @since 2026-06-28
 * @see ClientAuthConvertAdapter
 */
//-- set in OIDCCoreConfig.
public class OIDCAuthenticationProvider implements AuthenticationProvider {
    //-- OIDC Provider
    private final OIDCProvider oidcProvider;
    //-- User Customized Token Convert Adapter.
    private final ClientAuthConvertAdapter clientAuthConvertAdapter;
    //-- OIDC Session Manager
    private final OIDCSessionManager oidcSessionManager;

    public OIDCAuthenticationProvider(final OIDCProvider provider, ClientAuthConvertAdapter clientAuthConvertAdapter,
                                      OIDCSessionManager oidcSessionManager){
        this.oidcProvider = provider;
        this.clientAuthConvertAdapter = clientAuthConvertAdapter;
        this.oidcSessionManager = oidcSessionManager;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        OIDCAuthenticationToken dummyToken = (OIDCAuthenticationToken)authentication;
        String code = String.valueOf(dummyToken.getPrincipal()==null ? "":dummyToken.getPrincipal());
        OIDCDataTransferObject dto = (OIDCDataTransferObject)dummyToken.getCredentials();
        if (code.isEmpty() || dto == null){
            throw new InsufficientAuthenticationException("Redirect Parameters:Code.");
        }

        OIDCTokenTransferObject tto = null;
        try {
            tto = this.oidcProvider.acquireTokens(dto, null);
        } catch (AuthenticationCodeFlowException acfe) {
            if (acfe.getExpCause() == AuthenticationCodeFlowException.Cause.NULL_VALUE){
                throw new InsufficientAuthenticationException("Null token response.");
            }else if (acfe.getExpCause() == AuthenticationCodeFlowException.Cause.INSUFFICIENT){
                throw new InsufficientAuthenticationException("Invalid token response.");
            }
        }
        if (tto == null){
            throw new InsufficientAuthenticationException("Null token response.");
        }

        //-- Token verify process (JWKS)
        try{
            this.oidcProvider.verifyToken(tto, dto.getNonce());
        } catch (TokenVerifyException tve) {
            LogUtil.error("JWKS Error:" + tve.getMessage(), this);
            throw new BadCredentialsException("Token verify failed.");
        }

        //-- Convert(Wrap) to authentication Object from Token Transfer Object.
        Object resultAuthentication;
        try {
            resultAuthentication = this.clientAuthConvertAdapter.buildAuthenticationUsingToken(tto);
            if (!(resultAuthentication instanceof Authentication)){
                LogUtil.error("Converter has Not implemented correctly.", this);
                throw new AuthenticationServiceException("Converter has Not implemented correctly.");
            }
        } catch (TokenConvertException tce) {
            LogUtil.error(tce.getMessage(), this);
            throw new AuthenticationServiceException(tce.getLocalizedMessage());
        }

        //-- OIDC Session Register
        OIDCTokens oidcTokens;
        try {
            oidcTokens = this.oidcProvider.generateTokens(tto);
            this.oidcSessionManager.registerOIDCSession(oidcTokens.getSid(), dto.getSessionId(), oidcTokens);
        }catch(OIDCSessionException ose){
            //-- Session duplicate.
            LogUtil.error("Session Duplicate:" + ose.getMessage(), this);
            throw new SessionAuthenticationException(ose.getLocalizedMessage());
        }catch(TokenProcessingException tpe){
            LogUtil.error("Token processing:" + tpe.getMessage(), this);
            throw new AuthenticationServiceException(tpe.getLocalizedMessage());
        }
        return (Authentication)resultAuthentication;
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return authentication.isAssignableFrom(OIDCAuthenticationToken.class);
    }
}