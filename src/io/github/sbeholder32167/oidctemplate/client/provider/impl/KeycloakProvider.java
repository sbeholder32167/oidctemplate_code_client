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
package io.github.sbeholder32167.oidctemplate.client.provider.impl;

import com.auth0.jwt.interfaces.Claim;
import io.github.sbeholder32167.oidctemplate.core.OIDCConstants;
import io.github.sbeholder32167.oidctemplate.client.adapter.ClientLogoutAdapter;
import io.github.sbeholder32167.oidctemplate.client.config.provider.OIDCProviderConfig;
import io.github.sbeholder32167.oidctemplate.client.exception.*;
import io.github.sbeholder32167.oidctemplate.client.session.OIDCSession;
import io.github.sbeholder32167.oidctemplate.client.session.OIDCSessionManager;
import io.github.sbeholder32167.oidctemplate.client.tokens.OIDCTokens;
import io.github.sbeholder32167.oidctemplate.client.tokens.impl.KeycloakTokens;
import io.github.sbeholder32167.oidctemplate.core.exception.JWKSException;
import io.github.sbeholder32167.oidctemplate.core.exception.NoWasSessionException;
import io.github.sbeholder32167.oidctemplate.core.verify.RSAJWKSVerifier;
import io.github.sbeholder32167.oidctemplate.core.verify.TokenVerifier;
import io.github.sbeholder32167.oidctemplate.client.*;
import io.github.sbeholder32167.oidctemplate.client.provider.AbstractOIDCProvider;
import io.github.sbeholder32167.oidctemplate.core.rest.RestfulUtil;
import io.github.sbeholder32167.oidctemplate.client.session.storage.OIDCAuthParameterStorage;
import io.github.sbeholder32167.oidctemplate.core.util.KeycloakUtil;
import io.github.sbeholder32167.oidctemplate.core.util.LogUtil;
import io.github.sbeholder32167.oidctemplate.core.util.OIDCUtil;
import org.springframework.http.HttpMethod;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URLEncoder;
import java.util.Map;
import java.util.UUID;

/**
 * Keycloak 인증 제공자 Class.<br>
 *
 * <p>Keycloak 인증에 필요한 동작 및 각종 Parameter와 Logic이 정의된 Class.<br>
 * Keycloak의 특성(토큰 구조, 파라미터명 등)이 반영되었다.<br></p>
 *
 * @author sbeholder6684
 * @version 1.0.0
 * @since 2026-06-28
 */
//-- set in OIDCCommonConfig.
public class KeycloakProvider extends AbstractOIDCProvider {
    public KeycloakProvider(final OIDCProviderConfig config, final RestfulUtil restfulUtil,
                            final OIDCAuthParameterStorage oidcAuthParameterStorage){
        super(config, restfulUtil, oidcAuthParameterStorage);
    }

    @Override
    public void redirectIDPAuthPage(HttpServletRequest request, HttpServletResponse response, final String redirectUri) throws AuthenticationCodeFlowException, IOException{
        String redirectUrl;
        if (redirectUri == null){
            redirectUrl = this.oidcProviderConfig.getRedirectUri();
        }else{
            redirectUrl = OIDCUtil.buildFullUrl(request, redirectUri);
        }
        String sessionId;
        try {
            sessionId = OIDCUtil.extractSessionId(request);
        }catch(NoWasSessionException ne){
            throw new AuthenticationCodeFlowException(AuthenticationCodeFlowException.Step.IDP_AUTH_REDIRECT,
                    AuthenticationCodeFlowException.Cause.NULL_WAS_SESSION_ID,
                    ne.getMessage());
        }
        String state = OIDCUtil.generateState(16);
        this.oidcAuthParameterStorage.setRequestParameter(STATE_ATTR, state, sessionId);
        String nonce = UUID.randomUUID().toString();
        this.oidcAuthParameterStorage.setRequestParameter(NONCE_ATTR, nonce, sessionId);
        StringBuilder builder = new StringBuilder(this.oidcProviderConfig.getAuthenticationEndpoint());
        builder.append("?client_id=").append(this.oidcProviderConfig.getClientId())
                .append("&redirect_uri=").append(URLEncoder.encode(redirectUrl, "UTF-8"))
                .append("&response_type=code")
                .append("&scope=").append(this.oidcProviderConfig.getScope())
                .append("&state=").append(state)
                .append("&nonce=").append(nonce);
        if (this.oidcProviderConfig.isUsePkce()){
            String codeVerifier = OIDCUtil.generateCodeVerifier();
            this.oidcAuthParameterStorage.setRequestParameter(PKCE_ATTR, codeVerifier, sessionId);
            builder.append("&code_challenge=").append(OIDCUtil.generateCodeChallenge(codeVerifier))
                    .append("&code_challenge_method=S256");
        }
        String idpAuthUri = builder.toString();
        response.sendRedirect(idpAuthUri);
        // 현재 서블릿 응답을 완전히 플러시(Flush)하여 종료
        // 뒤쪽 스프링 필터 체인이나 컨트롤러가 동작하는 것을 완전히 차단
        response.getWriter().flush();
    }

    @Override
    public OIDCDataTransferObject checkParameters(HttpServletRequest request) throws AuthenticationCodeFlowException {
        String state = request.getParameter("state");
        String code = request.getParameter("code");
        String sessionState = request.getParameter("session_state");
        String sessionId;
        try {
            sessionId = OIDCUtil.extractSessionId(request);
        }catch(NoWasSessionException ne){
            throw new AuthenticationCodeFlowException(AuthenticationCodeFlowException.Step.CHECK_PARAMETERS,
                    AuthenticationCodeFlowException.Cause.NULL_WAS_SESSION_ID,
                    ne.getMessage());
        }
        String savedState = String.valueOf(this.oidcAuthParameterStorage.getRequestParameterValue(STATE_ATTR, true, sessionId));
        String codeVerifier = String.valueOf(this.oidcAuthParameterStorage.getRequestParameterValue(PKCE_ATTR, true, sessionId));
        String nonce = String.valueOf(this.oidcAuthParameterStorage.getRequestParameterValue(NONCE_ATTR, true, sessionId));
        String scope = this.oidcProviderConfig.getScope();
        if (state == null || state.isEmpty() ||
                code == null || code.isEmpty() ||
                savedState == null || savedState.isEmpty() ||
                scope == null || scope.isEmpty() ||
                codeVerifier == null || codeVerifier.isEmpty()){
            throw new AuthenticationCodeFlowException(AuthenticationCodeFlowException.Step.CHECK_PARAMETERS,
                    AuthenticationCodeFlowException.Cause.INSUFFICIENT,
                    "Not enough parameters.");
        }
        //-- Compare State in Session.
        if (!savedState.equals(state)) {
            throw new AuthenticationCodeFlowException(AuthenticationCodeFlowException.Step.CHECK_STATE,
                    AuthenticationCodeFlowException.Cause.INVALID,
                    "Invalid state.");
        }
        //-- Session clear.
        request.getSession().removeAttribute(STATE_ATTR);
        request.getSession().removeAttribute(PKCE_ATTR);
        this.oidcAuthParameterStorage.removeRequestParameterAdapter(sessionId);
        //-- Generate Result object.
        OIDCDataTransferObject result = new OIDCDataTransferObject();
        result.setState(state);
        result.setCode(code);
        result.setScope(scope);
        result.setCodeVerifier(codeVerifier);
        result.setSessionState(sessionState);
        result.setNonce(nonce);
        //-- 만약 보안을 위해 Session을 refresh할 경우, 여기서 session Id를 넣는 것은 무의미하다.
        // NOSONAR result.setSessionId(sessionId);
        return result;
    }

    public synchronized OIDCTokenTransferObject acquireTokens(OIDCDataTransferObject dto, final String redirectUri) throws AuthenticationCodeFlowException {
        Map<String, Object> tokenResponse = OIDCUtil.exchangeCodeForToken(
                this.restfulUtil, this.oidcProviderConfig,
                dto.getCode(), dto.getCodeVerifier(), dto.getState(), dto.getSessionState(), dto.getScope(),
                redirectUri);
        if (tokenResponse == null || tokenResponse.isEmpty()){
            throw new AuthenticationCodeFlowException(AuthenticationCodeFlowException.Step.TOKEN_EXCHANGE,
                    AuthenticationCodeFlowException.Cause.NULL_VALUE, "Null Token response.");
        }
        if (tokenResponse.get(ACCESS_TOKEN) == null ||
                tokenResponse.get(REFRESH_TOKEN) == null){
            throw new AuthenticationCodeFlowException(AuthenticationCodeFlowException.Step.TOKEN_EXCHANGE,
                    AuthenticationCodeFlowException.Cause.INSUFFICIENT, "Insufficient tokens");
        }
        OIDCTokenTransferObject result = new OIDCTokenTransferObject();
        if (tokenResponse.get(ID_TOKEN) != null && !String.valueOf(tokenResponse.get(ID_TOKEN)).isEmpty()){
            result.setIdToken(String.valueOf(tokenResponse.get(ID_TOKEN)));
        }
        result.setAccessToken(String.valueOf(tokenResponse.get(ACCESS_TOKEN)));
        result.setRefreshToken(String.valueOf(tokenResponse.get(REFRESH_TOKEN)));
        if (tokenResponse.get(EXPIRES_IN) != null){
            result.setExpiresIn(Integer.parseInt(String.valueOf(tokenResponse.get(EXPIRES_IN))));
        }
        if (tokenResponse.get(REFRESH_EXPIRES_IN) != null){
            result.setRefreshExpiresIn(Integer.parseInt(String.valueOf(tokenResponse.get(REFRESH_EXPIRES_IN))));
        }
        return result;
    }

    public synchronized OIDCTokenTransferObject refreshTokens(final String refreshToken) throws TokenRefreshException {
        Map<String, Object> tokenResponse = OIDCUtil.refreshToken(this.restfulUtil, this.oidcProviderConfig, refreshToken);
        if (tokenResponse == null || tokenResponse.isEmpty()){
            throw new TokenRefreshException(TokenRefreshException.Cause.NO_RESPONSE, "Null Token response.");
        }
        if (tokenResponse.get(ACCESS_TOKEN) == null){
            throw new TokenRefreshException(TokenRefreshException.Cause.INSUFFICIENT, "Insufficient tokens");
        }
        OIDCTokenTransferObject result = new OIDCTokenTransferObject();
        if (tokenResponse.get(ID_TOKEN) != null && !String.valueOf(tokenResponse.get(ID_TOKEN)).isEmpty()){
            result.setIdToken(String.valueOf(tokenResponse.get(ID_TOKEN)));
        }
        result.setAccessToken(String.valueOf(tokenResponse.get(ACCESS_TOKEN)));
        if (tokenResponse.get(REFRESH_TOKEN) != null && !String.valueOf(tokenResponse.get(REFRESH_TOKEN)).isEmpty()){
            result.setRefreshToken(String.valueOf(tokenResponse.get(REFRESH_TOKEN)));
        }else{
            result.setRefreshToken(refreshToken);
            LogUtil.info("Old refresh token will be reused.", this);
        }
        if (tokenResponse.get(EXPIRES_IN) != null){
            result.setExpiresIn(Integer.parseInt(String.valueOf(tokenResponse.get(EXPIRES_IN))));
        }
        if (tokenResponse.get(REFRESH_EXPIRES_IN) != null){
            result.setRefreshExpiresIn(Integer.parseInt(String.valueOf(tokenResponse.get(REFRESH_EXPIRES_IN))));
        }
        return result;
    }

    @Override
    public void verifyToken(final OIDCTokenTransferObject tto, final String nonce) throws TokenVerifyException {
        TokenVerifier.verifyIDToken(tto.getIdToken(), this.oidcProviderConfig, nonce);
        TokenVerifier.verifyAccessToken(tto.getAccessToken(), this.oidcProviderConfig);
        try{
            RSAJWKSVerifier.verifyToken(this.restfulUtil, this.oidcProviderConfig.getJwksUri(), tto.getIdToken());
            RSAJWKSVerifier.verifyToken(this.restfulUtil, this.oidcProviderConfig.getJwksUri(), tto.getAccessToken());
        }catch(JWKSException je){
            throw new TokenVerifyException(TokenVerifyException.Cause.JWKS, "JWKS Error:" + je.step.name() + "-" +  je.getMessage());
        }
    }

    @Override
    public OIDCTokens generateTokens(final OIDCTokenTransferObject tto) throws TokenProcessingException{
        return new KeycloakTokens(tto);
    }

    @Override
    public long extractAccessTokenExpirationTime(final OIDCTokens tokens) throws TokenProcessingException {
        //-- Extract expiration time for access token.
        Map<String, Claim> accessTokenMap = OIDCUtil.parseJwtPayload(tokens.getAccessToken());
        if (accessTokenMap == null){
            throw new TokenProcessingException("Invalid Access Token.");
        }
        //-- Set default AccessTokenExpirationTime.
        long accessTokenExpireTimeoutSec = (System.currentTimeMillis() / 1000) + this.defaultAccessTokenDurationSec;
        Claim expClaim = accessTokenMap.get("exp");
        if (expClaim != null){
            accessTokenExpireTimeoutSec = expClaim.asLong();
            LogUtil.info("Expiration time extracted successfully.(Register):" + accessTokenExpireTimeoutSec, this);
        }
        return accessTokenExpireTimeoutSec;
    }

    @Override
    public long extractRefreshTokenExpirationTime(final OIDCTokens tokens) throws TokenProcessingException {
        //-- Extract expiration time for refresh token.
        Map<String, Claim> refreshTokenMap = OIDCUtil.parseJwtPayload(tokens.getRefreshToken());
        if (refreshTokenMap == null){
            throw new TokenProcessingException("Invalid Refresh Token.");
        }
        long refreshTokenExpireTimeoutSec = (System.currentTimeMillis() / 1000) + this.defaultRefreshTokenDurationSec;
        Claim refTypClaim = refreshTokenMap.get("typ");
        Claim refExpClaim = refreshTokenMap.get("exp");
        if (refTypClaim != null && refExpClaim != null){
            if (refTypClaim.asString().equalsIgnoreCase("OFFLINE")){
                refreshTokenExpireTimeoutSec = Long.MAX_VALUE;
            }else{
                refreshTokenExpireTimeoutSec = refExpClaim.asLong();
            }
        }
        return refreshTokenExpireTimeoutSec;
    }

    /**
     * Outbound IDP Logout을 수행한다.<br>
     * Keycloak의 경우 IDP의 Logout URI로의 Redirect가 수행된다.<br>
     * @param request 서블릿 요청 객체
     * @param response 서블릿 응답 객체
     * @param oidcSessionManager OIDC 세션 관리자. 내부 OIDC Logout을 수행하기 위해 필요.
     * @param clientLogoutAdapter Client Logout Adapter. 내부 OIDC Logout 전/후 처리를 위해 필요.
     * @throws OIDCLogoutException OIDC 세션에 ID Token이 없을 경우를 포함한 Token 관련 예외 발생 시 던져진다.
     * @throws IOException Redirect 동작이 존재할 경우, 실패 시 발생
     */
    @Override
    public void doOutboundIDPLogout(HttpServletRequest request, HttpServletResponse response,
                                    OIDCSessionManager oidcSessionManager, ClientLogoutAdapter clientLogoutAdapter) throws OIDCLogoutException, IOException{
        //-- process manual IDP logout.
        //-- 사용자에 의한 직접적인 Outbound Logout은 세션의 쿠키가 유지됨.
        String sessionId = OIDCUtil.getCookieValue(request, OIDCConstants.COOKIE_NAME);
        OIDCSession sObj = oidcSessionManager.getSessionBySessionID(sessionId);
        if (sObj == null) {
            throw new OIDCLogoutException(AuthenticationCodeFlowException.Cause.NO_OIDC_SESSION, "Not found session.");
        }
        //-- invalidate OIDC Session and legacy Session.
        OIDCUtil.doLogout(sObj.getSid(), request, response, oidcSessionManager,clientLogoutAdapter,true);
        String postLogoutRedirectUrl = this.oidcProviderConfig.getPostLogoutUri();
        String idTokenHint = sObj.getTokens().getIDToken();
        if (idTokenHint == null || idTokenHint.isEmpty()) {
            LogUtil.error("Id Token Not found.", this);
            throw new OIDCLogoutException(AuthenticationCodeFlowException.Cause.INSUFFICIENT, "Not found ID token.");
        }
        String logoutUri = this.oidcProviderConfig.getLogoutUri() + "?client_id=" + this.oidcProviderConfig.getClientId() +
                "&post_logout_redirect_uri=" + postLogoutRedirectUrl +
                "&id_token_hint=" + idTokenHint;
        response.sendRedirect(logoutUri);
    }

    /**
     * Inbound IDP Logout에 대응하여 수행.<br>
     * Keycloak의 경우 Post/Get Method에 따라 Front/Back Channel Logout 여부가 결정된다.<br>
     * @param request 서블릿 요청 객체
     * @param response 서블릿 응답 객체
     * @param oidcSessionManager OIDC 세션 관리자. 내부 OIDC Logout을 수행하기 위해 필요.
     * @param clientLogoutAdapter Client Logout Adapter. 내부 OIDC Logout 전/후 처리를 위해 필요.
     * @throws OIDCLogoutException Logout Token 검증 실패 또는 각종 로그아웃 관련 예외 발생 시 던져진다
     */
    @Override
    public void doInboundIDPLogout(HttpServletRequest request, HttpServletResponse response,
                                   OIDCSessionManager oidcSessionManager, ClientLogoutAdapter clientLogoutAdapter) throws OIDCLogoutException{
        if (request.getMethod().equals(HttpMethod.POST.name())) {
            //-- process IDP Back Channel logout.
            //-- Back Channel logout.
            String logoutToken = request.getParameter("logout_token");
            if (logoutToken == null){
                LogUtil.error("No logout token received.", this);
                throw new OIDCLogoutException(AuthenticationCodeFlowException.Cause.NULL_VALUE, "Null logout token");
            }
            try {
                RSAJWKSVerifier.verifyToken(this.restfulUtil, this.oidcProviderConfig.getJwksUri(), logoutToken);
            }catch(JWKSException je){
                throw new OIDCLogoutException(AuthenticationCodeFlowException.Cause.INVALID, je.getLocalizedMessage());
            }
            String sid = KeycloakUtil.extractSidFromLogoutToken(logoutToken);
            if (oidcSessionManager.getSessionBySID(sid) == null){
                LogUtil.info("[" + sid + "] Already logged out.", this);
            }else{
                OIDCUtil.doLogout(sid, request, response,oidcSessionManager,clientLogoutAdapter,false);
                LogUtil.info("OIDC Session and client Session has been removed successfully.(Lazy)", this);
            }
        } else if (request.getMethod().equals(HttpMethod.GET.name())) {
            //-- process IDP Front Channel logout. Not recommended because there is no source verification.
            //-- Front Channel logout.
            String sid = request.getParameter("sid");
            if (sid == null){
                throw new OIDCLogoutException(AuthenticationCodeFlowException.Cause.NO_SID, "No SID in front channel logout msg.");
            }
            if (oidcSessionManager.getSessionBySID(sid) == null){
                LogUtil.info("[" + sid + "] Already logged out.", this);
            }else{
                OIDCUtil.doLogout(sid, request, response,oidcSessionManager,clientLogoutAdapter,false);
                LogUtil.info("OIDC Session and client Session has been removed successfully.(Lazy)", this);
            }
        } else {
            LogUtil.error("Not supported method:" + request.getMethod(), this);
        }
    }
}