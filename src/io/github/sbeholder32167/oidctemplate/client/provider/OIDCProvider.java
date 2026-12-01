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
package io.github.sbeholder32167.oidctemplate.client.provider;

import io.github.sbeholder32167.oidctemplate.client.adapter.ClientLogoutAdapter;
import io.github.sbeholder32167.oidctemplate.client.exception.*;
import io.github.sbeholder32167.oidctemplate.client.session.OIDCSessionManager;
import io.github.sbeholder32167.oidctemplate.client.tokens.OIDCTokens;
import io.github.sbeholder32167.oidctemplate.client.OIDCDataTransferObject;
import io.github.sbeholder32167.oidctemplate.client.OIDCTokenTransferObject;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * OIDC 인증 제공자 Interface.<br>
 *
 * <p>OIDC 인증에 필요한 동작 및 각종 Parameter와 Logic이 정의된 Interface.<br>
 * IDP에 따라 따로 구현되어야 한다.<br></p>
 *
 * @author sbeholder6684
 * @version 1.0.0
 * @since 2026-06-28
 * @see AbstractOIDCProvider
 */
public interface OIDCProvider {
    /**
     * IDP 인증 페이지로의 Redirect를 위한 URL을 생성하고 그 페이지로 Redirect한다.<br>
     * OAuth 2.0 Standard flow의 시작점.<br>
     * Request Parameter (state, PKCE) 를 생성해야 하는 위치이다.<br>
     * @param request 서블릿 요청 객체
     * @param response 서블릿 응답 객체. Redirect에 활용.
     * @param redirectUri Login Filter에 정의된 Redirect URL.
     * @throws AuthenticationCodeFlowException URL Encoding Exception
     */
    void redirectIDPAuthPage(HttpServletRequest request, HttpServletResponse response, final String redirectUri) throws AuthenticationCodeFlowException, IOException;

    /**
     * Parameter parsing. DTO 생성.<br> IDP 인증 후 Redirect URL로 진입할 경우 이용된다.<br>
     * Request Parameter (state, PKCE) 를 청소하기 좋은 위치이다.<br>
     * @param request 서블릿 요청 객체
     * @return Code, Code Verifier, state, Session State, Scope가 포함된 객체.
     * @throws AuthenticationCodeFlowException Parameter / State check failed.
     */
    OIDCDataTransferObject checkParameters(HttpServletRequest request) throws AuthenticationCodeFlowException;

    /**
     * IDP에서 Token을 가져온다
     * @param dto Code, Code Verifier, state, Session State, Scope가 포함된 객체.
     * @param redirectUri Redirect Uri
     * @return Token 객체.(ID Token, Access Token, Refresh Token)
     * @throws AuthenticationCodeFlowException Token을 받지 못했거나 누락된 경우 던져진다
     */
    OIDCTokenTransferObject acquireTokens(OIDCDataTransferObject dto, final String redirectUri) throws AuthenticationCodeFlowException;

    /**
     * 토큰을 갱신한다
     * @param refreshToken Refresh Token
     * @return Token 객체.(ID Token, Access Token, Refresh Token)
     * @throws TokenRefreshException Token을 받지 못했거나 누락된 경우 던져진다
     */
    OIDCTokenTransferObject refreshTokens(final String refreshToken) throws TokenRefreshException;

    /**
     * JWKS 토큰 검증<br>
     * Keycloak의 경우에는 Access Token 및 Logout Token까지 검증 가능하나, Google의 경우는 ID Token만 검증 가능.<br>
     * @param tto ID, Access 전체 포함 객체.
     * @param nonce 인증 Flow 시작 시 작성하여 서버로 보낸 임의의 값. 없을 경우 검증하지 않는다
     * @throws TokenVerifyException 검증이 실패하면 발생한다. Claim 또는 JWKS 검증 모두 해당된다.
     */
    void verifyToken(final OIDCTokenTransferObject tto, final String nonce) throws TokenVerifyException;

    /**
     * 각 Provider에 알맞은 OIDC Tokens를 생성한다.
     * @param tto ID, Access 전체 포함 객체.
     * @return 각 Provider 별 OIDC Tokens 객체. 토큰과 그것을 약간 파싱한 내역.
     * @throws TokenProcessingException 필수 Claim이 없어서 초기 식별자를 파싱하지 못하여 정상적으로 OIDC Tokens 구현체를 생성하지 경우 발생.
     */
    OIDCTokens generateTokens(final OIDCTokenTransferObject tto) throws TokenProcessingException;

    /**
     * Access Token의 만료시간을 추출<br>
     * OIDCSession Storage의 register 메서드에서 사용된다.<br>
     * @param tto OIDCTokens 객체. 내부 Access Token이 있어야 한다.
     * @return Access Token 만료시각(초)
     * @throws TokenProcessingException Access Token이 null 또는 빈칸이거나 파싱 실패일 경우 던져진다
     */
    long extractAccessTokenExpirationTime(final OIDCTokens tto) throws TokenProcessingException;
    /**
     * Refresh Token의 만료시간을 추출<br>
     * OIDCSession Storage의 register 메서드에서 사용된다.<br>
     * @param tto OIDCTokens 객체. 내부 Refresh Token이 있어야 한다.
     * @return Refresh Token 만료시각(초)
     * @throws TokenProcessingException Refresh Token이 null 또는 빈칸이거나 파싱 실패일 경우 던져진다
     */
    long extractRefreshTokenExpirationTime(final OIDCTokens tto) throws TokenProcessingException;

    /**
     * Outbound IDP Logout을 수행한다.<br>
     * @param request 서블릿 요청 객체
     * @param response 서블릿 응답 객체
     * @param oidcSessionManager OIDC 세션 관리자. 내부 OIDC Logout을 수행하기 위해 필요.
     * @param clientLogoutAdapter Client Logout Adapter. 내부 OIDC Logout 전/후 처리를 위해 필요.
     * @throws OIDCLogoutException OIDC 세션에 ID Token이 없을 경우를 포함한 Logout 로직 관련 예외 발생 시 던져진다.
     * @throws IOException Redirect 동작이 존재할 경우, 실패 시 발생
     */
    void doOutboundIDPLogout(HttpServletRequest request, HttpServletResponse response,
                             OIDCSessionManager oidcSessionManager, ClientLogoutAdapter clientLogoutAdapter) throws OIDCLogoutException, IOException;

    /**
     * Inbound IDP Logout에 대응하여 수행.<br>
     * @param request 서블릿 요청 객체
     * @param response 서블릿 응답 객체
     * @param oidcSessionManager OIDC 세션 관리자. 내부 OIDC Logout을 수행하기 위해 필요.
     * @param clientLogoutAdapter Client Logout Adapter. 내부 OIDC Logout 전/후 처리를 위해 필요.
     * @throws OIDCLogoutException Logout Token 검증 실패 또는 각종 로그아웃 관련 예외 발생 시 던져진다
     */
    void doInboundIDPLogout(HttpServletRequest request, HttpServletResponse response,
                            OIDCSessionManager oidcSessionManager, ClientLogoutAdapter clientLogoutAdapter) throws OIDCLogoutException;
}
