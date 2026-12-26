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
package io.github.sbeholder32167.oidctemplate.core.util;

import com.auth0.jwt.JWT;
import com.auth0.jwt.exceptions.JWTDecodeException;
import com.auth0.jwt.interfaces.Claim;
import io.github.sbeholder32167.oidctemplate.core.OIDCConstants;
import io.github.sbeholder32167.oidctemplate.client.adapter.ClientLogoutAdapter;
import io.github.sbeholder32167.oidctemplate.client.exception.*;
import io.github.sbeholder32167.oidctemplate.client.config.provider.OIDCProviderConfig;
import io.github.sbeholder32167.oidctemplate.client.OIDCTokenTransferObject;
import io.github.sbeholder32167.oidctemplate.client.tokens.OIDCTokens;
import io.github.sbeholder32167.oidctemplate.client.provider.OIDCProvider;
import io.github.sbeholder32167.oidctemplate.core.exception.NoWasSessionException;
import io.github.sbeholder32167.oidctemplate.core.rest.RestfulUtil;
import io.github.sbeholder32167.oidctemplate.client.session.OIDCSession;
import io.github.sbeholder32167.oidctemplate.client.session.OIDCSessionManager;
import org.springframework.http.*;
import org.springframework.util.Base64Utils;
import org.springframework.web.context.request.RequestContextHolder;

import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;

/**
 * OIDC 인증 및 동작에 관련된 공통 메서드 모음.<br>
 *
 * @author sbeholder6684
 * @version 1.0.0
 * @since 2026-05-22
 */
public class OIDCUtil {
    private OIDCUtil() {}

    private static final SecureRandom secureRandom = new SecureRandom();
    /**
     * State를 생성한다.
     * @return State 문자열
     */
    public static String generateState(final int length) {
        byte[] randomBytes = new byte[length];
        secureRandom.nextBytes(randomBytes);
        //-- After JDK 1.7
        //return Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
        //-- Before JDK 1.8
        return Base64Utils.encodeToUrlSafeString(randomBytes).replaceAll("=+$", "");
    }
    /**
     * URI 패스를 기반으로 완전한 URL 주소를 빌드
     * @param request 현재 인입된 HTTP 요청 객체
     * @param uriPath 결합할 엔드포인트 URI 패스 (예: "/auth/oidc/callback")
     * @return 완성된 URL 문자열
     */
    public static String buildFullUrl(HttpServletRequest request, String uriPath) {
        String scheme = request.getScheme();
        String serverName = request.getServerName();
        int serverPort = request.getServerPort();

        StringBuilder urlBuilder = new StringBuilder();
        urlBuilder.append(scheme).append("://").append(serverName);
        if (("http".equals(scheme) && serverPort != 80) || ("https".equals(scheme) && serverPort != 443)) {
            urlBuilder.append(":").append(serverPort);
        }

        if (!uriPath.startsWith("/")) {
            urlBuilder.append("/");
        }
        urlBuilder.append(request.getContextPath());
        urlBuilder.append(uriPath);
        return urlBuilder.toString();
    }

    /**
     * PKCE-Code Verifier 생성
     * @return Code Verifier
     */
    public static String generateCodeVerifier() {
        byte[] codeVerifier = new byte[32]; // 32바이트의 난수 생성
        secureRandom.nextBytes(codeVerifier);
        //-- After JDK 1.7
        //return Base64.getUrlEncoder().withoutPadding().encodeToString(codeVerifier);
        //-- Before JDK 1.8
        return Base64Utils.encodeToUrlSafeString(codeVerifier).replaceAll("=+$", "");
    }

    /**
     * PKCE-Code Challenge 생성
     * @param codeVerifier Code Verifier
     * @return Code Challenge(SHA-256)
     */
    public static String generateCodeChallenge(String codeVerifier) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(codeVerifier.getBytes(StandardCharsets.UTF_8));
            //-- After JDK 1.7
            //return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
            //-- Before JDK 1.8
            return Base64Utils.encodeToUrlSafeString(hash).replaceAll("=+$", "");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256", e);
        }
    }

    /**
     * SecureRandom을 이용하여 AES256 Key를 생성
     * @return Key bytes
     */
    public static byte[] generateSecretKeyForRefreshTokenEncrypt(){
        byte[] secretKey = new byte[32];
        secureRandom.nextBytes(secretKey);
        return secretKey;
    }

    /**
     * 주어진 서블릿 요청 객체에서 Session ID를 추출한다.<br>
     * JSESSIONID Cookie 값이 세션 추출 과정에서 변경되지 말아야 할 경우 이용.<br>
     * @param request 서블릿 요청 객체
     * @return Session ID
     * @throws NoWasSessionException 주어진 요청에서 세션이 없을 경우 발생.
     */
    public static String extractSessionId(final HttpServletRequest request) throws NoWasSessionException {
        HttpSession session = request.getSession(false);
        if (session == null){
            throw new NoWasSessionException("Null Session");
        }
        return session.getId();
    }

    /**
     * Token Endpoint에 요청하여 Token을 받아온다.
     * @param restUtil RestfulUtil Object.
     * @param config OIDC Provider Config bean.
     * @param code 인증 완료 코드
     * @param codeVerifier PKCE Code Verifier
     * @param sessionState 인증 후 리턴되는 State.
     * @return JWKS 검증이 되지 않은 토큰<br>id_token, access_token, refresh_token<br>Nullable
     */
    public static Map<String, Object> exchangeCodeForToken(final RestfulUtil restUtil, final OIDCProviderConfig config,
                                                           String code, String codeVerifier, String state,
                                                           String sessionState, String scope, String redirectUri) {
        //-- Access Token과 idToken을 받아온다..
        final HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        Map<String, String> bodyParams = new HashMap<String, String>();
        bodyParams.put("grant_type","authorization_code");
        bodyParams.put("code",code);
        if (sessionState != null && !sessionState.isEmpty()){
            bodyParams.put("session_state",sessionState);
        }
        bodyParams.put("state",state);
        bodyParams.put("client_id", config.getClientId());
        bodyParams.put("client_secret",config.getClientSecret());
        bodyParams.put("code_verifier", codeVerifier);
        if (redirectUri == null){
            bodyParams.put("redirect_uri",config.getRedirectUri());
        }else{
            bodyParams.put("redirect_uri",redirectUri);
        }
        bodyParams.put("scope", scope.replace(","," "));
        ResponseEntity<Map> response = restUtil.doRestful(config.getTokenEndpoint(), HttpMethod.POST, headers, bodyParams, Map.class);
        HttpStatus resCode = response.getStatusCode();
        if (resCode == HttpStatus.OK){
            Map<String, Object> result = new HashMap<String, Object>();
            for(Object rawK : response.getBody().keySet()){
                result.put(String.valueOf(rawK), response.getBody().get(rawK));
            }
            return result;
        }else{
            LogUtil.error("Token request has failed:" + resCode.value(), OIDCUtil.class.getName());
            return null;
        }
    }

    /**
     * 토큰 갱신
     * @param restUtil RestfulUtil Object.
     * @param config OIDC Provider Config bean.
     * @param refreshToken Refresh Token
     * @return JWKS 검증이 되지 않은 토큰<br>id_token, access_token, refresh_token<br>Nullable
     */
    public static Map<String, Object> refreshToken(final RestfulUtil restUtil, final OIDCProviderConfig config,
                                                   final String refreshToken) {
        final HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        Map<String, String> bodyParams = new HashMap<String, String>();
        bodyParams.put("grant_type","refresh_token");
        bodyParams.put("refresh_token",refreshToken);
        bodyParams.put("client_id", config.getClientId());
        bodyParams.put("client_secret",config.getClientSecret());
        bodyParams.put("scope", config.getScope().replace(","," "));
        ResponseEntity<Map> response = restUtil.doRestful(config.getTokenEndpoint(), HttpMethod.POST, headers, bodyParams, Map.class);
        HttpStatus resCode = response.getStatusCode();
        if (resCode == HttpStatus.OK){
            Map<String, Object> result = new HashMap<String, Object>();
            for(Object rawK : response.getBody().keySet()){
                result.put(String.valueOf(rawK), response.getBody().get(rawK));
            }
            return result;
        }else{
            LogUtil.error("Token(Refresh) request has failed:" + resCode.value(), OIDCUtil.class.getName());
            return null;
        }
    }

    /**
     * Client Credentials Type의 Token을 받아온다.<br>
     * 일반 사용자 인증이 필요한 Token들과 다르다.<br>
     * @param restUtil RestfulUtil Object.
     * @param config OIDC Provider Config bean.
     * @return JWKS 검증이 되지 않은 토큰<br>access_token<br>Nullable
     */
    public static Map<String, Object> getTokensByClientCredentials(final RestfulUtil restUtil, final OIDCProviderConfig config){
        final HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        Map<String, String> bodyParams = new HashMap<String, String>();
        bodyParams.put("grant_type","client_credentials");
        bodyParams.put("client_id", config.getClientId());
        bodyParams.put("client_secret",config.getClientSecret());
        ResponseEntity<Map> response = restUtil.doRestful(config.getTokenEndpoint(), HttpMethod.POST, headers, bodyParams, Map.class);
        HttpStatus resCode = response.getStatusCode();
        if (resCode == HttpStatus.OK){
            Map<String, Object> result = new HashMap<String, Object>();
            for(Object rawK : response.getBody().keySet()){
                result.put(String.valueOf(rawK), response.getBody().get(rawK));
            }
            return result;
        }else{
            LogUtil.error("Access token(Client Credentials) request has failed:" + resCode.value(), OIDCUtil.class.getName());
            return null;
        }
    }
    /**
     * JWT를 파싱하여 Map의 형태로 Claim들을 제공
     * @param tokenStr JSON Web Token.
     * @return Token Map
     */
    public static Map<String, Claim> parseJwtPayload(String tokenStr) {
        try{
            return JWT.decode(tokenStr).getClaims();
        }catch(JWTDecodeException je){
            LogUtil.error("JWT Decode Exception:" + je.getLocalizedMessage(), OIDCUtil.class.getName());
            return null;
        }
    }

    /**
     * OIDC Session Logout 처리.<br> Client Legacy Session의 만료처리도 같이 진행.
     * 세션을 무효화 시킨 후, client Logout Adapter의 doJobPostLogout을 주어진 postLogoutParam과 함께 실행시킨다.<br>
     * @param sid Session ID. IDP에서 발급한 세션 식별자.
     * @param request 서블릿 요청 객체
     * @param response 서블릿 응답 객체
     * @param sessionManager OIDC Session Storage Bean
     * @param clientLogoutAdapter OIDCLogoutAdapter. Nullable.
     * @throws OIDCLogoutException SID 또는 세션을 찾지 못하는 경우 발생
     */
    public static void doLogout(final String sid,
                                HttpServletRequest request, HttpServletResponse response,
                                OIDCSessionManager sessionManager, ClientLogoutAdapter clientLogoutAdapter, boolean isNow) throws OIDCLogoutException {
        if (sid == null || sid.isEmpty()){
            throw new OIDCLogoutException(AuthenticationCodeFlowException.Cause.NO_SID, "No Session Id");
        }
        //-- Logout에서는 사용자에 의한 쿠키가 전달되지 않을 때도 있다.
        OIDCSession session;
        if (request.getSession(false) == null){
            session = sessionManager.getSessionBySID(sid);
        }else{
            String sessionId = OIDCUtil.getCookieValue(request, OIDCConstants.COOKIE_NAME);
            session = sessionManager.getSessionBySessionID(sessionId);
        }
        if (session == null){
            throw new OIDCLogoutException(AuthenticationCodeFlowException.Cause.NO_OIDC_SESSION, "Null Session.");
        }
        if (clientLogoutAdapter != null){
            clientLogoutAdapter.doJobBeforeLogout(request, response ,session.getTokens());
        }
        try {
            sessionManager.expireSession(request, response, sid, isNow);
        }catch(NoWasSessionException oe){
            LogUtil.error(oe.getMessage(), OIDCUtil.class.getName());
        }
        if (clientLogoutAdapter != null){
            clientLogoutAdapter.doJobPostLogout(response ,session.getTokens());
        }
    }

    /**
     * 세션 내 토큰을 갱신
     * @param oidcSession OIDC Session
     * @param oidcProvider OIDC Provider (Keycloak ...)
     * @throws TokenRefreshException Access / Refresh Token의 파싱 실패 또는 null.
     */
    public static void refreshTokenInSession(OIDCSession oidcSession, OIDCProvider oidcProvider) throws TokenRefreshException {
        LogUtil.info("checked token that needed to refresh:" + oidcSession.getSid(), OIDCUtil.class.getName());
        OIDCTokens tObj = oidcSession.getTokens();
        try {
            OIDCTokenTransferObject tto = oidcProvider.refreshTokens(tObj.getRefreshToken());
            if (tto.getAccessToken() == null || tto.getAccessToken().isEmpty()){
                LogUtil.error( "Auto token refresh has been failed. No Access Token", OIDCUtil.class.getName());
            }else{
                tObj.setAccessToken(tto.getAccessToken());
                long newTokenExpirationTimeSec = extractAccessTokenExpTime(oidcProvider, tObj);
                oidcSession.setAccessTokenExpirationTimeSec(newTokenExpirationTimeSec);
            }
            if (tto.getRefreshToken() != null && !tto.getRefreshToken().isEmpty()){
                tObj.setRefreshToken(tto.getRefreshToken());
                long newTokenExpirationTimeSec = extractRefreshTokenExpTime(oidcProvider, tObj);
                oidcSession.setRefreshTokenExpirationTimeSec(newTokenExpirationTimeSec);
            }
            oidcSession.setLatestIdptouchTimeSec(System.currentTimeMillis() / 1000);
        } catch (TokenRefreshException tre) {
            LogUtil.error("Auto token refresh has been failed:" + oidcSession.getSid() + " : " + tre.getLocalizedMessage(), OIDCUtil.class.getName());
            if (tre.getExpCause() == TokenRefreshException.Cause.NO_RESPONSE){
                throw tre;
            }
        }
    }
    private static long extractAccessTokenExpTime(OIDCProvider oidcProvider, OIDCTokens oidcTokens){
        long expirationTimeSec;
        try{
            expirationTimeSec = oidcProvider.extractAccessTokenExpirationTime(oidcTokens);
            LogUtil.info("Expiration time extracted successfully(Auto Refreshed):" + expirationTimeSec, OIDCUtil.class.getName());
        }catch(TokenProcessingException tpe){
            expirationTimeSec = System.currentTimeMillis() / 1000 + 300;
            LogUtil.info("Expiration time extracting has failed.Applied 300s as Default Value.(Auto Refreshed):" + expirationTimeSec, OIDCUtil.class.getName());
        }
        return expirationTimeSec;
    }
    private static long extractRefreshTokenExpTime(OIDCProvider oidcProvider, OIDCTokens oidcTokens){
        long expirationTimeSec;
        try{
            expirationTimeSec = oidcProvider.extractRefreshTokenExpirationTime(oidcTokens);
            LogUtil.info("Expiration time in Refresh token extracted successfully(Auto Refreshed):" + expirationTimeSec, OIDCUtil.class.getName());
        }catch(TokenProcessingException tpe){
            expirationTimeSec = System.currentTimeMillis() / 1000 + 3600;
            LogUtil.info("Expiration time in Refresh token extracting has failed.Applied 1 Hour as Default Value.(Auto Refreshed):" + expirationTimeSec, OIDCUtil.class.getName());
        }
        return expirationTimeSec;
    }

    /**
     * 주어진 서블릿 요청에서 해당 Cookie Key의 값을 추출한다.<br/>
     * 주의 : JSESSIONID Cookie의 값을 읽는 것은 현재 WAS Session ID와 다를 수 있다.
     * Cookie는 Set-Cookie가 포함된 Response가 브라우저로 전달되어야 값이 갱신된다.<br/>
     * @param request 서블릿 요청 객체
     * @param cookieKey Cookie Key 문자열
     * @return 없을 경우 빈칸을 리턴한다.
     */
    public static String getCookieValue(HttpServletRequest request, final String cookieKey){
        String cookieKeyStr;
        if (cookieKey == null || cookieKey.isEmpty()){
            cookieKeyStr = "JSESSIONID";
        }else{
            cookieKeyStr = cookieKey;
        }
        String targetCookieValue = "";
        Cookie[] cookies = request.getCookies(); // 또는 그냥 request.getCookies()
        if (request.getCookies() != null) {
            for (Cookie cookie : cookies) {
                if (cookieKeyStr.equals(cookie.getName())) {
                    targetCookieValue = cookie.getValue();
                    break;
                }
            }
        }
        return targetCookieValue;
    }

    /**
     * Access Token으로 보호되는 Endpoint에 접근<br>
     * @param restUtil Restful Object
     * @param uri Target URI
     * @param accessToken Access Token
     * @param method Http Method (GET, POST)
     * @param param Body Parameters
     * @param resultClass Result Class
     * @return Spring ResponseEntity를 그대로 리턴.
     * @param <T> 템플릿
     */
    public static <T> ResponseEntity<T> queryAPI(RestfulUtil restUtil, final String uri, final String accessToken,
                                                 HttpMethod method, Map<String, String> param, Class<T> resultClass){
        final HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        headers.set("Authorization", "Bearer " + accessToken);
        Map<String, String> tMap = param;
        if (tMap == null){
            tMap = new HashMap<String, String>();
        }
        return restUtil.doRestful(uri, method, headers, tMap, resultClass);
    }

    /**
     * Access Token으로 보호되는 Endpoint에 접근<br>
     * OIDCUtil.queryAPI 메서드의 편의성 Wrapper.<br>
     * @param restUtil Restful Object
     * @param uri Target URI
     * @param accessToken Access Token
     * @param method Http Method (GET, POST)
     * @param param Body Parameters
     * @return Map으로 변환된 값을 리턴. 200 응답이 아닐 경우 null을 리턴한다.
     */
    public static Map<String, Object> queryAPIbyMap(RestfulUtil restUtil, final String uri, final String accessToken,
                                                    HttpMethod method, Map<String, String> param){
        ResponseEntity<Map> response = queryAPI(restUtil, uri, accessToken, method, param, Map.class);
        HttpStatus resCode = response.getStatusCode();
        if (resCode == HttpStatus.OK){
            Map<String, Object> result = new HashMap<String, Object>();
            for(Object rawK : response.getBody().keySet()){
                result.put(String.valueOf(rawK), response.getBody().get(rawK));
            }
            return result;
        }else{
            LogUtil.error("failed(queryAPIbyMap):" + resCode.value(), OIDCUtil.class.getName());
            return null;
        }
    }

    /**
     * find Token helper method.
     * @param oidcSessionManager OIDC Session manager bean.
     * @param sessionId WAS Session ID. Cookie Value. Nullable.
     * @return OIDCTokens
     * @throws OIDCSessionException No session or No Tokens.
     */
    public static OIDCTokens findTokens(OIDCSessionManager oidcSessionManager, final String sessionId) throws OIDCSessionException{
        String sessionIdStr;
        if (sessionId == null || sessionId.isEmpty()){
            sessionIdStr = RequestContextHolder.currentRequestAttributes().getSessionId();
        }else{
            sessionIdStr = sessionId;
        }
        OIDCSession oidcSession = oidcSessionManager.getSessionBySessionID(sessionIdStr);
        if (oidcSession == null){
            throw new OIDCSessionException(OIDCSessionException.Cause.NULL, "Null session.");
        }
        //-- preparing Access token.
        OIDCTokens tokens = oidcSession.getTokens();
        if (tokens == null){
            throw new OIDCSessionException(OIDCSessionException.Cause.NULL_TOKEN, "Null tokens.");
        }
        return tokens;
    }
}