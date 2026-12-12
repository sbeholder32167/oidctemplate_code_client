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
package io.github.sbeholder32167.oidctemplate.client.config.client;

/**
 * OIDC Client config Value Object class.
 *
 * <p>OIDC 인증 관련 Client의 URI 정보를 가지는 Value Object Class.<br>
 * </p>
 *
 * @author sbeholder6684
 * @version 1.0.0
 * @since 2026-12-09
 */
public class OIDCClientConfig {
    protected String baseUrl = "http://localhost:8080";
    /**
     * Client URI to begin OIDC authentication flow.
     */
    protected String authUri = "/oidc.do";
    /**
     * Redirect URI for OIDC authentication flow.
     */
    protected String redirectUri = "/oidc_code.do";
    /**
     * Redirect URI when authentication success.
     */
    protected String authSuccessUri = "/main.do";
    /**
     * Redirect URI when authentication failure.
     */
    protected String authFailureUri = "/fail.do";
    /**
     * Redirect URI after logout.
     */
    protected String postLogoutUri = "/login.do";
    /**
     * Logout (Outbound - logout with IDP) URI.
     */
    protected String logoutOutboundUri = "/oidc_logout.do";
    /**
     * Logout (Inbound - Back/Front channel) URI.
     */
    protected String logoutInboundUri = "/inbound_logout.do";
    /**
     * Main page URI.(Not verify OIDC Session exists)
     */
    protected String mainUri = "/main.do";
    /**
     * redirect URI when Session Exception has occurred.
     */
    protected String exceptionUri = "/error.do";

    public String getBaseUrl() {
        return baseUrl;
    }
    public void setBaseUrl(String baseUrl) {
        this.baseUrl = baseUrl;
    }

    public String getAuthUri() {
        return authUri;
    }
    public void setAuthUri(String authUri) {
        this.authUri = authUri;
    }

    public String getRedirectUri() {
        return redirectUri;
    }
    public void setRedirectUri(String redirectUri) {
        this.redirectUri = redirectUri;
    }

    public String getAuthSuccessUri() {
        return authSuccessUri;
    }
    public void setAuthSuccessUri(String authSuccessUri) {
        this.authSuccessUri = authSuccessUri;
    }

    public String getAuthFailureUri() {
        return authFailureUri;
    }
    public void setAuthFailureUri(String authFailureUri) {
        this.authFailureUri = authFailureUri;
    }

    public String getPostLogoutUri() {
        return postLogoutUri;
    }
    public void setPostLogoutUri(String postLogoutUri) {
        this.postLogoutUri = postLogoutUri;
    }

    public String getLogoutOutboundUri() {
        return logoutOutboundUri;
    }
    public void setLogoutOutboundUri(String logoutOutboundUri) {
        this.logoutOutboundUri = logoutOutboundUri;
    }

    public String getLogoutInboundUri() {
        return logoutInboundUri;
    }
    public void setLogoutInboundUri(String logoutInboundUri) {
        this.logoutInboundUri = logoutInboundUri;
    }

    public String getMainUri() {
        return mainUri;
    }
    public void setMainUri(String mainUri) {
        this.mainUri = mainUri;
    }

    public String getExceptionUri() {
        return exceptionUri;
    }
    public void setExceptionUri(String exceptionUri) {
        this.exceptionUri = exceptionUri;
    }
}
