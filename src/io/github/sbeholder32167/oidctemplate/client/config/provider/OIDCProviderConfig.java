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
package io.github.sbeholder32167.oidctemplate.client.config.provider;

import com.fasterxml.jackson.annotation.JsonProperty;
import io.github.sbeholder32167.oidctemplate.client.config.client.OIDCClientConfig;
import io.github.sbeholder32167.oidctemplate.client.exception.ConfigException;
import io.github.sbeholder32167.oidctemplate.core.util.LogUtil;
import org.springframework.util.StringUtils;

import javax.annotation.PostConstruct;
import java.util.Objects;

/**
 * OIDC Provider Config Class.
 *
 * <p>OIDC 인증 관련 Provider에 대한 각종 Parameter 및 URI 정보를 가지는 Value Object Class.<br>
 * </p>
 *
 * v1.1.0 공통화 처리  2026-09-02 <br/>
 * v1.2.0 이름 및 구조 변경. 2026-12-09 <br/>
 * v1.2.1 Client Secret 환경 변수 적용 개선. 2026-12-16 <br/>
 *
 * @author sbeholder6684
 * @version 1.2.1
 * @since 2026-05-22
 */
//-- XML Bean 등록.
public class OIDCProviderConfig {
    protected OIDCClientConfig oidcClientConfig;
    protected OIDCProviderConfig(final OIDCClientConfig oidcClientConfig){
        this.oidcClientConfig = oidcClientConfig;
        this.clientSecret = System.getenv(this.envClientSecretPropertyName.toUpperCase());
        if (this.clientSecret == null || this.clientSecret.isEmpty()){
            this.clientSecret = System.getProperty(this.envClientSecretPropertyName);
        }
    }
    //-- to use exchange in Restful Object.
    public OIDCProviderConfig(){}
    protected String clientId;
    protected String clientSecret;
    protected String scope;
    protected String usePkce = "Y";
    //-- Client Secret property name in OS Environment / Run property.
    protected String envClientSecretPropertyName = "oidc_client_secret";

    @JsonProperty(value="issuer", required = true)
    protected String issuer;
    @JsonProperty(value="authorization_endpoint", required = true)
    protected String authenticationEndpoint;
    @JsonProperty(value="token_endpoint", required = true)
    protected String tokenEndpoint;
    @JsonProperty(value="jwks_uri")
    protected String jwksUri;
    @JsonProperty(value="end_session_endpoint")
    protected String logoutUri;
    @JsonProperty(value="revocation_endpoint")
    protected String revokeEndpoint;
    @JsonProperty(value="userinfo_endpoint")
    protected String userinfoEndpoint;

    protected String authzEndpoint;
    /**
     * Token 발급 시각 검증을 위한 예외 경계 시간(초).<br/>
     * 이 시간 만큼 현재시각보다 늦게 발급되어도 유효하게 판정한다.<br/>
     */
    protected int iatSkewSec = 30;

    @PostConstruct
    protected void checkProperties() throws ConfigException{
        if (this.clientId == null || this.clientId.isEmpty()){
            throw new ConfigException("No client id has been provided.");
        }
        if (this.clientSecret == null || this.clientSecret.isEmpty()){
            throw new ConfigException(
                    "No client secret has been provided in env/property/XML.(" +
                    this.envClientSecretPropertyName.toUpperCase()+ "," +
                    this.envClientSecretPropertyName + ")"
            );
        }
        if (this.scope == null || this.scope.isEmpty()){
            throw new ConfigException("No scope has been provided.");
        }
    }

    public String getIssuer() { return issuer; }

    public String getClientId() { return clientId; }
    public void setClientId(String clientId) { this.clientId = clientId; }

    public String getEnvClientSecretPropertyName() {
        return envClientSecretPropertyName;
    }
    public void setEnvClientSecretPropertyName(String envPropertyName) {
        this.envClientSecretPropertyName = envPropertyName;
    }

    public String getClientSecret() { return clientSecret; }
    public void setClientSecret(String clientSecret) throws ConfigException{
        if (this.clientSecret == null || this.clientSecret.isEmpty()){
            if (!StringUtils.hasText(clientSecret)){
                throw new ConfigException(
                    "No client secret has been provided in env/property/XML.(" +
                    this.envClientSecretPropertyName.toUpperCase()+ "," +
                    this.envClientSecretPropertyName + ")"
                );
            }else{
                LogUtil.info("No client secret in environment. xml secret will be used.", this);
                this.clientSecret = clientSecret;
            }
        }else{
            LogUtil.info("The client secret in environment will be used. XML secret will be ignored.", this);
        }
    }

    public String getTokenEndpoint() { return tokenEndpoint; }
    public void setTokenEndpoint(String tokenEndpoint) { this.tokenEndpoint = tokenEndpoint; }

    public String getAuthenticationEndpoint() { return authenticationEndpoint; }
    public void setAuthenticationEndpoint(String authenticationEndpoint) { this.authenticationEndpoint = authenticationEndpoint; }

    public String getJwksUri() { return jwksUri; }
    public void setJwksUri(String jwksUri) { this.jwksUri = jwksUri; }

    public String getScope() {
        return scope;
    }
    public void setScope(String scope) {
        this.scope = scope;
    }

    public String getRedirectUri() {
        String baseUrl = this.oidcClientConfig.getBaseUrl();
        if (baseUrl.endsWith("/")){
            int newLen = baseUrl.length() - 1;
            baseUrl = baseUrl.substring(0, newLen);
        }
        return baseUrl + this.oidcClientConfig.getRedirectUri();
    }

    public boolean isUsePkce(){
        return Objects.equals(this.usePkce.toUpperCase(), "Y");
    }
    public void setUsePkce(final String usePkce){
        this.usePkce = usePkce;
    }

    public String getAuthzEndpoint() {
        return this.authzEndpoint;
    }
    public void setAuthzEndpoint(String authzEndpoint) {
        this.authzEndpoint = authzEndpoint;
    }

    public String getLogoutUri() {
        return logoutUri;
    }
    public void setLogoutUri(String logoutUri) {
        this.logoutUri = logoutUri;
    }

    public String getPostLogoutUri() {
        String baseUrl = this.oidcClientConfig.getBaseUrl();
        if (baseUrl.endsWith("/")){
            int newLen = baseUrl.length() - 1;
            baseUrl = baseUrl.substring(0, newLen);
        }
        return baseUrl + this.oidcClientConfig.getPostLogoutUri();
    }

    public String getRevokeEndpoint() {
        return revokeEndpoint;
    }
    public void setRevokeEndpoint(String revokeEndpoint) {
        this.revokeEndpoint = revokeEndpoint;
    }

    public String getUserinfoEndpoint() {
        return userinfoEndpoint;
    }
    public void setUserinfoEndpoint(String userinfoEndpoint) {
        this.userinfoEndpoint = userinfoEndpoint;
    }
    public String getInboundLogoutUri() {
        return this.oidcClientConfig.getLogoutInboundUri();
    }
    public int getIatSkewSec() {
        return iatSkewSec;
    }
    public void setIatSkewSec(int iatSkewSec) {
        this.iatSkewSec = iatSkewSec;
    }
}