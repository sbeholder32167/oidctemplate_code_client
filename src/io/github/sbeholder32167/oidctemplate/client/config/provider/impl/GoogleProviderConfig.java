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
package io.github.sbeholder32167.oidctemplate.client.config.provider.impl;

import io.github.sbeholder32167.oidctemplate.client.config.client.OIDCClientConfig;
import io.github.sbeholder32167.oidctemplate.client.config.provider.OIDCProviderConfig;
import io.github.sbeholder32167.oidctemplate.client.exception.ConfigException;
import io.github.sbeholder32167.oidctemplate.core.rest.RestfulUtil;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;

/**
 * Google provider Config Class.
 *
 * <p>Google 인증 관련 Endpoint Config.<br>
 * Discovery URL 사용
 * </p>
 *
 * @author sbeholder6684
 * @version 1.0.0
 * @since 2026-09-03
 */
@Component("googleConfig")
public class GoogleProviderConfig extends OIDCProviderConfig {
    private final RestfulUtil restfulUtil;
    public GoogleProviderConfig(OIDCClientConfig oidcClientConfig, RestfulUtil restfulUtil){
        super(oidcClientConfig);
        this.restfulUtil = restfulUtil;
    }

    @PostConstruct
    private void initialize() throws ConfigException {
        final String googleDiscoveryUrl = "https://accounts.google.com/.well-known/openid-configuration";
        ResponseEntity<OIDCProviderConfig> response = this.restfulUtil.doRestful(googleDiscoveryUrl, HttpMethod.GET, new HttpHeaders(), null, OIDCProviderConfig.class);
        if (response == null || response.getStatusCode().value() != 200){
            throw new ConfigException("Failed to load Google configuration.");
        }
        this.issuer = response.getBody().getIssuer();
        this.authenticationEndpoint = response.getBody().getAuthenticationEndpoint();
        this.tokenEndpoint = response.getBody().getTokenEndpoint();
        this.jwksUri = response.getBody().getJwksUri();
        this.userinfoEndpoint = response.getBody().getUserinfoEndpoint();
        this.revokeEndpoint = response.getBody().getRevokeEndpoint();
    }
}