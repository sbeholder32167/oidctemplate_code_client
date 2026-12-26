package io.github.sbeholder32167.oidctemplate.client.config.provider.impl;

import io.github.sbeholder32167.oidctemplate.client.config.client.OIDCClientConfig;
import io.github.sbeholder32167.oidctemplate.client.config.provider.OIDCProviderConfig;
import io.github.sbeholder32167.oidctemplate.client.exception.ConfigException;
import io.github.sbeholder32167.oidctemplate.core.rest.RestfulUtil;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;

import javax.annotation.PostConstruct;

/**
 * Kakao provider Config Class.
 *
 * <p>Google 인증 관련 Endpoint Config.<br>
 * Discovery URL 사용
 * </p>
 *
 * @author sbeholder6684
 * @version 1.0.0
 * @since 2026-11-21
 */
public class KakaoProviderConfig extends OIDCProviderConfig {
    private final RestfulUtil restfulUtil;
    public KakaoProviderConfig(OIDCClientConfig oidcClientConfig, RestfulUtil restfulUtil){
        super(oidcClientConfig);
        this.restfulUtil = restfulUtil;
        //-- Discovery URL에 없으므로 수동으로 추가함.
        this.logoutUri = "https://kauth.kakao.com/oauth/logout";
    }

    @PostConstruct
    private void initialize() throws ConfigException {
        final String googleDiscoveryUrl = "https://kauth.kakao.com/.well-known/openid-configuration";
        ResponseEntity<OIDCProviderConfig> response = this.restfulUtil.doRestful(googleDiscoveryUrl, HttpMethod.GET, new HttpHeaders(), null, OIDCProviderConfig.class);
        if (response == null || response.getStatusCode().value() != 200){
            throw new ConfigException("Failed to load Kakao configuration.");
        }
        this.issuer = response.getBody().getIssuer();
        this.authenticationEndpoint = response.getBody().getAuthenticationEndpoint();
        this.tokenEndpoint = response.getBody().getTokenEndpoint();
        this.jwksUri = response.getBody().getJwksUri();
        this.userinfoEndpoint = response.getBody().getUserinfoEndpoint();
    }
}
