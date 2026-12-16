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

import io.github.sbeholder32167.oidctemplate.client.OIDCLogoutFilter;
import io.github.sbeholder32167.oidctemplate.client.adapter.*;
import io.github.sbeholder32167.oidctemplate.client.config.client.OIDCClientConfig;
import io.github.sbeholder32167.oidctemplate.client.config.provider.OIDCProviderConfig;
import io.github.sbeholder32167.oidctemplate.client.config.provider.impl.GoogleProviderConfig;
import io.github.sbeholder32167.oidctemplate.client.config.provider.impl.KakaoProviderConfig;
import io.github.sbeholder32167.oidctemplate.client.config.provider.impl.KeycloakProviderConfig;
import io.github.sbeholder32167.oidctemplate.client.config.provider.impl.NaverProviderConfig;
import io.github.sbeholder32167.oidctemplate.client.exception.OIDCException;
import io.github.sbeholder32167.oidctemplate.client.provider.AbstractOIDCProvider;
import io.github.sbeholder32167.oidctemplate.client.provider.OIDCProvider;
import io.github.sbeholder32167.oidctemplate.client.provider.impl.GoogleProvider;
import io.github.sbeholder32167.oidctemplate.client.provider.impl.KakaoProvider;
import io.github.sbeholder32167.oidctemplate.client.provider.impl.KeycloakProvider;
import io.github.sbeholder32167.oidctemplate.client.provider.impl.NaverProvider;
import io.github.sbeholder32167.oidctemplate.client.session.OIDCSessionFilter;
import io.github.sbeholder32167.oidctemplate.client.session.OIDCSessionManager;
import io.github.sbeholder32167.oidctemplate.client.session.duplicatepolicy.OIDCSessionDuplicatePolicy;
import io.github.sbeholder32167.oidctemplate.client.session.duplicatepolicy.impl.MaxDenySessionDuplicatePolicy;
import io.github.sbeholder32167.oidctemplate.client.session.refresh.OIDCAutoTokenChecker;
import io.github.sbeholder32167.oidctemplate.client.session.refresh.impl.AccessTokenAutoTokenChecker;
import io.github.sbeholder32167.oidctemplate.client.session.registry.OIDCSessionRegistry;
import io.github.sbeholder32167.oidctemplate.client.session.registry.impl.LocalMapSessionRegistry;
import io.github.sbeholder32167.oidctemplate.client.session.repository.OIDCSessionRepository;
import io.github.sbeholder32167.oidctemplate.client.session.repository.impl.LocalMapSessionRepository;
import io.github.sbeholder32167.oidctemplate.client.session.storage.OIDCAuthParameterStorage;
import io.github.sbeholder32167.oidctemplate.client.session.storage.impl.LocalMemoryAuthParameterStorage;
import io.github.sbeholder32167.oidctemplate.rest.RestfulUtil;
import io.github.sbeholder32167.oidctemplate.rest.strategy.NormalStrategy;
import io.github.sbeholder32167.oidctemplate.rest.strategy.RestStrategy;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;

import java.util.ArrayList;
import java.util.List;

/**
 * OIDC Template Code Client Core Configuration class (with Spring security).
 *
 * <p>OIDC Template Code Client Core configuration 담당.<br/>
 * 사용자 Customizing Bean을 제외한 모든 bean들의 등록 처리 수행.<br/>
 * </p>
 *
 *
 * @author sbeholder6684
 * @version 1.0.0
 * @since 2026-12-13
 */
@Configuration(value="oidcTemplateCodeCoreConfig")
public class OIDCCoreConfig {

    //-- Authentication parameter Storage.
    @Bean(name="oidcAuthParameterStorage")
    public OIDCAuthParameterStorage oidcAuthParameterStorage(){
        return new LocalMemoryAuthParameterStorage();
    }
    //-- OIDC Provider.
    @Bean(name="oidcProvider")
    public OIDCProvider oidcProvider(@Qualifier("oidcProviderConfig") OIDCProviderConfig oidcProviderConfig,
                                     @Qualifier("restfulUtil") RestfulUtil restfulUtil,
                                     @Qualifier("oidcAuthParameterStorage") OIDCAuthParameterStorage oidcAuthParameterStorage){
        AbstractOIDCProvider result;
        if (oidcProviderConfig instanceof KeycloakProviderConfig){
            result = new KeycloakProvider(oidcProviderConfig, restfulUtil, oidcAuthParameterStorage);
        }else if (oidcProviderConfig instanceof GoogleProviderConfig){
            result = new GoogleProvider(oidcProviderConfig, restfulUtil, oidcAuthParameterStorage);
        }else if (oidcProviderConfig instanceof KakaoProviderConfig){
            result = new KakaoProvider(oidcProviderConfig, restfulUtil, oidcAuthParameterStorage);
        }else if (oidcProviderConfig instanceof NaverProviderConfig){
            result = new NaverProvider(oidcProviderConfig, restfulUtil, oidcAuthParameterStorage);
        }else{
            throw new OIDCException(OIDCException.Category.CONFIG, "no OIDC provider");
        }
        result.setDefaultAccessTokenDurationSec(300);
        result.setDefaultRefreshTokenDurationSec(1800);
        return result;
    }
    //-- OIDC Auto token checker.
    @Bean(name="oidcAutoTokenChecker")
    public OIDCAutoTokenChecker oidcAutoTokenChecker(){
        //-- check token based refresh token expiration.
        //return new RefreshTokenAutoTokenChecker();
        //-- check token based access token expiration.
        return new AccessTokenAutoTokenChecker();
    }
    //-- OIDC Session Duplicate Policy.
    @Bean(name="oidcSessionDuplicatePolicy")
    public OIDCSessionDuplicatePolicy oidcSessionDuplicatePolicy(){
        //-- One Allow policy.
        //return new OneAllowSessionDuplicatePolicy();
        //-- Max Deny policy.
        MaxDenySessionDuplicatePolicy policy = new MaxDenySessionDuplicatePolicy();
        policy.setMaxSessionCnt(1);
        return policy;
    }
    //-- OIDC Session Repository.
    @Bean(name="oidcSessionRepository")
    public OIDCSessionRepository oidcSessionRepository(){
        return new LocalMapSessionRepository();
    }
    //-- OIDC Session Registry.
    @Bean(name="oidcSessionRegistry")
    public OIDCSessionRegistry oidcSessionRegistry(@Qualifier("oidcSessionRepository") OIDCSessionRepository oidcSessionRepository){
        return new LocalMapSessionRegistry(oidcSessionRepository);
    }
    //-- OIDC Session Manager.
    @Bean(name="oidcSessionManager")
    public OIDCSessionManager oidcSessionManager(@Qualifier("oidcProvider") OIDCProvider oidcProvider,
                                                 @Qualifier("oidcSessionRegistry") OIDCSessionRegistry oidcSessionRegistry,
                                                 @Qualifier("oidcAuthParameterStorage") OIDCAuthParameterStorage oidcAuthParameterStorage,
                                                 @Qualifier("clientLegacySessionAdapter") ClientLegacySessionAdapter clientLegacySessionAdapter){
        OIDCSessionManager oidcSessionManager = new OIDCSessionManager(oidcProvider,
                oidcSessionRegistry, oidcAuthParameterStorage, clientLegacySessionAdapter);
        oidcSessionManager.setSessionDuplicatePolicy(oidcSessionDuplicatePolicy());
        oidcSessionManager.setAutoTokenChecker(oidcAutoTokenChecker());
        oidcSessionManager.setTimeoutSec(1800);
        oidcSessionManager.setIdpSessionTimeoutSec(1800);
        oidcSessionManager.setSkewSec(60);
        return oidcSessionManager;
    }
    //-- Restful Strategy.
    @Bean(name="restfulStrategy")
    public RestStrategy restStrategy(){
        //-- for test or dev step.
        //return new AllAllowStrategy();
        //-- for stage or production.
        return new NormalStrategy();
    }
    //-- Restful Utility Bean.
    @Bean(name="restfulUtil")
    public RestfulUtil restfulUtil(){
        return new RestfulUtil(restStrategy());
    }
    //-- OIDC Auth Success Handler.(with Spring security.)
    @Bean(name="oidcAuthSuccessHandler")
    public OIDCAuthSuccessHandler oidcAuthSuccessHandler(@Qualifier("oidcClientConfig")OIDCClientConfig oidcClientConfig,
                                                         @Qualifier("oidcSessionManager")OIDCSessionManager oidcSessionManager,
                                                         @Qualifier("clientLoginAdapter")ClientLoginAdapter clientLoginAdapter){
        OIDCAuthSuccessHandler oidcAuthSuccessHandler = new OIDCAuthSuccessHandler(oidcClientConfig, oidcSessionManager);
        oidcAuthSuccessHandler.setClientLoginAdapter(clientLoginAdapter);
        return oidcAuthSuccessHandler;
    }
    //-- OIDC auth Failure Handler.(with Spring security.)
    @Bean(name="oidcAuthFailureHandler")
    public OIDCAuthFailureHandler oidcAuthFailureHandler(@Qualifier("oidcClientConfig")OIDCClientConfig oidcClientConfig,
                                                         @Qualifier("clientLoginAdapter")ClientLoginAdapter clientLoginAdapter){
        OIDCAuthFailureHandler oidcAuthFailureHandler = new OIDCAuthFailureHandler(oidcClientConfig);
        oidcAuthFailureHandler.setClientLoginAdapter(clientLoginAdapter);
        return oidcAuthFailureHandler;
    }
    //-- OIDC Login Filter.
    @Bean(name="oidcLoginFilter")
    public OIDCLoginFilter oidcLoginFilter(@Qualifier("oidcClientConfig")OIDCClientConfig oidcClientConfig,
                                           @Qualifier("oidcProvider")OIDCProvider oidcProvider,
                                           @Qualifier("oidcExceptionHandler")ClientOIDCExceptionAdapter clientOIDCExceptionAdapter,
                                           @Qualifier("org.springframework.security.authenticationManager")AuthenticationManager authenticationManager,
                                           @Qualifier("oidcAuthSuccessHandler")OIDCAuthSuccessHandler oidcAuthSuccessHandler,
                                           @Qualifier("oidcAuthFailureHandler")OIDCAuthFailureHandler oidcAuthFailureHandler){
        OIDCLoginFilter oidcLoginFilter = new OIDCLoginFilter(oidcClientConfig, oidcProvider);
        oidcLoginFilter.setExceptionHandler(clientOIDCExceptionAdapter);
        oidcLoginFilter.setAuthenticationManager(authenticationManager);
        oidcLoginFilter.setAuthenticationSuccessHandler(oidcAuthSuccessHandler);
        oidcLoginFilter.setAuthenticationFailureHandler(oidcAuthFailureHandler);
        return oidcLoginFilter;
    }
    //-- OIDC Authentication Provider.(For Spring security.)
    @Bean(name="oidcAuthenticationProvider")
    public OIDCAuthenticationProvider oidcAuthenticationProvider(@Qualifier("oidcProvider")OIDCProvider oidcProvider,
                                                                 @Qualifier("clientAuthConvertAdapter")ClientAuthConvertAdapter clientAuthConvertAdapter,
                                                                 @Qualifier("oidcSessionManager")OIDCSessionManager oidcSessionManager){
        return new OIDCAuthenticationProvider(oidcProvider, clientAuthConvertAdapter, oidcSessionManager);
    }
    //-- OIDC Logout Filter.
    @Bean(name="oidcLogoutFilter")
    public OIDCLogoutFilter oidcLogoutFilter(@Qualifier("oidcClientConfig")OIDCClientConfig oidcClientConfig,
                                             @Qualifier("oidcProvider")OIDCProvider oidcProvider,
                                             @Qualifier("oidcSessionManager")OIDCSessionManager oidcSessionManager,
                                             @Qualifier("clientLogoutAdapter")ClientLogoutAdapter clientLogoutAdapter,
                                             @Qualifier("oidcExceptionHandler")ClientOIDCExceptionAdapter clientOIDCExceptionAdapter){
        OIDCLogoutFilter oidcLogoutFilter = new OIDCLogoutFilter(oidcClientConfig, oidcProvider, oidcSessionManager, clientLogoutAdapter);
        oidcLogoutFilter.setExceptionHandler(clientOIDCExceptionAdapter);
        return oidcLogoutFilter;
    }
    //-- OIDC Session Filter.
    @Bean(name="oidcSessionFilter")
    public OIDCSessionFilter oidcSessionFilter(@Qualifier("oidcClientConfig")OIDCClientConfig oidcClientConfig,
                                               @Qualifier("oidcSessionManager")OIDCSessionManager oidcSessionManager,
                                               @Qualifier("oidcAuthParameterStorage") OIDCAuthParameterStorage oidcAuthParameterStorage,
                                               @Qualifier("excludeSessionCheckEndpoints") Object excludeSessionURIList){
        //-- unable to receive string list.
        List<String> lst = new ArrayList<String>();
        List<?> tLst = (List<?>)excludeSessionURIList;
        for (Object o : tLst){
            if (o instanceof String){
                lst.add(String.valueOf(o));
            }
        }
        return new OIDCSessionFilter(oidcClientConfig, oidcSessionManager, oidcAuthParameterStorage, lst);
    }
}
