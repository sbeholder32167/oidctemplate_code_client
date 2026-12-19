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

import io.github.sbeholder32167.oidctemplate.client.OIDCCommonConfig;
import io.github.sbeholder32167.oidctemplate.client.adapter.*;
import io.github.sbeholder32167.oidctemplate.client.config.client.OIDCClientConfig;
import io.github.sbeholder32167.oidctemplate.client.provider.OIDCProvider;
import io.github.sbeholder32167.oidctemplate.client.session.OIDCSessionManager;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.security.authentication.AuthenticationManager;

/**
 * OIDC Template Code Client Core Configuration class (with Spring security).
 *
 * <p>OIDC Template Code Client Core configuration 담당.<br/>
 * 사용자 Customizing Bean을 제외한 모든 bean들의 등록 처리 수행.<br/>
 * </p>
 *
 * v1.1.0 공통 Bean 분리.  2026-12-19
 *
 * @author sbeholder6684
 * @version 1.1.0
 * @since 2026-12-13
 */
@Configuration(value="oidcTemplateCodeCoreConfig")
@Import({OIDCCommonConfig.class})
public class OIDCCoreConfig{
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
}
