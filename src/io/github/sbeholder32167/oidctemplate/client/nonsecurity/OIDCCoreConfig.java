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
package io.github.sbeholder32167.oidctemplate.client.nonsecurity;

import io.github.sbeholder32167.oidctemplate.client.OIDCCommonConfig;
import io.github.sbeholder32167.oidctemplate.client.adapter.*;
import io.github.sbeholder32167.oidctemplate.client.config.client.OIDCClientConfig;
import io.github.sbeholder32167.oidctemplate.client.provider.OIDCProvider;
import io.github.sbeholder32167.oidctemplate.client.rotator.WasSessionIdRotator;
import io.github.sbeholder32167.oidctemplate.client.session.OIDCSessionManager;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;

/**
 * OIDC Template Code Client Core Configuration class (without Spring security).
 *
 * <p>OIDC Template Code Client Core configuration 담당.<br/>
 * 사용자 Customizing Bean을 제외한 모든 bean들의 등록 처리 수행.<br/>
 * </p>
 *
 * 2026-12-19 v1.1.0 공통 Bean 분리.
 * 2026-12-26 v1.1.1 OIDC Login Filter에 WasSessionIdRotator 적용.
 *
 * @author sbeholder6684
 * @version 1.1.1
 * @since 2026-12-13
 */
@Configuration(value="oidcTemplateCodeCoreConfig")
@Import({OIDCCommonConfig.class})
public class OIDCCoreConfig{
    //-- OIDC Auth Success Handler.(without Spring security.)
    @Bean(name="oidcAuthSuccessHandler")
    public OIDCAuthSuccessHandler oidcAuthSuccessHandler(@Qualifier("oidcClientConfig")OIDCClientConfig oidcClientConfig,
                                                                                                               @Qualifier("oidcSessionManager")OIDCSessionManager oidcSessionManager,
                                                                                                               @Qualifier("clientLoginAdapter")ClientLoginAdapter clientLoginAdapter){
        OIDCAuthSuccessHandler oidcAuthSuccessHandler = new OIDCAuthSuccessHandler(oidcClientConfig, oidcSessionManager);
        oidcAuthSuccessHandler.setClientLoginAdapter(clientLoginAdapter);
        return oidcAuthSuccessHandler;
    }
    //-- OIDC auth Failure Handler.(without Spring security.)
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
                                           @Qualifier("oidcSessionManager")OIDCSessionManager oidcSessionManager,
                                           @Qualifier("clientAuthConvertAdapter")ClientAuthConvertAdapter clientAuthConvertAdapter,
                                           @Qualifier("clientLegacySessionAdapter")ClientLegacySessionAdapter clientLegacySessionAdapter,
                                           @Qualifier("oidcAuthSuccessHandler") OIDCAuthSuccessHandler oidcAuthSuccessHandler,
                                           @Qualifier("oidcAuthFailureHandler") OIDCAuthFailureHandler oidcAuthFailureHandler,
                                           @Qualifier("oidcExceptionHandler")ClientOIDCExceptionAdapter clientOIDCExceptionAdapter,
                                           @Qualifier("wasSessionIdRotator")WasSessionIdRotator wasSessionIdRotator){
        OIDCLoginFilter oidcLoginFilter = new OIDCLoginFilter(oidcClientConfig,
                                                              oidcProvider,
                                                              oidcSessionManager,
                                                              clientAuthConvertAdapter,
                                                              clientLegacySessionAdapter,
                                                              oidcAuthSuccessHandler,
                                                              oidcAuthFailureHandler);
        oidcLoginFilter.setExceptionHandler(clientOIDCExceptionAdapter);
        oidcLoginFilter.setWasSessionIdRotator(wasSessionIdRotator);
        return oidcLoginFilter;
    }
}