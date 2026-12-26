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
import io.github.sbeholder32167.oidctemplate.client.session.OIDCSessionFilter;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.FilterSecurityInterceptor;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.logout.LogoutFilter;
import org.springframework.util.ReflectionUtils;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import javax.servlet.Filter;

/**
 * OIDC Filter Injector.<br/>
 *
 * <p>Spring Security 설정을 적용하고 있을 경우에 사용됨.<br/>
 * 각 Bean이 생성될 때 확인하고, Filter를 적용해준다.<br/>
 * OIDC Login Filter는 UsernamePasswordAuthenticationFilter 위치 이전에 삽입되고,<br/>
 * OIDC Logout Filter는 LogoutFilter 위치 이전에 삽입되며,<br/>
 * OIDC Session Filter는 LogoutFilter 위치 이후에 삽입된다.<br/>
 * egov-security Tag 이용 환경 전용이엇으나, 전체 Core Config의 Bean으로 이관.<br/>
 * 이번 이관으로 인하여 Spring Security XML 설정에 OIDC 관련 설정이 감소하게 되었다.<br/>
 * </p>
 *
 * 2026-12-12 v1.1.0 OIDC Session Filter has been added.<br/>
 * 2026-12-21 v1.1.1 The class has been moved to security package from egov package.
 *
 * @author sbeholder6684
 * @version 1.1.1
 * @since 2026-07-05
 */
//-- set in OIDCCoreConfig.
public class OIDCFilterInjector implements BeanPostProcessor {
    private final OIDCLoginFilter oidcLoginFilter;
    private final OIDCLogoutFilter oidcLogoutFilter;
    private final OIDCSessionFilter oidcSessionFilter;
    public OIDCFilterInjector(OIDCLoginFilter oidcLoginFilter, OIDCLogoutFilter oidcLogoutFilter,
                              OIDCSessionFilter oidcSessionFilter) {
        this.oidcLoginFilter = oidcLoginFilter;
        this.oidcLogoutFilter = oidcLogoutFilter;
        this.oidcSessionFilter = oidcSessionFilter;
    }

    @Override
    public Object postProcessBeforeInitialization(Object bean, String beanName) throws BeansException {
        return bean;
    }

    @Override
    public Object postProcessAfterInitialization(Object bean, String beanName) throws BeansException {
        if (bean instanceof FilterChainProxy) {
            FilterChainProxy filterChainProxy = (FilterChainProxy) bean;
            for (SecurityFilterChain chain : filterChainProxy.getFilterChains()) {
                List<Filter> filters = chain.getFilters();
                try {
                    this.insertBefore(filters, this.oidcLoginFilter, UsernamePasswordAuthenticationFilter.class);
                    this.insertBefore(filters, this.oidcLogoutFilter, LogoutFilter.class);
                    this.insertBefore(filters, this.oidcSessionFilter, FilterSecurityInterceptor.class);
                    //this.insertAfterLogoutFilter(filters, this.oidcSessionFilter);
                } catch (UnsupportedOperationException ex) {
                    this.applyToImmutableChain(chain, filters);
                }
            }
        }
        return bean;
    }

    private boolean insertBefore(List<Filter> filters, Filter target, Class<? extends Filter> anchor) {
        return this.insertAtOffset(filters, target, anchor, 0);
    }
    private boolean insertAtOffset(List<Filter> filters, Filter target, Class<? extends Filter> anchor, int offset) {
        if (target == null || filters == null || filters.isEmpty()) {
            return false;
        }
        int anchorIndex = -1;
        for (int idx = 0; idx < filters.size(); ++idx) {
            Filter current = filters.get(idx);
            if (current == target || target.getClass().isInstance(current)) {
                //-- already inserted.
                return false;
            }
            if (anchorIndex == -1 && anchor.isInstance(current)) {
                anchorIndex = idx;
            }
        }

        if (anchorIndex == -1) {
            return false;
        }
        filters.add(anchorIndex + offset, target);
        return true;
    }

    private void applyToImmutableChain(SecurityFilterChain chain, List<Filter> currentFilters) {
        List<Filter> updated = new ArrayList<Filter>(currentFilters);
        boolean changed = false;
        changed |= this.insertBefore(updated, this.oidcLoginFilter, UsernamePasswordAuthenticationFilter.class);
        changed |= this.insertBefore(updated, this.oidcLogoutFilter, LogoutFilter.class);
        changed |= this.insertBefore(updated, this.oidcSessionFilter, FilterSecurityInterceptor.class);
        //changed |= this.insertAfterLogoutFilter(updated, this.oidcSessionFilter);
        if (!changed) {
            return;
        }
        //-- find list field.
        Field filtersField = this.findListField(chain.getClass());
        if (filtersField == null) {
            throw new IllegalStateException("Unable to refresh filter list. (Immutable SecurityFilterChain): " + chain.getClass().getName());
        }
        //-- convert to mutable list field from immutable field.
        ReflectionUtils.makeAccessible(filtersField);
        ReflectionUtils.setField(filtersField, chain, updated);
    }

    /**
     * find List field in SecurityFilterChain class.<br/>
     * @param type Class type.
     * @return List field or Null.
     */
    private Field findListField(Class<?> type) {
        Class<?> current = type;
        while (current != null && current != Object.class) {
            for (Field field : current.getDeclaredFields()) {
                if (List.class.isAssignableFrom(field.getType())) {
                    return field;
                }
            }
            current = current.getSuperclass();
        }
        return null;
    }
}
