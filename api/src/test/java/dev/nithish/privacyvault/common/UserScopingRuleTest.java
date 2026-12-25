package dev.nithish.privacyvault.common;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Method;
import java.lang.reflect.Parameter;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.core.type.filter.AnnotationTypeFilter;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Security rule 7 as build gates:
 *  1. A user-facing endpoint never takes a user id from the request (it uses the token's subject), so "change the
 *     id in the URL" (IDOR) cannot exist. Only /api/v1/admin/** may take a user id.
 *  2. Everything under /api/v1/admin/** requires an admin role.
 */
class UserScopingRuleTest {

    record Handler(Class<?> type, Method method, String path, String rule) {
    }

    static List<Handler> handlers() throws Exception {
        var scanner = new ClassPathScanningCandidateComponentProvider(false);
        scanner.addIncludeFilter(new AnnotationTypeFilter(RestController.class));
        List<Handler> out = new ArrayList<>();
        for (BeanDefinition bd : scanner.findCandidateComponents("dev.nithish.privacyvault")) {
            Class<?> type = Class.forName(bd.getBeanClassName());
            if (type.getName().contains("Test")) {
                continue;
            }
            var classMapping = AnnotatedElementUtils.findMergedAnnotation(type, RequestMapping.class);
            String base = classMapping == null || classMapping.path().length == 0 ? "" : classMapping.path()[0];
            for (Method m : type.getDeclaredMethods()) {
                var mapping = AnnotatedElementUtils.findMergedAnnotation(m, RequestMapping.class);
                if (mapping == null) {
                    continue;
                }
                String sub = mapping.path().length == 0 ? "" : mapping.path()[0];
                var pre = AnnotatedElementUtils.findMergedAnnotation(m, PreAuthorize.class);
                out.add(new Handler(type, m, base + sub, pre == null ? "" : pre.value()));
            }
        }
        return out;
    }

    @Test
    void onlyAdminEndpointsAcceptAUserIdFromTheRequest() throws Exception {
        List<String> violations = new ArrayList<>();
        for (Handler h : handlers()) {
            for (Parameter p : h.method().getParameters()) {
                var pv = p.getAnnotation(PathVariable.class);
                var rp = p.getAnnotation(RequestParam.class);
                String name = pv != null ? (pv.value().isEmpty() ? p.getName() : pv.value())
                        : rp != null ? (rp.value().isEmpty() ? p.getName() : rp.value()) : null;
                if (name != null && name.toLowerCase().contains("user") && !h.path().startsWith("/api/v1/admin/")) {
                    violations.add(h.type().getSimpleName() + "#" + h.method().getName() + " (" + name + ")");
                }
            }
        }
        assertThat(violations).as("user-facing handlers taking a user id from input").isEmpty();
    }

    @Test
    void everyAdminEndpointRequiresAnAdminRole() throws Exception {
        List<String> violations = new ArrayList<>();
        int admin = 0;
        for (Handler h : handlers()) {
            if (h.path().startsWith("/api/v1/admin/")) {
                admin++;
                if (!Roles.ADMIN.equals(h.rule())) {
                    violations.add(h.type().getSimpleName() + "#" + h.method().getName() + " -> " + h.rule());
                }
            }
        }
        assertThat(admin).as("admin handlers found").isGreaterThanOrEqualTo(2);
        assertThat(violations).isEmpty();
    }
}
