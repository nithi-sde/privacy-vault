package dev.nithish.privacyvault.common;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.core.type.filter.AnnotationTypeFilter;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Security rule 7 as a build gate: every REST handler method must carry @PreAuthorize (or the class
 * must). A forgotten annotation fails CI instead of silently shipping an endpoint with weak rules.
 */
class EndpointAuthorizationTest {

    @Test
    void everyRestHandlerHasPreAuthorize() throws Exception {
        var scanner = new ClassPathScanningCandidateComponentProvider(false);
        scanner.addIncludeFilter(new AnnotationTypeFilter(RestController.class));

        List<String> missing = new ArrayList<>();
        int handlers = 0;
        for (BeanDefinition bd : scanner.findCandidateComponents("dev.nithish.privacyvault")) {
            Class<?> type = Class.forName(bd.getBeanClassName());
            if (type.getName().contains("Test")) { // test-only probes are checked by their own tests
                continue;
            }
            boolean classLevel = AnnotatedElementUtils.hasAnnotation(type, PreAuthorize.class);
            for (Method m : type.getDeclaredMethods()) {
                if (AnnotatedElementUtils.hasAnnotation(m, RequestMapping.class)) {
                    handlers++;
                    if (!classLevel && !AnnotatedElementUtils.hasAnnotation(m, PreAuthorize.class)) {
                        missing.add(type.getSimpleName() + "#" + m.getName());
                    }
                }
            }
        }
        assertThat(handlers).as("scanner found the controllers").isGreaterThanOrEqualTo(2);
        assertThat(missing).as("handlers without @PreAuthorize").isEmpty();
    }
}
