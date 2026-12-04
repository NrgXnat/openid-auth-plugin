package au.edu.qcif.xnat.auth.openid.bearer;

import org.apache.commons.lang3.StringUtils;

import javax.servlet.http.HttpServletRequest;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pulls the raw JWT out of an {@code Authorization: Bearer <jwt>} request header, or returns
 * {@link Optional#empty()} when the request carries no bearer token.
 */
final class BearerTokenExtractor {

    private static final Pattern BEARER =
            Pattern.compile("bearer[ \\t]+(.*)", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);

    Optional<String> extract(final HttpServletRequest request) {
        final String header = request.getHeader("Authorization");
        if (StringUtils.isBlank(header)) {
            return Optional.empty();
        }
        final Matcher matcher = BEARER.matcher(header);
        if (!matcher.matches()) {
            return Optional.empty();
        }
        final String token = matcher.group(1).trim();
        return StringUtils.isBlank(token) ? Optional.empty() : Optional.of(token);
    }
}
