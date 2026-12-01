package au.edu.qcif.xnat.auth.openid.bearer;

import org.apache.commons.lang3.StringUtils;

import javax.servlet.http.HttpServletRequest;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pulls the raw JWT out of an {@code Authorization: Bearer <jwt>} request header.
 *
 * <p>The {@code Bearer} scheme is matched case-insensitively (per RFC 6750/7235 the scheme is
 * case-insensitive), may be separated from the token by any mix of spaces and tabs, and the token
 * is trimmed. Any other scheme, a missing/blank header, or a {@code Bearer} header with no token
 * returns {@link Optional#empty()} so the bearer filter can leave the request untouched and let
 * other authentication mechanisms handle it.</p>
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
